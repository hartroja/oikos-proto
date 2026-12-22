package policy

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/hartroja/oikos-proto/internal/identity"
)

const DefaultALPN = "oikos-proto/0.1"

var (
	ErrUnknownDevice       = errors.New("policy: device endpoint is not allowlisted")
	ErrUnknownMember       = errors.New("policy: unknown household member")
	ErrAccessDenied        = errors.New("policy: access denied")
	ErrInvalidPolicy       = errors.New("policy: invalid policy configuration")
)

// Policy represents the complete household policy configuration (policy.toml).
type Policy struct {
	House       HouseConfig             `toml:"house" json:"house"`
	Authority   AuthorityConfig         `toml:"authority" json:"authority"`
	Members     map[string]MemberConfig `toml:"members" json:"members"`
	Vaults      map[string]VaultConfig  `toml:"vaults" json:"vaults"`
	Devices     []DeviceConfig          `toml:"devices" json:"devices"`
	Communities []CommunityConfig       `toml:"communities" json:"communities"`
	Bridges     []BridgeConfig          `toml:"bridges,omitempty" json:"bridges,omitempty"`
}

type HouseConfig struct {
	Name    string   `toml:"name" json:"name"`
	DataDir string   `toml:"data_dir" json:"data_dir"`
	ALPN    string   `toml:"alpn" json:"alpn"`
	Relays  []string `toml:"relays" json:"relays"`
}

type AuthorityConfig struct {
	FailoverHours       int                    `toml:"failover_hours" json:"failover_hours"`
	SuccessionVetoHours int                    `toml:"succession_veto_hours,omitempty" json:"succession_veto_hours,omitempty"`
	RecoveryPublicKey   string                 `toml:"recovery_public_key,omitempty" json:"recovery_public_key,omitempty"`
	Chain               []AuthorityChainConfig `toml:"chain" json:"chain"`
}

type AuthorityChainConfig struct {
	Rank      int    `toml:"rank" json:"rank"`
	Role      string `toml:"role" json:"role"`
	MemberID  string `toml:"member_id" json:"member_id"`
	PublicKey string `toml:"public_key" json:"public_key"`
	AwayMode  bool   `toml:"away_mode" json:"away_mode"`
}

type MemberConfig struct {
	DBFile                string   `toml:"db_file" json:"db_file"`
	Custodians            []string `toml:"custodians,omitempty" json:"custodians,omitempty"`
	AccountabilityReaders []string `toml:"accountability_readers,omitempty" json:"accountability_readers,omitempty"`
}

type VaultConfig struct {
	DBFile    string   `toml:"db_file" json:"db_file"`
	LocalOnly bool     `toml:"local_only" json:"local_only"`
	Readers   []string `toml:"readers" json:"readers"`
	Writers   []string `toml:"writers" json:"writers"`
}

type DeviceConfig struct {
	Name            string   `toml:"name" json:"name"`
	Owner           string   `toml:"owner" json:"owner"`
	PublicKey       string   `toml:"public_key" json:"public_key"`
	LeaseTTLHours   int      `toml:"lease_ttl_hours" json:"lease_ttl_hours"`
	AllowedPrefixes []string `toml:"allowed_prefixes" json:"allowed_prefixes"`
	CanExport       bool     `toml:"can_export" json:"can_export"`
}

type CommunityConfig struct {
	Name           string   `toml:"name" json:"name"`
	EndpointID     string   `toml:"endpoint_id" json:"endpoint_id"`
	RelayURL       string   `toml:"relay_url" json:"relay_url"`
	AllowedMembers []string `toml:"allowed_members" json:"allowed_members"`
}

type BridgeConfig struct {
	Name                string `toml:"name" json:"name"`
	Kind                string `toml:"kind" json:"kind"` // "rss" (supports RSS 2.0 & Atom 1.0)
	URL                 string `toml:"url" json:"url"`
	Recipient           string `toml:"recipient" json:"recipient"`
	PollIntervalMinutes int    `toml:"poll_interval_minutes" json:"poll_interval_minutes"`
	Enabled             bool   `toml:"enabled" json:"enabled"`
}

// Load reads and parses policy.toml from path.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes raw TOML bytes into a Policy and applies defaults and structural checks.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	md, err := toml.Decode(string(data), &p)
	if err != nil {
		return nil, fmt.Errorf("policy: decode toml: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("%w: unknown keys %v", ErrInvalidPolicy, undecoded)
	}
	if p.House.ALPN == "" {
		p.House.ALPN = DefaultALPN
	}
	if p.Members == nil {
		p.Members = map[string]MemberConfig{}
	}
	if p.Vaults == nil {
		p.Vaults = map[string]VaultConfig{}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Save atomically writes the Policy back to path as TOML.
func Save(path string, p *Policy) error {
	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(p); err != nil {
		return fmt.Errorf("policy: encode toml: %w", err)
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("policy: mkdir %s: %w", dir, err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("policy: write temp %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		// Single-file container bind mounts (e.g. Docker /config/policy.toml) cannot rename across devices;
		// fall back to an in-place write when rename fails.
		if writeErr := os.WriteFile(path, buf.Bytes(), 0o644); writeErr != nil {
			return fmt.Errorf("policy: rename %s: %w (fallback write failed: %v)", path, err, writeErr)
		}
	}
	return nil
}

// Validate performs structural consistency checks on the loaded policy.
func (p *Policy) Validate() error {
	if strings.TrimSpace(p.House.Name) == "" {
		return fmt.Errorf("%w: house.name is required", ErrInvalidPolicy)
	}
	if len(p.Authority.Chain) == 0 {
		return fmt.Errorf("%w: authority.chain must have at least one rank", ErrInvalidPolicy)
	}
	if len(p.Members) == 0 {
		return fmt.Errorf("%w: at least one member must be configured", ErrInvalidPolicy)
	}
	for id, m := range p.Members {
		if strings.TrimSpace(m.DBFile) == "" {
			return fmt.Errorf("%w: member %q missing db_file", ErrInvalidPolicy, id)
		}
		for _, c := range m.Custodians {
			if _, ok := p.Members[c]; !ok {
				return fmt.Errorf("%w: member %q custodian %q is not a member", ErrInvalidPolicy, id, c)
			}
		}
		for _, r := range m.AccountabilityReaders {
			if _, ok := p.Members[r]; !ok {
				return fmt.Errorf("%w: member %q accountability_reader %q is not a member", ErrInvalidPolicy, id, r)
			}
		}
	}
	for _, d := range p.Devices {
		if strings.TrimSpace(d.Name) == "" {
			return fmt.Errorf("%w: device missing name", ErrInvalidPolicy)
		}
		if _, ok := p.Members[d.Owner]; !ok {
			return fmt.Errorf("%w: device %q owner %q is not a member", ErrInvalidPolicy, d.Name, d.Owner)
		}
		if d.LeaseTTLHours <= 0 {
			return fmt.Errorf("%w: device %q lease_ttl_hours must be > 0", ErrInvalidPolicy, d.Name)
		}
	}
	for _, b := range p.Bridges {
		if strings.TrimSpace(b.Name) == "" || strings.TrimSpace(b.URL) == "" {
			return fmt.Errorf("%w: bridge requires name and url", ErrInvalidPolicy)
		}
		if _, ok := p.Members[b.Recipient]; !ok {
			return fmt.Errorf("%w: bridge %q recipient %q is not a member", ErrInvalidPolicy, b.Name, b.Recipient)
		}
	}
	return nil
}

// AuthorityMembers converts the policy's authority chain into identity.AuthorityMember entries.
func (p *Policy) AuthorityMembers() []identity.AuthorityMember {
	out := make([]identity.AuthorityMember, 0, len(p.Authority.Chain))
	for _, c := range p.Authority.Chain {
		pub, _ := identity.ParsePublicKey(c.PublicKey)
		out = append(out, identity.AuthorityMember{
			Rank:         c.Rank,
			Role:         c.Role,
			MemberID:     c.MemberID,
			PublicKey:    pub,
			PublicKeyStr: c.PublicKey,
			AwayMode:     c.AwayMode,
		})
	}
	return out
}

// BuildAuthorityResolver constructs a live AuthorityResolver from the policy.
func (p *Policy) BuildAuthorityResolver(initialNow time.Time) (*identity.AuthorityResolver, error) {
	return identity.NewAuthorityResolver(p.Authority.FailoverHours, p.AuthorityMembers(), initialNow)
}

// SetAwayMode updates away_mode for memberID in the policy struct.
func (p *Policy) SetAwayMode(memberID string, away bool) error {
	for i := range p.Authority.Chain {
		if p.Authority.Chain[i].MemberID == memberID {
			p.Authority.Chain[i].AwayMode = away
			return nil
		}
	}
	return fmt.Errorf("%w: %s", identity.ErrUnknownAuthority, memberID)
}

// MemberIDs returns sorted household member IDs.
func (p *Policy) MemberIDs() []string {
	ids := make([]string, 0, len(p.Members))
	for id := range p.Members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// HasMember returns true if memberID is configured in [members.*].
func (p *Policy) HasMember(memberID string) bool {
	_, ok := p.Members[memberID]
	return ok
}

// IsChild returns true if memberID is a child governed by custodians (or uses the kid_ prefix).
func (p *Policy) IsChild(memberID string) bool {
	m, ok := p.Members[memberID]
	if !ok {
		return false
	}
	return len(m.Custodians) > 0 || strings.HasPrefix(memberID, "kid_")
}

// IsCustodian returns true if actorID is a designated custodian for childID.
func (p *Policy) IsCustodian(actorID, childID string) bool {
	m, ok := p.Members[childID]
	if !ok {
		return false
	}
	for _, c := range m.Custodians {
		if c == actorID {
			return true
		}
	}
	return false
}

// CanReadAccountability returns true if readerID is permitted read-only lens access
// to targetID's accountability_log.
func (p *Policy) CanReadAccountability(readerID, targetID string) bool {
	m, ok := p.Members[targetID]
	if !ok {
		return false
	}
	if readerID == targetID {
		return true
	}
	for _, r := range m.AccountabilityReaders {
		if r == readerID {
			return true
		}
	}
	return false
}

// FindDeviceByPublicKey performs a fail-closed lookup of an allowlisted device by Ed25519 public key.
func (p *Policy) FindDeviceByPublicKey(pub ed25519.PublicKey) (DeviceConfig, bool) {
	if len(pub) != ed25519.PublicKeySize {
		return DeviceConfig{}, false
	}
	for _, d := range p.Devices {
		dp, err := identity.ParsePublicKey(d.PublicKey)
		if err != nil {
			continue
		}
		if dp.Equal(pub) {
			return d, true
		}
	}
	return DeviceConfig{}, false
}

// ResolvePeerIdentity maps a connected peer's Ed25519 EndpointID to a household member and optional device.
// Fail-closed: returns ok=false for any key not listed in [[devices]] or [[authority.chain]].
func (p *Policy) ResolvePeerIdentity(pub ed25519.PublicKey) (memberID string, device *DeviceConfig, ok bool) {
	if len(pub) != ed25519.PublicKeySize {
		return "", nil, false
	}
	if dev, found := p.FindDeviceByPublicKey(pub); found {
		d := dev
		return dev.Owner, &d, true
	}
	for _, a := range p.Authority.Chain {
		ap, err := identity.ParsePublicKey(a.PublicKey)
		if err != nil {
			continue
		}
		if ap.Equal(pub) {
			return a.MemberID, nil, true
		}
	}
	return "", nil, false
}

// IsCommunityAllowed verifies whether memberID is permitted to communicate with a community endpoint.
func (p *Policy) IsCommunityAllowed(memberID string, communityPub ed25519.PublicKey) (CommunityConfig, bool) {
	if len(communityPub) != ed25519.PublicKeySize {
		return CommunityConfig{}, false
	}
	for _, comm := range p.Communities {
		cp, err := identity.ParsePublicKey(comm.EndpointID)
		if err != nil {
			continue
		}
		if !cp.Equal(communityPub) {
			continue
		}
		for _, allowed := range comm.AllowedMembers {
			if allowed == memberID {
				return comm, true
			}
		}
		return CommunityConfig{}, false
	}
	return CommunityConfig{}, false
}

// ApplyPermanentSuccession permanently promotes newPrimary to Rank 1 ("primary"),
// removes departedMember from authority.chain, revokes all devices owned by departedMember
// (preventing lost/stolen keys from reclaiming control), promotes remaining ranks upward,
// and transfers estate custody of departedMember's vault (and any children's vaults) to newPrimary.
func (p *Policy) ApplyPermanentSuccession(departedMember, newPrimary string) (revokedDevices []string, err error) {
	if departedMember == "" || newPrimary == "" || departedMember == newPrimary {
		return nil, fmt.Errorf("%w: invalid succession target %q -> %q", ErrInvalidPolicy, departedMember, newPrimary)
	}

	var newChain []AuthorityChainConfig
	var promoted *AuthorityChainConfig
	for _, entry := range p.Authority.Chain {
		if entry.MemberID == departedMember {
			continue
		}
		if entry.MemberID == newPrimary {
			e := entry
			promoted = &e
			continue
		}
		newChain = append(newChain, entry)
	}
	if promoted == nil {
		return nil, fmt.Errorf("%w: new primary %q is not in authority.chain", ErrInvalidPolicy, newPrimary)
	}

	// Build re-numbered hierarchy: newPrimary = Rank 1 (primary), remaining = Rank 2, 3, ...
	promoted.Rank = 1
	promoted.Role = "primary"
	promoted.AwayMode = false
	finalChain := make([]AuthorityChainConfig, 0, len(newChain)+1)
	finalChain = append(finalChain, *promoted)
	for i, rem := range newChain {
		rem.Rank = i + 2
		if rem.Rank == 2 {
			rem.Role = "co_custodian"
		}
		finalChain = append(finalChain, rem)
	}
	p.Authority.Chain = finalChain

	// Revoke all devices owned by the departed member (fail-closed against lost/stolen devices).
	keptDevices := make([]DeviceConfig, 0, len(p.Devices))
	for _, d := range p.Devices {
		if d.Owner == departedMember {
			revokedDevices = append(revokedDevices, d.Name)
			continue
		}
		keptDevices = append(keptDevices, d)
	}
	p.Devices = keptDevices

	// Transfer estate custody of the departed member's isolated vault to newPrimary so family
	// records/blobs remain recoverable without merging databases.
	if m, ok := p.Members[departedMember]; ok {
		hasCustodian := false
		for _, c := range m.Custodians {
			if c == newPrimary {
				hasCustodian = true
				break
			}
		}
		if !hasCustodian {
			m.Custodians = append(m.Custodians, newPrimary)
		}
		p.Members[departedMember] = m
	}

	return revokedDevices, nil
}

// EffectiveSuccessionVetoHours returns succession_veto_hours (defaulting to 72h).
func (p *Policy) EffectiveSuccessionVetoHours() int {
	if p.Authority.SuccessionVetoHours > 0 {
		return p.Authority.SuccessionVetoHours
	}
	return identity.DefaultSuccessionVetoHours
}
func ResolveDBPath(dataDir, dbFile string) string {
	if filepath.IsAbs(dbFile) {
		return dbFile
	}
	return filepath.Join(dataDir, dbFile)
}

// GetSharedVault returns the configured shared vault (e.g., family_archive).
func (p *Policy) GetSharedVault(vaultID string) (VaultConfig, bool) {
	v, ok := p.Vaults[vaultID]
	return v, ok
}

// CanReadSharedVault returns true if memberID is listed in readers or writers of vaultID.
func (p *Policy) CanReadSharedVault(memberID, vaultID string) bool {
	v, ok := p.Vaults[vaultID]
	if !ok {
		return false
	}
	for _, r := range v.Readers {
		if r == memberID {
			return true
		}
	}
	for _, w := range v.Writers {
		if w == memberID {
			return true
		}
	}
	return false
}

// CanWriteSharedVault returns true if memberID is listed in writers of vaultID.
func (p *Policy) CanWriteSharedVault(memberID, vaultID string) bool {
	v, ok := p.Vaults[vaultID]
	if !ok {
		return false
	}
	for _, w := range v.Writers {
		if w == memberID {
			return true
		}
	}
	return false
}

// AddOrUpdateDevice inserts or updates an allowlisted device in policy after validation.
func (p *Policy) AddOrUpdateDevice(dev DeviceConfig) error {
	if strings.TrimSpace(dev.Name) == "" {
		return fmt.Errorf("%w: device name is required", ErrInvalidPolicy)
	}
	if _, ok := p.Members[dev.Owner]; !ok {
		return fmt.Errorf("%w: unknown device owner %q", ErrInvalidPolicy, dev.Owner)
	}
	if _, err := identity.ParsePublicKey(dev.PublicKey); err != nil {
		return fmt.Errorf("%w: invalid device public_key: %v", ErrInvalidPolicy, err)
	}
	if dev.LeaseTTLHours <= 0 {
		dev.LeaseTTLHours = 24
	}
	for i := range p.Devices {
		if p.Devices[i].Name == dev.Name {
			p.Devices[i] = dev
			return nil
		}
	}
	p.Devices = append(p.Devices, dev)
	return nil
}

// RemoveDevice revokes an allowlisted device by name.
func (p *Policy) RemoveDevice(name string) bool {
	for i := range p.Devices {
		if p.Devices[i].Name == name {
			p.Devices = append(p.Devices[:i], p.Devices[i+1:]...)
			return true
		}
	}
	return false
}

// AddOrUpdateCommunity inserts or updates an allowlisted external community.
func (p *Policy) AddOrUpdateCommunity(comm CommunityConfig) error {
	if strings.TrimSpace(comm.Name) == "" {
		return fmt.Errorf("%w: community name is required", ErrInvalidPolicy)
	}
	if _, err := identity.ParsePublicKey(comm.EndpointID); err != nil {
		return fmt.Errorf("%w: invalid community endpoint_id: %v", ErrInvalidPolicy, err)
	}
	for _, m := range comm.AllowedMembers {
		if _, ok := p.Members[m]; !ok {
			return fmt.Errorf("%w: community allowed_member %q not found", ErrInvalidPolicy, m)
		}
	}
	for i := range p.Communities {
		if p.Communities[i].Name == comm.Name {
			p.Communities[i] = comm
			return nil
		}
	}
	p.Communities = append(p.Communities, comm)
	return nil
}

// RemoveCommunity removes an allowlisted community by name.
func (p *Policy) RemoveCommunity(name string) bool {
	for i := range p.Communities {
		if p.Communities[i].Name == name {
			p.Communities = append(p.Communities[:i], p.Communities[i+1:]...)
			return true
		}
	}
	return false
}

// UpsertMember adds or updates a household member configuration.
func (p *Policy) UpsertMember(memberID string, cfg MemberConfig) error {
	memberID = strings.TrimSpace(memberID)
	if memberID == "" || strings.ContainsAny(memberID, "/\\ ..") {
		return fmt.Errorf("%w: invalid member_id %q", ErrInvalidPolicy, memberID)
	}
	if strings.TrimSpace(cfg.DBFile) == "" {
		cfg.DBFile = fmt.Sprintf("vaults/%s.db", memberID)
	}
	if p.Members == nil {
		p.Members = map[string]MemberConfig{}
	}
	for _, c := range cfg.Custodians {
		if c != memberID {
			if _, ok := p.Members[c]; !ok {
				return fmt.Errorf("%w: custodian %q is not a configured member", ErrInvalidPolicy, c)
			}
		}
	}
	for _, r := range cfg.AccountabilityReaders {
		if r != memberID {
			if _, ok := p.Members[r]; !ok {
				return fmt.Errorf("%w: accountability_reader %q is not a configured member", ErrInvalidPolicy, r)
			}
		}
	}
	p.Members[memberID] = cfg
	return nil
}

// RemoveMember removes a household member if they are not currently referenced in authority.chain.
func (p *Policy) RemoveMember(memberID string) error {
	if _, ok := p.Members[memberID]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownMember, memberID)
	}
	for _, a := range p.Authority.Chain {
		if a.MemberID == memberID {
			return fmt.Errorf("%w: cannot remove member %q while listed in authority.chain", ErrInvalidPolicy, memberID)
		}
	}
	delete(p.Members, memberID)
	return nil
}

// UpsertSharedVault adds or updates a shared vault configuration (e.g. family_archive).
func (p *Policy) UpsertSharedVault(vaultID string, cfg VaultConfig) error {
	vaultID = strings.TrimSpace(vaultID)
	if vaultID == "" || strings.ContainsAny(vaultID, "/\\ ..") {
		return fmt.Errorf("%w: invalid vault_id %q", ErrInvalidPolicy, vaultID)
	}
	if strings.TrimSpace(cfg.DBFile) == "" {
		cfg.DBFile = fmt.Sprintf("vaults/%s.db", vaultID)
	}
	for _, m := range cfg.Readers {
		if _, ok := p.Members[m]; !ok {
			return fmt.Errorf("%w: shared vault reader %q is not a member", ErrInvalidPolicy, m)
		}
	}
	for _, m := range cfg.Writers {
		if _, ok := p.Members[m]; !ok {
			return fmt.Errorf("%w: shared vault writer %q is not a member", ErrInvalidPolicy, m)
		}
	}
	if p.Vaults == nil {
		p.Vaults = map[string]VaultConfig{}
	}
	p.Vaults[vaultID] = cfg
	return nil
}

// RemoveSharedVault removes a shared vault entry from policy.
func (p *Policy) RemoveSharedVault(vaultID string) bool {
	if _, ok := p.Vaults[vaultID]; !ok {
		return false
	}
	delete(p.Vaults, vaultID)
	return true
}

// AddOrUpdateBridge adds or updates an outbound-only ingress bridge (e.g. RSS/Atom).
func (p *Policy) AddOrUpdateBridge(b BridgeConfig) error {
	b.Name = strings.TrimSpace(b.Name)
	b.URL = strings.TrimSpace(b.URL)
	if b.Name == "" || b.URL == "" {
		return fmt.Errorf("%w: bridge name and url are required", ErrInvalidPolicy)
	}
	if b.Kind == "" {
		b.Kind = "rss"
	}
	if b.PollIntervalMinutes <= 0 {
		b.PollIntervalMinutes = 60
	}
	if _, ok := p.Members[b.Recipient]; !ok {
		return fmt.Errorf("%w: bridge recipient %q is not a member", ErrInvalidPolicy, b.Recipient)
	}
	for i := range p.Bridges {
		if p.Bridges[i].Name == b.Name {
			p.Bridges[i] = b
			return nil
		}
	}
	p.Bridges = append(p.Bridges, b)
	return nil
}

// RemoveBridge removes an ingress bridge by name.
func (p *Policy) RemoveBridge(name string) bool {
	for i := range p.Bridges {
		if p.Bridges[i].Name == name {
			p.Bridges = append(p.Bridges[:i], p.Bridges[i+1:]...)
			return true
		}
	}
	return false
}

const PolicyMutationDomain = "oikos-policy-mutation/v0.1"

// SignedPolicyMutation carries an Ed25519 signature from the active authority rank over a mutation payload.
type SignedPolicyMutation struct {
	Action        string `json:"action"`
	ActorMemberID string `json:"actor_member_id"`
	Target        string `json:"target"`
	Timestamp     string `json:"timestamp"`
	Signature     string `json:"signature"`
}

type policyMutationPayload struct {
	Action        string `json:"action"`
	ActorMemberID string `json:"actor_member_id"`
	Target        string `json:"target"`
	Timestamp     string `json:"timestamp"`
}

// SignPolicyMutation signs a policy mutation with the active authority's Ed25519 key.
func SignPolicyMutation(priv ed25519.PrivateKey, action, actorMemberID, target string, now time.Time) (*SignedPolicyMutation, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m := &SignedPolicyMutation{
		Action:        action,
		ActorMemberID: actorMemberID,
		Target:        target,
		Timestamp:     now.UTC().Format(time.RFC3339Nano),
	}
	sig, err := identity.SignCanonicalHex(priv, PolicyMutationDomain, policyMutationPayload{
		Action:        m.Action,
		ActorMemberID: m.ActorMemberID,
		Target:        m.Target,
		Timestamp:     m.Timestamp,
	})
	if err != nil {
		return nil, err
	}
	m.Signature = sig
	return m, nil
}

// VerifyPolicyMutation verifies a SignedPolicyMutation against the active authority's public key.
func VerifyPolicyMutation(m *SignedPolicyMutation, pub ed25519.PublicKey) error {
	if m == nil || m.Signature == "" {
		return identity.ErrInvalidSignature
	}
	return identity.VerifyCanonicalHex(pub, PolicyMutationDomain, policyMutationPayload{
		Action:        m.Action,
		ActorMemberID: m.ActorMemberID,
		Target:        m.Target,
		Timestamp:     m.Timestamp,
	}, m.Signature)
}
