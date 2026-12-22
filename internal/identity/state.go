//go:build !js

package identity

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteAuthorityStore persists runtime away_mode and last_check_in timestamps in WAL mode
// so dead-man failover_hours timers survive Raspberry Pi and container restarts.
type SQLiteAuthorityStore struct {
	mu sync.Mutex
	db *sql.DB
}

// OpenSQLiteAuthorityStore opens or initializes authority_state.db at dbPath.
func OpenSQLiteAuthorityStore(dbPath string) (*SQLiteAuthorityStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("identity: mkdir %s: %w", filepath.Dir(dbPath), err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("identity: open authority_state.db: %w", err)
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA busy_timeout=5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("identity: %s: %w", pragma, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS authority_state (
	member_id     TEXT PRIMARY KEY,
	away_mode     INTEGER NOT NULL DEFAULT 0,
	last_check_in TEXT NOT NULL,
	updated_by    TEXT NOT NULL,
	updated_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authority_succession (
	id               INTEGER PRIMARY KEY CHECK (id = 1),
	status           TEXT NOT NULL,
	departed_member  TEXT NOT NULL,
	new_primary      TEXT NOT NULL,
	initiated_by     TEXT NOT NULL,
	co_signed_by     TEXT NOT NULL,
	reason           TEXT NOT NULL,
	initiated_at     TEXT NOT NULL,
	executable_after TEXT NOT NULL,
	updated_at       TEXT NOT NULL
);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("identity: init authority_state schema: %w", err)
	}
	return &SQLiteAuthorityStore{db: db}, nil
}

// Close closes authority_state.db cleanly.
func (s *SQLiteAuthorityStore) Close() error {
	return s.db.Close()
}

// LoadAll returns all persisted authority rank states.
func (s *SQLiteAuthorityStore) LoadAll() (map[string]PersistedMemberState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query("SELECT member_id, away_mode, last_check_in FROM authority_state")
	if err != nil {
		return nil, fmt.Errorf("identity: load authority_state: %w", err)
	}
	defer rows.Close()

	out := make(map[string]PersistedMemberState)
	for rows.Next() {
		var memberID, tsStr string
		var awayInt int
		if err := rows.Scan(&memberID, &awayInt, &tsStr); err != nil {
			return nil, fmt.Errorf("identity: scan authority_state: %w", err)
		}
		ts, _ := time.Parse(time.RFC3339Nano, tsStr)
		out[memberID] = PersistedMemberState{
			MemberID:    memberID,
			AwayMode:    awayInt != 0,
			LastCheckIn: ts.UTC(),
		}
	}
	return out, rows.Err()
}

// SaveMember atomically upserts away_mode and last_check_in for memberID.
func (s *SQLiteAuthorityStore) SaveMember(memberID string, awayMode bool, lastCheckIn time.Time, updatedBy string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	awayInt := 0
	if awayMode {
		awayInt = 1
	}
	if lastCheckIn.IsZero() {
		lastCheckIn = time.Now().UTC()
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`
		INSERT INTO authority_state (member_id, away_mode, last_check_in, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(member_id) DO UPDATE SET
			away_mode = excluded.away_mode,
			last_check_in = excluded.last_check_in,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		memberID, awayInt, lastCheckIn.UTC().Format(time.RFC3339Nano), updatedBy, nowStr,
	)
	if err != nil {
		return fmt.Errorf("identity: save authority_state %s: %w", memberID, err)
	}
	return nil
}

// LoadSuccession loads persisted permanent-succession kill-switch state from authority_state.db.
func (s *SQLiteAuthorityStore) LoadSuccession() (*SuccessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var st SuccessionState
	var initStr, execStr, updStr string
	err := s.db.QueryRow(`
		SELECT status, departed_member, new_primary, initiated_by, co_signed_by,
		       reason, initiated_at, executable_after, updated_at
		FROM authority_succession WHERE id = 1`).Scan(
		&st.Status, &st.DepartedMember, &st.NewPrimary, &st.InitiatedBy, &st.CoSignedBy,
		&st.Reason, &initStr, &execStr, &updStr,
	)
	if err == sql.ErrNoRows {
		return &SuccessionState{Status: SuccessionStatusNone}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("identity: load authority_succession: %w", err)
	}
	st.InitiatedAt, _ = time.Parse(time.RFC3339Nano, initStr)
	st.ExecutableAfter, _ = time.Parse(time.RFC3339Nano, execStr)
	st.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updStr)
	return &st, nil
}

// SaveSuccession atomically persists permanent-succession kill-switch state to authority_state.db.
func (s *SQLiteAuthorityStore) SaveSuccession(st SuccessionState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	fmtTime := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`
		INSERT INTO authority_succession (
			id, status, departed_member, new_primary, initiated_by, co_signed_by,
			reason, initiated_at, executable_after, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = excluded.status,
			departed_member = excluded.departed_member,
			new_primary = excluded.new_primary,
			initiated_by = excluded.initiated_by,
			co_signed_by = excluded.co_signed_by,
			reason = excluded.reason,
			initiated_at = excluded.initiated_at,
			executable_after = excluded.executable_after,
			updated_at = excluded.updated_at`,
		st.Status, st.DepartedMember, st.NewPrimary, st.InitiatedBy, st.CoSignedBy,
		st.Reason, fmtTime(st.InitiatedAt), fmtTime(st.ExecutableAfter), fmtTime(st.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("identity: save authority_succession: %w", err)
	}
	return nil
}
