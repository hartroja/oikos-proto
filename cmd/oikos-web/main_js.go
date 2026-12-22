//go:build js && wasm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"syscall/js"
	"time"

	"github.com/hartroja/oikos-proto/internal/identity"
	"github.com/hartroja/oikos-proto/internal/policy"
	"github.com/hartroja/oikos-proto/internal/transport"
)

var version = "v0.1.0-dev"

var (
	clientMu     sync.Mutex
	activeClient *transport.Client
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", js.FuncOf(func(this js.Value, args []js.Value) any {
		return version
	}))
	api.Set("generateKey", js.FuncOf(jsGenerateKey))
	api.Set("connect", js.FuncOf(jsConnect))
	api.Set("pairAndConnect", js.FuncOf(jsPairAndConnect))
	api.Set("signRecoveryCert", js.FuncOf(jsSignRecoveryCert))
	api.Set("fetchAPI", js.FuncOf(jsFetchAPI))
	api.Set("queryLens", js.FuncOf(jsQueryLens))
	api.Set("dropMail", js.FuncOf(jsDropMail))
	api.Set("disconnect", js.FuncOf(jsDisconnect))

	js.Global().Set("oikosWeb", api)
	// Keep Go WASM runtime alive for Safari PWA calls.
	select {}
}

func makePromise(fn func() (any, error)) js.Value {
	handler := js.FuncOf(func(this js.Value, args []js.Value) any {
		resolve := args[0]
		reject := args[1]
		go func() {
			res, err := fn()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(res)
		}()
		return nil
	})
	return js.Global().Get("Promise").New(handler)
}

func jsGenerateKey(this js.Value, args []js.Value) any {
	kp, err := identity.GenerateKeyPair()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{
		"seed":        identity.SeedPrefix + kp.SeedHex(),
		"public_key":  kp.PolicyPublicKey(),
		"endpoint_id": kp.PublicHex(),
	}
}

// connect(peerTarget, relayURL, seedHex, alpn) -> Promise<JSON string>
func jsConnect(this js.Value, args []js.Value) any {
	if len(args) < 3 {
		return makePromise(func() (any, error) {
			return nil, fmt.Errorf("connect requires (peerTarget, relayURL, seedHex[, alpn])")
		})
	}
	peerTarget := strings.TrimSpace(args[0].String())
	relayURL := strings.TrimSpace(args[1].String())
	seedHex := strings.TrimSpace(args[2].String())
	alpn := policy.DefaultALPN
	if len(args) >= 4 && strings.TrimSpace(args[3].String()) != "" {
		alpn = strings.TrimSpace(args[3].String())
	}

	return makePromise(func() (any, error) {
		kp, err := identity.ParseSeed(seedHex)
		if err != nil {
			return nil, fmt.Errorf("parse device seed: %w", err)
		}
		var relays []string
		if relayURL != "" {
			relays = []string{relayURL}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		c, err := transport.Dial(ctx, transport.ClientConfig{
			PrivateKey: kp.PrivateKey,
			PeerTarget: peerTarget,
			ALPN:       alpn,
			RelayURLs:  relays,
			RelayOnly:  true, // Browser WebSocket relay transport (no raw UDP in Safari)
		})
		if err != nil {
			return nil, err
		}

		lease, err := c.RequestLease(ctx, "oikos-web/"+version)
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("Stream 0x01 HandshakeLease failed: %w", err)
		}

		clientMu.Lock()
		if activeClient != nil {
			_ = activeClient.Close()
		}
		activeClient = c
		clientMu.Unlock()

		raw, _ := json.Marshal(map[string]any{
			"endpoint_id": c.LocalEndpointID(),
			"remote_id":   c.RemoteEndpointID(),
			"lease":       lease,
		})
		return string(raw), nil
	})
}

// pairAndConnect(peerTarget, relayURL, pairingCode, deviceName, seedHex, alpn) -> Promise<JSON string>
// Auto-generates an Ed25519 device key if seedHex is blank, redeems the one-time pairing code over
// Stream 0x05, immediately requests a Stream 0x01 lease, and activates the session.
func jsPairAndConnect(this js.Value, args []js.Value) any {
	if len(args) < 3 {
		return makePromise(func() (any, error) {
			return nil, fmt.Errorf("pairAndConnect requires (peerTarget, relayURL, pairingCode[, deviceName, seedHex, alpn])")
		})
	}
	peerTarget := strings.TrimSpace(args[0].String())
	relayURL := strings.TrimSpace(args[1].String())
	pairingCode := strings.TrimSpace(args[2].String())
	deviceName := ""
	if len(args) >= 4 && !args[3].IsUndefined() && !args[3].IsNull() {
		deviceName = strings.TrimSpace(args[3].String())
	}
	seedHex := ""
	if len(args) >= 5 && !args[4].IsUndefined() && !args[4].IsNull() {
		seedHex = strings.TrimSpace(args[4].String())
	}
	alpn := policy.DefaultALPN
	if len(args) >= 6 && !args[5].IsUndefined() && !args[5].IsNull() && strings.TrimSpace(args[5].String()) != "" {
		alpn = strings.TrimSpace(args[5].String())
	}

	return makePromise(func() (any, error) {
		var kp *identity.KeyPair
		var err error
		if seedHex == "" {
			kp, err = identity.GenerateKeyPair()
			if err != nil {
				return nil, fmt.Errorf("generate device key: %w", err)
			}
			seedHex = identity.SeedPrefix + kp.SeedHex()
		} else {
			kp, err = identity.ParseSeed(seedHex)
			if err != nil {
				return nil, fmt.Errorf("parse device seed: %w", err)
			}
		}

		var relays []string
		if relayURL != "" {
			relays = []string{relayURL}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		c, err := transport.Dial(ctx, transport.ClientConfig{
			PrivateKey: kp.PrivateKey,
			PeerTarget: peerTarget,
			ALPN:       alpn,
			RelayURLs:  relays,
			RelayOnly:  true,
		})
		if err != nil {
			return nil, err
		}

		pairResp, err := c.PairDevice(ctx, pairingCode, deviceName)
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("device pairing failed: %w", err)
		}

		lease, err := c.RequestLease(ctx, "oikos-web/"+version)
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("paired, but lease handshake failed: %w", err)
		}

		clientMu.Lock()
		if activeClient != nil {
			_ = activeClient.Close()
		}
		activeClient = c
		clientMu.Unlock()

		raw, _ := json.Marshal(map[string]any{
			"seed":        seedHex,
			"public_key":  kp.PolicyPublicKey(),
			"endpoint_id": c.LocalEndpointID(),
			"remote_id":   c.RemoteEndpointID(),
			"pairing":     pairResp,
			"lease":       lease,
		})
		return string(raw), nil
	})
}

// signRecoveryCert(recoverySeed, departedMember, newPrimary, reason) -> JSON string
// Signs a RecoveryCertificate completely offline inside browser WASM so recovery.key never leaves the device.
func jsSignRecoveryCert(this js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "signRecoveryCert requires (recoverySeed, departedMember, newPrimary[, reason])"}
	}
	seedText := strings.TrimSpace(args[0].String())
	departed := strings.TrimSpace(args[1].String())
	newPrimary := strings.TrimSpace(args[2].String())
	reason := "Offline emergency recovery card executed"
	if len(args) >= 4 && !args[3].IsUndefined() && !args[3].IsNull() && strings.TrimSpace(args[3].String()) != "" {
		reason = strings.TrimSpace(args[3].String())
	}
	kp, err := identity.ParseSeed(seedText)
	if err != nil {
		return map[string]any{"error": fmt.Sprintf("invalid recovery key: %v", err)}
	}
	cert, err := identity.SignRecoveryCertificate(kp.PrivateKey, departed, newPrimary, reason, time.Now().UTC())
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	raw, _ := json.Marshal(cert)
	return map[string]any{"ok": true, "certificate_json": string(raw)}
}

// fetchAPI(method, path, jsonBody) -> Promise<JSON string>
func jsFetchAPI(this js.Value, args []js.Value) any {
	if len(args) < 2 {
		return makePromise(func() (any, error) {
			return nil, fmt.Errorf("fetchAPI requires (method, path[, body])")
		})
	}
	method := strings.ToUpper(strings.TrimSpace(args[0].String()))
	path := strings.TrimSpace(args[1].String())
	var bodyStr string
	if len(args) >= 3 && !args[2].IsUndefined() && !args[2].IsNull() {
		bodyStr = args[2].String()
	}

	return makePromise(func() (any, error) {
		clientMu.Lock()
		c := activeClient
		clientMu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("not connected to oikosd")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		var bodyReader io.Reader
		if bodyStr != "" {
			bodyReader = bytes.NewBufferString(bodyStr)
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://oikos.internal"+path, bodyReader)
		if err != nil {
			return nil, err
		}
		if bodyStr != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.DoHTTP(ctx, req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		respBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		out, _ := json.Marshal(map[string]any{
			"status": resp.StatusCode,
			"body":   string(respBytes),
		})
		return string(out), nil
	})
}

// queryLens(targetMember, limit) -> Promise<JSON string>
func jsQueryLens(this js.Value, args []js.Value) any {
	target := ""
	if len(args) >= 1 {
		target = strings.TrimSpace(args[0].String())
	}
	limit := 50
	if len(args) >= 2 && args[1].Type() == js.TypeNumber {
		limit = args[1].Int()
	}
	return makePromise(func() (any, error) {
		clientMu.Lock()
		c := activeClient
		clientMu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("not connected to oikosd")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := c.QueryLens(ctx, transport.LensQueryRequest{
			TargetMember: target,
			Limit:        limit,
		})
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(res)
		return string(raw), nil
	})
}

// dropMail(token, recipient, subject, body) -> Promise<JSON string>
func jsDropMail(this js.Value, args []js.Value) any {
	if len(args) < 4 {
		return makePromise(func() (any, error) {
			return nil, fmt.Errorf("dropMail requires (token, recipient, subject, body)")
		})
	}
	token := args[0].String()
	recipient := args[1].String()
	subject := args[2].String()
	body := args[3].String()

	return makePromise(func() (any, error) {
		clientMu.Lock()
		c := activeClient
		clientMu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("not connected to oikosd")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := c.DropPorchMail(ctx, transport.PorchMailRequest{
			Token:     token,
			Recipient: recipient,
			Subject:   subject,
			Body:      []byte(body),
		})
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(res)
		return string(raw), nil
	})
}

func jsDisconnect(this js.Value, args []js.Value) any {
	clientMu.Lock()
	c := activeClient
	activeClient = nil
	clientMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	return true
}
