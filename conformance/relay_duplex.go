package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/duplex"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
	"github.com/gorilla/websocket"
)

// The Relay carries envelopes on one authenticated WebSocket per device, in
// both directions. The earlier HTTP submission path is retired and answers
// 410 with the binding a client must move to.

// checkRetiredRelaySubmission posts an envelope to the retired HTTP path and
// requires the upgrade refusal that names the duplex binding.
func checkRetiredRelaySubmission(ctx context.Context, url, bearer string, env any) error {
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusGone {
		return fmt.Errorf("POST %s returned %d, want 410: %s", url, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var refusal struct {
		Code     string `json:"code"`
		Protocol string `json:"protocol"`
		Path     string `json:"path"`
	}
	if err := json.Unmarshal(data, &refusal); err != nil {
		return fmt.Errorf("retired relay submission refusal is not JSON: %w", err)
	}
	if refusal.Code != "transport_upgrade_required" || refusal.Protocol != duplex.Protocol || refusal.Path != duplex.Path {
		return fmt.Errorf("retired relay submission refusal is %q for %q at %q, want transport_upgrade_required for %q at %q", refusal.Code, refusal.Protocol, refusal.Path, duplex.Protocol, duplex.Path)
	}
	return nil
}

// relaySignerPin reads the key the Relay publishes for its signatures.
func relaySignerPin(ctx context.Context, endpoint string) (identity.DeviceIdentity, error) {
	var pin identity.DeviceIdentity
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/.well-known/iscp/relay", nil)
	if err != nil {
		return pin, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return pin, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return pin, fmt.Errorf("relay descriptor returned %d", resp.StatusCode)
	}
	var published struct {
		Descriptor struct {
			Descriptor struct {
				SigningKeys []identity.PublicKey `json:"signing_keys"`
			} `json:"descriptor"`
		} `json:"descriptor"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&published); err != nil {
		return pin, err
	}
	keys := published.Descriptor.Descriptor.SigningKeys
	if len(keys) != 1 {
		return pin, fmt.Errorf("relay descriptor publishes %d signing keys, want 1", len(keys))
	}
	pin.PublicKey = keys[0]
	return pin, nil
}

type relayDuplexPeer struct {
	ws        *websocket.Conn
	challenge duplex.Frame
	// received is the last message exactly as the Relay sent it.
	received []byte
}

func (p *relayDuplexPeer) close() { _ = p.ws.Close() }

func (p *relayDuplexPeer) read() (duplex.Frame, error) {
	_ = p.ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, raw, err := p.ws.ReadMessage()
	if err != nil {
		return duplex.Frame{}, err
	}
	if kind != websocket.TextMessage {
		return duplex.Frame{}, fmt.Errorf("relay duplex sent a non-text message")
	}
	p.received = raw
	return duplex.Decode(raw)
}

func (p *relayDuplexPeer) write(f duplex.Frame) error {
	raw, err := duplex.Encode(f)
	if err != nil {
		return err
	}
	_ = p.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return p.ws.WriteMessage(websocket.TextMessage, raw)
}

// openRelayDuplex connects to the duplex binding and answers the Relay's
// challenge with the access credential and a proof bound to this connection.
// It returns the Relay's answer: a ready frame, or the closing frame of a
// refused authentication.
func openRelayDuplex(ctx context.Context, endpoint string, dev identity.Device, access string) (*relayDuplexPeer, duplex.Frame, error) {
	dialer := websocket.Dialer{Subprotocols: []string{duplex.Protocol}, HandshakeTimeout: 10 * time.Second}
	ws, resp, err := dialer.DialContext(ctx, "ws"+strings.TrimPrefix(endpoint, "http")+duplex.Path, nil)
	if err != nil {
		if resp != nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, duplex.Frame{}, fmt.Errorf("relay duplex connection returned %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return nil, duplex.Frame{}, err
	}
	p := &relayDuplexPeer{ws: ws}
	ws.SetReadLimit(duplex.MaxFrameBytes)
	if p.challenge, err = p.read(); err != nil {
		p.close()
		return nil, duplex.Frame{}, err
	}
	if p.challenge.Kind != "challenge" {
		p.close()
		return nil, duplex.Frame{}, fmt.Errorf("relay duplex opened with %q, want challenge", p.challenge.Kind)
	}
	bound, err := duplex.AuthChallenge(p.challenge, "authenticate", "1", "0", access, dev.Identity)
	if err != nil {
		p.close()
		return nil, duplex.Frame{}, err
	}
	provider := crypto.NewProvider()
	proof, err := dev.CreateProof(provider, p.challenge.RelayID, bound, crypto.Base64URL(crypto.RandomBytes(16)), time.Now().UTC().Truncate(time.Second))
	if err != nil {
		p.close()
		return nil, duplex.Frame{}, err
	}
	if err = p.write(duplex.Frame{V: 1, Kind: "authenticate", ConnectionID: p.challenge.ConnectionID, RequestID: "1", ChallengeID: p.challenge.ChallengeID, AccessToken: access, Proof: &proof}); err != nil {
		p.close()
		return nil, duplex.Frame{}, err
	}
	answer, err := p.read()
	if err != nil {
		p.close()
		return nil, duplex.Frame{}, err
	}
	return p, answer, nil
}

// submit sends one opaque envelope and returns the Relay's answer to it.
func (p *relayDuplexPeer) submit(ready duplex.Frame, env any, messageID string, ttl time.Duration) (duplex.Submission, duplex.Frame, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return duplex.Submission{}, duplex.Frame{}, err
	}
	digest, err := duplex.Digest(json.RawMessage(raw))
	if err != nil {
		return duplex.Submission{}, duplex.Frame{}, err
	}
	sub := duplex.Submission{MessageID: messageID, EnvelopeDigest: digest, HistoryID: p.challenge.HistoryID, NotAfter: duplex.Timestamp(time.Now().Add(ttl)), Envelope: raw}
	request := duplex.Frame{V: 1, Kind: "submit", ConnectionID: ready.ConnectionID, OwnerGeneration: ready.OwnerGeneration, RequestID: "2", HistoryID: sub.HistoryID, MessageID: sub.MessageID, EnvelopeDigest: sub.EnvelopeDigest, NotAfter: sub.NotAfter, Envelope: raw}
	if err = p.write(request); err != nil {
		return sub, duplex.Frame{}, err
	}
	for {
		answer, err := p.read()
		if err != nil {
			return sub, duplex.Frame{}, err
		}
		if answer.RequestID == request.RequestID || answer.Kind == "closing" {
			return sub, answer, nil
		}
	}
}
