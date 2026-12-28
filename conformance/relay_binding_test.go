package conformance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/duplex"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/envelope"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
	"github.com/gorilla/websocket"
)

// fakeRelay answers the calls P1-SVC-003 makes. Its bind, refresh and revoke
// endpoints behave like a Relay's; the answer to the REST submission and the
// behaviour of the duplex binding are set per test.
type fakeRelay struct {
	t *testing.T

	// REST submission answer.
	submitStatus int
	submitBody   string

	// keepRefreshAfterRevoke leaves the refresh credential usable after
	// revoke-access, which a Relay must not do.
	keepRefreshAfterRevoke bool

	// Duplex binding. With duplexServed false the duplex path is not routed.
	duplexServed bool
	// published are the descriptor's signing keys; signer signs acceptances.
	published []identity.PublicKey
	signer    identity.Device
	// submitAnswer is "accepted" or "rejected".
	submitAnswer string
	// revokedCode is the closing code for revoked access; empty answers ready.
	revokedCode string

	mu      sync.Mutex
	issued  int
	revoked bool
}

func (f *fakeRelay) credentials() map[string]any {
	f.issued++
	n := string(rune('0' + f.issued))
	return map[string]any{
		"access":  map[string]any{"domain_id": "local", "token": "fake-access-" + n},
		"refresh": map[string]any{"domain_id": "local", "token": "fake-refresh-" + n},
	}
}

func (f *fakeRelay) handler() http.Handler {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/v2/relay/devices/bind-self", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, http.StatusOK, f.credentials())
	})
	mux.HandleFunc("/v2/relay/devices/refresh-access", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.revoked && !f.keepRefreshAfterRevoke {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, f.credentials())
	})
	mux.HandleFunc("/v2/relay/devices/revoke-access", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.revoked = true
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	})
	mux.HandleFunc("/v2/relay/envelopes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.submitStatus)
		_, _ = w.Write([]byte(f.submitBody))
	})
	mux.HandleFunc("/.well-known/iscp/relay", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"descriptor": map[string]any{"descriptor": map[string]any{"signing_keys": f.published}}})
	})
	if f.duplexServed {
		mux.HandleFunc(duplex.Path, f.duplex)
	}
	return mux
}

func (f *fakeRelay) duplex(w http.ResponseWriter, r *http.Request) {
	ws, err := (&websocket.Upgrader{Subprotocols: []string{duplex.Protocol}}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	send := func(frame duplex.Frame) bool {
		raw, err := duplex.Encode(frame)
		if err != nil {
			f.t.Errorf("fake relay built an invalid %s frame: %v", frame.Kind, err)
			return false
		}
		return ws.WriteMessage(websocket.TextMessage, raw) == nil
	}
	receive := func() (duplex.Frame, bool) {
		_, raw, err := ws.ReadMessage()
		if err != nil {
			return duplex.Frame{}, false
		}
		frame, err := duplex.Decode(raw)
		if err != nil {
			f.t.Errorf("conformance client sent an invalid frame: %v", err)
			return duplex.Frame{}, false
		}
		return frame, true
	}
	limits := duplex.DefaultLimits()
	connection, history := duplex.RandomID(), duplex.RandomID()
	if !send(duplex.Frame{V: 1, Kind: "challenge", ConnectionID: connection, RelayID: "relay-local", DomainID: "local", ChallengeID: duplex.RandomID(), Challenge: duplex.RandomID(), ExpiresAt: duplex.Timestamp(time.Now().Add(10 * time.Second)), HistoryID: history, Limits: &limits}) {
		return
	}
	auth, ok := receive()
	if !ok || auth.Kind != "authenticate" || auth.Proof == nil {
		return
	}
	f.mu.Lock()
	revoked := f.revoked
	f.mu.Unlock()
	if revoked && f.revokedCode != "" {
		send(duplex.Frame{V: 1, Kind: "closing", ConnectionID: connection, OwnerGeneration: "0", Code: f.revokedCode})
		return
	}
	if !send(duplex.Frame{V: 1, Kind: "ready", ConnectionID: connection, OwnerGeneration: "1", RequestID: auth.RequestID, DomainID: auth.Proof.DomainID, DeviceID: auth.Proof.DeviceID, AuthorityExpiresAt: duplex.Timestamp(time.Now().Add(time.Hour)), HistoryID: history, Limits: &limits}) {
		return
	}
	submit, ok := receive()
	if !ok || submit.Kind != "submit" {
		return
	}
	answer := duplex.Frame{V: 1, Kind: f.submitAnswer, ConnectionID: connection, OwnerGeneration: "1", RequestID: submit.RequestID, MessageID: submit.MessageID, EnvelopeDigest: submit.EnvelopeDigest}
	if f.submitAnswer == "rejected" {
		answer.Code = "storage_unavailable"
		send(answer)
		return
	}
	var env envelope.SecureEnvelope
	if err := json.Unmarshal(submit.Envelope, &env); err != nil {
		f.t.Errorf("conformance client submitted an unreadable envelope: %v", err)
		return
	}
	now := time.Now()
	receipt, err := duplex.SignReceipt(crypto.NewProvider(), f.signer, duplex.Receipt{ReceiptID: crypto.Base64URL(crypto.RandomBytes(16)), RelayID: "relay-local", DomainID: "local", HistoryID: submit.HistoryID, MessageID: submit.MessageID, SenderDeviceID: auth.Proof.DeviceID, RecipientDeviceID: env.RecipientDeviceID, EnvelopeDigest: submit.EnvelopeDigest, NotAfter: submit.NotAfter, AcceptedAt: duplex.Timestamp(now), ExpiresAt: submit.NotAfter})
	if err != nil {
		f.t.Errorf("fake relay could not sign: %v", err)
		return
	}
	answer.Receipt = &receipt
	send(answer)
	// Hold the connection until the client closes it.
	_, _, _ = ws.ReadMessage()
}

func runRelayCase(t *testing.T, f *fakeRelay) (map[string]string, error) {
	t.Helper()
	f.t = t
	server := httptest.NewServer(f.handler())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return caseRelayServiceWorkflow(ctx, Options{RelayEndpoint: server.URL})
}

func relayTestSigner(t *testing.T, name string) identity.Device {
	t.Helper()
	signer, err := identity.NewDevice(crypto.NewProvider(), "local", name, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

const duplexRefusal = `{"code":"transport_upgrade_required","protocol":"iscp.relay.duplex.v1","path":"/v2/relay/duplex"}`

func TestRelayCaseRESTBinding(t *testing.T) {
	for _, status := range []string{"accepted", "queued", "delivered_to_connection"} {
		evidence, err := runRelayCase(t, &fakeRelay{submitStatus: http.StatusAccepted, submitBody: `{"type":"iscp.delivery_receipt.v2","status":"` + status + `"}`})
		if err != nil {
			t.Fatalf("REST Relay answering %s failed the case: %v", status, err)
		}
		if evidence["binding"] != "rest" || evidence["receipt_status"] != status || evidence["revocation"] != "enforced" {
			t.Fatalf("unexpected REST evidence: %v", evidence)
		}
		for _, key := range []string{"duplex_answer", "acceptance_receipt", "revoked_duplex_access"} {
			if _, ok := evidence[key]; ok {
				t.Fatalf("REST evidence carries duplex key %s: %v", key, evidence)
			}
		}
	}
}

// relayFailure is a fake Relay the case must fail, and the reason it must give.
type relayFailure struct {
	name  string
	relay *fakeRelay
	want  string
}

func (c relayFailure) run(t *testing.T) {
	t.Run(c.name, func(t *testing.T) {
		evidence, err := runRelayCase(t, c.relay)
		if err == nil {
			t.Fatalf("case passed: %v", evidence)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("case failed with %q, want a failure containing %q", err, c.want)
		}
	})
}

func TestRelayCaseBindingChoiceFailures(t *testing.T) {
	rest := func(status int, body string) *fakeRelay { return &fakeRelay{submitStatus: status, submitBody: body} }
	const neither = "want 202 (REST binding) or 410 naming the duplex binding"
	const unnamed = "want transport_upgrade_required for"
	signer := relayTestSigner(t, "relay-signer")
	for _, c := range []relayFailure{
		{"terminal status in a 2xx receipt", rest(http.StatusAccepted, `{"status":"expired"}`), "is not allowed in a 2xx response"},
		{"rejected status in a 2xx receipt", rest(http.StatusAccepted, `{"status":"rejected"}`), "is not allowed in a 2xx response"},
		{"receipt without a status", rest(http.StatusAccepted, `{}`), "is not allowed in a 2xx response"},
		{"202 body naming the duplex binding", rest(http.StatusAccepted, duplexRefusal), "is not allowed in a 2xx response"},
		{"receipt that is not JSON", rest(http.StatusAccepted, `queued`), "is not a JSON object"},
		{"receipt leaking key material", rest(http.StatusAccepted, `{"status":"queued","session_key":"x"}`), "leaked plaintext or key material"},
		{"receipt leaking the plaintext", rest(http.StatusAccepted, `{"status":"queued","echo":"service payload"}`), "leaked plaintext or key material"},
		{"REST refresh still valid after revoke", &fakeRelay{submitStatus: http.StatusAccepted, submitBody: `{"status":"queued"}`, keepRefreshAfterRevoke: true}, "refresh-access returned 200, want 401"},
		{"200 instead of 202", rest(http.StatusOK, `{"status":"queued"}`), neither},
		{"server error", rest(http.StatusInternalServerError, `{"code":"internal"}`), neither},
		{"unauthorized", rest(http.StatusUnauthorized, `{"code":"unauthorized"}`), neither},
		{"not found", rest(http.StatusNotFound, ``), neither},
		{"426 naming the duplex binding", rest(http.StatusUpgradeRequired, duplexRefusal), neither},
		{"410 without a body", rest(http.StatusGone, ``), "a body that is not JSON"},
		{"410 without the duplex details", rest(http.StatusGone, `{"code":"transport_upgrade_required"}`), unnamed},
		{"410 naming another protocol", rest(http.StatusGone, `{"code":"transport_upgrade_required","protocol":"iscp.relay.duplex.v2","path":"/v2/relay/duplex"}`), unnamed},
		{"410 naming another path", rest(http.StatusGone, `{"code":"transport_upgrade_required","protocol":"iscp.relay.duplex.v1","path":"/v3/relay/duplex"}`), unnamed},
		{"410 with another code", rest(http.StatusGone, `{"code":"gone","protocol":"iscp.relay.duplex.v1","path":"/v2/relay/duplex"}`), unnamed},
		// Naming the binding is not enough: the Relay has to carry the envelope on it.
		{"410 naming duplex, no duplex served", &fakeRelay{submitStatus: http.StatusGone, submitBody: duplexRefusal, published: []identity.PublicKey{signer.Identity.PublicKey}}, "relay duplex connection returned 404"},
		{"410 naming duplex, submission refused", &fakeRelay{submitStatus: http.StatusGone, submitBody: duplexRefusal, duplexServed: true, signer: signer, published: []identity.PublicKey{signer.Identity.PublicKey}, submitAnswer: "rejected", revokedCode: "revoked"}, "want accepted"},
	} {
		c.run(t)
	}
}

func TestRelayCaseDuplexBinding(t *testing.T) {
	for _, code := range []string{"authentication_failed", "revoked"} {
		t.Run(code, func(t *testing.T) {
			signer := relayTestSigner(t, "relay-signer")
			other := relayTestSigner(t, "relay-other-key")
			// Several published keys; the receipt names the second.
			relay := &fakeRelay{submitStatus: http.StatusGone, submitBody: duplexRefusal, duplexServed: true, signer: signer, published: []identity.PublicKey{other.Identity.PublicKey, signer.Identity.PublicKey}, submitAnswer: "accepted", revokedCode: code}
			evidence, err := runRelayCase(t, relay)
			if err != nil {
				t.Fatal(err)
			}
			if evidence["binding"] != "duplex" || evidence["duplex_answer"] != "accepted" || evidence["acceptance_receipt"] != duplex.ReceiptType+" verified" || evidence["revocation"] != "enforced" || evidence["revoked_duplex_access"] != code {
				t.Fatalf("unexpected duplex evidence: %v", evidence)
			}
			if _, ok := evidence["receipt_status"]; ok {
				t.Fatalf("duplex evidence reports a REST receipt status: %v", evidence)
			}
		})
	}
}

func TestRelayCaseDuplexBindingFailures(t *testing.T) {
	signer := relayTestSigner(t, "relay-signer")
	other := relayTestSigner(t, "relay-other-key")
	served := func(published []identity.PublicKey, revokedCode string, keepRefresh bool) *fakeRelay {
		return &fakeRelay{submitStatus: http.StatusGone, submitBody: duplexRefusal, duplexServed: true, signer: signer, published: published, submitAnswer: "accepted", revokedCode: revokedCode, keepRefreshAfterRevoke: keepRefresh}
	}
	own := []identity.PublicKey{signer.Identity.PublicKey}
	for _, c := range []relayFailure{
		{"receipt signed by an unpublished key", served([]identity.PublicKey{other.Identity.PublicKey}, "revoked", false), "which the relay descriptor does not publish"},
		{"no published signing key", served([]identity.PublicKey{}, "revoked", false), "publishes no signing key"},
		{"revoked access still becomes ready", served(own, "", false), "relay answered revoked access with \"ready\""},
		{"revoked access closed as maintenance", served(own, "maintenance", false), "want closing with authentication_failed or revoked"},
		{"duplex refresh still valid after revoke", served(own, "revoked", true), "refresh-access returned 200, want 401"},
	} {
		c.run(t)
	}
}

func TestRelaySignerForReceiptSelectsByKeyID(t *testing.T) {
	a, b := relayTestSigner(t, "a").Identity.PublicKey, relayTestSigner(t, "b").Identity.PublicKey
	pin, err := relaySignerForReceipt([]identity.PublicKey{a, b}, b.KID)
	if err != nil || pin.PublicKey != b {
		t.Fatalf("selected %v, %v", pin.PublicKey, err)
	}
	if _, err = relaySignerForReceipt([]identity.PublicKey{a}, b.KID); err == nil {
		t.Fatal("selected a key the receipt does not name")
	}
	if _, err = relaySignerForReceipt([]identity.PublicKey{a, b}, ""); err == nil {
		t.Fatal("selected a key for an unnamed signer")
	}
}

func TestRelayDuplexDeadlineReservesOneSecond(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 900_000_000, time.UTC)
	if got := relayDuplexDeadline(now, 60); got != "2026-12-28T10:00:59Z" {
		t.Fatalf("60 second TTL gave %s", got)
	}
	// A one-second TTL has no second to give up.
	if got := relayDuplexDeadline(now, 1); got != "2026-12-28T10:00:01Z" {
		t.Fatalf("1 second TTL gave %s", got)
	}
	if !strings.HasSuffix(relayDuplexDeadline(now, 2), ":01Z") {
		t.Fatal("2 second TTL did not reserve a second")
	}
}
