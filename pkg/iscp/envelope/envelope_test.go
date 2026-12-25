package envelope

import (
	"testing"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/payload"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/session"
)

func TestEnvelopeE2EAndNegativeCases(t *testing.T) {
	p := crypto.NewProvider()
	now := time.Date(2026, 6, 30, 1, 2, 3, 0, time.UTC)
	a, _ := identity.NewDevice(p, "domain-a", "device-a", now)
	b, _ := identity.NewDevice(p, "domain-a", "device-b", now)
	ha, _ := session.CreateHello(p, a, "session-1", b.Identity.DeviceID, "grant-1", now)
	hb, _ := session.CreateHello(p, b, "session-1", a.Identity.DeviceID, "grant-1", now)
	sa, _ := session.Establish(p, ha, hb.Hello, a.Identity, b.Identity)
	sb, _ := session.Establish(p, hb, ha.Hello, b.Identity, a.Identity)

	if _, err := Encrypt(p, sa, "msg-early", payload.TypeText, Route{RelayID: "relay-a", TTLSeconds: 30}, []byte("early")); err == nil {
		t.Fatal("expected payload before ready to be rejected")
	}

	ra, _ := sa.CreateReady(p, a)
	rb, _ := sb.CreateReady(p, b)
	if err := sa.VerifyReady(p, rb, b.Identity); err != nil {
		t.Fatal(err)
	}
	if err := sb.VerifyReady(p, ra, a.Identity); err != nil {
		t.Fatal(err)
	}

	body, _ := payload.EncodeText("hello")
	env, err := Encrypt(p, sa, "msg-1", payload.TypeText, Route{RelayID: "relay-a", TTLSeconds: 30, Priority: 1}, body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Decrypt(p, sb, env)
	if err != nil {
		t.Fatal(err)
	}
	text, err := payload.DecodeText(plain)
	if err != nil {
		t.Fatal(err)
	}
	if text.Text != "hello" {
		t.Fatalf("unexpected text %q", text.Text)
	}

	tampered := env
	tampered.Route.Priority = 9
	if _, err := Decrypt(p, sb, tampered); err == nil {
		t.Fatal("expected aad tamper failure")
	}

	if _, err := Decrypt(p, sb, env); err == nil {
		t.Fatal("expected replay rejection")
	}
}

func readyPair(t *testing.T) (crypto.Provider, *session.State, *session.State) {
	t.Helper()
	p := crypto.NewProvider()
	now := time.Date(2026, 6, 30, 1, 2, 3, 0, time.UTC)
	a, _ := identity.NewDevice(p, "domain-a", "device-a", now)
	b, _ := identity.NewDevice(p, "domain-a", "device-b", now)
	ha, _ := session.CreateHello(p, a, "session-1", b.Identity.DeviceID, "grant-1", now)
	hb, _ := session.CreateHello(p, b, "session-1", a.Identity.DeviceID, "grant-1", now)
	sa, _ := session.Establish(p, ha, hb.Hello, a.Identity, b.Identity)
	sb, _ := session.Establish(p, hb, ha.Hello, b.Identity, a.Identity)
	ra, _ := sa.CreateReady(p, a)
	rb, _ := sb.CreateReady(p, b)
	if err := sa.VerifyReady(p, rb, b.Identity); err != nil {
		t.Fatal(err)
	}
	if err := sb.VerifyReady(p, ra, a.Identity); err != nil {
		t.Fatal(err)
	}
	return p, sa, sb
}

// A duplicate delivery is rejected as a replay and nothing else changes: the
// session stays ready and later envelopes are still accepted.
func TestDuplicateEnvelopeIsReplayAndSessionSurvives(t *testing.T) {
	p, sa, sb := readyPair(t)
	route := Route{RelayID: "relay-a", TTLSeconds: 30, Priority: 1}
	first, err := Encrypt(p, sa, "msg-1", payload.TypeText, route, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(p, sb, first); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, err := Decrypt(p, sb, first)
		if !IsReplay(err) {
			t.Fatalf("duplicate %d: want replay rejection, got %v", i, err)
		}
	}
	if !sb.Ready() {
		t.Fatal("replay rejection must not end the session")
	}
	second, err := Encrypt(p, sa, "msg-2", payload.TypeText, route, []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Decrypt(p, sb, second)
	if err != nil || string(plain) != "two" {
		t.Fatalf("envelope after a replay was not accepted: %q %v", plain, err)
	}
}

// An envelope that fails authentication is not a replay and must not consume
// its sequence number: the genuine envelope with that sequence still opens.
func TestUnauthenticatedEnvelopeDoesNotConsumeSequence(t *testing.T) {
	p, sa, sb := readyPair(t)
	genuine, err := Encrypt(p, sa, "msg-1", payload.TypeText, Route{RelayID: "relay-a", TTLSeconds: 30, Priority: 1}, []byte("genuine"))
	if err != nil {
		t.Fatal(err)
	}
	forged := genuine
	forged.Route.Priority = 9
	_, err = Decrypt(p, sb, forged)
	if err == nil {
		t.Fatal("expected the tampered envelope to fail authentication")
	}
	if IsReplay(err) {
		t.Fatal("an authentication failure must not be reported as a replay")
	}
	plain, err := Decrypt(p, sb, genuine)
	if err != nil || string(plain) != "genuine" {
		t.Fatalf("forged envelope consumed the genuine sequence number: %q %v", plain, err)
	}
	if _, err := Decrypt(p, sb, genuine); !IsReplay(err) {
		t.Fatalf("want replay rejection after acceptance, got %v", err)
	}
}
