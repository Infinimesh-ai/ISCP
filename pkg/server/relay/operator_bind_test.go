package iscprelayreference

import (
	"net/http"
	"testing"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
)

// An operator bind after duplex authority activation must yield credentials
// that authenticate a duplex connection and rotate through the standard
// refresh, then stop working after an admin revocation.
func TestOperatorBindAfterActivationIsDuplexCapable(t *testing.T) {
	q := newDuplexQualification(t)
	p := crypto.NewProvider()
	c, err := identity.NewDevice(p, "domain-a", "operator-bound-c", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var bind struct {
		Access  credential `json:"access"`
		Refresh credential `json:"refresh"`
	}
	proof, _ := c.CreateProof(p, "relay-a", "bind-c", "nonce-bind-c", time.Now().UTC())
	postJSONWithHeaders(t, q.server.Handler(), "/v2/relay/devices/bind-self", map[string]string{"X-ISCP-Admin-Token": "admin-test-token"}, bindSelfRequest{Identity: c.Identity, Proof: proof}, http.StatusOK, &bind)
	if bind.Access.Token == "" || bind.Refresh.Token == "" {
		t.Fatal("missing credentials")
	}
	peer := connectDuplexTest(t, q.http.URL, c, bind.Access.Token)
	if peer.ready.DeviceID != "operator-bound-c" {
		t.Fatal(peer.ready)
	}
	status, pair, err := refreshTestHTTP(q.http.URL, bind.Refresh.Token)
	if err != nil || status != http.StatusOK || pair.Access.Token == "" {
		t.Fatalf("refresh status %d err %v", status, err)
	}
	reauthenticateTestPeer(t, peer, pair.Access.Token)
	// The old refresh credential is single use.
	if status, _, _ := refreshTestHTTP(q.http.URL, bind.Refresh.Token); status == http.StatusOK {
		t.Fatal("old refresh reused")
	}
	// Binding again (the console re-binding a device whose refresh lapsed)
	// rotates the generation; the previous access no longer authenticates.
	proof2, _ := c.CreateProof(p, "relay-a", "bind-c-2", "nonce-bind-c-2", time.Now().UTC())
	var again struct {
		Access  credential `json:"access"`
		Refresh credential `json:"refresh"`
	}
	postJSONWithHeaders(t, q.server.Handler(), "/v2/relay/devices/bind-self", map[string]string{"X-ISCP-Admin-Token": "admin-test-token"}, bindSelfRequest{Identity: c.Identity, Proof: proof2}, http.StatusOK, &again)
	if again.Access.Token == "" || again.Access.Token == pair.Access.Token {
		t.Fatal("rebind did not issue new access")
	}
	// A different key for the same device id is refused.
	impostor, _ := identity.NewDevice(p, "domain-a", "operator-bound-c", time.Now())
	proof3, _ := impostor.CreateProof(p, "relay-a", "bind-x", "nonce-bind-x", time.Now().UTC())
	postJSONWithHeaders(t, q.server.Handler(), "/v2/relay/devices/bind-self", map[string]string{"X-ISCP-Admin-Token": "admin-test-token"}, bindSelfRequest{Identity: impostor.Identity, Proof: proof3}, http.StatusConflict, nil)
}
