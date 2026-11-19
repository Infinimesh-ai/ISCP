package iscprelayadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	gate "github.com/Infinimesh-ai/ISCP/pkg/iscp/config"
	"github.com/Infinimesh-ai/ISCP/pkg/server/authority"
	ref "github.com/Infinimesh-ai/ISCP/pkg/server/relay"
)

// A device the operator binds after duplex activation (for example a
// console-registered link device) gets versioned credentials and refreshes
// through the standard path even beside the managed node adapter. (Service
// peer bootstrap is covered by TestOperatorBindScopesApprovedServices...)
func TestOperatorBoundLinkDeviceRefreshesBesideManagedAdapter(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	fa := multiNode(t, "link-a")
	m, e := NewManager(ctx, pool, multiConfig(fa))
	if e != nil {
		t.Fatal(e)
	}
	relay, e := ref.New(ref.Config{DomainID: "test-domain", RelayID: "test-relay", BaseURL: "https://127.0.0.1", WebSocketURL: "wss://127.0.0.1/v2/relay/duplex", AdminToken: "operator-test-only", AllowedOrigins: []string{"https://127.0.0.1"}, ProfileGate: gate.DefaultGate(gate.ProfileProduction), DB: pool, Managed: m})
	if e != nil {
		t.Fatal(e)
	}
	tx, e := pool.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = authority.BootstrapEmpty(ctx, tx, "test-relay", "test-domain", strings.Repeat("A", 43), strings.Repeat("B", 43), true); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	_ = tx.Rollback(context.Background())
	type pair struct {
		Access  struct{ Token string } `json:"access"`
		Refresh struct{ Token string } `json:"refresh"`
	}
	post := func(path string, body any, admin bool) (int, pair) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		if admin {
			req.Header.Set("Authorization", "Bearer operator-test-only")
		}
		w := httptest.NewRecorder()
		relay.Handler().ServeHTTP(w, req)
		var p pair
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		if w.Code != 200 {
			t.Log(path, w.Code, w.Body.String())
		}
		return w.Code, p
	}
	link := device(t, "link-phone-1")
	status, bound := post("/v2/relay/devices/bind-self", map[string]any{"identity": link.Identity, "proof": proof(t, link, "link-bind")}, true)
	if status != 200 || bound.Refresh.Token == "" {
		t.Fatal("link bind failed", status)
	}
	var generation *string
	if e = pool.QueryRow(ctx, "SELECT credential_generation::text FROM iscp_relay.access_tokens WHERE device_id=$1 AND revoked_at IS NULL", link.Identity.DeviceID).Scan(&generation); e != nil || generation == nil {
		t.Fatal("link access has no credential generation", e)
	}
	status, rotated := post("/v2/relay/devices/refresh-access", map[string]string{"refresh": bound.Refresh.Token}, false)
	if status != 200 || rotated.Access.Token == "" || rotated.Access.Token == bound.Access.Token {
		t.Fatal("operator-bound refresh beside managed adapter failed", status)
	}
}
