package iscpnodecontrol

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	control "github.com/Infinimesh-ai/ISCP/extensions/sparkclaw/iscpcontrol"
)

// The target forwards the challenge path and single-segment operation paths.
// A request path is never allowed to select anything else on the pinned origin.
func TestHTTPSControlTargetForwardsOnlyControlPaths(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	private := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}))
	defer private.Close()
	target, err := NewHTTPSControlTarget(private.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: private.Certificate().Raw})))
	if err != nil {
		t.Fatal(err)
	}
	send := func(u *url.URL) int {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
		request.URL = u
		response := httptest.NewRecorder()
		target.ServeHTTP(response, request)
		return response.Code
	}
	for _, path := range []string{control.ChallengePath, control.OperationPath + "submit", control.OperationPath + "recover", control.OperationPath + "lookup", control.OperationPath + "ack"} {
		if status := send(&url.URL{Path: path}); status != http.StatusOK {
			t.Fatalf("%s answered %d, want forwarding", path, status)
		}
	}
	mu.Lock()
	forwarded := len(seen)
	mu.Unlock()
	if forwarded != 5 {
		t.Fatalf("forwarded %d control requests, want 5: %v", forwarded, seen)
	}
	for _, u := range []*url.URL{
		{Path: control.OperationPath},
		{Path: control.OperationPath + "../../admin"},
		{Path: control.OperationPath + "submit/../../../admin"},
		{Path: control.OperationPath + "submit/extra"},
		{Path: control.OperationPath + "submit?scope=all"},
		{Path: control.OperationPath + "submit#fragment"},
		{Path: control.OperationPath + "submit", RawPath: control.OperationPath + "%73ubmit"},
		{Path: control.OperationPath + "submit", RawQuery: "scope=all"},
		{Path: control.ChallengePath + "/"},
	} {
		if status := send(u); status != http.StatusNotFound {
			t.Errorf("%q answered %d, want 404", u.String(), status)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != forwarded {
		t.Fatalf("requests outside the control paths reached the pinned origin: %v", seen[forwarded:])
	}
}
