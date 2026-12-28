package iscpbridge

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	c "github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/Infinimesh-ai/ISCP/pkg/iscp/identity"
)

// The recovery flight belongs to the provider, not to the EnsureAccess caller
// that started it. After the caller has left on its own context the flight is
// still installing its lease, and that step writes the owner's files. Close
// must not return while it runs: an owner that has closed the provider may
// remove its directories next.
func TestCredentialProviderCloseWaitsForRecoveryFlight(t *testing.T) {
	// The server only supplies the pinned certificate and addresses. It stays
	// outside the bubble so that its accept loop is not one of the goroutines
	// the test waits on.
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	path := filepath.Join(t.TempDir(), "enrollment.json")
	synctest.Test(t, func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		device, _ := identity.NewDevice(c.NewProvider(), "domain", "device", now)
		signer, _ := identity.NewDevice(c.NewProvider(), "domain", "relay-signer", now)
		inviter, _ := identity.NewDevice(c.NewProvider(), "domain", "inviter", now)
		bundle := EnrollmentBundle{Type: EnrollmentBundleType, Mode: BundleModeWorkbenchNodeManaged, DomainID: "domain", DeviceID: "device", RelayID: "relay", RelayBaseURL: server.URL, RelayWebSocketURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/v2/relay/duplex", RelaySignerIdentity: &signer.Identity, InvitationSignerIdentity: &inviter.Identity, TLSCertificatePEM: certificate, IssuedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour), Access: RelayCredential{"domain", "device", "expired-access", now.Add(-time.Hour)}, Refresh: RelayCredential{"domain", "device", "expired-refresh", now.Add(-time.Hour)}}
		client, err := NewRelayCredentialClient(ProfileProduction, path, bundle, device, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		binding := CredentialBinding{DomainID: "domain", DeviceID: "device", ResourceBindingID: "client", TargetServiceID: "relay", IssuerPublicKey: inviter.Identity.PublicKey.Public, RelayPublicKey: signer.Identity.PublicKey.Public, TLSCertificateSHA256: c.Base64URL(c.SHA256([]byte(certificate)))}
		recovery := func(_ context.Context, got CredentialBinding, _ CredentialGeneration) (CredentialLease, error) {
			next := bundle
			next.IssuedAt = now
			next.ExpiresAt = now.Add(time.Hour)
			next.Access = RelayCredential{"domain", "device", "private-access-new", now.Add(30 * time.Minute)}
			next.Refresh = RelayCredential{"domain", "device", "private-refresh-new", now.Add(time.Hour)}
			return CredentialLease{Binding: got, Enrollment: next, CredentialGeneration: "2", AuthorizationRevision: "7", ExpiresAt: next.Access.ExpiresAt}, nil
		}
		// The installation step is local work that cancellation does not
		// interrupt; the test decides when it completes.
		installing, finish := make(chan struct{}), make(chan struct{})
		installed := func(context.Context, CredentialLease) error {
			close(installing)
			<-finish
			return nil
		}
		if err = client.ConfigureCredentialProviderWithInstallation(binding, recovery, installed); err != nil {
			t.Fatal(err)
		}
		provider := client.CredentialProvider().(*managedCredentialProvider)
		events := provider.Subscribe(t.Context(), binding)

		callerCtx, callerLeaves := context.WithCancel(t.Context())
		callerDone := make(chan error, 1)
		go func() {
			_, err := provider.EnsureAccess(callerCtx, binding)
			callerDone <- err
		}()
		<-installing
		callerLeaves()
		if err := <-callerDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller left with %v, want its own cancellation", err)
		}

		closed := make(chan struct{})
		go func() { _ = provider.Close(); close(closed) }()
		// Every goroutine has now gone as far as it can: the flight is in the
		// installation step, and Close has either returned or is waiting for it.
		synctest.Wait()
		returnedEarly := false
		select {
		case <-closed:
			returnedEarly = true
		default:
		}
		close(finish)
		<-closed
		if returnedEarly {
			t.Fatal("Close returned while the recovery flight was still installing its lease")
		}
		provider.mu.Lock()
		flight := provider.flight
		provider.mu.Unlock()
		if flight != nil {
			t.Fatal("recovery flight outlived Close")
		}
		for range events {
		}
		// Nothing may be started on a closed provider.
		if _, err := provider.EnsureAccess(t.Context(), binding); !errors.Is(err, context.Canceled) {
			t.Fatalf("closed provider answered %v, want canceled", err)
		}
	})
}
