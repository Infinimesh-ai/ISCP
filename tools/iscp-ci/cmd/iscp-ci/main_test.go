package main

import (
	"strings"
	"testing"
)

// The bootstrap acts on a database only when the release gate says it started
// that database. It must refuse before it reads a connection string.
func TestRelayDuplexBootstrapRefusesOutsideReleaseGate(t *testing.T) {
	for _, value := range []string{"", "0", "true"} {
		t.Setenv(relayDuplexBootstrapFlag, value)
		// A DSN nothing listens on: reaching it would fail differently.
		t.Setenv("ISCP_DATABASE_URL", "postgres://iscp@127.0.0.1:1/iscp?sslmode=disable&connect_timeout=1")
		t.Setenv("ISCP_PROFILE", "")
		err := bootstrapRelayDuplex(nil)
		if err == nil || !strings.Contains(err.Error(), "runs only as a step of scripts/release-gate.sh") {
			t.Fatalf("%s=%q: got %v, want the release-gate refusal", relayDuplexBootstrapFlag, value, err)
		}
	}
}

func TestRelayDuplexBootstrapRefusesOtherProfiles(t *testing.T) {
	t.Setenv(relayDuplexBootstrapFlag, "1")
	t.Setenv("ISCP_DATABASE_URL", "postgres://iscp@127.0.0.1:1/iscp?sslmode=disable&connect_timeout=1")
	t.Setenv("ISCP_PROFILE", "production")
	err := bootstrapRelayDuplex(nil)
	if err == nil || !strings.Contains(err.Error(), "local-lab release gate only") {
		t.Fatalf("got %v, want the profile refusal", err)
	}
}
