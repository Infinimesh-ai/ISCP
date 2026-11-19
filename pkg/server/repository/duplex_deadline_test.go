package repository

import (
	"testing"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/duplex"
)

// A sender a few milliseconds ahead of the Relay that submits just after a
// second boundary produces a whole-second not_after beyond Relay now+TTL.
func TestAdmissionDeadlineToleratesSenderClockAheadAcrossSecondBoundary(t *testing.T) {
	relayNow := time.Date(2026, 11, 19, 6, 57, 28, 995_000_000, time.UTC)
	senderNow := relayNow.Add(8 * time.Millisecond) // 06:57:29.003 on the sender
	notAfter := duplex.Timestamp(senderNow.Add(60 * time.Second))
	if _, ok := AdmissionDeadline(notAfter, 60, relayNow); !ok {
		t.Fatal("skewed but valid submission rejected as deadline_expired")
	}
}

func TestAdmissionDeadlineStillRejectsExpiredAndFarFuture(t *testing.T) {
	now := time.Date(2026, 11, 19, 7, 0, 0, 500_000_000, time.UTC)
	cases := map[string]bool{
		duplex.Timestamp(now.Add(30 * time.Second)): true,
		duplex.Timestamp(now.Add(61 * time.Second)): true,
		duplex.Timestamp(now):                       false, // already past
		duplex.Timestamp(now.Add(-time.Second)):     false,
		duplex.Timestamp(now.Add(63 * time.Second)): false, // beyond TTL + allowance
		"": false,
	}
	for notAfter, want := range cases {
		if _, ok := AdmissionDeadline(notAfter, 60, now); ok != want {
			t.Fatalf("not_after %q: got %v want %v", notAfter, ok, want)
		}
	}
}
