package iscprelayreference

import (
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Infinimesh-ai/ISCP/pkg/iscp/duplex"
)

func TestDuplexWorkbenchTraceFollowsCommittedEnvelope(t *testing.T) {
	if os.Getenv("SC_RELAY_TEST_DSN") == "" {
		t.Skip("isolated PostgreSQL fixture required")
	}
	if os.Getenv("ISCP_WORKBENCH_TRACE_TEST") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDuplexWorkbenchTraceFollowsCommittedEnvelope$", "-test.timeout=15s")
		cmd.Env = append(os.Environ(), "ISCP_WORKBENCH_TRACE_TEST=1", "ISCP_WORKBENCH_TRACE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("relay trace fixture: %v\n%s", err, out)
		}
		return
	}
	logs := make(chan string, 100)
	slog.SetDefault(slog.New(slog.NewJSONHandler(traceWriter{logs}, nil)))
	q, peerToken := newDuplexQualificationWithPeer(t)
	a := connectDuplexTest(t, q.http.URL, q.a, q.token)
	b := connectDuplexTest(t, q.http.URL, q.b, peerToken)
	const id = "11111111-1111-4111-8111-111111111111"
	const refused = "22222222-2222-4222-8222-222222222222"
	env := qualificationEnvelope(q.a.Identity.DeviceID, q.b.Identity.DeviceID, id)
	env.PayloadType = "task.invoke"
	a.write(t, qualificationFrame(a, env))
	if ack := a.read(t); ack.Kind != "accepted" || ack.MessageID != id {
		t.Fatal("signed admission missing")
	}
	if delivery := b.read(t); delivery.Kind != "delivery" || delivery.MessageID != id {
		t.Fatal("delivery missing")
	}
	env.MessageID = refused
	frame := qualificationFrame(a, env)
	frame.RequestID = "3"
	frame.NotAfter = duplex.Timestamp(time.Now().Add(-time.Second))
	a.write(t, frame)
	if ack := a.read(t); ack.Kind != "rejected" || ack.MessageID != refused {
		t.Fatal("expired submission was not rejected")
	}
	want := map[string]bool{"submit_received": false, "submit_admission": false, "receipt_write": false, "delivery_claimed": false, "delivery_write": false, "delivery_commit": false}
	rejected := false
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case line := <-logs:
			if strings.Contains(line, env.Ciphertext) || strings.Contains(line, q.token) || strings.Contains(line, q.a.Identity.DeviceID) {
				t.Fatal("trace exposed envelope or device data")
			}
			if strings.Contains(line, id) {
				for stage := range want {
					want[stage] = want[stage] || strings.Contains(line, `"stage":"relay.`+stage+`"`)
				}
			}
			rejected = rejected || strings.Contains(line, refused) && strings.Contains(line, `"stage":"relay.submit_admission"`) &&
				strings.Contains(line, `"status":"rejected"`) && strings.Contains(line, `"reason":"deadline_expired"`)
			done := rejected
			for _, seen := range want {
				done = done && seen
			}
			if done {
				return
			}
		case <-timer.C:
			t.Fatal("missing correlated relay events", want, "rejected", rejected)
		}
	}
}

type traceWriter struct{ lines chan<- string }

func (w traceWriter) Write(p []byte) (int, error) {
	select {
	case w.lines <- string(p):
	default:
	}
	return len(p), nil
}
