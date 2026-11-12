package iscprelayreference

import (
	"encoding/json"
	"log/slog"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

var workbenchTraceEnabled = sync.OnceValue(func() bool { return os.Getenv("ISCP_WORKBENCH_TRACE") == "1" })
var workbenchEnvelopeID = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type workbenchTraceEvent struct {
	id, payloadType, stage, outcome, reason string
	observedAt                              time.Time
}

type workbenchTraceSink struct {
	events  chan workbenchTraceEvent
	dropped atomic.Uint64
}

var workbenchTraceJournal = sync.OnceValue(func() *workbenchTraceSink {
	sink := &workbenchTraceSink{events: make(chan workbenchTraceEvent, 2048)}
	logger := slog.Default()
	go func() {
		logger.Info("workbench envelope trace enabled", "event", "workbench_envelope_trace_health", "status", "enabled")
		for e := range sink.events {
			if n := sink.dropped.Swap(0); n != 0 {
				logger.Warn("workbench envelope trace incomplete", "event", "workbench_envelope_trace_health", "status", "dropped", "count", n)
			}
			logger.Info("workbench envelope trace", "event", "workbench_envelope_trace", "schema_version", 1,
				"role", "relay", "stage", e.stage, "envelope_id", e.id, "payload_type", e.payloadType, "status", e.outcome,
				"reason", e.reason, "observed_at", e.observedAt.UTC().Format(time.RFC3339Nano))
		}
	}()
	return sink
})

// Only the outer envelope ID joins the Relay journal to endpoint RPC
// traces. The Relay has no RPC ID and must not log ciphertext or peer identities.
func traceWorkbenchEnvelope(id, payloadType, stage, outcome string) {
	traceWorkbenchEnvelopeReason(id, payloadType, stage, outcome, "")
}

func traceWorkbenchEnvelopeReason(id, payloadType, stage, outcome, reason string) {
	if !workbenchTraceEnabled() || !workbenchEnvelopeID.MatchString(id) || !workbenchPayload(payloadType) {
		return
	}
	sink := workbenchTraceJournal()
	// A slow journal cannot hold the Relay's admission or delivery transaction.
	select {
	case sink.events <- workbenchTraceEvent{id, payloadType, stage, outcome, workbenchAdmissionReason(reason), time.Now()}:
	default:
		sink.dropped.Add(1)
	}
}

func workbenchAdmissionReason(reason string) string {
	switch reason {
	case "", "auth_required", "history_unavailable", "storage_unavailable", "deadline_expired", "envelope_invalid",
		"message_conflict", "sender_mismatch", "barrier_timeout", "commit_unknown":
		return reason
	default:
		return "unclassified"
	}
}

func workbenchPayload(kind string) bool {
	return kind == "task.invoke" || kind == "task.result"
}

func workbenchSubmitKind(raw json.RawMessage) string {
	if !workbenchTraceEnabled() {
		return ""
	}
	var header struct {
		PayloadType string `json:"payload_type"`
	}
	if json.Unmarshal(raw, &header) == nil && workbenchPayload(header.PayloadType) {
		return header.PayloadType
	}
	return ""
}
