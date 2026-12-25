package queue

import (
	"testing"
	"time"
)

func TestQueueEnforcesAggregateQuotaAndReleasesCapacity(t *testing.T) {
	now := time.Now().UTC()
	q := New(20)
	first := Message{DomainID: "domain-a", MessageID: "first", RecipientDeviceID: "device-b", Envelope: []byte("1234567890"), ExpiresAt: now.Add(time.Minute)}
	second := Message{DomainID: "domain-a", MessageID: "second", RecipientDeviceID: "device-b", Envelope: []byte("abcdefghij"), ExpiresAt: now.Add(time.Minute)}
	third := Message{DomainID: "domain-a", MessageID: "third", RecipientDeviceID: "device-b", Envelope: []byte("overflow"), ExpiresAt: now.Add(time.Minute)}
	if !q.Enqueue(first, now) || !q.Enqueue(second, now) {
		t.Fatal("expected messages within aggregate quota to enqueue")
	}
	if q.Enqueue(third, now) {
		t.Fatal("expected aggregate quota to reject overflow")
	}
	if q.UsedBytes() != 20 {
		t.Fatalf("expected 20 used bytes, got %d", q.UsedBytes())
	}
	delivered := q.DequeueFor("domain-a", "device-b", now, 1)
	if len(delivered) != 1 {
		t.Fatalf("expected one delivered message, got %d", len(delivered))
	}
	if q.UsedBytes() != 10 {
		t.Fatalf("expected dequeue to release capacity, got %d bytes", q.UsedBytes())
	}
	if !q.Enqueue(third, now) {
		t.Fatal("expected enqueue after capacity release")
	}
}

func TestQueueDropsExpiredBeforeQuotaCheck(t *testing.T) {
	now := time.Now().UTC()
	q := New(12)
	expired := Message{DomainID: "domain-a", MessageID: "expired", RecipientDeviceID: "device-b", Envelope: []byte("1234567890"), ExpiresAt: now.Add(-time.Second)}
	fresh := Message{DomainID: "domain-a", MessageID: "fresh", RecipientDeviceID: "device-b", Envelope: []byte("abcdefghij"), ExpiresAt: now.Add(time.Minute)}
	if !q.Enqueue(expired, now.Add(-2*time.Second)) {
		t.Fatal("expected expired fixture to enqueue before expiry")
	}
	if !q.Enqueue(fresh, now) {
		t.Fatal("expected expired message to be dropped before quota check")
	}
	if q.UsedBytes() != 10 {
		t.Fatalf("expected only fresh message bytes, got %d", q.UsedBytes())
	}
}

func TestQueueAppliesPriorityBeforeLimit(t *testing.T) {
	now := time.Now().UTC()
	q := New(1024)
	messages := []Message{
		{DomainID: "domain-a", MessageID: "low", RecipientDeviceID: "device-b", Envelope: []byte("low"), Priority: 1, ExpiresAt: now.Add(time.Minute)},
		{DomainID: "domain-a", MessageID: "high", RecipientDeviceID: "device-b", Envelope: []byte("high"), Priority: 9, ExpiresAt: now.Add(time.Minute)},
		{DomainID: "domain-a", MessageID: "mid", RecipientDeviceID: "device-b", Envelope: []byte("mid"), Priority: 5, ExpiresAt: now.Add(time.Minute)},
	}
	for _, msg := range messages {
		if !q.Enqueue(msg, now) {
			t.Fatalf("enqueue %s failed", msg.MessageID)
		}
	}
	first := q.DequeueFor("domain-a", "device-b", now, 1)
	if len(first) != 1 || first[0].MessageID != "high" {
		t.Fatalf("expected high priority first, got %#v", first)
	}
	rest := q.DequeueFor("domain-a", "device-b", now, 10)
	if len(rest) != 2 || rest[0].MessageID != "mid" || rest[1].MessageID != "low" {
		t.Fatalf("expected remaining messages in priority order, got %#v", rest)
	}
}

func TestClaimReturnsFailedDeliveryUntilTTL(t *testing.T) {
	now := time.Now().UTC()
	q := New(20)
	low := Message{DomainID: "domain-a", MessageID: "low", RecipientDeviceID: "device-b", Envelope: []byte("1234567890"), Priority: 1, ExpiresAt: now.Add(time.Minute)}
	high := Message{DomainID: "domain-a", MessageID: "high", RecipientDeviceID: "device-b", Envelope: []byte("abcdefghij"), Priority: 9, ExpiresAt: now.Add(time.Minute)}
	if !q.Enqueue(low, now) || !q.Enqueue(high, now) {
		t.Fatal("enqueue")
	}
	if q.Claim("domain-a", "device-c", now) != nil || q.Claim("domain-b", "device-b", now) != nil {
		t.Fatal("claim crossed recipient or domain")
	}
	c := q.Claim("domain-a", "device-b", now)
	if c == nil || c.Message().MessageID != "high" {
		t.Fatal("claim must follow priority order")
	}
	if q.UsedBytes() != 10 || q.ReservedBytes() != 10 {
		t.Fatalf("claimed bytes must stay reserved: used=%d reserved=%d", q.UsedBytes(), q.ReservedBytes())
	}
	if q.Enqueue(Message{DomainID: "domain-a", MessageID: "extra", RecipientDeviceID: "device-b", Envelope: []byte("x"), ExpiresAt: now.Add(time.Minute)}, now) {
		t.Fatal("reserved capacity was reused while a delivery was in flight")
	}
	// The write failed: the message is pending again and is claimed again.
	c.Finish(false, now)
	c.Finish(true, now) // a second call must not drop the restored message
	if q.UsedBytes() != 20 || q.ReservedBytes() != 0 {
		t.Fatalf("failed delivery lost its message: used=%d reserved=%d", q.UsedBytes(), q.ReservedBytes())
	}
	again := q.Claim("domain-a", "device-b", now)
	if again == nil || again.Message().MessageID != "high" {
		t.Fatal("failed delivery was not offered again in its original order")
	}
	// The write succeeded: the message leaves the queue for good.
	again.Finish(true, now)
	last := q.Claim("domain-a", "device-b", now)
	if last == nil || last.Message().MessageID != "low" {
		t.Fatal("delivered message was offered again or the next one was lost")
	}
	// A failure reported after the TTL does not resurrect the message.
	last.Finish(false, now.Add(2*time.Minute))
	if q.Claim("domain-a", "device-b", now.Add(2*time.Minute)) != nil || q.UsedBytes() != 0 || q.ReservedBytes() != 0 {
		t.Fatal("expired message returned to the queue")
	}
}
