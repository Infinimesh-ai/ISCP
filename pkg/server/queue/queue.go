package queue

import (
	"sort"
	"sync"
	"time"
)

type Message struct {
	DomainID          string
	MessageID         string
	SenderDeviceID    string
	RecipientDeviceID string
	Envelope          []byte
	Priority          int
	ExpiresAt         time.Time
	QueuedAt          time.Time
}

type Queue struct {
	mu            sync.Mutex
	messages      []Message
	maxBytes      int
	currentBytes  int
	reservedBytes int
}

// Claim is one message taken out of the queue for a single delivery attempt.
// The message is not delivered until the attempt reports success: its bytes
// stay reserved against the quota, and a failed or interrupted attempt puts
// it back so that it remains pending until its TTL (spec/relay.md, Delivery
// Receipts).
type Claim struct {
	q    *Queue
	msg  Message
	done bool
}

type MessageMetadata struct {
	DomainID          string    `json:"domain_id"`
	MessageID         string    `json:"message_id"`
	SenderDeviceID    string    `json:"sender_device_id"`
	RecipientDeviceID string    `json:"recipient_device_id"`
	Priority          int       `json:"priority"`
	QueuedAt          time.Time `json:"queued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func New(maxBytes int) *Queue {
	return &Queue{maxBytes: maxBytes}
}

func (q *Queue) Enqueue(msg Message, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dropExpiredLocked(now)
	size := len(msg.Envelope)
	// Claimed bytes still count until the claim finishes, so a failed
	// delivery can always return its message while other senders enqueue.
	if size > q.maxBytes || q.currentBytes+q.reservedBytes+size > q.maxBytes {
		return false
	}
	if msg.QueuedAt.IsZero() {
		msg.QueuedAt = now
	}
	q.messages = append(q.messages, msg)
	q.currentBytes += size
	return true
}

func (q *Queue) DequeueFor(domainID, recipient string, now time.Time, limit int) []Message {
	q.mu.Lock()
	defer q.mu.Unlock()
	kept := q.messages[:0]
	var matches []Message
	for _, msg := range q.messages {
		if now.After(msg.ExpiresAt) {
			continue
		}
		if msg.DomainID == domainID && msg.RecipientDeviceID == recipient {
			matches = append(matches, msg)
			continue
		}
		kept = append(kept, msg)
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Priority == matches[j].Priority {
			return matches[i].QueuedAt.Before(matches[j].QueuedAt)
		}
		return matches[i].Priority > matches[j].Priority
	})
	out := matches
	if limit <= 0 {
		kept = append(kept, matches...)
		out = nil
	} else if len(matches) > limit {
		out = matches[:limit]
		kept = append(kept, matches[limit:]...)
	}
	q.messages = kept
	q.recalculateBytesLocked()
	return out
}

// Claim takes the next deliverable message for the recipient, in the same
// priority and queue-time order as DequeueFor, or returns nil when none is
// pending. The caller writes the message to the recipient's connection and
// then calls Finish exactly once with the outcome of that write.
func (q *Queue) Claim(domainID, recipient string, now time.Time) *Claim {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dropExpiredLocked(now)
	best := -1
	for i, msg := range q.messages {
		if msg.DomainID != domainID || msg.RecipientDeviceID != recipient {
			continue
		}
		if best < 0 || msg.Priority > q.messages[best].Priority ||
			(msg.Priority == q.messages[best].Priority && msg.QueuedAt.Before(q.messages[best].QueuedAt)) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	msg := q.messages[best]
	q.messages = append(q.messages[:best], q.messages[best+1:]...)
	q.recalculateBytesLocked()
	q.reservedBytes += len(msg.Envelope)
	return &Claim{q: q, msg: msg}
}

// Message returns the claimed message.
func (c *Claim) Message() Message { return c.msg }

// Finish ends the delivery attempt. delivered is true only when the write to
// the recipient's connection succeeded. Otherwise the message returns to the
// queue with its original queue time and stays pending until it expires.
// Calls after the first have no effect.
func (c *Claim) Finish(delivered bool, now time.Time) {
	q := c.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if c.done {
		return
	}
	c.done = true
	q.reservedBytes -= len(c.msg.Envelope)
	if delivered || now.After(c.msg.ExpiresAt) {
		return
	}
	q.messages = append(q.messages, c.msg)
	q.currentBytes += len(c.msg.Envelope)
}

func (q *Queue) SnapshotMetadata(now time.Time) []MessageMetadata {
	q.mu.Lock()
	defer q.mu.Unlock()
	kept := q.messages[:0]
	out := make([]MessageMetadata, 0, len(q.messages))
	for _, msg := range q.messages {
		if now.After(msg.ExpiresAt) {
			continue
		}
		kept = append(kept, msg)
		out = append(out, MessageMetadata{
			DomainID:          msg.DomainID,
			MessageID:         msg.MessageID,
			SenderDeviceID:    msg.SenderDeviceID,
			RecipientDeviceID: msg.RecipientDeviceID,
			Priority:          msg.Priority,
			QueuedAt:          msg.QueuedAt,
			ExpiresAt:         msg.ExpiresAt,
		})
	}
	q.messages = kept
	q.recalculateBytesLocked()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].QueuedAt.Before(out[j].QueuedAt)
		}
		return out[i].Priority > out[j].Priority
	})
	return out
}

func (q *Queue) UsedBytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.currentBytes
}

// ReservedBytes reports the bytes held by claims that have not finished.
func (q *Queue) ReservedBytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.reservedBytes
}

func (q *Queue) dropExpiredLocked(now time.Time) {
	kept := q.messages[:0]
	for _, msg := range q.messages {
		if now.After(msg.ExpiresAt) {
			continue
		}
		kept = append(kept, msg)
	}
	q.messages = kept
	q.recalculateBytesLocked()
}

func (q *Queue) recalculateBytesLocked() {
	total := 0
	for _, msg := range q.messages {
		total += len(msg.Envelope)
	}
	q.currentBytes = total
}
