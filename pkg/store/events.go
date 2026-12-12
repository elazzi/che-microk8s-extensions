// SPDX-License-Identifier: EPL-2.0

package store

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// DeltaEvent is pushed over GET /v1/events/stream (SSE) whenever workspaces, quotas,
// templates, or groups change, allowing 300+ open Console tabs to remain idle without polling.
type DeltaEvent struct {
	Seq       uint64    `json:"seq"`
	Topic     string    `json:"topic"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data,omitempty"`
}

// EventHub broadcasts non-blocking SSE delta events to connected Console subscribers.
type EventHub struct {
	mu      sync.RWMutex
	seq     atomic.Uint64
	clients map[uint64]chan DeltaEvent
	nextID  uint64
}

// NewEventHub constructs an SSE EventHub.
func NewEventHub() *EventHub {
	return &EventHub{
		clients: make(map[uint64]chan DeltaEvent),
	}
}

// SubscriberCount returns the number of active SSE browser clients.
func (h *EventHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Publish fans out a topic delta to all subscribers without blocking slow readers.
func (h *EventHub) Publish(topic string, data any) {
	ev := DeltaEvent{
		Seq:       h.seq.Add(1),
		Topic:     topic,
		Timestamp: time.Now().UTC(),
		Data:      data,
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, ch := range h.clients {
		select {
		case ch <- ev:
		default:
			// Slow consumer: drop delta; client refreshes on reconnect/keepalive
		}
	}
}

// ServeHTTP streams Server-Sent Events (text/event-stream) at GET /v1/events/stream.
func (h *EventHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan DeltaEvent, 32)
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	h.clients[id] = ch
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.clients, id)
		h.mu.Unlock()
	}()

	// Initial connected handshake frame
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"streaming\"}\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprintf(w, ": keepalive %d\n\n", time.Now().Unix())
			flusher.Flush()
		case ev := <-ch:
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "id: %d\nevent: delta\ndata: %s\n\n", ev.Seq, string(raw))
			flusher.Flush()
		}
	}
}
