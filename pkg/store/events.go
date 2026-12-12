// SPDX-License-Identifier: EPL-2.0

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxSSESubscribers caps concurrent SSE connections across the process to prevent memory exhaustion.
	MaxSSESubscribers = 1024
	// MaxSSESubscribersPerUser caps concurrent SSE tabs per authenticated user.
	MaxSSESubscribersPerUser = 16
)

// Event represents a cross-replica HA synchronization signal emitted by AttachStore.
type Event struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Revision uint64 `json:"revision,omitempty"`
}

// DeltaEvent is pushed over GET /v1/events/stream (SSE) whenever workspaces, quotas,
// templates, or groups change, allowing 300+ open Console tabs to remain idle without polling.
type DeltaEvent struct {
	Seq       uint64    `json:"seq"`
	Topic     string    `json:"topic"`
	Resource  string    `json:"resource,omitempty"`
	Action    string    `json:"action,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data,omitempty"`
}

type sseSubscriber struct {
	ch    chan DeltaEvent
	email string
	role  string
}

// EventHub broadcasts non-blocking SSE delta events to connected Console subscribers.
type EventHub struct {
	mu             sync.RWMutex
	seq            atomic.Uint64
	clients        map[uint64]*sseSubscriber
	userCounts     map[string]int
	nextID         uint64
	maxSubscribers int
}

// NewEventHub constructs an SSE EventHub capped at 1024 subscribers.
func NewEventHub() *EventHub {
	return &EventHub{
		clients:        make(map[uint64]*sseSubscriber),
		userCounts:     make(map[string]int),
		maxSubscribers: MaxSSESubscribers,
	}
}

// SetMaxSubscribers overrides the global SSE subscriber cap (useful in unit tests).
func (h *EventHub) SetMaxSubscribers(max int) {
	h.mu.Lock()
	if max > 0 {
		h.maxSubscribers = max
	}
	h.mu.Unlock()
}

// SubscriberCount returns the number of active SSE browser clients.
func (h *EventHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func extractEventOwner(data any) string {
	if data == nil {
		return ""
	}
	if m, ok := data.(map[string]string); ok {
		if v := strings.TrimSpace(m["owner_upn"]); v != "" {
			return v
		}
		if v := strings.TrimSpace(m["actor"]); v != "" {
			return v
		}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	var doc struct {
		OwnerUPN string `json:"owner_upn"`
		Actor    string `json:"actor"`
		Owner    string `json:"owner"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	for _, v := range []string{doc.OwnerUPN, doc.Actor, doc.Owner} {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// Publish fans out a topic delta to all authorized subscribers without blocking slow readers.
func (h *EventHub) Publish(topic string, data any) {
	var res, act string
	if ev, ok := data.(Event); ok {
		res = ev.Resource
		act = ev.Action
	}
	h.publishDelta(topic, res, act, data)
}

func (h *EventHub) publishDelta(topic, resource, action string, data any) {
	seq := h.seq.Add(1)
	now := time.Now().UTC()
	owner := extractEventOwner(data)

	fullEv := DeltaEvent{
		Seq:       seq,
		Topic:     topic,
		Resource:  resource,
		Action:    action,
		Timestamp: now,
		Data:      data,
	}
	redactedEv := DeltaEvent{
		Seq:       seq,
		Topic:     topic,
		Resource:  resource,
		Action:    action,
		Timestamp: now,
	}

	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, sub := range h.clients {
		toSend := fullEv
		// Scope workspace and sensitive payloads when subscriber identity is present and non-admin.
		if sub.email != "" && sub.role != "admin" {
			if owner != "" {
				if !strings.EqualFold(owner, sub.email) {
					continue
				}
			} else {
				// Non-user-scoped delta (e.g. quota.updated or ha.sync): notify refresh without leaking payload details.
				toSend = redactedEv
			}
		}
		select {
		case sub.ch <- toSend:
		default:
			// Slow consumer: drop delta; client refreshes on reconnect/keepalive
		}
	}
}

// AttachStore monitors PeekRevision across keys on st at interval and broadcasts
// Event{Resource: key, Action: "ha.sync"} whenever any replica advances a key's revision.
func (h *EventHub) AttachStore(ctx context.Context, st Store, keys []string, interval time.Duration) {
	if st == nil || len(keys) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}

	seenKeys := make(map[string]struct{}, len(keys))
	cleanKeys := make([]string, 0, len(keys))
	for _, k := range keys {
		t := strings.TrimSpace(k)
		if t == "" {
			continue
		}
		if _, dup := seenKeys[t]; !dup {
			seenKeys[t] = struct{}{}
			cleanKeys = append(cleanKeys, t)
		}
	}
	if len(cleanKeys) == 0 {
		return
	}

	// Capture baseline revisions synchronously before starting background watcher so immediate
	// post-attach writes in tests or startup sequences are never missed.
	lastSeen := make(map[string]uint64, len(cleanKeys))
	for _, k := range cleanKeys {
		if rev, found, err := st.PeekRevision(k); err == nil && found {
			lastSeen[k] = rev
		}
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, k := range cleanKeys {
					if ctx.Err() != nil {
						return
					}
					rev, found, err := st.PeekRevision(k)
					if err != nil || !found {
						continue
					}
					if rev > lastSeen[k] {
						lastSeen[k] = rev
						ev := Event{
							Resource: k,
							Action:   "ha.sync",
							Revision: rev,
						}
						h.publishDelta("ha.sync", k, "ha.sync", ev)
					}
				}
			}
		}
	}()
}

// ServeHTTP streams Server-Sent Events (text/event-stream) at GET /v1/events/stream.
func (h *EventHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Email")))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-User")))
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))

	ch := make(chan DeltaEvent, 32)
	h.mu.Lock()
	maxCap := h.maxSubscribers
	if maxCap <= 0 {
		maxCap = MaxSSESubscribers
	}
	if len(h.clients) >= maxCap || (email != "" && h.userCounts[email] >= MaxSSESubscribersPerUser) {
		h.mu.Unlock()
		http.Error(w, "too many SSE subscribers", http.StatusServiceUnavailable)
		return
	}
	h.nextID++
	id := h.nextID
	h.clients[id] = &sseSubscriber{ch: ch, email: email, role: role}
	if email != "" {
		h.userCounts[email]++
	}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.clients, id)
		if email != "" {
			h.userCounts[email]--
			if h.userCounts[email] <= 0 {
				delete(h.userCounts, email)
			}
		}
		h.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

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
