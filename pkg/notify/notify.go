// SPDX-License-Identifier: EPL-2.0

// Package notify provides a clean-room enterprise notification dispatcher (Webhook,
// Microsoft Teams, and Slack compatible JSON payloads) for lifecycle, dormancy,
// quota, and security events.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/netguard"
)

// Notification represents a platform event sent to operators or developers.
type Notification struct {
	ID        string            `json:"id"`
	Event     string            `json:"event"`    // workspace.autostop, workspace.dormant, quota.exceeded, copilot.egress.denied
	Severity  string            `json:"severity"` // info, warning, critical
	Recipient string            `json:"recipient,omitempty"`
	Workspace string            `json:"workspace,omitempty"`
	Title     string            `json:"title"`
	Message   string            `json:"message"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Delivered bool              `json:"delivered"`
	Mode      string            `json:"mode,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// Dispatcher sends Notifications to an optional webhook URL (Teams/Slack/generic)
// and retains a bounded history ring buffer for inspection.
type Dispatcher struct {
	mu         sync.Mutex
	webhookURL string
	client     *http.Client
	history    []Notification
	maxHistory int
	seq        uint64
	clock      func() time.Time
}

// NewDispatcher constructs a notification Dispatcher equipped with an SSRF-safe HTTP client by default.
func NewDispatcher(webhookURL string, client *http.Client) *Dispatcher {
	if client == nil {
		client = netguard.NewSafeHTTPClient(5*time.Second, false)
	}
	return &Dispatcher{
		webhookURL: strings.TrimSpace(webhookURL),
		client:     client,
		maxHistory: 200,
		clock:      time.Now,
	}
}

// SetWebhookURL updates the outgoing notification webhook URL at runtime.
// Passing an empty string switches the dispatcher back to dry_run mode.
func (d *Dispatcher) SetWebhookURL(raw string) {
	d.mu.Lock()
	d.webhookURL = strings.TrimSpace(raw)
	d.mu.Unlock()
}

// WebhookURL returns the currently configured notification webhook URL.
func (d *Dispatcher) WebhookURL() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.webhookURL
}

// Send records and delivers n to the configured webhook endpoint (if set).
func (d *Dispatcher) Send(ctx context.Context, n Notification) Notification {
	if n.Timestamp.IsZero() {
		n.Timestamp = d.clock().UTC()
	}
	if n.Severity == "" {
		n.Severity = "info"
	}
	d.mu.Lock()
	d.seq++
	if n.ID == "" {
		n.ID = fmt.Sprintf("notif-%d", d.seq)
	}
	webhookURL := d.webhookURL
	d.mu.Unlock()

	if webhookURL != "" {
		n.Mode = "webhook"
		payload, _ := json.Marshal(map[string]any{
			"text":         fmt.Sprintf("[%s] %s — %s", strings.ToUpper(n.Severity), n.Title, n.Message),
			"notification": n,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
		if err != nil {
			n.Error = err.Error()
		} else {
			req.Header.Set("Content-Type", "application/json")
			resp, err := d.client.Do(req)
			if err != nil {
				n.Error = err.Error()
			} else {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					n.Delivered = true
				} else {
					n.Error = fmt.Sprintf("webhook returned HTTP %d", resp.StatusCode)
				}
			}
		}
	} else {
		n.Delivered = false
		n.Mode = "dry_run"
	}

	d.mu.Lock()
	d.history = append(d.history, n)
	if len(d.history) > d.maxHistory {
		d.history = d.history[len(d.history)-d.maxHistory:]
	}
	d.mu.Unlock()
	return n
}

// History returns recent notifications.
func (d *Dispatcher) History() []Notification {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Notification, len(d.history))
	copy(out, d.history)
	return out
}

// HTTPHandler serves GET /v1/notifications/history and POST /v1/notifications/test.
func (d *Dispatcher) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/notifications/history", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.History())
	})
	mux.HandleFunc("/v1/notifications/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var n Notification
		_ = json.NewDecoder(r.Body).Decode(&n)
		if n.Event == "" {
			n.Event = "system.test"
		}
		if n.Title == "" {
			n.Title = "Eclipse Che MicroK8s Notification Test"
		}
		if n.Message == "" {
			n.Message = "Notification channel verified."
		}
		sent := d.Send(r.Context(), n)
		w.Header().Set("Content-Type", "application/json")
		if sent.Mode == "dry_run" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"delivered": false,
				"mode":      "dry_run",
				"message":   "No NOTIFY_WEBHOOK_URL configured (dry-run audit only)",
			})
			return
		}
		if !sent.Delivered {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"delivered": false,
				"error":     sent.Error,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(sent)
	})
	return mux
}
