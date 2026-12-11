// SPDX-License-Identifier: EPL-2.0

package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDispatcher_WebhookDeliveryAndHistory(t *testing.T) {
	var hits atomic.Int32
	var gotText string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotText, _ = body["text"].(string)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	disp := NewDispatcher(hook.URL, hook.Client())
	sent := disp.Send(context.Background(), Notification{
		Event:     "workspace.dormant",
		Severity:  "warning",
		Workspace: "ws-java",
		Title:     "Workspace marked dormant",
		Message:   "PowerStore snapshot taken before cleanup",
	})
	if !sent.Delivered || sent.Error != "" {
		t.Fatalf("expected successful delivery, got %+v", sent)
	}
	if hits.Load() != 1 || !strings.Contains(gotText, "PowerStore snapshot") {
		t.Fatalf("unexpected webhook payload: hits=%d text=%q", hits.Load(), gotText)
	}
	if len(disp.History()) != 1 {
		t.Fatalf("expected 1 history item, got %d", len(disp.History()))
	}
}
