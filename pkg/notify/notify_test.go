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

func TestDispatcher_DryRunHTTPHandlerAndUpstream502Failure(t *testing.T) {
	// 1. Dry-run mode (webhookURL == "") returns HTTP 200 with honest delivered=false, mode=dry_run
	dry := NewDispatcher("", nil)
	dryRec := httptest.NewRecorder()
	dry.HTTPHandler().ServeHTTP(dryRec, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", strings.NewReader(`{}`)))
	if dryRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run notification test, got %d: %s", dryRec.Code, dryRec.Body.String())
	}
	var dryDoc map[string]any
	if err := json.Unmarshal(dryRec.Body.Bytes(), &dryDoc); err != nil {
		t.Fatalf("decode dry-run response: %v", err)
	}
	if dryDoc["delivered"] != false || dryDoc["mode"] != "dry_run" || !strings.Contains(dryDoc["message"].(string), "No NOTIFY_WEBHOOK_URL configured") {
		t.Fatalf("unexpected dry-run payload: %+v", dryDoc)
	}

	// History endpoint & method checks
	histRec := httptest.NewRecorder()
	dry.HTTPHandler().ServeHTTP(histRec, httptest.NewRequest(http.MethodGet, "/v1/notifications/history", nil))
	if histRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /v1/notifications/history, got %d", histRec.Code)
	}
	m1 := httptest.NewRecorder()
	dry.HTTPHandler().ServeHTTP(m1, httptest.NewRequest(http.MethodPost, "/v1/notifications/history", nil))
	if m1.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /v1/notifications/history, got %d", m1.Code)
	}
	m2 := httptest.NewRecorder()
	dry.HTTPHandler().ServeHTTP(m2, httptest.NewRequest(http.MethodGet, "/v1/notifications/test", nil))
	if m2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/notifications/test, got %d", m2.Code)
	}

	// Ring truncation over maxHistory (200)
	for i := 0; i < 205; i++ {
		dry.Send(context.Background(), Notification{Event: "quota.exceeded", Title: "t", Message: "m"})
	}
	if got := len(dry.History()); got != 200 {
		t.Fatalf("expected history capped at 200, got %d", got)
	}

	// 2. Configured webhook returning HTTP 500 -> POST /v1/notifications/test returns HTTP 502
	failHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failHook.Close()

	failDisp := NewDispatcher(failHook.URL, failHook.Client())
	failRec := httptest.NewRecorder()
	failDisp.HTTPHandler().ServeHTTP(failRec, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", strings.NewReader(`{"title":"Alert"}`)))
	if failRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when webhook fails, got %d: %s", failRec.Code, failRec.Body.String())
	}
	var failDoc map[string]any
	_ = json.Unmarshal(failRec.Body.Bytes(), &failDoc)
	if failDoc["delivered"] != false || !strings.Contains(failDoc["error"].(string), "HTTP 500") {
		t.Fatalf("unexpected 502 error payload: %+v", failDoc)
	}

	// 3. Invalid webhook URL error handling + successful HTTP test handler 200
	badURLDisp := NewDispatcher("://invalid-url", nil)
	badURLRec := httptest.NewRecorder()
	badURLDisp.HTTPHandler().ServeHTTP(badURLRec, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", strings.NewReader(`{}`)))
	if badURLRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on invalid webhook URL, got %d", badURLRec.Code)
	}

	okHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer okHook.Close()
	okDisp := NewDispatcher(okHook.URL, okHook.Client())
	okRec := httptest.NewRecorder()
	okDisp.HTTPHandler().ServeHTTP(okRec, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", strings.NewReader(`{}`)))
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on healthy webhook test, got %d", okRec.Code)
	}
}

func TestDispatcher_SetWebhookURL(t *testing.T) {
	d := NewDispatcher("", nil)
	if got := d.WebhookURL(); got != "" {
		t.Fatalf("initial WebhookURL = %q, want empty", got)
	}
	d.SetWebhookURL("  https://hooks.example.com/che  ")
	if got := d.WebhookURL(); got != "https://hooks.example.com/che" {
		t.Fatalf("WebhookURL = %q", got)
	}
	d.SetWebhookURL("")
	if got := d.WebhookURL(); got != "" {
		t.Fatalf("cleared WebhookURL = %q, want empty", got)
	}
}
