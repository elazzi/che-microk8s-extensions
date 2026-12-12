// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

func TestRuntimePolicySync_UpdatesAllowedTargetCIDR(t *testing.T) {
	relay := sshrelay.NewRelay()

	// Empty lifecycle URL or nil relay is a no-op.
	if err := syncRuntimePolicyOnce(context.Background(), nil, "", "tok", relay); err != nil {
		t.Fatalf("empty lifecycle URL should be nil error, got %v", err)
	}
	if err := syncRuntimePolicyOnce(context.Background(), nil, "http://127.0.0.1:1", "tok", nil); err != nil {
		t.Fatalf("nil relay should be nil error, got %v", err)
	}
	startRuntimePolicySync(context.Background(), "", "tok", 0, relay)

	var mode atomic.Int32
	var gotToken atomic.Value
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/internal/runtime-policy" {
			http.NotFound(w, r)
			return
		}
		gotToken.Store(r.Header.Get("X-Che-Internal-Token"))
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{"routable_ipv4_cidr":"10.200.0.0/16"}`))
		case 1:
			_, _ = w.Write([]byte(`{"deployment_settings":{"routable_ipv4_cidr":"10.201.0.0/16"}}`))
		case 2:
			_, _ = w.Write([]byte(`{"routable_ipv4_cidr":""}`))
		case 3:
			_, _ = w.Write([]byte(`{"routable_ipv4_cidr":"not-a-cidr"}`))
		case 4:
			http.Error(w, "boom", http.StatusBadGateway)
		case 5:
			_, _ = w.Write([]byte(`{bad-json`))
		case 6:
			_, _ = w.Write([]byte(`{"routable_ipv4_cidr":"10.244.0.0/16"}`))
		}
	}))
	defer lcSrv.Close()

	// 0: top-level routable_ipv4_cidr
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "relay-int-tok", relay); err != nil {
		t.Fatalf("sync mode 0: %v", err)
	}
	if tok, _ := gotToken.Load().(string); tok != "relay-int-tok" {
		t.Fatalf("X-Che-Internal-Token = %q, want relay-int-tok", tok)
	}
	if got := relay.AllowedTargetCIDR(); got != "10.200.0.0/16" {
		t.Fatalf("AllowedTargetCIDR after mode 0 = %q, want 10.200.0.0/16", got)
	}

	// 1: nested deployment_settings.routable_ipv4_cidr
	mode.Store(1)
	if err := syncRuntimePolicyOnce(context.Background(), nil, lcSrv.URL, "relay-int-tok", relay); err != nil {
		t.Fatalf("sync mode 1: %v", err)
	}
	if got := relay.AllowedTargetCIDR(); got != "10.201.0.0/16" {
		t.Fatalf("AllowedTargetCIDR after mode 1 = %q, want 10.201.0.0/16", got)
	}

	// 2: empty string clears CIDR restriction
	mode.Store(2)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "relay-int-tok", relay); err != nil {
		t.Fatalf("sync mode 2: %v", err)
	}
	if got := relay.AllowedTargetCIDR(); got != "" {
		t.Fatalf("AllowedTargetCIDR after clear = %q, want empty", got)
	}

	// 3: invalid CIDR returns error
	mode.Store(3)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "relay-int-tok", relay); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	// 4: HTTP 502 error
	mode.Store(4)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "relay-int-tok", relay); err == nil {
		t.Fatal("expected error for HTTP 502")
	}

	// 5: malformed JSON error
	mode.Store(5)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "relay-int-tok", relay); err == nil {
		t.Fatal("expected error for malformed JSON")
	}

	// Background poller updates CIDR on tick and exits on cancel.
	mode.Store(6)
	ctx, cancel := context.WithCancel(context.Background())
	startRuntimePolicySync(ctx, lcSrv.URL, "relay-int-tok", 20*time.Millisecond, relay)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if relay.AllowedTargetCIDR() == "10.244.0.0/16" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if got := relay.AllowedTargetCIDR(); got != "10.244.0.0/16" {
		t.Fatalf("AllowedTargetCIDR after background sync = %q, want 10.244.0.0/16", got)
	}
}
