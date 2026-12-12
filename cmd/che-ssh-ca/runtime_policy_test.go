// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func TestRuntimePolicySync_UpdatesDefaultTTL(t *testing.T) {
	ca, err := sshca.NewCA(sshca.CAConfig{
		AutoGenerate: true,
		DefaultTTL:   8 * time.Hour,
		MaxTTL:       12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	// Empty lifecycle URL or nil CA is a no-op.
	if err := syncRuntimePolicyOnce(context.Background(), nil, "", "tok", ca); err != nil {
		t.Fatalf("empty lifecycle URL should be nil error, got %v", err)
	}
	if err := syncRuntimePolicyOnce(context.Background(), nil, "http://127.0.0.1:1", "tok", nil); err != nil {
		t.Fatalf("nil CA should be nil error, got %v", err)
	}
	startRuntimePolicySync(context.Background(), "", "tok", 0, ca)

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
			_, _ = w.Write([]byte(`{"ssh_cert_ttl":"3h"}`))
		case 1:
			_, _ = w.Write([]byte(`{"deployment_settings":{"ssh_cert_ttl":"2h"}}`))
		case 2:
			_, _ = w.Write([]byte(`{"ssh_cert_ttl":"not-a-duration"}`))
		case 3:
			http.Error(w, "boom", http.StatusInternalServerError)
		case 4:
			_, _ = w.Write([]byte(`{bad-json`))
		case 5:
			_, _ = w.Write([]byte(`{"ssh_cert_ttl":"90m"}`))
		}
	}))
	defer lcSrv.Close()

	// 0: top-level ssh_cert_ttl
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "secret-tok", ca); err != nil {
		t.Fatalf("sync mode 0: %v", err)
	}
	if tok, _ := gotToken.Load().(string); tok != "secret-tok" {
		t.Fatalf("X-Che-Internal-Token = %q, want secret-tok", tok)
	}
	if got := ca.DefaultTTL(); got != 3*time.Hour {
		t.Fatalf("DefaultTTL after mode 0 = %v, want 3h", got)
	}

	// 1: nested deployment_settings.ssh_cert_ttl
	mode.Store(1)
	if err := syncRuntimePolicyOnce(context.Background(), nil, lcSrv.URL, "secret-tok", ca); err != nil {
		t.Fatalf("sync mode 1: %v", err)
	}
	if got := ca.DefaultTTL(); got != 2*time.Hour {
		t.Fatalf("DefaultTTL after mode 1 = %v, want 2h", got)
	}

	// 2: invalid duration ignored cleanly
	mode.Store(2)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "secret-tok", ca); err != nil {
		t.Fatalf("sync mode 2: %v", err)
	}
	if got := ca.DefaultTTL(); got != 2*time.Hour {
		t.Fatalf("DefaultTTL after invalid duration = %v, want 2h", got)
	}

	// 3: non-200 error
	mode.Store(3)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "secret-tok", ca); err == nil {
		t.Fatal("expected error for HTTP 500")
	}

	// 4: malformed JSON error
	mode.Store(4)
	if err := syncRuntimePolicyOnce(context.Background(), lcSrv.Client(), lcSrv.URL, "secret-tok", ca); err == nil {
		t.Fatal("expected error for malformed JSON")
	}

	// Background poller updates TTL on tick and exits on cancel.
	mode.Store(5)
	ctx, cancel := context.WithCancel(context.Background())
	startRuntimePolicySync(ctx, lcSrv.URL, "secret-tok", 20*time.Millisecond, ca)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ca.DefaultTTL() == 90*time.Minute {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if got := ca.DefaultTTL(); got != 90*time.Minute {
		t.Fatalf("DefaultTTL after background sync = %v, want 90m", got)
	}
}
