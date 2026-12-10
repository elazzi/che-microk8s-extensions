// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAcquireEntraDeviceCodeToken_PendingThenSuccess(t *testing.T) {
	var tokenPolls atomic.Int32

	mockEntra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tenant-xyz/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-123",
				"user_code":        "ABCD-EFGH",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       60,
				"interval":         1,
				"message":          "Visit https://microsoft.com/devicelogin and enter ABCD-EFGH",
			})
		case "/tenant-xyz/oauth2/v2.0/token":
			n := tokenPolls.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "authorization_pending",
					"error_description": "waiting for user",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token": "eyJ.mock-entra-id-token.sig",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockEntra.Close()

	t.Setenv("ENTRA_AUTH_BASE_URL", mockEntra.URL)

	var out bytes.Buffer
	tok, err := acquireEntraDeviceCodeToken(
		context.Background(),
		mockEntra.Client(),
		"tenant-xyz",
		"client-abc",
		"openid profile email",
		&out,
	)
	if err != nil {
		t.Fatalf("acquireEntraDeviceCodeToken failed: %v", err)
	}
	if tok != "eyJ.mock-entra-id-token.sig" {
		t.Fatalf("expected mock id_token, got %q", tok)
	}
	if tokenPolls.Load() < 2 {
		t.Fatalf("expected >=2 polls (pending -> ok), got %d", tokenPolls.Load())
	}
}
