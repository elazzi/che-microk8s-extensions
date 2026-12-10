// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"encoding/json"
	"net/http"
	"time"
)

// NewHTTPHandler constructs the local loopback HTTP API for che-agent:
//   - POST /activity/tick   (backward-compatible with Eclipse Che che-code's che-activity-tracker)
//   - GET  /healthz         (liveness/readiness probe)
//   - GET  /activity/status (current ActivitySnapshot)
func NewHTTPHandler(tracker *ActivityTracker) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/activity/tick", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAgentJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		tracker.Record(SourceCheCodeTick)
		snap := tracker.Snapshot()
		writeAgentJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"source":        SourceCheCodeTick,
			"last_activity": snap.LastActivity.Format(time.RFC3339Nano),
		})
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeAgentJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		snap := tracker.Snapshot()
		writeAgentJSON(w, http.StatusOK, map[string]any{
			"status":             "ok",
			"workspace":          snap.Workspace,
			"namespace":          snap.Namespace,
			"owner":              snap.Owner,
			"last_activity":      snap.LastActivity.Format(time.RFC3339),
			"active_connections": snap.ActiveConnections,
		})
	})

	mux.HandleFunc("/activity/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAgentJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeAgentJSON(w, http.StatusOK, tracker.Snapshot())
	})

	return mux
}

func writeAgentJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
