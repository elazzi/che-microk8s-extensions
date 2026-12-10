// SPDX-License-Identifier: EPL-2.0

package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistryRenderAndHTTP(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterHelp("che_copilot_egress_total", "counter", "GitHub Copilot Enterprise egress proxy decisions.")
	reg.IncCounter("che_copilot_egress_total", map[string]string{"decision": "allowed", "host": "api.githubcopilot.com"})
	reg.IncCounter("che_copilot_egress_total", map[string]string{"decision": "denied", "host": "api.openai.com"})
	reg.AddCounter("che_copilot_egress_total", map[string]string{"decision": "denied", "host": "api.openai.com"}, 2)
	reg.RegisterHelp("che_podsync_workspaces_synced", "gauge", "Active DevWorkspace pods synced with routable IPv4.")
	reg.SetGauge("che_podsync_workspaces_synced", nil, 14)

	rec := httptest.NewRecorder()
	reg.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`# TYPE che_copilot_egress_total counter`,
		`che_copilot_egress_total{decision="allowed",host="api.githubcopilot.com"} 1`,
		`che_copilot_egress_total{decision="denied",host="api.openai.com"} 3`,
		`che_podsync_workspaces_synced 14`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in metrics output:\n%s", want, body)
		}
	}
}
