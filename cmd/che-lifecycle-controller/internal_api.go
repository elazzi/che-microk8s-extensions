// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
)

const (
	// relayStatsKey is the PostgreSQL/File store key aggregating per-instance che-ssh-relay telemetry.
	relayStatsKey = "ssh_relay_stats"
	// relayActiveWindow is how long a relay instance report keeps counting toward live stats.
	relayActiveWindow = 60 * time.Second
	// relayStaleRetention drops instance reports that were silent for longer than this on write.
	relayStaleRetention = 10 * time.Minute
	// maxConsoleStateBytes bounds a single che-console state document (users, oidc, saml, ...).
	maxConsoleStateBytes = 2 << 20
	// relayCASAttempts bounds optimistic-concurrency retries for concurrent relay reports.
	relayCASAttempts = 64
)

// consoleStateKeys is the strict allowlist of che-console HA state documents persisted as
// console:<key> in the control-plane datastore.
var consoleStateKeys = map[string]struct{}{
	"users":        {},
	"oidc":         {},
	"saml":         {},
	"revoked_jtis": {},
	"saml_state":   {},
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// handleConsoleState serves GET/PUT/DELETE /v1/internal/console-state/<key>, persisting the
// opaque (client-encrypted where sensitive) JSON documents of che-console replicas under
// the datastore key "console:<key>" so every active-active console replica converges.
func (a *lifecycleApp) handleConsoleState(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, internalOnlyPrefix+"console-state/")
	key = strings.Trim(key, "/")
	if _, ok := consoleStateKeys[key]; !ok {
		writeJSONError(w, http.StatusNotFound, "unknown console-state key")
		return
	}
	storeKey := "console:" + key

	switch r.Method {
	case http.MethodGet:
		var raw json.RawMessage
		found, err := a.haStore.LoadJSON(storeKey, &raw)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "console-state read failed")
			return
		}
		if !found || len(raw) == 0 || string(raw) == "null" {
			writeJSONError(w, http.StatusNotFound, "console-state key not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write(raw)
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxConsoleStateBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "console-state body too large or unreadable")
			return
		}
		body = []byte(strings.TrimSpace(string(body)))
		if len(body) == 0 || !json.Valid(body) {
			writeJSONError(w, http.StatusBadRequest, "console-state body must be valid JSON")
			return
		}
		if err := a.haStore.SaveJSON(storeKey, json.RawMessage(body)); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "console-state write failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "stored", "key": key})
	case http.MethodDelete:
		if del, ok := a.haStore.(store.KeyDeleter); ok {
			if err := del.DeleteKey(storeKey); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "console-state delete failed")
				return
			}
		} else if err := a.haStore.SaveJSON(storeKey, json.RawMessage("null")); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "console-state delete failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "key": key})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// buildRuntimePolicy assembles the live policy snapshot (active template catalog, Copilot
// entitled groups and AI-governance deployment settings) consumed by che-policy-webhook and
// che-copilot-egress-proxy through GET /v1/internal/runtime-policy.
func (a *lifecycleApp) buildRuntimePolicy() policy.RuntimePolicySnapshot {
	snap := policy.RuntimePolicySnapshot{}
	for _, tv := range a.templateReg.ListTemplates() {
		snap.Templates = append(snap.Templates, policy.RuntimeTemplateSpec{
			TemplateName:       tv.TemplateName,
			Version:            tv.Version,
			AllowedEntraGroups: append([]string(nil), tv.AllowedEntraGroups...),
			CopilotPolicy:      tv.CopilotPolicy,
		})
	}

	seen := make(map[string]struct{})
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		k := strings.ToLower(v)
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		snap.CopilotGroups = append(snap.CopilotGroups, v)
	}
	for _, g := range a.groupStore.List() {
		if !g.CopilotEnabled {
			continue
		}
		add(g.ID)
		add(g.Name)
		add(g.ExternalID)
	}
	sort.Strings(snap.CopilotGroups)
	snap.CopilotEntraGroups = append([]string(nil), snap.CopilotGroups...)

	ds := a.entStore.GetDeploymentSettings()
	block := ds.BlockThirdPartyAI
	relayDefault := ds.SSHRelayDefault
	reqCatalog := ds.RequireCatalogTemplate
	snap.BlockThirdPartyAI = &block
	snap.RequireCatalogTemplate = &reqCatalog
	snap.CopilotEnterpriseHost = strings.TrimSpace(ds.CopilotEnterpriseHost)
	snap.SSHCertTTL = strings.TrimSpace(ds.SSHCertTTL)
	snap.RoutableIPv4CIDR = strings.TrimSpace(ds.RoutableIPv4CIDR)
	snap.SSHRelayDefault = &relayDefault
	snap.DeploymentSettings = &policy.RuntimeDeploymentSettings{
		CopilotEnterpriseHost:  snap.CopilotEnterpriseHost,
		BlockThirdPartyAI:      &block,
		RequireCatalogTemplate: &reqCatalog,
		SSHCertTTL:             snap.SSHCertTTL,
		RoutableIPv4CIDR:       snap.RoutableIPv4CIDR,
		SSHRelayDefault:        &relayDefault,
	}
	return snap
}

func (a *lifecycleApp) handleRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, a.buildRuntimePolicy())
}

// handleRelayReport ingests POST /v1/ssh-relay/report from a standalone che-ssh-relay
// instance and merges it into the shared "ssh_relay_stats" document (keyed by instance_id)
// using optimistic CompareAndSwap so che-ssh-relay@1..N never overwrite one another.
func (a *lifecycleApp) handleRelayReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var rep sshrelay.RelayStatsReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid relay stats report")
		return
	}
	rep.InstanceID = strings.TrimSpace(rep.InstanceID)
	if rep.InstanceID == "" || len(rep.InstanceID) > 200 {
		writeJSONError(w, http.StatusBadRequest, "instance_id is required (max 200 chars)")
		return
	}
	if rep.ActiveConnections < 0 || rep.TotalConnections < 0 || rep.BytesIn < 0 || rep.BytesOut < 0 || rep.EndpointsCount < 0 {
		writeJSONError(w, http.StatusBadRequest, "relay counters must be non-negative")
		return
	}
	// Never trust the reporter's clock for liveness windows.
	rep.UpdatedAt = a.now().UTC()

	var lastErr error
	for attempt := 0; attempt < relayCASAttempts; attempt++ {
		var all map[string]sshrelay.RelayStatsReport
		rev, _, err := a.haStore.LoadVersionedJSON(relayStatsKey, &all)
		if err != nil {
			lastErr = err
			break
		}
		if all == nil {
			all = make(map[string]sshrelay.RelayStatsReport)
		}
		for id, old := range all {
			if rep.UpdatedAt.Sub(old.UpdatedAt) > relayStaleRetention {
				delete(all, id)
			}
		}
		all[rep.InstanceID] = rep
		if _, err := a.haStore.CompareAndSwapJSON(relayStatsKey, rev, all); err != nil {
			lastErr = err
			if errors.Is(err, store.ErrConflict) {
				time.Sleep(time.Duration(1+attempt%5) * time.Millisecond)
				continue
			}
			break
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "relay stats store busy, retry")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded", "instance_id": rep.InstanceID})
}

// relayAggregate is the live SSH relay transport view rendered by Audit & Sessions.
type relayAggregate struct {
	sshrelay.RelayStats
	Instances   int      `json:"instances"`
	InstanceIDs []string `json:"instance_ids"`
}

// aggregateRelayStats sums standalone che-ssh-relay@1..N reports received within the active
// window plus this controller's embedded relay counters.
func (a *lifecycleApp) aggregateRelayStats() relayAggregate {
	agg := relayAggregate{RelayStats: a.sshRelay.Stats(), InstanceIDs: []string{}}
	agg.BufferSizeKiB = 64
	agg.TCPNoDelay = true

	var all map[string]sshrelay.RelayStatsReport
	if _, _, err := a.haStore.LoadVersionedJSON(relayStatsKey, &all); err != nil {
		return agg
	}
	cutoff := a.now().UTC().Add(-relayActiveWindow)
	for id, rep := range all {
		if rep.UpdatedAt.Before(cutoff) {
			continue
		}
		agg.Instances++
		agg.InstanceIDs = append(agg.InstanceIDs, id)
		agg.ActiveSessions += rep.ActiveConnections
		agg.TotalSessions += rep.TotalConnections
		agg.TotalBytesIn += rep.BytesIn
		agg.TotalBytesOut += rep.BytesOut
		if rep.EndpointsCount > agg.EndpointsCount {
			agg.EndpointsCount = rep.EndpointsCount
		}
	}
	sort.Strings(agg.InstanceIDs)
	return agg
}

func (a *lifecycleApp) handleRelayStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, a.aggregateRelayStats())
}
