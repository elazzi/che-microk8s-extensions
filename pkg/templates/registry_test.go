// SPDX-License-Identifier: EPL-2.0

package templates

import (
	"testing"
	"time"
)

func TestRegistry_ImmutabilityPromotionPresetsAndOutdatedDetection(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	reg := NewRegistry(func() time.Time {
		now = now.Add(time.Minute)
		return now
	})

	_, err := reg.Publish(TemplateVersion{
		TemplateName:       "java-backend-copilot",
		Version:            "1.0.0",
		AllowedEntraGroups: []string{"entra-group:backend"},
		Presets: []Preset{
			{Name: "standard", Default: true, Parameters: map[string]string{"CPU": "4", "JDK": "21"}, PrebuildInstances: 2},
			{Name: "large", Parameters: map[string]string{"CPU": "16", "JDK": "21"}, PrebuildInstances: 1},
		},
	})
	if err != nil {
		t.Fatalf("publish v1.0.0: %v", err)
	}

	// Immutability: re-publishing 1.0.0 must fail.
	if _, err := reg.Publish(TemplateVersion{TemplateName: "java-backend-copilot", Version: "1.0.0"}); err == nil {
		t.Fatalf("expected immutability error on duplicate version 1.0.0")
	}

	// Publish v2.0.0 inactive, verify active remains 1.0.0, then promote 2.0.0.
	_, err = reg.Publish(TemplateVersion{
		TemplateName: "java-backend-copilot",
		Version:      "2.0.0",
		Presets: []Preset{
			{Name: "standard", Default: true, Parameters: map[string]string{"CPU": "4", "JDK": "25"}},
		},
	})
	if err != nil {
		t.Fatalf("publish v2.0.0: %v", err)
	}
	if active, ok := reg.Active("java-backend-copilot"); !ok || active.Version != "1.0.0" {
		t.Fatalf("expected active=1.0.0 before promotion, got %+v", active)
	}

	if _, err := reg.Promote("java-backend-copilot", "2.0.0"); err != nil {
		t.Fatalf("promote v2.0.0: %v", err)
	}
	if outdated, latest := reg.IsWorkspaceOutdated("java-backend-copilot", "1.0.0"); !outdated || latest != "2.0.0" {
		t.Fatalf("expected v1.0.0 workspace flagged outdated (latest=2.0.0), got outdated=%v latest=%q", outdated, latest)
	}

	// Preset resolution + override check.
	params, err := reg.ResolvePresetParams("java-backend-copilot", "1.0.0", "large", map[string]string{"JDK": "25"})
	if err != nil {
		t.Fatalf("resolve preset: %v", err)
	}
	if params["CPU"] != "16" || params["JDK"] != "25" {
		t.Fatalf("unexpected resolved preset params: %+v", params)
	}
}
