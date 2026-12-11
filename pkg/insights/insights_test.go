// SPDX-License-Identifier: EPL-2.0

package insights

import (
	"path/filepath"
	"testing"
)

func TestInsights_SummaryAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "insights.json")
	st := NewStore(nil)
	if err := st.SetStateFile(path); err != nil {
		t.Fatalf("set state file: %v", err)
	}
	st.Record(UsageSample{
		UserUPN: "alice@corp.example", TemplateName: "java-21", Workspace: "ws-1",
		IDE: "windows-vscode-ssh", CopilotEnabled: true, PrebuildUsed: true, ActiveMinutes: 45,
	})
	st.Record(UsageSample{
		UserUPN: "bob@corp.example", TemplateName: "java-21", Workspace: "ws-2",
		IDE: "browser-che-code", CopilotEnabled: false, PrebuildUsed: false, ActiveMinutes: 15,
	})

	st2 := NewStore(nil)
	if err := st2.SetStateFile(path); err != nil {
		t.Fatalf("reload state: %v", err)
	}
	sum := st2.Summarize()
	if sum.UniqueActiveUsers != 2 || sum.TotalActiveMinutes != 60 || sum.CopilotSessions != 1 || sum.PrebuildHits != 1 {
		t.Fatalf("unexpected insights summary: %+v", sum)
	}
	if len(sum.Templates) != 1 || sum.Templates[0].UniqueUsers != 2 {
		t.Fatalf("unexpected template metrics: %+v", sum.Templates)
	}
}
