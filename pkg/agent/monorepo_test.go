// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapMonorepoWorkspace_SeedsWatcherExcludesAndGitManyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := BootstrapMonorepoWorkspace(dir, MonorepoProfile{}); err != nil {
		t.Fatalf("BootstrapMonorepoWorkspace: %v", err)
	}

	rawSettings, err := os.ReadFile(filepath.Join(dir, ".vscode", "settings.json"))
	if err != nil {
		t.Fatalf("read .vscode/settings.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawSettings, &parsed); err != nil {
		t.Fatalf("unmarshal settings.json: %v", err)
	}
	if parsed["search.followSymlinks"] != false {
		t.Fatalf("expected search.followSymlinks=false, got %v", parsed["search.followSymlinks"])
	}

	rawGit, err := os.ReadFile(filepath.Join(dir, ".gitconfig.monorepo"))
	if err != nil {
		t.Fatalf("read .gitconfig.monorepo: %v", err)
	}
	if !strings.Contains(string(rawGit), "manyFiles = true") || !strings.Contains(string(rawGit), "fsmonitor = true") {
		t.Fatalf("expected manyFiles & fsmonitor in .gitconfig.monorepo: %s", string(rawGit))
	}

	// Idempotency: custom user settings.json must not be overwritten
	custom := []byte(`{"editor.tabSize":2}`)
	_ = os.WriteFile(filepath.Join(dir, ".vscode", "settings.json"), custom, 0o644)
	if err := BootstrapMonorepoWorkspace(dir, MonorepoProfile{}); err != nil {
		t.Fatalf("second BootstrapMonorepoWorkspace: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, ".vscode", "settings.json"))
	if string(after) != string(custom) {
		t.Fatalf("expected existing settings.json preserved, got %s", string(after))
	}
}

func TestBootstrapMonorepoWorkspace_RefusesDanglingSymlinkEscape(t *testing.T) {
	outsideDir := t.TempDir()
	victimPath := filepath.Join(outsideDir, "escaped.txt")

	wsDir := t.TempDir()
	if err := os.Symlink(victimPath, filepath.Join(wsDir, ".gitconfig.monorepo")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	err := BootstrapMonorepoWorkspace(wsDir, MonorepoProfile{})
	if err == nil {
		t.Fatal("expected BootstrapMonorepoWorkspace to reject symlink at .gitconfig.monorepo")
	}
	if _, statErr := os.Stat(victimPath); !os.IsNotExist(statErr) {
		t.Fatalf("dangling symlink target %s must NOT be created! statErr=%v", victimPath, statErr)
	}
}
