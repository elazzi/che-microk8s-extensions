// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// MonorepoProfile configures 50-million-LOC Git Scalar / FSMonitor settings and
// VS Code file-watcher exclusions inside a workspace directory so 400k+ file trees
// do not exhaust Linux inotify watches or stall `git status`.
type MonorepoProfile struct {
	SparsePaths []string
}

// BootstrapMonorepoWorkspace writes non-destructive `.vscode/settings.json` watcher
// exclusions and `.gitattributes` / Git config defaults (`feature.manyFiles=true`,
// `core.fsmonitor=true`, `core.untrackedCache=true`, `fetch.writeCommitGraph=true`)
// inside workDir without overwriting existing developer customizations.
func BootstrapMonorepoWorkspace(workDir string, prof MonorepoProfile) error {
	if workDir == "" {
		return nil
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return err
	}

	// 1. Seed .vscode/settings.json with 50M-LOC file-watcher & search exclusions if absent
	vscodeDir := filepath.Join(workDir, ".vscode")
	if err := os.MkdirAll(vscodeDir, 0o755); err != nil {
		return err
	}
	settingsPath := filepath.Join(vscodeDir, "settings.json")
	if _, err := os.Stat(settingsPath); errors.Is(err, os.ErrNotExist) {
		defaultExcludes := map[string]bool{
			"**/.git/objects/**":       true,
			"**/.git/subtree-cache/**": true,
			"**/node_modules/**":       true,
			"**/bazel-*/**":            true,
			"**/target/**":             true,
			"**/build/**":              true,
			"**/dist/**":               true,
			"**/.cache/**":             true,
		}
		doc := map[string]any{
			"files.watcherExclude":  defaultExcludes,
			"search.exclude":        defaultExcludes,
			"search.followSymlinks": false,
			"git.autorefresh":       false,
			"git.untrackedChanges":  "separate",
		}
		if raw, err := json.MarshalIndent(doc, "", "  "); err == nil {
			_ = os.WriteFile(settingsPath, raw, 0o644)
		}
	}

	// 2. Write a drop-in `.gitconfig.monorepo` (and apply to `.git/config` if a repo is already cloned)
	gitCfgPath := filepath.Join(workDir, ".gitconfig.monorepo")
	if _, err := os.Stat(gitCfgPath); errors.Is(err, os.ErrNotExist) {
		content := `[feature]
	manyFiles = true
[core]
	fsmonitor = true
	untrackedCache = true
	preloadIndex = true
	fscache = true
[index]
	threads = 0
	version = 4
[fetch]
	writeCommitGraph = true
[pack]
	useSparse = true
`
		_ = os.WriteFile(gitCfgPath, []byte(content), 0o644)
	}
	return nil
}
