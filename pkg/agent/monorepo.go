// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// MonorepoProfile configures 50-million-LOC Git Scalar / FSMonitor settings and
// VS Code file-watcher exclusions inside a workspace directory so 400k+ file trees
// do not exhaust Linux inotify watches or stall `git status`.
type MonorepoProfile struct {
	SparsePaths []string
}

// WriteNewFileNoFollow creates path exclusively without following symlinks on the target
// file or any existing symlink at path. If path already exists (including a dangling symlink),
// it leaves it untouched and returns nil if non-symlink or an error if symlink.
func WriteNewFileNoFollow(path string, content []byte, perm os.FileMode) error {
	fi, err := os.Lstat(path)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to follow symlink at %q", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	_, werr := f.Write(content)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func ensureRealDir(dir string, perm os.FileMode) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory %q", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%q exists and is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, perm)
}

// BootstrapMonorepoWorkspace writes non-destructive `.vscode/settings.json` watcher
// exclusions and `.gitconfig.monorepo` defaults inside workDir using Lstat + O_NOFOLLOW
// so dangling symlinks can never overwrite files outside workDir.
func BootstrapMonorepoWorkspace(workDir string, prof MonorepoProfile) error {
	_ = prof
	if workDir == "" {
		return nil
	}
	cleanDir := filepath.Clean(workDir)
	if err := ensureRealDir(cleanDir, 0o755); err != nil {
		return err
	}

	// 1. Seed .vscode/settings.json with 50M-LOC file-watcher & search exclusions if absent
	vscodeDir := filepath.Join(cleanDir, ".vscode")
	if err := ensureRealDir(vscodeDir, 0o755); err != nil {
		return err
	}
	settingsPath := filepath.Join(vscodeDir, "settings.json")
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
		if err := WriteNewFileNoFollow(settingsPath, raw, 0o644); err != nil {
			return err
		}
	}

	// 2. Write a drop-in `.gitconfig.monorepo` safely without following symlinks
	gitCfgPath := filepath.Join(cleanDir, ".gitconfig.monorepo")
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
	return WriteNewFileNoFollow(gitCfgPath, []byte(content), 0o644)
}
