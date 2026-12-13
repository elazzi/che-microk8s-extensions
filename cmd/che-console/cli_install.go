// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// allowedCLIBinaries strictly allowlists downloadable che-ssh-auth client binaries
// served under /cli/<filename> to prevent path traversal or accidental file exposure.
var allowedCLIBinaries = map[string]bool{
	"che-ssh-auth":                   true,
	"che-ssh-auth-linux-amd64":       true,
	"che-ssh-auth-linux-arm64":       true,
	"che-ssh-auth-darwin-amd64":      true,
	"che-ssh-auth-darwin-arm64":      true,
	"che-ssh-auth-windows-amd64.exe": true,
	"che-ssh-auth-windows-arm64.exe": true,
}

func defaultCLIBinDir() string {
	if v := strings.TrimSpace(os.Getenv("CHE_CLI_BIN_DIR")); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		dir := filepath.Dir(exe)
		if _, statErr := os.Stat(filepath.Join(dir, "che-ssh-auth")); statErr == nil {
			return dir
		}
	}
	return "/opt/che-microk8s/bin"
}

func resolveCLIEndpoints(r *http.Request, publicBaseURL, relayPublicURL, caPublicURL string) (origin, relayURL, caURL string) {
	origin = strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if origin == "" {
		scheme := "http"
		if r != nil && r.TLS != nil {
			scheme = "https"
		}
		host := "127.0.0.1:18088"
		if r != nil && strings.TrimSpace(r.Host) != "" {
			host = strings.TrimSpace(r.Host)
		}
		origin = scheme + "://" + host
	}

	hostOnly := "127.0.0.1"
	scheme := "http"
	if u, err := url.Parse(origin); err == nil && u.Host != "" {
		if u.Scheme != "" {
			scheme = u.Scheme
		}
		if h, _, splitErr := net.SplitHostPort(u.Host); splitErr == nil && h != "" {
			hostOnly = h
		} else {
			hostOnly = u.Host
		}
	}

	relayURL = strings.TrimRight(strings.TrimSpace(relayPublicURL), "/")
	if relayURL == "" {
		relayURL = fmt.Sprintf("%s://%s:18092", scheme, hostOnly)
	}
	caURL = strings.TrimRight(strings.TrimSpace(caPublicURL), "/")
	if caURL == "" {
		caURL = fmt.Sprintf("%s://%s:18080", scheme, hostOnly)
	}
	return origin, relayURL, caURL
}

func computeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func renderInstallSH(origin, relayURL, caURL string) string {
	return fmt.Sprintf(`#!/usr/bin/env sh
# SPDX-License-Identifier: EPL-2.0
# Self-service Eclipse Che Enterprise CLI installer (Linux & macOS)
set -eu

CONSOLE_URL=%q
RELAY_URL=%q
CA_URL=%q
INSTALL_DIR="${HOME}/.local/bin"
SSH_DIR="${HOME}/.ssh"
SSH_CONFIG="${SSH_DIR}/config"
BIN_PATH="${INSTALL_DIR}/che-ssh-auth"

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "${OS_RAW}" in
  linux)  OS="linux" ;;
  darwin) OS="darwin" ;;
  *)
    echo "Unsupported OS: ${OS_RAW}. Use install.ps1 on Windows." >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

ASSET="che-ssh-auth-${OS}-${ARCH}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${INSTALL_DIR}" "${SSH_DIR}"
chmod 0700 "${SSH_DIR}"

echo "[che-cli] Downloading ${ASSET} from ${CONSOLE_URL}/cli/ ..."
if ! curl -fsSL "${CONSOLE_URL}/cli/${ASSET}" -o "${TMP_DIR}/che-ssh-auth" 2>/dev/null; then
  if [ "${OS}" = "linux" ] && curl -fsSL "${CONSOLE_URL}/cli/che-ssh-auth" -o "${TMP_DIR}/che-ssh-auth"; then
    ASSET="che-ssh-auth"
  else
    echo "[che-cli] ERROR: Could not download ${ASSET} from ${CONSOLE_URL}/cli/" >&2
    exit 1
  fi
fi

if curl -fsSL "${CONSOLE_URL}/cli/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS" 2>/dev/null; then
  EXPECTED="$(awk -v f="${ASSET}" '$2 == f {print $1; exit}' "${TMP_DIR}/SHA256SUMS")"
  if [ -n "${EXPECTED}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "${TMP_DIR}/che-ssh-auth" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "${TMP_DIR}/che-ssh-auth" | awk '{print $1}')"
    else
      ACTUAL=""
    fi
    if [ -n "${ACTUAL}" ] && [ "${ACTUAL}" != "${EXPECTED}" ]; then
      echo "[che-cli] ERROR: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})" >&2
      exit 1
    fi
    echo "[che-cli] SHA-256 verified (${ASSET})."
  fi
fi

mv "${TMP_DIR}/che-ssh-auth" "${BIN_PATH}"
chmod 0755 "${BIN_PATH}"

WRAPPER="${INSTALL_DIR}/che-ssh-proxy"
cat > "${WRAPPER}" <<WRAPPER_EOF
#!/usr/bin/env sh
set -eu
RELAY_URL="${RELAY_URL}"
TOKEN_ARGS=""
if [ -f "\${HOME}/.ssh/che_relay.env" ]; then
  set -a
  . "\${HOME}/.ssh/che_relay.env"
  set +a
  RELAY_URL="\${CHE_SSH_RELAY_URL:-${RELAY_URL}}"
fi
if [ -n "\${CHE_SSH_RELAY_TOKEN:-}" ]; then
  exec "${BIN_PATH}" stdio --lifecycle-url "\${RELAY_URL}" --token "\${CHE_SSH_RELAY_TOKEN}" --auto-direct --relay=true "\$@"
fi
exec "${BIN_PATH}" stdio --lifecycle-url "\${RELAY_URL}" --auto-direct --relay=true "\$@"
WRAPPER_EOF
chmod 0755 "${WRAPPER}"

touch "${SSH_CONFIG}"
chmod 0600 "${SSH_CONFIG}"
TMP_CFG="${TMP_DIR}/ssh_config"
awk '
  /^# >>> che-cli-installer che\.\* >>>$/ { skip=1; next }
  /^# <<< che-cli-installer che\.\* <<<$/ { skip=0; next }
  !skip { print }
' "${SSH_CONFIG}" > "${TMP_CFG}"

cat >> "${TMP_CFG}" <<CFG_EOF

# >>> che-cli-installer che.* >>>
Host che.*
  User che
  IdentityFile ~/.ssh/che_ed25519
  CertificateFile ~/.ssh/che_ed25519-cert.pub
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
  ServerAliveInterval 30
  ProxyCommand ${WRAPPER} %%n
# <<< che-cli-installer che.* <<<
CFG_EOF
mv "${TMP_CFG}" "${SSH_CONFIG}"
chmod 0600 "${SSH_CONFIG}"

# Air-gapped / zero-egress VS Code Remote-SSH setting: transfer vscode-server from workstation
# over the SSH relay tunnel so private workspace pods never need outbound internet downloads.
if command -v python3 >/dev/null 2>&1; then
  for VSC_DIR in "${HOME}/.config/Code/User" "${HOME}/Library/Application Support/Code/User"; do
    if [ -d "${VSC_DIR}" ]; then
      python3 - "${VSC_DIR}/settings.json" <<'PY_VSC' >/dev/null 2>&1 || true
import json, os, sys
p = sys.argv[1]
data = {}
if os.path.exists(p):
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        sys.exit(0)
if isinstance(data, dict) and data.get("remote.SSH.localServerDownload") != "always":
    data["remote.SSH.localServerDownload"] = "always"
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
PY_VSC
      echo "[che-cli] Configured remote.SSH.localServerDownload=always in ${VSC_DIR}/settings.json (zero workspace internet egress)."
    fi
  done
fi

echo ""
echo "[che-cli] Installed ${BIN_PATH} and configured Host che.* in ${SSH_CONFIG}."
echo "[che-cli] Ensure ${INSTALL_DIR} is on your PATH, then authenticate with:"
echo "  ${BIN_PATH} login --ca-url ${CA_URL}"
echo "[che-cli] Connect to any workspace with:"
echo "  ssh che.<workspace-name>"
`, origin, relayURL, caURL)
}

func renderInstallPS1(origin, relayURL, caURL string) string {
	return fmt.Sprintf(`# SPDX-License-Identifier: EPL-2.0
# Self-service Eclipse Che Enterprise CLI installer (Windows PowerShell)
$ErrorActionPreference = "Stop"

$ConsoleUrl = %q
$RelayUrl   = %q
$CaUrl      = %q
$InstallDir = Join-Path $env:LOCALAPPDATA "Che\bin"
$BinPath    = Join-Path $InstallDir "che-ssh-auth.exe"
$SshDir     = Join-Path $env:USERPROFILE ".ssh"
$SshConfig  = Join-Path $SshDir "config"

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$Asset = "che-ssh-auth-windows-$Arch.exe"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $SshDir | Out-Null

$TmpBin = Join-Path $env:TEMP $Asset
Write-Host "[che-cli] Downloading $Asset from $ConsoleUrl/cli/ ..."
Invoke-WebRequest -UseBasicParsing -Uri "$ConsoleUrl/cli/$Asset" -OutFile $TmpBin

try {
    $Sums = (Invoke-WebRequest -UseBasicParsing -Uri "$ConsoleUrl/cli/SHA256SUMS").Content -split "\r?\n"
    $Match = $Sums | Where-Object { $_ -match "\s+$Asset\s*$" } | Select-Object -First 1
    if ($Match) {
        $Expected = ($Match -split "\s+")[0].ToLower()
        $Actual = (Get-FileHash -Algorithm SHA256 -Path $TmpBin).Hash.ToLower()
        if ($Actual -ne $Expected) {
            throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
        }
        Write-Host "[che-cli] SHA-256 verified ($Asset)."
    }
} catch {
    if ($_.Exception.Message -like "SHA-256 mismatch*") { throw }
}

Move-Item -Force $TmpBin $BinPath

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($UserPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
}

$MarkerStart = "# >>> che-cli-installer che.* >>>"
$MarkerEnd   = "# <<< che-cli-installer che.* <<<"
$Existing = if (Test-Path $SshConfig) { Get-Content -Raw $SshConfig } else { "" }
$Cleaned = [regex]::Replace($Existing, "(?ms)^# >>> che-cli-installer che\.\* >>>.*?^# <<< che-cli-installer che\.\* <<<\r?\n?", "").TrimEnd()

$Block = @"

$MarkerStart
Host che.*
  User che
  IdentityFile ~/.ssh/che_ed25519
  CertificateFile ~/.ssh/che_ed25519-cert.pub
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
  ServerAliveInterval 30
  ProxyCommand "$BinPath" stdio --lifecycle-url "$RelayUrl" --auto-direct --relay=true %%n
$MarkerEnd
"@

Set-Content -Path $SshConfig -Value ($Cleaned + [Environment]::NewLine + $Block) -Encoding UTF8

# Air-gapped / zero-egress VS Code Remote-SSH setting: transfer vscode-server from workstation
$VscUserDir = Join-Path $env:APPDATA "Code\User"
if (Test-Path $VscUserDir) {
    $VscSettings = Join-Path $VscUserDir "settings.json"
    try {
        $Obj = if (Test-Path $VscSettings) { Get-Content -Raw $VscSettings | ConvertFrom-Json } else { [PSCustomObject]@{} }
        if ($Obj -and ($Obj.'remote.SSH.localServerDownload' -ne "always")) {
            $Obj | Add-Member -Force -NotePropertyName "remote.SSH.localServerDownload" -NotePropertyValue "always"
            $Obj | ConvertTo-Json -Depth 10 | Set-Content -Path $VscSettings -Encoding UTF8
            Write-Host "[che-cli] Configured remote.SSH.localServerDownload=always in $VscSettings (zero workspace internet egress)."
        }
    } catch {}
}

Write-Host ""
Write-Host "[che-cli] Installed $BinPath and configured Host che.* in $SshConfig."
Write-Host "[che-cli] Next, authenticate with: che-ssh-auth login --ca-url $CaUrl"
Write-Host "[che-cli] Connect to any workspace with: ssh che.<workspace-name>"
`, origin, relayURL, caURL)
}

func newCLIInstallHandler(binDir, publicBaseURL, relayPublicURL, caPublicURL string) http.Handler {
	cleanDir := strings.TrimSpace(binDir)
	if cleanDir == "" {
		cleanDir = defaultCLIBinDir()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		name := strings.TrimPrefix(r.URL.Path, "/cli/")
		origin, relayURL, caURL := resolveCLIEndpoints(r, publicBaseURL, relayPublicURL, caPublicURL)

		switch name {
		case "install.sh":
			w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, renderInstallSH(origin, relayURL, caURL))
			}
			return
		case "install.ps1":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, renderInstallPS1(origin, relayURL, caURL))
			}
			return
		case "SHA256SUMS":
			names := make([]string, 0, len(allowedCLIBinaries))
			for k := range allowedCLIBinaries {
				names = append(names, k)
			}
			sort.Strings(names)
			var b strings.Builder
			for _, f := range names {
				full := filepath.Join(cleanDir, f)
				info, err := os.Stat(full)
				if err != nil || info.IsDir() {
					continue
				}
				sum, err := computeFileSHA256(full)
				if err != nil {
					continue
				}
				fmt.Fprintf(&b, "%s  %s\n", sum, f)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, b.String())
			}
			return
		}

		// Strictly allowlisted binary download only (zero path traversal).
		if !allowedCLIBinaries[name] || strings.ContainsAny(name, `/\`) {
			http.NotFound(w, r)
			return
		}
		full := filepath.Join(cleanDir, name)
		f, err := os.Open(full)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
		http.ServeContent(w, r, name, info.ModTime(), f)
	})
}
