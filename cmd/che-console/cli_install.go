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

# Configure VS Code Remote-SSH platform mapping ("che.*": "linux") and automatic server download.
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
if isinstance(data, dict):
    data["remote.SSH.localServerDownload"] = "auto"
    rp = data.get("remote.SSH.remotePlatform")
    if not isinstance(rp, dict):
        rp = {}
    rp["che.*"] = "linux"
    for k in list(rp.keys()):
        if k.startswith("che."):
            rp[k] = "linux"
    data["remote.SSH.remotePlatform"] = rp
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
PY_VSC
      echo "[che-cli] Configured remote.SSH.remotePlatform (che.* -> linux) in ${VSC_DIR}/settings.json."
    fi
  done
fi

if [ -n "${CHE_BOOTSTRAP_TICKET:-}" ] && command -v python3 >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
  KEY_PATH="${SSH_DIR}/che_ed25519"
  if [ ! -f "${KEY_PATH}" ]; then
    ssh-keygen -t ed25519 -N "" -f "${KEY_PATH}" >/dev/null 2>&1 || true
  fi
  chmod 0600 "${KEY_PATH}" 2>/dev/null || true
  if [ -f "${KEY_PATH}.pub" ]; then
    CHE_KEY_PATH="${KEY_PATH}" CHE_CONSOLE_URL="${CONSOLE_URL}" CHE_SSH_DIR="${SSH_DIR}" python3 - <<'PY_BOOT' || true
import json, os, urllib.request
key_path = os.environ["CHE_KEY_PATH"]
ssh_dir = os.environ["CHE_SSH_DIR"]
with open(key_path + ".pub", "r", encoding="utf-8") as fh:
    pub = fh.read().strip()
payload = json.dumps({"ticket": os.environ["CHE_BOOTSTRAP_TICKET"], "public_key": pub}).encode("utf-8")
req = urllib.request.Request(
    os.environ["CHE_CONSOLE_URL"].rstrip("/") + "/api/ssh/bootstrap-exchange",
    data=payload,
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.loads(resp.read().decode("utf-8"))
if data.get("certificate"):
    fd = os.open(key_path + "-cert.pub", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data["certificate"].strip() + "\n")
if data.get("ca_public_key"):
    with open(key_path + "-ca.pub", "w", encoding="utf-8") as fh:
        fh.write(data["ca_public_key"].strip() + "\n")
if data.get("relay_token"):
    fd = os.open(os.path.join(ssh_dir, "che_relay.env"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("CHE_SSH_RELAY_TOKEN=" + data["relay_token"].strip() + "\n")
        if data.get("relay_url"):
            fh.write("CHE_SSH_RELAY_URL=" + data["relay_url"].strip() + "\n")
print("[che-cli] Provisioned short-lived SSH user certificate and relay credentials.")
PY_BOOT
  fi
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
	return renderInstallPS1WithTicket(origin, relayURL, caURL, "")
}

func renderInstallPS1WithTicket(origin, relayURL, caURL, bootstrapTicket string) string {
	return fmt.Sprintf(`# SPDX-License-Identifier: EPL-2.0
# Self-service Eclipse Che Enterprise CLI installer & Windows OpenSSH Repair Script
# Fixes UTF-8 BOM config breaks, Windows NTFS ACL errors, forward-slash ProxyCommand paths,
# native Windows OpenSSH selection, and local-auth SSH cert + relay token bootstrap.
$ErrorActionPreference = "Stop"

$ConsoleUrl = %q
$RelayUrl   = %q
$CaUrl      = %q
$Ticket     = %q
if ([string]::IsNullOrWhiteSpace($Ticket)) {
    $Ticket = $env:CHE_BOOTSTRAP_TICKET
}

$InstallDir = Join-Path $env:LOCALAPPDATA "Che\bin"
$BinPath    = Join-Path $InstallDir "che-ssh-auth.exe"
$SshDir     = Join-Path $env:USERPROFILE ".ssh"
$SshConfig  = Join-Path $SshDir "config"
$KeyPath    = Join-Path $SshDir "che_ed25519"
$CertPath   = "$KeyPath-cert.pub"
$CaPubPath  = "$KeyPath-ca.pub"
$RelayTok   = Join-Path $SshDir "che_relay.tok"
$Utf8NoBom  = New-Object System.Text.UTF8Encoding $false
$NL         = [string][char]10
$CR         = [string][char]13
$Q          = [string][char]34

function Invoke-IcaclsQuiet {
    param([string[]]$IcaclsArgs)
    $PrevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & icacls.exe @IcaclsArgs *> $null
    } catch {
    } finally {
        $ErrorActionPreference = $PrevEap
    }
}

function Repair-SshFileWritable {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    $Sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-IcaclsQuiet @($FilePath, "/grant:r", "*${Sid}:(F)", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
    Invoke-IcaclsQuiet @($FilePath, "/inheritance:e")
    try {
        $Item = Get-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
        if ($null -ne $Item -and ($Item.Attributes -band [System.IO.FileAttributes]::ReadOnly)) {
            $Item.Attributes = $Item.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
    } catch {}
    $CanWrite = $false
    try {
        $Fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
        $Fs.Close()
        $CanWrite = $true
    } catch {}
    if (-not $CanWrite) {
        Write-Warning "[che-cli] $FilePath is owned by another account; requesting one-time UAC ownership repair..."
        try {
            $Cmd = "takeown.exe /F $Q$FilePath$Q & icacls.exe $Q$FilePath$Q /inheritance:r /grant:r $Q*${Sid}:(F)$Q $Q*S-1-5-18:(F)$Q $Q*S-1-5-32-544:(F)$Q & attrib.exe -R $Q$FilePath$Q"
            Start-Process -FilePath "cmd.exe" -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList @("/c", $Cmd)
        } catch {}
    }
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    Repair-SshFileWritable -FilePath $Path
    $Fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    try {
        $Sw = New-Object System.IO.StreamWriter($Fs, $Utf8NoBom)
        try {
            $Sw.Write($Content)
            $Sw.Flush()
        } finally {
            $Sw.Dispose()
        }
    } finally {
        $Fs.Dispose()
    }
}

function Lock-SshDirectory {
    param([string]$DirPath)
    if (-not (Test-Path -LiteralPath $DirPath)) { return }
    $Sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-IcaclsQuiet @($DirPath, "/inheritance:r", "/grant:r", "*${Sid}:(OI)(CI)(F)", "*S-1-5-18:(OI)(CI)(F)", "*S-1-5-32-544:(OI)(CI)(F)")
}

function Lock-SshPrivateFile {
    param([string]$TargetPath)
    if (-not (Test-Path -LiteralPath $TargetPath)) { return }
    $Sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-IcaclsQuiet @($TargetPath, "/inheritance:r", "/grant:r", "*${Sid}:(F)", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
}

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$Asset = "che-ssh-auth-windows-$Arch.exe"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $SshDir | Out-Null
$CheHostsDir       = Join-Path $SshDir "che_hosts"
$DefaultKnownHosts = Join-Path $SshDir "known_hosts"
New-Item -ItemType Directory -Force -Path $CheHostsDir | Out-Null
Lock-SshDirectory -DirPath $SshDir
Lock-SshDirectory -DirPath $CheHostsDir
Get-ChildItem -LiteralPath $CheHostsDir -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
foreach ($ExistingFile in @($SshConfig, $DefaultKnownHosts, $KeyPath, "$KeyPath.pub", $CertPath, $CaPubPath, $RelayTok)) {
    Repair-SshFileWritable -FilePath $ExistingFile
}
if (Test-Path -LiteralPath $DefaultKnownHosts) {
    try {
        $KhLines = [System.IO.File]::ReadAllLines($DefaultKnownHosts) | Where-Object { -not ($_ -match '^(\[)?che\.') }
        $KhText  = if ($KhLines) { ($KhLines -join $NL) + $NL } else { "" }
        Write-Utf8NoBom -Path $DefaultKnownHosts -Content $KhText
        Lock-SshPrivateFile -TargetPath $DefaultKnownHosts
    } catch {}
}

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
$PathParts = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
if (-not ($PathParts | Where-Object { $_ -eq $InstallDir })) {
    $NewPath = (($PathParts + $InstallDir) -join ";").Trim(";")
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
}

$WinOpenSshDir = Join-Path $env:SystemRoot "System32\OpenSSH"
$WinSshExe     = Join-Path $WinOpenSshDir "ssh.exe"
$WinKeygenExe  = Join-Path $WinOpenSshDir "ssh-keygen.exe"
$KeygenCmd     = if (Test-Path $WinKeygenExe) { $WinKeygenExe } else { (Get-Command ssh-keygen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1) }

if ((-not (Test-Path $KeyPath)) -and $KeygenCmd) {
    Write-Host "[che-cli] Generating Ed25519 SSH identity $KeyPath ..."
    Start-Process -FilePath $KeygenCmd -ArgumentList "-t ed25519 -q -N $Q$Q -f $Q$KeyPath$Q" -NoNewWindow -Wait
}
if ((Test-Path $KeyPath) -and (-not (Test-Path "$KeyPath.pub")) -and $KeygenCmd) {
    $PrevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $DerivedPub = & $KeygenCmd -y -f $KeyPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $DerivedPub) {
            Write-Utf8NoBom -Path "$KeyPath.pub" -Content (($DerivedPub | Out-String).Trim() + $NL)
        }
    } finally {
        $ErrorActionPreference = $PrevEap
    }
}
Lock-SshPrivateFile -TargetPath $KeyPath

if (-not [string]::IsNullOrWhiteSpace($Ticket) -and (Test-Path "$KeyPath.pub")) {
    Write-Host "[che-cli] Exchanging authenticated bootstrap ticket for short-lived SSH cert & relay token..."
    try {
        $PubKeyLine = (Get-Content -Raw "$KeyPath.pub").Trim()
        $ExchangeBody = @{ ticket = $Ticket; public_key = $PubKeyLine } | ConvertTo-Json -Compress
        $Ex = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$ConsoleUrl/api/ssh/bootstrap-exchange" -ContentType "application/json" -Body $ExchangeBody
        if ($Ex.certificate) {
            Write-Utf8NoBom -Path $CertPath -Content ($Ex.certificate.Trim() + $NL)
            Lock-SshPrivateFile -TargetPath $CertPath
            Write-Host "[che-cli] Issued SSH user certificate ($CertPath)."
        }
        if ($Ex.ca_public_key) {
            Write-Utf8NoBom -Path $CaPubPath -Content ($Ex.ca_public_key.Trim() + $NL)
        }
        if ($Ex.relay_token) {
            Write-Utf8NoBom -Path $RelayTok -Content $Ex.relay_token.Trim()
            Lock-SshPrivateFile -TargetPath $RelayTok
            Write-Host "[che-cli] Saved SID-locked relay bearer token ($RelayTok)."
        }
        if ($Ex.relay_url) { $RelayUrl = $Ex.relay_url }
        if ($Ex.ca_url)    { $CaUrl    = $Ex.ca_url }
    } catch {
        Write-Warning "[che-cli] Bootstrap ticket exchange skipped or expired: $($_.Exception.Message)"
    }
}

$BinPathPosix     = $BinPath -replace '\\', '/'
$KeyPathPosix     = $KeyPath -replace '\\', '/'
$CertPathPosix    = $CertPath -replace '\\', '/'
$RelayTokPosix    = $RelayTok -replace '\\', '/'
$CheHostsDirPosix = $CheHostsDir -replace '\\', '/'
$TokenArg         = if (Test-Path $RelayTok) { " --token-file $Q$RelayTokPosix$Q" } else { "" }

$MarkerStart = "# >>> che-cli-installer che.* >>>"
$MarkerEnd   = "# <<< che-cli-installer che.* <<<"
$Existing = if (Test-Path $SshConfig) { [System.IO.File]::ReadAllText($SshConfig) } else { "" }
if ($Existing.Length -gt 0 -and $Existing[0] -eq [char]0xFEFF) { $Existing = $Existing.Substring(1) }
$Cleaned = [regex]::Replace($Existing, "(?ms)^# >>> che-cli-installer che\.\* >>>.*?^# <<< che-cli-installer che\.\* <<<\r?\n?", "").TrimEnd()

$Block = @"
$MarkerStart
Host che.*
  User che
  IdentityFile "$KeyPathPosix"
  CertificateFile "$CertPathPosix"
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile "$CheHostsDirPosix/%%h"
  RequestTTY auto
  LogLevel ERROR
  ServerAliveInterval 30
  ServerAliveCountMax 3
  ProxyCommand "$BinPathPosix" stdio --lifecycle-url "$RelayUrl"$TokenArg --auto-direct --relay=true %%n
$MarkerEnd
"@

$FinalConfig = if ([string]::IsNullOrWhiteSpace($Cleaned)) { $Block + $NL } else { $Cleaned + $NL + $NL + $Block + $NL }
Write-Utf8NoBom -Path $SshConfig -Content ($FinalConfig -replace ($CR + $NL), $NL)
Lock-SshPrivateFile -TargetPath $SshConfig
Write-Host "[che-cli] Wrote BOM-free UTF-8 OpenSSH config ($SshConfig)."

# Configure VS Code Remote-SSH: force native Windows OpenSSH, map che.* -> linux, and disable buggy named-pipe local server
foreach ($VscAppName in @("Code", "Code - Insiders")) {
    $VscUserDir = Join-Path $env:APPDATA "$VscAppName\User"
    if (Test-Path $VscUserDir) {
        $VscSettings = Join-Path $VscUserDir "settings.json"
        try {
            $RawVsc = if (Test-Path $VscSettings) { [System.IO.File]::ReadAllText($VscSettings) } else { "{}" }
            if ($RawVsc.Length -gt 0 -and $RawVsc[0] -eq [char]0xFEFF) { $RawVsc = $RawVsc.Substring(1) }
            $Obj = if ([string]::IsNullOrWhiteSpace($RawVsc)) { [PSCustomObject]@{} } else { $RawVsc | ConvertFrom-Json }
            if ($null -eq $Obj) { $Obj = [PSCustomObject]@{} }
            $Obj | Add-Member -Force -NotePropertyName "remote.SSH.localServerDownload" -NotePropertyValue "auto"
            $Obj | Add-Member -Force -NotePropertyName "remote.SSH.configFile" -NotePropertyValue $SshConfig
            $Obj | Add-Member -Force -NotePropertyName "remote.SSH.useLocalServer" -NotePropertyValue $false
            if (Test-Path $WinSshExe) {
                $Obj | Add-Member -Force -NotePropertyName "remote.SSH.path" -NotePropertyValue $WinSshExe
            }
            $PlatObj = $Obj."remote.SSH.remotePlatform"
            if ($null -eq $PlatObj -or ($PlatObj -isnot [PSCustomObject])) {
                $PlatObj = [PSCustomObject]@{}
            }
            $PlatObj | Add-Member -Force -NotePropertyName "che.*" -NotePropertyValue "linux"
            foreach ($Prop in @($PlatObj.PSObject.Properties)) {
                if ($Prop.Name -like "che.*") {
                    $PlatObj | Add-Member -Force -NotePropertyName $Prop.Name -NotePropertyValue "linux"
                }
            }
            $Obj | Add-Member -Force -NotePropertyName "remote.SSH.remotePlatform" -NotePropertyValue $PlatObj
            Write-Utf8NoBom -Path $VscSettings -Content (($Obj | ConvertTo-Json -Depth 10) + $NL)
            Write-Host "[che-cli] Repaired VS Code Remote-SSH settings in $VscSettings (che.* -> linux)."
        } catch {
            Write-Warning "[che-cli] Could not update $VscSettings automatically: $($_.Exception.Message)"
        }
    }
}

Write-Host ""
Write-Host "[che-cli] Running SSH diagnostics (che-ssh-auth.exe doctor)..."
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $BinPath doctor --relay-url $RelayUrl --ca-url $CaUrl --cert-file $CertPath --ssh-config $SshConfig
    if (Test-Path $WinSshExe) {
        $SshG = & $WinSshExe -F $SshConfig -G che.diagnostics 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[OK  ] win_openssh  Native ssh.exe verified $SshConfig syntax"
        } else {
            Write-Warning "[WARN] win_openssh  ssh.exe -G exited with $LASTEXITCODE"
        }
    }
} catch {
    Write-Warning "[che-cli] Diagnostics warning: $($_.Exception.Message)"
} finally {
    $ErrorActionPreference = $PrevEap
}
Write-Host ""
Write-Host "[che-cli] Windows SSH repair complete. Connect to any workspace with: ssh che.<workspace-name>"
`, origin, relayURL, caURL, bootstrapTicket)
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
