#!/usr/bin/env bash
# vqm0.lol universal Linux installer.
#
#   curl -fsSL https://raw.githubusercontent.com/vqm0-lol/vesper-dist/main/install.sh | bash
#
# Works across Linux distributions: detects the package manager (apt, dnf,
# yum, pacman, zypper, apk, xbps, eopkg, nix), installs missing host tools,
# verifies the machine against the HWID + exact-OS whitelist, downloads and
# hash-verifies the signed bootstrap bundle, installs it to
# ~/.local/lib/vesper + ~/.local/share/vesper, provisions Nightcap, Voidstrap
# and Sober when available, and writes the `vqm0` launcher + desktop entry.
#
# Environment:
#   VQM0_BRANCH            git branch for database files (default main)
#   VQM0_WHITELIST_URL     override whitelist.mine URL
#   VQM0_WHITELIST_FILE    local whitelist.mine for tests
#   VQM0_SKIP_PACKAGES=1   do not install distro packages
#   VQM0_SKIP_ROBLOX_SETUP=1  skip Voidstrap/Sober setup
#   VQM0_SKIP_NIGHTCAP=1   skip Nightcap download
#   VQM0_NO_LAUNCH=1       do not start the launcher at the end
#   VQM0_SECURITY_NO_DIALOG=1, VQM0_WHITELIST_NO_DIALOG=1  tests
set -uo pipefail

REPO="${VQM0_REPO:-vqm0-lol/vesper-dist}"
BRANCH="${VQM0_BRANCH:-main}"
RAW="${VQM0_RAW_BASE:-https://raw.githubusercontent.com/$REPO/$BRANCH}"
HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
DATA="${VQM0_DATA_DIR:-$XDG_DATA_HOME/vesper}"
LIB="${VQM0_LIB_DIR:-$(dirname "$XDG_DATA_HOME")/lib/vesper}"
CONFIG="${VQM0_CONFIG_DIR:-$HOME/.config/vesper}"
BIN="$HOME/.local/bin"
PORT="${VESPER_UI_PORT:-5179}"
ELECTRON_VERSION="33.4.11"
ELECTRON_SHA256="212d431c7c916292311c797cd91f84467c5abd6e6983cf24b162efff64cee8a9"

say() { printf '\033[1;35m[vqm0]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[vqm0]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[vqm0]\033[0m %s\n' "$*" >&2; exit 1; }

log_line() {
  mkdir -p "$DATA" 2>/dev/null || true
  printf '[%s] %s\n' "$(date -Iseconds 2>/dev/null || date)" "$*" >> "$DATA/install.log" 2>/dev/null || true
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/vqm0-install.XXXXXX")" || die "could not create temporary directory"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{print $NF}'
  else python3 - "$1" <<'PY'
import hashlib,sys
h=hashlib.sha256()
with open(sys.argv[1],'rb') as f:
    for c in iter(lambda:f.read(1<<20), b''): h.update(c)
print(h.hexdigest())
PY
  fi
}

http_get() {
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 20 -H 'User-Agent: vqm0-install' -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --tries=3 -O "$out" "$url"
  else
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Anti-debug / anti-deobfuscation with offline self-destruct
# ---------------------------------------------------------------------------
SEC_TOOLS=$'gdb\nlldb\nstrace\nltrace\nradare2\nr2\nghidra\nghidrarun\ncutter\nida\nida64\nobjdump\nreadelf\nfrida\nfrida-server\nx64dbg\ndnspy\njadx\napktool\nbinaryninja\nde4dot\nhopper\n'
SEC_ENVS=(VESPER_DEBUG VESPER_DEOBF VESPER_DECOMPILE VESPER_DUMP VESPER_TRACE DEBUGGER LD_PRELOAD LD_AUDIT)
WL_HASH_DEFAULT="https://raw.githubusercontent.com/vqm0-lol/vesper-whitelist/main/whitelist.sha256"
SEC_URL="${VQM0_GUARD_CHECK_URL:-$WL_HASH_DEFAULT}"

sec_detect_debug() {
  local found="" k val pid comm cmd names="$SEC_TOOLS"
  for k in "${SEC_ENVS[@]}"; do
    if [[ -v $k ]]; then
      val="${!k}"
      case "$val" in ""|0) ;; *) found="$found env:$k" ;; esac
    fi
  done
  case "${NODE_OPTIONS:-}" in *--inspect*|*--debug*) found="$found node_options" ;; esac
  case "$-" in *x*) found="$found shell_xtrace" ;; esac
  if [ -r /proc/$$/status ]; then
    local tracer
    tracer="$(awk '/^TracerPid:/ {print $2}' /proc/$$/status 2>/dev/null)"
    [ -n "$tracer" ] && [ "$tracer" != "0" ] && found="$found ptrace:$tracer"
  fi
  if [ -d /proc ]; then
    local padded=$'\n'"$names"$'\n'
    for pid in /proc/[0-9]*; do
      [ -r "$pid/comm" ] || continue
      comm="$(tr -d '\n' < "$pid/comm" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
      [ -n "$comm" ] || continue
      case "$padded" in *$'\n'"$comm"$'\n'*) found="$found proc:$comm"; continue ;; esac
      if [ "$comm" = "java" ] || [ "$comm" = "java64" ] || [ "$comm" = "python" ] || [ "$comm" = "python3" ]; then
        cmd="$(tr '\0' ' ' < "$pid/cmdline" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
        local tool
        for tool in ghidra ghidrarun radare2 cutter jadx apktool frida dnspy de4dot; do
          case "$cmd" in *"$tool"*) found="$found proc:$tool"; break ;; esac
        done
      fi
    done
  fi
  printf '%s' "$found"
}

sec_online() {
  local url="${VQM0_GUARD_CHECK_URL:-$SEC_URL}"
  if command -v curl >/dev/null 2>&1; then curl -fsS --max-time 3 -o /dev/null "$url" >/dev/null 2>&1; return $?; fi
  if command -v wget >/dev/null 2>&1; then wget -q --timeout=3 -O /dev/null "$url" >/dev/null 2>&1; return $?; fi
  return 1
}

sec_self_destruct() {
  local appimage="${APPIMAGE:-}" target
  if [ -z "$HOME" ] || [ "$HOME" = "/" ] || [ "${#HOME}" -lt 4 ]; then return 1; fi
  for target in "$DATA" "$LIB" "$CONFIG" "$HOME/.cache/vesper" "$HOME/.local/bin/vqm0" "$HOME/.local/bin/vqm0-attach"; do
    case "$(basename "$target")" in
      vesper|vqm0) rm -rf -- "$target" 2>/dev/null || true ;;
    esac
  done
  if [ -n "$appimage" ] && [ -f "$appimage" ]; then
    case "$appimage" in "$HOME"/*) rm -f -- "$appimage" 2>/dev/null || true ;; esac
  fi
}

sec_gate() {
  local violations online
  violations="$(sec_detect_debug 2>/dev/null | tr -d '\r' | sed 's/^ *//; s/ *$//')"
  [ -n "$violations" ] || return 0
  if ! sec_online; then
    printf '\033[1;31m[vqm0]\033[0m offline security violation (%s) — self-destruct\n' "$violations" >&2
    log_line "security self-destruct: $violations"
    sec_self_destruct
    exit 2
  fi
  printf '\033[1;31m[vqm0]\033[0m blocked: debugger/deobfuscation tool detected (%s)\n' "$violations" >&2
  exit 1
}

# ---------------------------------------------------------------------------
# HWID + exact OS whitelist
# ---------------------------------------------------------------------------
wl_os() {
  local id="" ver="" arch=""
  unset ID VERSION_ID BUILD_ID VERSION 2>/dev/null || true
  if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null || true; fi
  id="${ID:-unknown}"
  if [ -n "${VERSION_ID:-}" ]; then ver="$VERSION_ID"
  elif [ -n "${BUILD_ID:-}" ]; then ver="$BUILD_ID"
  elif [ -n "${VERSION:-}" ]; then ver="$VERSION"
  else ver="unknown"; fi
  arch="$(uname -m 2>/dev/null || printf 'unknown')"
  printf '%s|%s|%s' "$id" "$ver" "$arch" | tr '[:upper:]' '[:lower:]' | tr -d '\r\n'
}

wl_hwid() {
  local machine_id="" f val model=""
  if [ -r /etc/machine-id ]; then machine_id="$(tr -d ' \t\r\n' < /etc/machine-id 2>/dev/null)"
  elif [ -r /var/lib/dbus/machine-id ]; then machine_id="$(tr -d ' \t\r\n' < /var/lib/dbus/machine-id 2>/dev/null)"; fi
  {
    printf 'machine-id:%s\n' "$machine_id"
    for f in product_name board_name sys_vendor product_family bios_vendor chassis_vendor; do
      val=""
      [ -r "/sys/class/dmi/id/$f" ] && val="$(tr -d '\r\n' < "/sys/class/dmi/id/$f" 2>/dev/null)"
      printf '%s:%s\n' "$f" "$val"
    done
    model="$(grep -m1 '^model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    printf 'cpu:%s\n' "$model"
  } | { if command -v sha256sum >/dev/null 2>&1; then sha256sum | awk '{print $1}'; else python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; fi; }
}

wl_code() {
  printf 'VQMW1-%s' "$(printf '%s|%s' "$1" "$2" | base64 -w0 2>/dev/null | tr '+/' '-_' | tr -d '=\r\n')"
}

wl_fetch() {
  if [ -n "${VQM0_WHITELIST_FILE:-}" ]; then
    [ -r "$VQM0_WHITELIST_FILE" ] || return 1
    cat "$VQM0_WHITELIST_FILE"
    return 0
  fi
  local url="${VQM0_WHITELIST_URL:-$WL_HASH_DEFAULT}"
  http_get "$url?t=$(date +%s)" "$WORK/whitelist.mine" 2>/dev/null || return 1
  cat "$WORK/whitelist.mine"
}

wl_token_hash() {
  printf 'vqm0-whitelist-v1\n%s|%s' "$1" "$2" | {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 | awk '{print $1}'
    else python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
    fi
  }
}

wl_gate() {
  local hwid os code content
  hwid="$(wl_hwid)"
  os="$(wl_os)"
  code="$(wl_code "$hwid" "$os")"
  if content="$(wl_fetch 2>/dev/null)"; then
    local token_hash
    token_hash="$(wl_token_hash "$hwid" "$os" 2>/dev/null || true)"
    if printf '%s\n' "$content" | awk -F'|' -v h="$hwid" -v o="$os" -v t="$token_hash" '
      /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
      {
        line=$0
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        if (length(line) == 64 && line ~ /^[0-9a-fA-F]+$/) {
          if (line == t) found=1
          next
        }
        hwid=$1; os=$2
        for (i=3; i<=NF-3; i++) os = os "|" $i
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", hwid)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", os)
        if (hwid == h && os == o) found=1
      }
      END { exit(found ? 0 : 1) }'; then
      return 0
    fi
    printf '\033[1;31m[vqm0]\033[0m this device + exact OS is not on the vqm0.lol whitelist.\n\nHWID: %s\nExact OS: %s\nRequest code: %s\n\nSend the request code to the vqm0.lol owner, then rerun the installer.\n' "$hwid" "$os" "$code" >&2
  else
    printf '\033[1;31m[vqm0]\033[0m could not verify the vqm0.lol whitelist (network/GitHub unavailable).\n\nHWID: %s\nExact OS: %s\nRequest code: %s\n' "$hwid" "$os" "$code" >&2
  fi
  mkdir -p "$DATA" 2>/dev/null || true
  printf 'HWID: %s\nExact OS: %s\nRequest code: %s\n' "$hwid" "$os" "$code" > "$DATA/whitelist-denied.txt" 2>/dev/null || true
  log_line "whitelist denied hwid=$hwid os=$os"
  exit 1
}

# ---------------------------------------------------------------------------
# Distro detection + package installation
# ---------------------------------------------------------------------------
detect_pkg_manager() {
  if command -v apt-get >/dev/null 2>&1; then echo apt-get
  elif command -v dnf >/dev/null 2>&1; then echo dnf
  elif command -v dnf5 >/dev/null 2>&1; then echo dnf5
  elif command -v yum >/dev/null 2>&1; then echo yum
  elif command -v pacman >/dev/null 2>&1; then echo pacman
  elif command -v zypper >/dev/null 2>&1; then echo zypper
  elif command -v apk >/dev/null 2>&1; then echo apk
  elif command -v xbps-install >/dev/null 2>&1; then echo xbps
  elif command -v eopkg >/dev/null 2>&1; then echo eopkg
  elif command -v emerge >/dev/null 2>&1; then echo emerge
  elif command -v nix-env >/dev/null 2>&1; then echo nix
  else echo none; fi
}

run_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"
  elif command -v sudo >/dev/null 2>&1; then sudo "$@"
  elif command -v doas >/dev/null 2>&1; then doas "$@"
  else return 1; fi
}

install_packages() {
  local pm="$1" pkgs=()
  if [ "${VQM0_SKIP_PACKAGES:-0}" = "1" ]; then say "Skipping package installation (VQM0_SKIP_PACKAGES=1)"; return 0; fi
  case "$pm" in
    apt-get)
      pkgs=(curl ca-certificates tar gzip xz-utils coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root env DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || warn "apt-get update failed; continuing"
      run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}" >/dev/null 2>&1 || warn "some apt packages failed"
      ;;
    dnf|dnf5|yum)
      pkgs=(curl ca-certificates tar gzip xz coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root "$pm" install -y "${pkgs[@]}" >/dev/null 2>&1 || warn "some $pm packages failed"
      ;;
    pacman)
      pkgs=(curl ca-certificates tar gzip xz coreutils python nodejs xdg-utils desktop-file-utils)
      run_root pacman -Sy --needed --noconfirm "${pkgs[@]}" >/dev/null 2>&1 || warn "some pacman packages failed"
      ;;
    zypper)
      pkgs=(curl ca-certificates tar gzip xz coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root zypper --non-interactive install "${pkgs[@]}" >/dev/null 2>&1 || warn "some zypper packages failed"
      ;;
    apk)
      pkgs=(curl ca-certificates tar gzip xz coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root apk add --no-cache "${pkgs[@]}" >/dev/null 2>&1 || warn "some apk packages failed"
      ;;
    xbps)
      pkgs=(curl ca-certificates tar gzip xz coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root xbps-install -Sy "${pkgs[@]}" >/dev/null 2>&1 || warn "some xbps packages failed"
      ;;
    eopkg)
      pkgs=(curl ca-certificates tar gzip xz coreutils python3 nodejs xdg-utils desktop-file-utils)
      run_root eopkg install -y "${pkgs[@]}" >/dev/null 2>&1 || warn "some eopkg packages failed"
      ;;
    emerge)
      warn "Gentoo detected: install curl tar xz python3 nodejs xdg-utils manually if missing"
      ;;
    nix)
      warn "Nix detected: using existing nix store tools; run 'nix-shell -p curl.tar xz python3 nodejs' if missing"
      ;;
    *)
      warn "No known package manager found; checking existing tools"
      ;;
  esac
}

node_is_ok() {
  command -v node >/dev/null 2>&1 && node -e 'process.exit(Number(process.versions.node.split(".")[0])>=18?0:1)' >/dev/null 2>&1
}

ensure_node() {
  if node_is_ok; then return 0; fi
  install_packages "$(detect_pkg_manager)"
  if node_is_ok; then return 0; fi
  say "Downloading portable Node.js runtime (x86_64)"
  local node_ver="v24.24.0"
  local tarball="$WORK/node.tar.xz"
  if [ "$(uname -m)" = "x86_64" ] || [ "$(uname -m)" = "amd64" ]; then
    if http_get "https://nodejs.org/dist/$node_ver/node-$node_ver-linux-x64.tar.xz" "$tarball" \
      && command -v sha256sum >/dev/null 2>&1 \
      && http_get "https://nodejs.org/dist/$node_ver/SHASUMS256.txt" "$WORK/node-sums.txt" 2>/dev/null; then
      local want got
      want="$(awk -v n="node-$node_ver-linux-x64.tar.xz" '$2==n {print $1}' "$WORK/node-sums.txt" | head -1)"
      got="$(sha256_file "$tarball")"
      if [ -n "$want" ] && [ "$want" != "$got" ]; then die "Node.js checksum mismatch"; fi
      mkdir -p "$LIB/node"
      tar -xJf "$tarball" -C "$LIB/node" --strip-components=1 || die "could not extract Node.js"
      [ -x "$LIB/node/bin/node" ] || die "Node.js install failed"
      say "Portable Node.js installed to $LIB/node"
      return 0
    fi
  fi
  die "Node.js >=18 is required and could not be installed automatically"
}

python_ok() {
  command -v python3 >/dev/null 2>&1 || command -v python >/dev/null 2>&1
}

ensure_electron() {
  if [ "${VQM0_SKIP_ELECTRON:-0}" = "1" ]; then say "Skipping Electron runtime (VQM0_SKIP_ELECTRON=1)"; return 0; fi
  local bin="$LIB/electron/dist/electron" ver_file="$LIB/electron/dist/version"
  if [ -x "$bin" ] && [ -f "$ver_file" ] && [ "$(tr -d '\r\n' < "$ver_file")" = "$ELECTRON_VERSION" ]; then
    return 0
  fi
  case "$(uname -m 2>/dev/null || printf unknown)" in
    x86_64|amd64) ;;
    *) warn "Electron runtime is x86_64 only (arch: $(uname -m 2>/dev/null || printf unknown))"; return 1 ;;
  esac
  say "Downloading Electron $ELECTRON_VERSION app runtime"
  local zip="$WORK/electron.zip"
  http_get "https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION/electron-v$ELECTRON_VERSION-linux-x64.zip" "$zip" \
    || die "could not download Electron runtime"
  local got
  got="$(sha256_file "$zip")"
  [ "$got" = "$ELECTRON_SHA256" ] || die "Electron runtime checksum mismatch (got $got)"
  rm -rf "$LIB/electron.new"
  mkdir -p "$LIB/electron.new"
  local py
  py="$(command -v python3 || command -v python || true)"
  if [ -n "$py" ]; then
    "$py" - "$zip" "$LIB/electron.new" <<'PY' || die "could not extract Electron runtime"
import os, sys, zipfile
archive, dest = sys.argv[1], sys.argv[2]
root = os.path.abspath(dest)
with zipfile.ZipFile(archive) as z:
    for member in z.infolist():
        target = os.path.abspath(os.path.join(root, member.filename))
        if target != root and not target.startswith(root + os.sep):
            raise SystemExit('unsafe archive path')
        z.extract(member, root)
    for member in z.infolist():
        if member.is_dir():
            continue
        target = os.path.abspath(os.path.join(root, member.filename))
        mode = (member.external_attr >> 16) & 0o777
        if mode:
            os.chmod(target, mode)
PY
  elif command -v unzip >/dev/null 2>&1; then
    unzip -q "$zip" -d "$LIB/electron.new" || die "could not extract Electron runtime"
  else
    die "python3 or unzip is required to extract Electron"
  fi
  [ -x "$LIB/electron.new/electron" ] || die "Electron runtime archive had no electron binary"
  chmod 0755 "$LIB/electron.new/electron"
  rm -rf "$LIB/electron"
  mkdir -p "$LIB/electron"
  mv "$LIB/electron.new" "$LIB/electron/dist"
  log_line "installed Electron $ELECTRON_VERSION to $LIB/electron/dist"
  say "Electron $ELECTRON_VERSION installed"
}

# ---------------------------------------------------------------------------
# Downloaded asset helpers (Nightcap, Voidstrap, Sober best-effort)
# ---------------------------------------------------------------------------
NIGHTCAP_INSTALLED=""
install_nightcap() {
  if [ "${VQM0_SKIP_NIGHTCAP:-0}" = "1" ]; then return 0; fi
  local candidate
  for candidate in "$HOME/Applications/Nightcap-x86_64.AppImage" "$HOME/.local/bin/Nightcap-x86_64.AppImage" "$HOME/.local/bin/nightcap"; do
    if [ -x "$candidate" ]; then NIGHTCAP_INSTALLED="$candidate"; return 0; fi
  done
  local base="https://github.com/CoderDayton/nightcap/releases/latest/download"
  local dest="$HOME/Applications/Nightcap-x86_64.AppImage"
  mkdir -p "$HOME/Applications"
  say "Downloading Nightcap"
  local sums
  sums="$(curl -fsSL --max-time 60 "$base/SHA256SUMS" 2>/dev/null || true)"
  if http_get "$base/Nightcap-x86_64.AppImage" "$WORK/Nightcap-x86_64.AppImage"; then
    local want got
    want="$(printf '%s\n' "$sums" | awk '$2 ~ /Nightcap-x86_64\.AppImage$/ {print $1; exit}')"
    if [ -n "$want" ]; then
      got="$(sha256_file "$WORK/Nightcap-x86_64.AppImage")"
      if [ "$got" != "$want" ]; then
        warn "Nightcap checksum mismatch — skipping Nightcap"
        return 0
      fi
    fi
    mv -f "$WORK/Nightcap-x86_64.AppImage" "$dest"
    chmod 0755 "$dest"
    NIGHTCAP_INSTALLED="$dest"
    say "Nightcap installed"
  else
    warn "Nightcap download failed; install it into ~/Applications manually"
  fi
}

install_voidstrap_sober() {
  if [ "${VQM0_SKIP_ROBLOX_SETUP:-0}" = "1" ]; then return 0; fi
  python_ok || { warn "python3 missing; skipping Voidstrap/Sober setup"; return 0; }
  local py; py="$(command -v python3 || command -v python)"
  local api="$WORK/voidstrap-release.json"
  if http_get "https://api.github.com/repos/KloBraticc/Voidstrap/releases/latest" "$api" 2>/dev/null; then
    local meta
    meta="$("$py" - "$api" <<'PY' 2>/dev/null || true
import json,re,sys
rel=json.load(open(sys.argv[1],encoding='utf-8'))
tag=str(rel.get('tag_name') or '').strip()
if not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]{0,63}', tag): raise SystemExit(1)
asset=None
for c in rel.get('assets') or []:
    n=str(c.get('name') or '')
    if re.fullmatch(r'Voidstrap_[0-9A-Za-z._-]+_x86_64\.AppImage', n): asset=c; break
if asset is None: raise SystemExit(1)
d=str(asset.get('digest') or '')
if d.startswith('sha256:'): d=d[7:]
if not re.fullmatch(r'[0-9a-fA-F]{64}', d): raise SystemExit(1)
print(f"{tag}\t{asset['name']}\t{d.lower()}")
PY
)"
    if [ -n "$meta" ]; then
      local tag asset digest
      IFS=$'\t' read -r tag asset digest <<<"$meta"
      say "Installing Voidstrap $tag"
      if http_get "https://github.com/KloBraticc/Voidstrap/releases/download/$tag/$asset" "$WORK/$asset"; then
        if [ "$(sha256_file "$WORK/$asset")" = "$digest" ]; then
          local share_raw="${XDG_DATA_HOME}"
          mkdir -p "$share_raw/voidstrap" "$share_raw/applications" "$BIN"
          mv -f "$WORK/$asset" "$share_raw/voidstrap/Voidstrap.AppImage"
          chmod 0755 "$share_raw/voidstrap/Voidstrap.AppImage"
          ln -sfn "$share_raw/voidstrap/Voidstrap.AppImage" "$BIN/voidstrap"
          ln -sfn "$share_raw/voidstrap/Voidstrap.AppImage" "$BIN/io.github.KloBraticc.Voidstrap"
          cat > "$share_raw/applications/io.github.KloBraticc.Voidstrap.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Voidstrap
GenericName=Roblox Bootstrapper
Exec="$share_raw/voidstrap/Voidstrap.AppImage" %u
Icon=io.github.KloBraticc.Voidstrap
Terminal=false
Categories=Game;
MimeType=x-scheme-handler/roblox;x-scheme-handler/roblox-player;x-scheme-handler/roblox-studio;
DESK
        else
          warn "Voidstrap checksum mismatch — skipping"
        fi
      fi
    fi
  fi
  if command -v flatpak >/dev/null 2>&1; then
    if ! flatpak info org.vinegarhq.Sober >/dev/null 2>&1; then
      say "Installing Sober via Flatpak"
      flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo >/dev/null 2>&1 || true
      flatpak install --user --assumeyes --noninteractive flathub org.vinegarhq.Sober >/dev/null 2>&1 \
        || flatpak install --user --assumeyes --noninteractive https://dl.flathub.org/repo/appstream/org.vinegarhq.Sober.flatpakref >/dev/null 2>&1 \
        || warn "Sober install failed (install flatpak org.vinegarhq.Sober manually)"
    fi
  else
    warn "flatpak not found; skip Sober (Roblox runtime) setup"
  fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
NODE_BIN="$(command -v node 2>/dev/null || true)"
# ensure_node may install portable node; re-resolve afterwards.
main() {
  sec_gate
  wl_gate
  local pm; pm="$(detect_pkg_manager)"
  say "Detected package manager: $pm"
  install_packages "$pm"
  ensure_node
  NODE_BIN="$(command -v node 2>/dev/null || echo "$LIB/node/bin/node")"
  [ -x "$NODE_BIN" ] || NODE_BIN="$LIB/node/bin/node"
  [ -x "$NODE_BIN" ] || die "node runtime not available"
  main_post_packages
}

main_post_packages() {
  python_ok || warn "python3 not found; offsets/ext tools may need it"
  command -v tar >/dev/null 2>&1 || die "tar is required"
  command -v gzip >/dev/null 2>&1 || die "gzip is required"

  say "Fetching release manifest"
  if ! curl -fsSL --max-time 15 -H 'Accept: application/vnd.github.raw+json' -H 'User-Agent: vqm0-install' \
      -o "$WORK/bootstrap.json" "https://api.github.com/repos/$REPO/contents/bootstrap.json?ref=$BRANCH&t=$(date +%s)" 2>/dev/null; then
    http_get "$RAW/bootstrap.json?t=$(date +%s)" "$WORK/bootstrap.json" || die "could not fetch bootstrap.json"
  fi
  local bundle_url bundle_sha bundle_size
  bundle_url="$("$NODE_BIN" -e "const m=require('$WORK/bootstrap.json');const b=(m.builds&&m.builds.release)||m.bundle;process.stdout.write(String(b.url||''))")"
  bundle_sha="$("$NODE_BIN" -e "const m=require('$WORK/bootstrap.json');const b=(m.builds&&m.builds.release)||m.bundle;process.stdout.write(String(b.sha256||''))")"
  bundle_size="$("$NODE_BIN" -e "const m=require('$WORK/bootstrap.json');const b=(m.builds&&m.builds.release)||m.bundle;process.stdout.write(String(b.size||0))")"
  [ -n "$bundle_url" ] && [ -n "$bundle_sha" ] || die "bootstrap manifest has no release bundle"

  say "Downloading runtime bundle"
  http_get "$bundle_url" "$WORK/bundle.tar.gz" || die "bundle download failed"
  local got_sha got_size
  got_sha="$(sha256_file "$WORK/bundle.tar.gz")"
  got_size="$(stat -c %s "$WORK/bundle.tar.gz" 2>/dev/null || wc -c < "$WORK/bundle.tar.gz")"
  [ "$got_sha" = "$bundle_sha" ] || die "bundle sha256 mismatch (got $got_sha, expected $bundle_sha)"
  if [ "${bundle_size:-0}" != "0" ] && [ "$got_size" != "$bundle_size" ]; then
    die "bundle size mismatch (got $got_size, expected $bundle_size)"
  fi
  say "Bundle verified ($got_size bytes)"

  mkdir -p "$WORK/extract"
  tar -xzf "$WORK/bundle.tar.gz" -C "$WORK/extract" --no-same-owner || die "could not extract bundle"
  local version flavor PY
  version="$("$NODE_BIN" -e "const m=require('$WORK/extract/manifest.json');process.stdout.write(String(m.version||'unknown'))")"
  flavor="$("$NODE_BIN" -e "const m=require('$WORK/extract/manifest.json');process.stdout.write(String(m.flavor||'release'))")"
  PY="$(command -v python3 || command -v python)"

  "$PY" - "$WORK/extract" "$LIB" "$DATA" "$version" "$flavor" "$got_sha" "$got_size" "$bundle_url" <<'PY' || die "bundle install failed"
import hashlib, json, os, shutil, sys, time
root, lib, data, version, flavor, sha, size, url = sys.argv[1:9]
m = json.load(open(os.path.join(root, 'manifest.json'), encoding='utf-8'))
files = m.get('files')
if not isinstance(files, list) or not files: raise SystemExit('manifest has no files')
roots = {'lib': lib, 'data': data}
copied = 0
def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): h.update(c)
    return h.hexdigest()
def inside(base, rel):
    base = os.path.abspath(base)
    target = os.path.abspath(os.path.join(base, rel))
    if target != base and not target.startswith(base + os.sep):
        raise SystemExit(f'unsafe path {rel}')
    return target
for e in files:
    src = inside(root, e['path'])
    dst = inside(roots[e['root']], e['dest'])
    if not os.path.isfile(src): raise SystemExit(f'missing bundle file {e["path"]}')
    if e.get('sha256') and sha256(src) != e['sha256']:
        raise SystemExit(f'file hash mismatch {e["path"]}')
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    exec_bit = bool(e.get('exec')) or e['dest'].endswith('.so') or e['dest'] in ('vesper-loader', 'vqm0-ext', 'vesper', 'launch-nightcap.sh')
    if e['dest'].endswith('rt.tar.gz'):
        os.chmod(dst, 0o600)
    else:
        os.chmod(dst, 0o755 if exec_bit else 0o644)
    copied += 1
cfg = os.environ.get('VQM0_CONFIG_DIR') or os.path.join(os.path.expanduser('~'), '.config', 'vesper')
os.makedirs(cfg, exist_ok=True)
marker = {
    'version': version,
    'flavor': flavor,
    'sha256': sha,
    'size': int(size),
    'installedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'url': url,
    'files': copied,
    'installedBy': 'install.sh',
}
with open(os.path.join(cfg, 'bootstrap.json'), 'w', encoding='utf-8') as f:
    json.dump(marker, f, indent=2)
os.chmod(os.path.join(cfg, 'bootstrap.json'), 0o600)
print(f'installed {copied} files ({flavor} {version})')
PY
  say "Runtime installed to $LIB and $DATA"

  ensure_electron
  install_nightcap
  install_voidstrap_sober

  mkdir -p "$BIN"
  local node_ref
  if [ -x "$LIB/node/bin/node" ]; then node_ref="$LIB/node/bin/node"; else node_ref="$(command -v node)"; fi
  local launcher="$BIN/vqm0"
  [ -f "$LIB/ui/launcher.sh" ] || die "installed bundle is missing ui/launcher.sh"
  cp -f "$LIB/ui/launcher.sh" "$launcher"
  chmod 0755 "$launcher"

  if [ -f "$LIB/assets/vqm0.png" ]; then
    local icon_dir
    for icon_dir in "$HOME/.local/share/icons/hicolor/256x256/apps" "$HOME/.local/share/icons/hicolor/512x512/apps"; do
      mkdir -p "$icon_dir"
      cp -f "$LIB/assets/vqm0.png" "$icon_dir/vqm0.png"
    done
  fi

  mkdir -p "$XDG_DATA_HOME/applications"
  cat > "$XDG_DATA_HOME/applications/vqm0.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=vqm0
Comment=vqm0.lol executor
Exec="$launcher"
Icon=vqm0
Terminal=false
Categories=Game;Utility;
StartupNotify=true
StartupWMClass=vqm0
EOF
  if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$XDG_DATA_HOME/applications" >/dev/null 2>&1 || true; fi

  log_line "installed $flavor $version ($got_sha) from $bundle_url"
  say "Installed $flavor build $version"
  if [ "${VQM0_NO_LAUNCH:-0}" != "1" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    say "Launching vqm0"
    setsid "$launcher" >/dev/null 2>&1 </dev/null &
  else
    say "Start with: $launcher   (run: $launcher --no-open to print the local panel URL)"
  fi
  say "Done. vqm0 app installed — launch it from your app menu or: $launcher"
}

main "$@"
