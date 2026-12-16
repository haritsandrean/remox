#!/usr/bin/env bash
set -euo pipefail

WORK_DIR=""
MOUNT_DIR=""
MOUNTED=0
USE_SUDO=0
BACKUP_APP=""

cleanup() {
  if [[ "$MOUNTED" -eq 1 && -n "$MOUNT_DIR" ]]; then
    hdiutil detach "$MOUNT_DIR" -quiet 2>/dev/null || hdiutil detach -force "$MOUNT_DIR" -quiet 2>/dev/null || true
    MOUNTED=0
  fi
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    rm -rf "$WORK_DIR"
  fi
}

trap cleanup EXIT

info() {
  printf '[remox-installer] %s\n' "$*"
}

warn() {
  printf '[remox-installer] Warning: %s\n' "$*" >&2
}

die() {
  printf '[remox-installer] Error: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    die "Required command '$1' was not found in PATH."
  fi
}

run_priv() {
  if [[ "$USE_SUDO" -eq 1 ]]; then
    sudo "$@"
  else
    "$@"
  fi
}

usage() {
  cat <<'EOF'
Remox macOS Installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/haritsandrean/remox/main/installer/install_macos.sh | bash
  ./installer/install_macos.sh [options]

Options:
  --version <ver>       Install a specific release version (e.g. 0.1.4 or v0.1.4).
                        Default: latest GitHub release (env: REMOX_VERSION).
  --dmg <path>          Install from a local .dmg file instead of downloading.
  --install-dir <dir>   Target Applications folder (default: /Applications,
                        env: REMOX_INSTALL_DIR).
  --repo <owner/repo>   GitHub repository slug (default: haritsandrean/remox,
                        env: REMOX_REPO).
  --no-launch           Do not launch Remox after installation.
  --skip-checksum       Skip SHA-256 verification.
  --kill-running        Stop a running Remox process before replacing the app.
  -h, --help            Show this help message and exit.

Environment:
  GITHUB_TOKEN / GH_TOKEN   Optional token for private repositories or higher
                            GitHub API rate limits.
  REMOX_VERSION             Default release version if --version is not passed.
  REMOX_INSTALL_DIR         Default install directory if --install-dir is not passed.
  REMOX_REPO                Default GitHub repository if --repo is not passed.

Examples:
  # Install latest Apple Silicon release into /Applications
  curl -fsSL https://raw.githubusercontent.com/haritsandrean/remox/main/installer/install_macos.sh | bash

  # Install a specific version without auto-launching
  curl -fsSL https://raw.githubusercontent.com/haritsandrean/remox/main/installer/install_macos.sh | bash -s -- --version 0.1.4 --no-launch

  # Install from a local DMG into ~/Applications
  ./installer/install_macos.sh --dmg ~/Downloads/Remox-0.1.4-macOS-arm64.dmg --install-dir "$HOME/Applications"
EOF
}

extract_tag_from_json() {
  printf '%s\n' "$1" \
    | tr -d '\r' \
    | tr ',{}' '\n' \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1
}

extract_asset_api_url() {
  printf '%s\n' "$1" \
    | tr -d '\r' \
    | tr ',{}' '\n' \
    | awk -v target="$2" '
      /"url"[[:space:]]*:[[:space:]]*"https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/ {
        line = $0
        sub(/.*"url"[[:space:]]*:[[:space:]]*"/, "", line)
        sub(/".*/, "", line)
        current_url = line
      }
      /"name"[[:space:]]*:[[:space:]]*"/ {
        line = $0
        sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line)
        sub(/".*/, "", line)
        if (line == target && current_url != "") {
          print current_url
          exit 0
        }
      }
    '
}

verify_sha256_file() {
  local file_path="$1"
  local sums_path="$2"
  local target_name="$3"
  local expected actual

  expected="$(awk -v f="$target_name" '
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == f) {
        print tolower($1)
        exit
      }
    }
  ' "$sums_path")"

  if [[ -z "$expected" ]]; then
    die "Checksum entry for '$target_name' was not found in '$sums_path'."
  fi

  actual="$(shasum -a 256 "$file_path" | awk '{ print tolower($1) }')"
  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for '$target_name': expected $expected, got $actual."
  fi

  info "SHA-256 verified for $target_name ($actual)."
}

main() {
  local version_input="${REMOX_VERSION:-}"
  local local_dmg=""
  local install_dir="${REMOX_INSTALL_DIR:-/Applications}"
  local repo="${REMOX_REPO:-haritsandrean/remox}"
  local no_launch=0
  local skip_checksum=0
  local kill_running=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        [[ $# -ge 2 ]] || die "--version requires an argument."
        version_input="$2"
        shift 2
        ;;
      --version=*)
        version_input="${1#--version=}"
        shift
        ;;
      --dmg)
        [[ $# -ge 2 ]] || die "--dmg requires an argument."
        local_dmg="$2"
        shift 2
        ;;
      --dmg=*)
        local_dmg="${1#--dmg=}"
        shift
        ;;
      --install-dir)
        [[ $# -ge 2 ]] || die "--install-dir requires an argument."
        install_dir="$2"
        shift 2
        ;;
      --install-dir=*)
        install_dir="${1#--install-dir=}"
        shift
        ;;
      --repo)
        [[ $# -ge 2 ]] || die "--repo requires an argument."
        repo="$2"
        shift 2
        ;;
      --repo=*)
        repo="${1#--repo=}"
        shift
        ;;
      --no-launch)
        no_launch=1
        shift
        ;;
      --skip-checksum)
        skip_checksum=1
        shift
        ;;
      --kill-running)
        kill_running=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1 (use --help for usage)."
        ;;
    esac
  done

  if [[ "$(uname -s)" != "Darwin" ]]; then
    die "This installer only runs on macOS (Darwin)."
  fi

  local arch
  arch="$(uname -m)"
  if [[ -z "$local_dmg" && "$arch" != "arm64" ]]; then
    die "Prebuilt macOS DMG releases target Apple Silicon (arm64); detected '$arch'. Build from source on Intel Macs or pass --dmg <path>."
  fi

  require_cmd hdiutil
  require_cmd ditto
  require_cmd xattr
  require_cmd shasum
  if [[ -z "$local_dmg" ]]; then
    require_cmd curl
  fi

  if pgrep -x Remox >/dev/null 2>&1; then
    if [[ "$kill_running" -eq 1 ]]; then
      info "Stopping running Remox process..."
      pkill -x Remox || true
      local waited=0
      while pgrep -x Remox >/dev/null 2>&1; do
        if [[ "$waited" -ge 10 ]]; then
          die "Timed out waiting for Remox to quit. Close it manually and re-run."
        fi
        sleep 0.5
        waited=$((waited + 1))
      done
    else
      die "Remox is currently running. Quit Remox first or re-run with --kill-running."
    fi
  fi

  WORK_DIR="$(mktemp -d)"
  MOUNT_DIR="$WORK_DIR/mount"

  local dmg_path=""
  local version=""
  local tag=""
  local dmg_name=""
  local sums_name="SHA256SUMS-macOS-${arch}.txt"
  local token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

  if [[ -n "$local_dmg" ]]; then
    [[ -f "$local_dmg" ]] || die "DMG file not found: $local_dmg"
    dmg_path="$local_dmg"
    dmg_name="$(basename "$dmg_path")"

    if [[ "$skip_checksum" -eq 0 ]]; then
      local dmg_dir sibling_sums sibling_sha256
      dmg_dir="$(dirname "$dmg_path")"
      sibling_sums="$dmg_dir/$sums_name"
      sibling_sha256="${dmg_path}.sha256"
      if [[ -f "$sibling_sums" ]]; then
        verify_sha256_file "$dmg_path" "$sibling_sums" "$dmg_name"
      elif [[ -f "$sibling_sha256" ]]; then
        verify_sha256_file "$dmg_path" "$sibling_sha256" "$dmg_name"
      else
        info "No local checksum file found next to '$dmg_name'; skipping checksum verification."
      fi
    fi
  else
    local release_json=""

    if [[ -n "$version_input" ]]; then
      version="${version_input#v}"
      if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]; then
        die "Invalid version format: '$version_input'."
      fi
      tag="v${version}"
    else
      info "Resolving latest Remox release from github.com/${repo}..."
      if [[ -z "$token" ]]; then
        local effective_url=""
        effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest" 2>/dev/null || true)"
        if [[ "$effective_url" == *"/releases/tag/"* ]]; then
          tag="${effective_url##*/releases/tag/}"
          tag="${tag%%[?#]*}"
        fi
      fi

      if [[ -z "$tag" ]]; then
        if [[ -n "$token" ]]; then
          release_json="$(curl -fsSL \
            -H "Authorization: Bearer $token" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null || true)"
        else
          release_json="$(curl -fsSL \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null || true)"
        fi
        if [[ -n "$release_json" ]]; then
          tag="$(extract_tag_from_json "$release_json")"
        fi
      fi

      if [[ -z "$tag" ]]; then
        die "Failed to resolve latest release from github.com/${repo}. Hint: If the repository is private, export GITHUB_TOKEN or install from a local file with --dmg <path>."
      fi
      version="${tag#v}"
    fi

    dmg_name="Remox-${version}-macOS-${arch}.dmg"
    dmg_path="$WORK_DIR/$dmg_name"
    local sums_path="$WORK_DIR/$sums_name"

    info "Downloading $dmg_name (release $tag)..."
    if [[ -n "$token" ]]; then
      if [[ -z "$release_json" ]]; then
        release_json="$(curl -fsSL \
          -H "Authorization: Bearer $token" \
          -H "Accept: application/vnd.github+json" \
          "https://api.github.com/repos/${repo}/releases/tags/${tag}" 2>/dev/null || true)"
      fi
      [[ -n "$release_json" ]] || die "Failed to fetch release metadata for tag '$tag' using GITHUB_TOKEN."

      local dmg_api_url
      dmg_api_url="$(extract_asset_api_url "$release_json" "$dmg_name")"
      [[ -n "$dmg_api_url" ]] || die "Asset '$dmg_name' not found in release '$tag'."

      curl -fL --progress-bar \
        -H "Authorization: Bearer $token" \
        -H "Accept: application/octet-stream" \
        -o "$dmg_path" \
        "$dmg_api_url" || die "Failed to download '$dmg_name'."

      if [[ "$skip_checksum" -eq 0 ]]; then
        local sums_api_url
        sums_api_url="$(extract_asset_api_url "$release_json" "$sums_name")"
        [[ -n "$sums_api_url" ]] || die "Checksum asset '$sums_name' not found in release '$tag' (pass --skip-checksum to override)."
        curl -fsSL \
          -H "Authorization: Bearer $token" \
          -H "Accept: application/octet-stream" \
          -o "$sums_path" \
          "$sums_api_url" || die "Failed to download '$sums_name'."
        verify_sha256_file "$dmg_path" "$sums_path" "$dmg_name"
      fi
    else
      local base_url="https://github.com/${repo}/releases/download/${tag}"
      curl -fL --progress-bar \
        -o "$dmg_path" \
        "${base_url}/${dmg_name}" || die "Failed to download '${base_url}/${dmg_name}'. Hint: If the repository is private, export GITHUB_TOKEN or use --dmg <path>."

      if [[ "$skip_checksum" -eq 0 ]]; then
        curl -fsSL \
          -o "$sums_path" \
          "${base_url}/${sums_name}" || die "Failed to download '${base_url}/${sums_name}' (pass --skip-checksum to override)."
        verify_sha256_file "$dmg_path" "$sums_path" "$dmg_name"
      fi
    fi
  fi

  info "Mounting $dmg_name..."
  mkdir -p "$MOUNT_DIR"
  hdiutil attach -nobrowse -readonly -mountpoint "$MOUNT_DIR" "$dmg_path" >/dev/null
  MOUNTED=1

  if [[ ! -d "$MOUNT_DIR/Remox.app" ]]; then
    ls -la "$MOUNT_DIR" >&2 || true
    die "Remox.app was not found inside '$dmg_name'."
  fi

  if [[ ! -d "$install_dir" ]]; then
    local parent_dir
    parent_dir="$(dirname "$install_dir")"
    if [[ -w "$parent_dir" ]]; then
      mkdir -p "$install_dir"
    elif [[ -r /dev/tty ]]; then
      info "Administrator privileges are required to create '$install_dir'."
      sudo -v </dev/tty
      USE_SUDO=1
      sudo mkdir -p "$install_dir"
    else
      die "Cannot create '$install_dir' without an interactive terminal. Re-run with --install-dir \"\$HOME/Applications\"."
    fi
  fi

  if [[ ! -w "$install_dir" ]]; then
    if [[ -r /dev/tty ]]; then
      info "Administrator privileges are required to install into '$install_dir'."
      sudo -v </dev/tty
      USE_SUDO=1
    else
      die "'$install_dir' is not writable without an interactive terminal. Re-run with --install-dir \"\$HOME/Applications\"."
    fi
  fi

  local target_app="${install_dir%/}/Remox.app"
  if [[ -e "$target_app" ]]; then
    BACKUP_APP="${install_dir%/}/.Remox.app.backup.$$"
    info "Backing up existing installation to $BACKUP_APP..."
    run_priv rm -rf "$BACKUP_APP"
    run_priv mv "$target_app" "$BACKUP_APP"
  fi

  info "Installing Remox.app to $target_app..."
  if ! run_priv ditto "$MOUNT_DIR/Remox.app" "$target_app"; then
    run_priv rm -rf "$target_app" || true
    if [[ -n "$BACKUP_APP" && -e "$BACKUP_APP" ]]; then
      warn "Restoring previous Remox.app installation..."
      run_priv mv "$BACKUP_APP" "$target_app" || true
      BACKUP_APP=""
    fi
    die "Failed to copy Remox.app into '$install_dir'."
  fi

  if [[ -n "$BACKUP_APP" && -e "$BACKUP_APP" ]]; then
    run_priv rm -rf "$BACKUP_APP"
    BACKUP_APP=""
  fi

  info "Clearing macOS Gatekeeper quarantine attribute..."
  run_priv xattr -dr com.apple.quarantine "$target_app" 2>/dev/null || true

  hdiutil detach "$MOUNT_DIR" -quiet || hdiutil detach -force "$MOUNT_DIR" -quiet || true
  MOUNTED=0

  local installed_ver="$version"
  if [[ -x /usr/libexec/PlistBuddy && -f "$target_app/Contents/Info.plist" ]]; then
    installed_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$target_app/Contents/Info.plist" 2>/dev/null || echo "$installed_ver")"
  fi

  if xattr "$target_app" 2>/dev/null | grep -q 'com\.apple\.quarantine'; then
    warn "com.apple.quarantine is still present on $target_app; run: xattr -dr com.apple.quarantine \"$target_app\""
  fi

  info "Installed Remox ${installed_ver:-bundle} to $target_app"

  if [[ "$no_launch" -eq 0 ]]; then
    info "Launching Remox..."
    open "$target_app"
  fi
}

if [[ "${REMOX_INSTALLER_LIBRARY_ONLY:-0}" != "1" ]]; then
  if [[ $# -gt 0 ]]; then
    main "$@"
  else
    main
  fi
fi
