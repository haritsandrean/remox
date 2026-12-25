# Remox

**Remox** is a free, open-source, native **Rust** and **Slint** desktop connection manager built as a lightweight alternative to **SecureCRT** and **MobaXterm**. It brings **SSH**, **SFTP**, **RDP**, **VNC**, **Telnet**, and **Serial/COM** sessions together in a single workspace.

> **Why this exists:** Remox was built with the simple hope of helping people who are looking for a capable open-source alternative to SecureCRT and MobaXterm.
>
> **How it was built:** This project was developed through **vibe coding** using **Claude Code**, **Codex (ChatGPT)**, and **Antigravity (Gemini)**.

> **Platform Status (Important):**
> - **Windows x64:** Actively tested on real hosts, packaged as a per-user NSIS installer (`Setup.exe`) and portable ZIP.
> - **macOS (`arm64`):** Packaged as `.dmg` releases (`tools/package_macos.sh`) and tested on Apple Silicon hardware. Prebuilt releases are **ad-hoc signed without an Apple Developer ID certificate or notarization**, so macOS Gatekeeper requires removing `com.apple.quarantine` once after copying `Remox.app` to `/Applications`. See [Installation](#installation) below.

Licensed under [GPL-3.0-only](LICENSE). Third-party crates and bundled font licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Screenshots

*(All screenshots below are rendered using synthetic test data.)*

### SSH Terminal Workspace (Dark Theme)
![SSH Terminal Dark Mode](docs/screenshots/ssh-terminal-dark.png)

### Multi-Pane Split View & Broadcast
![Multi-Pane Split View and Broadcast](docs/screenshots/split-view-broadcast.png)

### Dual-Pane SFTP Client
![SFTP Dual-Pane Workspace](docs/screenshots/sftp-dual-pane.png)

### SFTP Quick Edit (Syntax-Highlighted Code Editor)
![SFTP Syntax-Highlighted Code Editor](docs/screenshots/sftp-code-editor.png)

### Session Workspace (Light Theme)
![Workspace Light Mode](docs/screenshots/workspace-light-mode.png)

## Features

- **Session & Workspace Management:** Folder organization, Favorites, Recent Connections on the Welcome Screen, live search, Quick Connect, Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`), centralized Settings (`Ctrl+,` / `Cmd+,`), dark and neutral light themes with animated titlebar toggle, focus mode, workspace tab recovery, and a **3-mode Skia renderer** (`Balanced`, `GPU` OpenGL/Metal, and `Low RAM` software mode for RDP).
- **Multi-Pane Split View & Broadcast:** Animated 2–6 pane terminal splitting (`Auto`, `Columns`, `Rows`, and `Main + Stack` presets) with pane zoom/restore, per-pane Broadcast (`BC`) target toggles, and dual Broadcast modes (`Command` bar and `Live` keystroke sync with safety highlight borders).
- **SSH, Telnet, Serial/COM & Local Terminal:** Subpixel-crisp terminal emulator powered by `alacritty_terminal` with content-aware selection, SSH ProxyJump / bastion chaining (`-J`, up to 3 hops), live SSH Port Forwarding (`-L`, `-R`, `-D` SOCKS5), session logging in **Audit (with timestamps)** and **Network Clean** (strips Cisco/switch `--More--` pagers and timestamps) modes, root/device elevation (`sudo`, `su`, `enable`), Telnet/network device auto-login, per-session OpenSSH `-o` algorithm overrides (`KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, `MACs`), keyboard-interactive/MFA prompts, SSH agent forwarding (`-A`), and ephemeral **Local Terminal** tabs powered by `portable-pty` with automatic shell detection (PowerShell 7, Windows PowerShell, Command Prompt, Git Bash, and WSL on Windows; `$SHELL`, Zsh, Bash, and Fish on macOS/Linux).
- **Integrated Dual-Pane SFTP & Code Editor:** Side-by-side local (`This PC`) and remote panes over the active SSH connection, interactive breadcrumbs, drag-and-drop and recursive directory upload/download queue, syntax-highlighted **Quick Edit** code editor (`Ctrl+S` / `Cmd+S`, `Ctrl+F` / `Cmd+F`, fullscreen `F11`, line numbers, word wrap), Follow Terminal CWD, and privilege switching (`sudo`/`su`).
- **Native RDP Client:** Embedded IronRDP tab with clipboard sync, dynamic display resizing, TOFU certificate pinning (`rdp_known_certs.json`), local `.\username` workgroup resolution, and local drive redirection (`RDPDR`).
- **Native VNC Client:** RFB 3.3–5.0 (Raw, CopyRect, RRE, Tight, TightPNG, ZRLE), RealVNC `RA2`/`RA2_256` encryption with signature/fingerprint verification (`vnc_known_hosts.json`), `VeNCrypt`, Apple ARD, scaling modes (`Fit`, `Actual`, `Remote`), Send Keys, and two-way clipboard.
- **Encrypted Credential Vault & Migration:** Master-password encrypted `vault.dat` with configurable inactivity auto-lock timeout, in-place credential editing, delete confirmation with session usage tracking, password visibility toggle, profile storage under `%USERPROFILE%\.netshell\` (Windows) or `~/.netshell/` (macOS/Linux), plus JSON import/export and SecureCRT / MobaXterm session import.

## Workspace Layout

| Path | Description |
| --- | --- |
| `crates/remox-app` | Main GUI binary (`remox`), Slint UI, terminal renderer, and session/SFTP managers |
| `crates/remox-core` | Core domain models, session validation policies, and cryptographic helpers |
| `crates/remox-vault` | Encrypted credential vault (`vault.dat`) |
| `crates/remox-storage` | Atomic persistence for `sessions.json`, `webui.json`, `workspace.json`, and `known_hosts` |
| `crates/remox-migrate` | Profile import/export for `.netshell`, SecureCRT, MobaXterm, and Remox JSON |
| `crates/remox-platform` | OS abstractions (native dialogs, clipboard, single-instance lock, shortcuts, Windows env) |
| `crates/remox-ssh` | SSH (`russh`), SFTP v3, Telnet, and Serial/COM client |
| `crates/remox-rdp` | IronRDP client (TLS/Schannel fallback, clipboard, display control, RDPDR) |
| `crates/remox-vnc` | Native RFB client, framebuffer decoders, and RealVNC `RA2`/`RA2_256` security |
| `fixtures/migration` | Anonymous synthetic migration test fixtures (`F01`–`F10`) |
| `installer` & `tools` | Windows NSIS installer scripts, macOS one-line installer (`installer/install_macos.sh`), and macOS `.app`/`.dmg` packaging script |

## Security & Data Storage

- Session metadata, known hosts/certificates, and encrypted credentials live in `.netshell` outside the application install directory (`sessions.json`, `vault.dat`, `known_hosts`, `rdp_known_certs.json`, `vnc_known_hosts.json`, `webui.json`, `workspace.json`).
- On macOS/Linux, sensitive data files (`vault.dat`, backups, `sessions.json`, and plaintext session logs) are restricted to owner-only permissions (`0600` for files, `0700` for directories); on Windows, user-profile ACLs apply by default (avoid pointing `--data-dir` at world-readable shared folders).
- Unknown or changed SSH host keys, RealVNC server keys, and RDP certificates pause for explicit user trust before credentials are sent.
- To report a security issue, please follow [SECURITY.md](SECURITY.md).

## System Requirements

- **Windows (Tested):** Windows 10 (64-bit / x64) or Windows 11 (64-bit / x64), `x86_64` CPU; requires **Microsoft Visual C++ 2015–2022 Redistributable (x64)** ([vc_redist.x64.exe](https://aka.ms/vs/17/release/vc_redist.x64.exe)) for `MSVCP140.dll` / `VCRUNTIME140.dll` on clean machines. OpenGL GPU support optional (Remox automatically falls back to its built-in software renderer inside RDP sessions or if GPU initialization fails).
- **macOS (Tested on Apple Silicon, Unsigned):** macOS 12 (Monterey) or later, Apple Silicon (`arm64`) for prebuilt `.dmg` releases (Intel `x86_64` can be built from source). Prebuilt releases are ad-hoc signed without Apple notarization and require one-time `xattr` quarantine removal after installation.
- **Building from Source:** Stable Rust toolchain (`rustup` / `cargo`, Rust 2021 edition), Visual Studio C++ Build Tools (MSVC) on Windows or Xcode Command Line Tools on macOS.

## Installation

### Windows (x64)

- **Installer (`Remox-<version>-x64-Setup.exe`):** Per-user NSIS installer that installs Remox cleanly without administrator rights, checks for the Visual C++ runtime before setup, and offers a **Launch Remox** option when finished.
- **Portable (`Remox-<version>-x64-portable.zip`):** Extract anywhere and run `remox.exe` directly.
- **Prerequisite on clean Windows 10/11 PCs:** If `MSVCP140.dll` is not found when launching Remox (common on fresh installs without Visual Studio or other C++ apps), install the official [Microsoft Visual C++ 2015–2022 Redistributable (x64)](https://aka.ms/vs/17/release/vc_redist.x64.exe) once. The installer detects this automatically and provides a direct download prompt; portable ZIP users need to ensure it is installed.

### macOS (Apple Silicon `arm64`, Unsigned `.dmg`)

Prebuilt `.dmg` releases use **ad-hoc signing** (`codesign -dv` reports no Apple Developer certificate or Team ID, and `spctl` blocks execution by default). Because the app is not notarized with an Apple Developer ID, macOS assigns `com.apple.quarantine` to downloaded bundles and Gatekeeper will block launch until that attribute is cleared.

**Option A: One-line installer (recommended)**

Downloads the latest Apple Silicon `.dmg`, verifies `SHA256SUMS-macOS-arm64.txt`, mounts read-only, installs to `/Applications/Remox.app`, clears `com.apple.quarantine`, detaches the DMG, and launches Remox:

```bash
curl -fsSL https://raw.githubusercontent.com/haritsandrean/remox/main/installer/install_macos.sh | bash
```

Pin a specific release version:

```bash
curl -fsSL https://raw.githubusercontent.com/haritsandrean/remox/main/installer/install_macos.sh | bash -s -- --version 0.4.6
```

Install from an already-downloaded local DMG (or export `GITHUB_TOKEN` when pulling from a private repository):

```bash
./installer/install_macos.sh --dmg ~/Downloads/Remox-<version>-macOS-arm64.dmg
```

**Option B: Drag-and-drop in Finder + 1 Terminal command**

1. Open `Remox-<version>-macOS-arm64.dmg` and drag `Remox.app` into `/Applications`.
2. Clear the quarantine attribute once:
   ```bash
   xattr -dr com.apple.quarantine /Applications/Remox.app
   ```
3. Launch Remox from `/Applications` or run `open -a Remox`.

**Option C: Full Terminal installation (mount, clean copy, detach, and unquarantine)**

```bash
# 1. Attach the downloaded DMG read-only at a temporary mountpoint
MOUNT_DIR="$(mktemp -d)"
hdiutil attach -nobrowse -readonly -mountpoint "$MOUNT_DIR" ~/Downloads/Remox-<version>-macOS-arm64.dmg

# 2. Copy Remox.app cleanly into /Applications
ditto "$MOUNT_DIR/Remox.app" /Applications/Remox.app

# 3. Detach the DMG and remove the temporary mountpoint
hdiutil detach "$MOUNT_DIR"
rmdir "$MOUNT_DIR"

# 4. Remove the Gatekeeper quarantine attribute (required for ad-hoc signed builds)
xattr -dr com.apple.quarantine /Applications/Remox.app

# 5. Launch Remox
open -a Remox
```

> **Optional checksum verification:** The `SHA256SUMS-macOS-arm64.txt` file published on the Releases page can be used to verify archive integrity (`shasum -a 256 -c SHA256SUMS-macOS-arm64.txt`) and is checked automatically by `installer/install_macos.sh`.

## Building & Testing

Prerequisites: stable Rust toolchain (`rustup` / `cargo`) and native build tools for your OS.

```powershell
# Run the full unit and integration test suite
cargo test --workspace

# Build the release binary
cargo build --release -p remox-app

# Run the headless smoke test
.\target\release\remox.exe --smoke-test
```

## Release Packaging

Prebuilt **Windows x64** (`.exe` installer and portable `.zip`) and **macOS arm64** (`.dmg`) release artifacts are built automatically by [`.github/workflows/release.yml`](.github/workflows/release.yml) whenever a `v*` tag is pushed (or manually via **Actions → Release → Run workflow**).

- **Windows (NSIS Installer & Portable ZIP):** requires NSIS 3.12 placed under `build\tools\nsis-3.12\` alongside `build\tools\nsis-3.12.zip`:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\package_release.ps1
  ```
- **macOS (`.app` & `.dmg`):** must be run on macOS (Darwin):
  ```bash
  ./tools/package_macos.sh 0.4.6
  ```

See [CONTRIBUTING.md](CONTRIBUTING.md) if you would like to test on macOS or contribute improvements.
