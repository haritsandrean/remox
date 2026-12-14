# Remox

**Remox** is a free, open-source, native **Rust** and **Slint** desktop connection manager built as a lightweight alternative to **SecureCRT** and **MobaXterm**. It brings **SSH**, **SFTP**, **RDP**, **VNC**, **Telnet**, and **Serial/COM** sessions together in a single workspace.

> **Why this exists:** Remox was built with the simple hope of helping people who are looking for a capable open-source alternative to SecureCRT and MobaXterm.
>
> **How it was built:** This project was developed through **vibe coding** using **Claude Code**, **Codex (ChatGPT)**, and **Antigravity (Gemini)**.

> **Platform Status (Important):**
> - **Windows x64:** Actively tested on real hosts, packaged as a per-user NSIS installer (`Setup.exe`) and portable ZIP.
> - **macOS:** Build and packaging scripts (`tools/package_macos.sh`) and platform bindings are included, **but a macOS release has not been tested on an actual macOS machine yet**. Community testing, bug reports, and pull requests for macOS are welcome.

Licensed under [GPL-3.0-only](LICENSE). Third-party crates and bundled font licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Screenshots

*(All screenshots below are rendered using synthetic test data.)*

### SSH Terminal Workspace (Dark Theme)
![SSH Terminal Dark Mode](docs/screenshots/ssh-terminal-dark.png)

### Dual-Pane SFTP Client
![SFTP Dual-Pane Workspace](docs/screenshots/sftp-dual-pane.png)

### Session Workspace (Light Theme)
![Workspace Light Mode](docs/screenshots/workspace-light-mode.png)

## Features

- **Session & Workspace Management:** Folder organization, Favorites, Recent sessions, live search, Quick Connect, Command Palette (`Ctrl+Shift+P`), dark and light themes, split terminal views, focus mode, and workspace tab recovery.
- **SSH, Telnet & Serial/COM:** GPU/software terminal emulator powered by `alacritty_terminal`, optional session logging, root/device elevation (`sudo`, `su`, `enable`), Telnet/network device auto-login, per-session OpenSSH `-o` algorithm overrides (`KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, `MACs`), keyboard-interactive/MFA prompts, and SSH agent forwarding (`-A`).
- **Integrated Dual-Pane SFTP:** Side-by-side local (`This PC`) and remote panes over the active SSH connection, interactive breadcrumbs, recursive directory upload/download queue, Follow Terminal CWD, and privilege switching (`sudo`/`su`).
- **Native RDP Client:** Embedded IronRDP tab with clipboard sync, dynamic display resizing, TOFU certificate pinning (`rdp_known_certs.json`), local `.\username` workgroup resolution, and local drive redirection (`RDPDR`).
- **Native VNC Client:** RFB 3.3–5.0 (Raw, CopyRect, RRE, Tight, TightPNG, ZRLE), RealVNC `RA2`/`RA2_256` encryption with signature/fingerprint verification (`vnc_known_hosts.json`), `VeNCrypt`, Apple ARD, scaling modes (`Fit`, `Actual`, `Remote`), Send Keys, and two-way clipboard.
- **Encrypted Credential Vault & Migration:** Master-password encrypted `vault.dat` and profile storage under `%USERPROFILE%\.netshell\` (Windows) or `~/.netshell/` (macOS/Linux), plus JSON import/export and SecureCRT / MobaXterm session import.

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
| `installer` & `tools` | Windows NSIS installer scripts and macOS `.app`/`.dmg` packaging script |

## Security & Data Storage

- Session metadata, known hosts/certificates, and encrypted credentials live in `.netshell` outside the application install directory (`sessions.json`, `vault.dat`, `known_hosts`, `rdp_known_certs.json`, `vnc_known_hosts.json`, `webui.json`, `workspace.json`).
- Unknown or changed SSH host keys, RealVNC server keys, and RDP certificates pause for explicit user trust before credentials are sent.
- To report a security issue, please follow [SECURITY.md](SECURITY.md).

## System Requirements

- **Windows (Tested):** Windows 10 (64-bit / x64) or Windows 11 (64-bit / x64), `x86_64` CPU; OpenGL GPU support optional (Remox automatically falls back to its built-in software renderer inside RDP sessions or if GPU initialization fails).
- **macOS (Untested):** macOS 12 (Monterey) or later, Apple Silicon (`arm64`) for prebuilt `.dmg` releases (Intel `x86_64` can be built from source). Note that macOS builds have not been tested on physical macOS hardware yet.
- **Building from Source:** Stable Rust toolchain (`rustup` / `cargo`, Rust 2021 edition), Visual Studio C++ Build Tools (MSVC) on Windows or Xcode Command Line Tools on macOS.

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
- **macOS (`.app` & `.dmg` — untested on real macOS hardware):** must be run on macOS (Darwin):
  ```bash
  ./tools/package_macos.sh 0.1.0-beta.1
  ```

See [CONTRIBUTING.md](CONTRIBUTING.md) if you would like to test on macOS or contribute improvements.
