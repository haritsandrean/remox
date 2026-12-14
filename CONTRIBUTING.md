# Contributing

Thank you for your interest in contributing to Remox. For major behavioral or protocol changes, please open an issue first so the scope is clear. For security issues, follow [SECURITY.md](SECURITY.md) and do not open public issues containing exploit details.

## Development Workflow

1. Create a branch from the latest `main` and keep changes focused on the issue being addressed.
2. Ensure all workspace tests, the release build, and the smoke test pass before opening a pull request:
   ```powershell
   cargo test --workspace
   cargo build --release -p remox-app
   .\target\release\remox.exe --smoke-test
   ```
3. For changes to the UI, terminal renderer, or protocol clients (SSH, SFTP, RDP, VNC, Telnet, Serial), test against an appropriate target and document what was verified.
4. Call out any impact on `.netshell` data compatibility, credential security, accessibility, or dark/light themes when relevant.
5. Never commit real credentials, internal hostnames/IPs, production session logs, or build artifacts (`target/`, `build/`).

New or updated crate dependencies must be compatible with `GPL-3.0-only` and documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
