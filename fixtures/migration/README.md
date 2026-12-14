# Remox Synthetic Migration Fixtures

This directory contains 10 anonymous synthetic test fixture sets (`F01` through `F10`) used to validate profile loading, error recovery, vault decryption, and export compatibility.

## Test Data Policy

- All files use only RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 2606 reserved test domains (`*.example.test`), and a non-secret synthetic test passphrase (`remox-synthetic-master-2026` in `manifest.json`).
- No production credentials, internal hostnames, or real private key blocks are present in this directory.
- Integration tests copy fixtures into temporary directories before running so the source files remain unmodified.

## Fixture Overview

| ID | Directory | Scenario Covered |
|---|---|---|
| F01 | `F01_baseline_complete/` | Complete profile covering all protocols (`ssh`, `rdp`, `vnc`, `serial`, `telnet`), `vault.dat`, `known_hosts`, `vnc_known_hosts.json`, `rdp_server_names.json`, `webui.json`, `workspace.json`, and `render.txt`. |
| F02 | `F02_legacy_array_v0/` | Legacy JSON array `sessions.json` format without `folders` or stable `id` fields. |
| F03 | `F03_mixed_secrets_su/` | Mix of `credential_id`, inline `enc_password`, and `su` elevation with `enc_root_password`. |
| F04 | `F04_partial_corrupt_sessions/` | 10 session entries (8 valid, 1 malformed at read boundary, 1 failing schema validation). |
| F05 | `F05_vault_damaged_vs_wrong_pw/` | `damaged/` (`vault.dat` truncated + healthy `vault.dat.bak`) vs `valid/` to distinguish corrupt vault files from wrong master passwords. |
| F06 | `F06_known_hosts_mixed/` | `known_hosts` with port 22, `[host]:2222`, comments, blank lines, and malformed entries. |
| F07 | `F07_vnc_and_rdp_names/` | SHA-256 pinning for `vnc_known_hosts.json` (`vnc_blob_fingerprint` and `realvnc_signature`) plus sanitization for `rdp_server_names.json`. |
| F08 | `F08_webui_cross_os/` | Full `webui.json` including theme, snippets, favorites, recent sessions, and Windows `logDir` path handling. |
| F09 | `F09_workspace_orphaned_refs/` | `workspace.json` containing deleted `session.id` references and index clamping (`active`/`splitIndex`). |
| F10 | `F10_roundtrip_backcompat/` | Round-trip compatibility contract for session and credential export/import. |

## Verification

Run the migration integration suite from the repository root:

```powershell
cargo test -p remox-migrate
```
