# Third-Party Notices

The native Rust Remox desktop builds (`Remox.exe` / `Remox`) include the following third-party assets and libraries. Copyright and license terms remain with their respective holders.

## Bundled Font Assets

| Asset | Location in Package | License |
| --- | --- | --- |
| Plus Jakarta Sans | Embedded in binary & `licenses/PlusJakartaSans-OFL.txt` | SIL Open Font License 1.1; [license text](licenses/PlusJakartaSans-OFL.txt) |
| JetBrains Mono | Embedded in binary & `licenses/JetBrainsMono-OFL.txt` | SIL Open Font License 1.1; [license text](licenses/JetBrainsMono-OFL.txt) |

## Core Rust Crates

Versions and SPDX license expressions below are taken from crate metadata resolved in [Cargo.lock](Cargo.lock).

| Component / Crate | Version | Selected / Declared SPDX License |
| --- | --- | --- |
| `slint` | 1.19.1 | `GPL-3.0-only` (selected from `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`) |
| `alacritty_terminal` | 0.26.0 | `Apache-2.0` |
| `cosmic-text` | 0.19.0 | `MIT OR Apache-2.0` |
| `russh` | 0.64.0 | `Apache-2.0` |
| `pageant` | 0.2.5 | `Apache-2.0` |
| `ironrdp-session` | 0.13.0 | `MIT OR Apache-2.0` |
| `ironrdp-connector` | 0.12.0 | `MIT OR Apache-2.0` |
| `ironrdp-tls` | 0.3.0 | `MIT OR Apache-2.0` |
| `ironrdp-rdpdr` | 0.9.1 | `MIT OR Apache-2.0` |
| `ironrdp-rdpdr-native` | 0.9.1 | `MIT OR Apache-2.0` |
| `ironrdp-rdpsnd` | 0.11.1 | `MIT OR Apache-2.0` |
| `sspi` | 0.23.0 | `MIT OR Apache-2.0` |
| `rustls` | 0.23.47 | `Apache-2.0 OR ISC OR MIT` |
| `ring` | 0.17.14 | `Apache-2.0 AND ISC` |
| `tokio` | 1.54.1 | `MIT` |
| `tokio-native-tls` | 0.3.1 | `MIT` |
| `schannel` | 0.1.30 | `MIT` |
| `fernet` | 0.2.2 | `MPL-2.0` |
| `serialport` | 4.10.1 | `MPL-2.0` |
| `portable-pty` | 0.9.0 | `MIT` |
| `arboard` | 3.7.0 | `MIT OR Apache-2.0` |
| `flate2` | 1.1.11 | `MIT OR Apache-2.0` |
| `zune-jpeg` | 0.5.15 | `MIT OR Apache-2.0 OR Zlib` |

## Distribution Notes

- All transitive dependencies compiled into the release binary are recorded in [Cargo.lock](Cargo.lock).
- Packaged distributions include the bundled font license texts in `licenses/`.
- The Windows NSIS installer cleans up legacy `_internal/` runtime files from earlier PyQt6 builds during in-place upgrades while leaving `%USERPROFILE%\.netshell` untouched.
