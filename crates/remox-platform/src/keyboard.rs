//! Pemetaan tombol fisik independen-UI untuk shortcut terminal (`Ctrl+Shift`) dan scancode PS/2 RDP.

/// Representasi tombol fisik standar yang dipetakan dari `winit` atau backend lain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhysicalKey {
    Char(char),
    Digit(u8),
    Enter,
    Tab,
    Backspace,
    Escape,
    Space,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
    ShiftLeft,
    ShiftRight,
    ControlLeft,
    ControlRight,
    AltLeft,
    AltRight,
    SuperLeft,
    SuperRight,
    CapsLock,
    NumLock,
    ScrollLock,
    PrintScreen,
    ContextMenu,
    IntlBackslash,
    Numpad(u8),
    NumpadDecimal,
    NumpadAdd,
    NumpadSubtract,
    NumpadMultiply,
    NumpadDivide,
    NumpadEnter,
    Minus,
    Equal,
    BracketLeft,
    BracketRight,
    Backslash,
    Semicolon,
    Quote,
    Backquote,
    Comma,
    Period,
    Slash,
}

/// Aksi tingkat aplikasi pada shortcut allowlist Remox (`HANDOFF.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppShortcut {
    Copy,
    Paste,
    Palette,
    NewTab,
    CloseTab,
    Broadcast,
    QuickConnect,
    Find,
    NextTab,
    PrevTab,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    Settings,
}

/// Keputusan apakah keystroke ditangani shell UI atau diteruskan ke sesi remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDecision {
    App(AppShortcut),
    PassToRemote,
}

/// Terapkan aturan allowlist §6: `Ctrl+Shift+C/V/P/T/Q/F` & `Ctrl(+Shift)+Tab` milik aplikasi,
/// serta shortcut `Cmd` (`super_key`) ketika berjalan di macOS.
/// `Ctrl+W`, `Ctrl+F`, `Ctrl+O`, `Ctrl+C`, dan `Escape` selalu lolos ke sesi SSH (`nano`/`htop`).
pub fn classify_terminal_shortcut(
    ctrl: bool,
    shift: bool,
    alt: bool,
    key: PhysicalKey,
) -> KeyDecision {
    classify_terminal_shortcut_with_super(ctrl, shift, alt, false, key)
}

/// Variasi pemetaan shortcut terminal dengan dukungan tombol `Cmd` (`super_key`) di macOS.
pub fn classify_terminal_shortcut_with_super(
    ctrl: bool,
    shift: bool,
    alt: bool,
    super_key: bool,
    key: PhysicalKey,
) -> KeyDecision {
    classify_terminal_shortcut_platform(
        ctrl,
        shift,
        alt,
        super_key,
        key,
        cfg!(target_os = "macos"),
    )
}

fn classify_terminal_shortcut_platform(
    ctrl: bool,
    shift: bool,
    alt: bool,
    super_key: bool,
    key: PhysicalKey,
    is_macos: bool,
) -> KeyDecision {
    if is_macos && super_key && !ctrl && !alt {
        return match (shift, key) {
            (false, PhysicalKey::Char(c)) => match c.to_ascii_uppercase() {
                'C' => KeyDecision::App(AppShortcut::Copy),
                'V' => KeyDecision::App(AppShortcut::Paste),
                'F' => KeyDecision::App(AppShortcut::Find),
                'T' => KeyDecision::App(AppShortcut::NewTab),
                'W' => KeyDecision::App(AppShortcut::CloseTab),
                _ => KeyDecision::PassToRemote,
            },
            (true, PhysicalKey::Char(c)) => match c.to_ascii_uppercase() {
                'P' => KeyDecision::App(AppShortcut::Palette),
                'Q' => KeyDecision::App(AppShortcut::QuickConnect),
                'B' => KeyDecision::App(AppShortcut::Broadcast),
                _ => KeyDecision::PassToRemote,
            },
            (true, PhysicalKey::BracketRight) => KeyDecision::App(AppShortcut::NextTab),
            (true, PhysicalKey::BracketLeft) => KeyDecision::App(AppShortcut::PrevTab),
            (_, PhysicalKey::Equal | PhysicalKey::NumpadAdd) => {
                KeyDecision::App(AppShortcut::ZoomIn)
            }
            (_, PhysicalKey::Minus | PhysicalKey::NumpadSubtract) => {
                KeyDecision::App(AppShortcut::ZoomOut)
            }
            (_, PhysicalKey::Digit(0) | PhysicalKey::Numpad(0)) => {
                KeyDecision::App(AppShortcut::ZoomReset)
            }
            (false, PhysicalKey::Comma) => KeyDecision::App(AppShortcut::Settings),
            _ => KeyDecision::PassToRemote,
        };
    }

    if !ctrl || alt {
        return KeyDecision::PassToRemote;
    }

    match (shift, key) {
        (true, PhysicalKey::Char(c)) => match c.to_ascii_uppercase() {
            'C' => KeyDecision::App(AppShortcut::Copy),
            'V' => KeyDecision::App(AppShortcut::Paste),
            'P' => KeyDecision::App(AppShortcut::Palette),
            'T' => KeyDecision::App(AppShortcut::NewTab),
            'W' => KeyDecision::App(AppShortcut::CloseTab),
            'Q' => KeyDecision::App(AppShortcut::QuickConnect),
            'F' => KeyDecision::App(AppShortcut::Find),
            'B' => KeyDecision::App(AppShortcut::Broadcast),
            _ => KeyDecision::PassToRemote,
        },
        (true, PhysicalKey::Equal) | (_, PhysicalKey::NumpadAdd) => {
            KeyDecision::App(AppShortcut::ZoomIn)
        }
        (true, PhysicalKey::Minus) | (_, PhysicalKey::NumpadSubtract) => {
            KeyDecision::App(AppShortcut::ZoomOut)
        }
        (true, PhysicalKey::Digit(0)) | (_, PhysicalKey::Numpad(0)) => {
            KeyDecision::App(AppShortcut::ZoomReset)
        }
        (false, PhysicalKey::Tab) => KeyDecision::App(AppShortcut::NextTab),
        (true, PhysicalKey::Tab) => KeyDecision::App(AppShortcut::PrevTab),
        (false, PhysicalKey::Comma) => KeyDecision::App(AppShortcut::Settings),
        _ => KeyDecision::PassToRemote,
    }
}

/// Konversi input keyboard terminal menjadi urutan byte VT/xterm untuk dikirim ke PTY SSH.
pub fn terminal_key_to_bytes(
    key: PhysicalKey,
    text: Option<&str>,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<Vec<u8>> {
    if ctrl && !alt {
        match key {
            PhysicalKey::Char(c) => {
                let upper = c.to_ascii_uppercase();
                if upper.is_ascii_uppercase() {
                    return Some(vec![(upper as u8) - b'A' + 1]);
                }
            }
            PhysicalKey::Space => return Some(vec![0x00]),
            PhysicalKey::BracketLeft => return Some(vec![0x1B]),
            PhysicalKey::Backslash => return Some(vec![0x1C]),
            PhysicalKey::BracketRight => return Some(vec![0x1D]),
            PhysicalKey::Minus => return Some(vec![0x1F]),
            _ => {}
        }
    }

    let fixed: Option<&[u8]> = match key {
        PhysicalKey::Enter | PhysicalKey::NumpadEnter => Some(b"\r"),
        PhysicalKey::Tab => Some(if shift { b"\x1b[Z" } else { b"\t" }),
        PhysicalKey::Backspace => Some(b"\x7f"),
        PhysicalKey::Escape => Some(b"\x1b"),
        PhysicalKey::ArrowUp => Some(b"\x1b[A"),
        PhysicalKey::ArrowDown => Some(b"\x1b[B"),
        PhysicalKey::ArrowRight => Some(b"\x1b[C"),
        PhysicalKey::ArrowLeft => Some(b"\x1b[D"),
        PhysicalKey::Home => Some(b"\x1b[H"),
        PhysicalKey::End => Some(b"\x1b[F"),
        PhysicalKey::Insert => Some(b"\x1b[2~"),
        PhysicalKey::Delete => Some(b"\x1b[3~"),
        PhysicalKey::PageUp => Some(b"\x1b[5~"),
        PhysicalKey::PageDown => Some(b"\x1b[6~"),
        PhysicalKey::F(1) => Some(b"\x1bOP"),
        PhysicalKey::F(2) => Some(b"\x1bOQ"),
        PhysicalKey::F(3) => Some(b"\x1bOR"),
        PhysicalKey::F(4) => Some(b"\x1bOS"),
        PhysicalKey::F(5) => Some(b"\x1b[15~"),
        PhysicalKey::F(6) => Some(b"\x1b[17~"),
        PhysicalKey::F(7) => Some(b"\x1b[18~"),
        PhysicalKey::F(8) => Some(b"\x1b[19~"),
        PhysicalKey::F(9) => Some(b"\x1b[20~"),
        PhysicalKey::F(10) => Some(b"\x1b[21~"),
        PhysicalKey::F(11) => Some(b"\x1b[23~"),
        PhysicalKey::F(12) => Some(b"\x1b[24~"),
        _ => None,
    };

    if let Some(seq) = fixed {
        if alt {
            let mut out = Vec::with_capacity(seq.len() + 1);
            out.push(0x1B);
            out.extend_from_slice(seq);
            return Some(out);
        }
        return Some(seq.to_vec());
    }

    if let Some(s) = text {
        if !s.is_empty() && !s.chars().all(|c| c.is_control()) {
            let mut out = Vec::new();
            if alt {
                out.push(0x1B);
            }
            out.extend_from_slice(s.as_bytes());
            return Some(out);
        }
    }

    None
}

/// Peta tombol fisik ke PS/2 Set-1 scancode `(scancode, extended_e0)` untuk IronRDP.
pub fn physical_key_to_rdp_scancode(key: PhysicalKey) -> Option<(u16, bool)> {
    const ALPHA_SCANCODES: [(char, u16); 26] = [
        ('A', 0x1E), ('B', 0x30), ('C', 0x2E), ('D', 0x20), ('E', 0x12),
        ('F', 0x21), ('G', 0x22), ('H', 0x23), ('I', 0x17), ('J', 0x24),
        ('K', 0x25), ('L', 0x26), ('M', 0x32), ('N', 0x31), ('O', 0x18),
        ('P', 0x19), ('Q', 0x10), ('R', 0x13), ('S', 0x1F), ('T', 0x14),
        ('U', 0x16), ('V', 0x2F), ('W', 0x11), ('X', 0x2D), ('Y', 0x15),
        ('Z', 0x2C),
    ];

    match key {
        PhysicalKey::Char(c) => {
            let upper = c.to_ascii_uppercase();
            ALPHA_SCANCODES
                .iter()
                .find(|(ch, _)| *ch == upper)
                .map(|(_, code)| (*code, false))
        }
        PhysicalKey::Digit(d) => match d {
            1..=9 => Some((0x01 + u16::from(d), false)),
            0 => Some((0x0B, false)),
            _ => None,
        },
        PhysicalKey::Escape => Some((0x01, false)),
        PhysicalKey::Minus => Some((0x0C, false)),
        PhysicalKey::Equal => Some((0x0D, false)),
        PhysicalKey::Backspace => Some((0x0E, false)),
        PhysicalKey::Tab => Some((0x0F, false)),
        PhysicalKey::BracketLeft => Some((0x1A, false)),
        PhysicalKey::BracketRight => Some((0x1B, false)),
        PhysicalKey::Enter => Some((0x1C, false)),
        PhysicalKey::ControlLeft => Some((0x1D, false)),
        PhysicalKey::ControlRight => Some((0x1D, true)),
        PhysicalKey::Semicolon => Some((0x27, false)),
        PhysicalKey::Quote => Some((0x28, false)),
        PhysicalKey::Backquote => Some((0x29, false)),
        PhysicalKey::ShiftLeft => Some((0x2A, false)),
        PhysicalKey::Backslash => Some((0x2B, false)),
        PhysicalKey::Comma => Some((0x33, false)),
        PhysicalKey::Period => Some((0x34, false)),
        PhysicalKey::Slash => Some((0x35, false)),
        PhysicalKey::ShiftRight => Some((0x36, false)),
        PhysicalKey::AltLeft => Some((0x38, false)),
        PhysicalKey::AltRight => Some((0x38, true)),
        PhysicalKey::Space => Some((0x39, false)),
        PhysicalKey::CapsLock => Some((0x3A, false)),
        PhysicalKey::NumLock => Some((0x45, true)),
        PhysicalKey::ScrollLock => Some((0x46, false)),
        PhysicalKey::PrintScreen => Some((0x37, true)),
        PhysicalKey::ContextMenu => Some((0x5D, true)),
        PhysicalKey::IntlBackslash => Some((0x56, false)),
        PhysicalKey::Numpad(d) => match d {
            0 => Some((0x52, false)),
            1 => Some((0x4F, false)),
            2 => Some((0x50, false)),
            3 => Some((0x51, false)),
            4 => Some((0x4B, false)),
            5 => Some((0x4C, false)),
            6 => Some((0x4D, false)),
            7 => Some((0x47, false)),
            8 => Some((0x48, false)),
            9 => Some((0x49, false)),
            _ => None,
        },
        PhysicalKey::NumpadDecimal => Some((0x53, false)),
        PhysicalKey::NumpadAdd => Some((0x4E, false)),
        PhysicalKey::NumpadSubtract => Some((0x4A, false)),
        PhysicalKey::NumpadMultiply => Some((0x37, false)),
        PhysicalKey::NumpadDivide => Some((0x35, true)),
        PhysicalKey::NumpadEnter => Some((0x1C, true)),
        PhysicalKey::F(n @ 1..=10) => Some((0x3A + u16::from(n), false)),
        PhysicalKey::F(11) => Some((0x57, false)),
        PhysicalKey::F(12) => Some((0x58, false)),
        PhysicalKey::Home => Some((0x47, true)),
        PhysicalKey::ArrowUp => Some((0x48, true)),
        PhysicalKey::PageUp => Some((0x49, true)),
        PhysicalKey::ArrowLeft => Some((0x4B, true)),
        PhysicalKey::ArrowRight => Some((0x4D, true)),
        PhysicalKey::End => Some((0x4F, true)),
        PhysicalKey::ArrowDown => Some((0x50, true)),
        PhysicalKey::PageDown => Some((0x51, true)),
        PhysicalKey::Insert => Some((0x52, true)),
        PhysicalKey::Delete => Some((0x53, true)),
        PhysicalKey::SuperLeft => Some((0x5B, true)),
        PhysicalKey::SuperRight => Some((0x5C, true)),
        PhysicalKey::F(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_allowlist_protects_remote_ctrl_keys() {
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Char('c')),
            KeyDecision::App(AppShortcut::Copy)
        );
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Char('v')),
            KeyDecision::App(AppShortcut::Paste)
        );
        assert_eq!(
            classify_terminal_shortcut(true, false, false, PhysicalKey::Tab),
            KeyDecision::App(AppShortcut::NextTab)
        );

        // Plain Ctrl+W / Ctrl+F / Ctrl+O / Ctrl+C / Escape must reach remote shell/editor.
        for key in [
            PhysicalKey::Char('w'),
            PhysicalKey::Char('f'),
            PhysicalKey::Char('o'),
            PhysicalKey::Char('c'),
            PhysicalKey::Minus,
        ] {
            assert_eq!(
                classify_terminal_shortcut(true, false, false, key),
                KeyDecision::PassToRemote
            );
        }
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Equal),
            KeyDecision::App(AppShortcut::ZoomIn)
        );
        assert_eq!(
            classify_terminal_shortcut(true, false, false, PhysicalKey::NumpadAdd),
            KeyDecision::App(AppShortcut::ZoomIn)
        );
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Minus),
            KeyDecision::App(AppShortcut::ZoomOut)
        );
        assert_eq!(
            classify_terminal_shortcut(true, false, false, PhysicalKey::NumpadSubtract),
            KeyDecision::App(AppShortcut::ZoomOut)
        );
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Digit(0)),
            KeyDecision::App(AppShortcut::ZoomReset)
        );
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Char('w')),
            KeyDecision::App(AppShortcut::CloseTab)
        );
        assert_eq!(
            classify_terminal_shortcut(true, true, false, PhysicalKey::Char('b')),
            KeyDecision::App(AppShortcut::Broadcast)
        );
        // Plain Ctrl+B must stay PassToRemote (tmux prefix).
        assert_eq!(
            classify_terminal_shortcut(true, false, false, PhysicalKey::Char('b')),
            KeyDecision::PassToRemote
        );
        assert_eq!(
            classify_terminal_shortcut(true, false, false, PhysicalKey::Numpad(0)),
            KeyDecision::App(AppShortcut::ZoomReset)
        );
        assert_eq!(
            classify_terminal_shortcut(false, false, false, PhysicalKey::Escape),
            KeyDecision::PassToRemote
        );
    }

    #[test]
    fn terminal_bytes_encode_ctrl_and_escape_cleanly() {
        assert_eq!(
            terminal_key_to_bytes(PhysicalKey::Char('c'), None, true, false, false).as_deref(),
            Some(&[0x03][..])
        );
        assert_eq!(
            terminal_key_to_bytes(PhysicalKey::ArrowUp, None, false, false, false).as_deref(),
            Some(&b"\x1b[A"[..])
        );
        assert_eq!(
            terminal_key_to_bytes(PhysicalKey::Escape, None, false, false, false).as_deref(),
            Some(&[0x1B][..])
        );
    }

    #[test]
    fn rdp_scancode_maps_win_and_extended_arrows() {
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::SuperLeft), Some((0x5B, true)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::ArrowUp), Some((0x48, true)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::AltRight), Some((0x38, true)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::Char('a')), Some((0x1E, false)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::Numpad(5)), Some((0x4C, false)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::NumpadEnter), Some((0x1C, true)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::ContextMenu), Some((0x5D, true)));
        assert_eq!(physical_key_to_rdp_scancode(PhysicalKey::IntlBackslash), Some((0x56, false)));
    }

    #[test]
    fn macos_cmd_shortcuts_work_while_ctrl_c_passes_through() {
        assert_eq!(
            classify_terminal_shortcut_platform(false, false, false, true, PhysicalKey::Char('c'), true),
            KeyDecision::App(AppShortcut::Copy)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, false, false, true, PhysicalKey::Char('v'), true),
            KeyDecision::App(AppShortcut::Paste)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, true, false, true, PhysicalKey::Char('p'), true),
            KeyDecision::App(AppShortcut::Palette)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, true, false, true, PhysicalKey::BracketRight, true),
            KeyDecision::App(AppShortcut::NextTab)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, false, false, true, PhysicalKey::Equal, true),
            KeyDecision::App(AppShortcut::ZoomIn)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, false, false, true, PhysicalKey::Char('w'), true),
            KeyDecision::App(AppShortcut::CloseTab)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(false, true, false, true, PhysicalKey::Char('b'), true),
            KeyDecision::App(AppShortcut::Broadcast)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(true, false, false, false, PhysicalKey::Char('b'), true),
            KeyDecision::PassToRemote
        );
        // Ctrl+C dan Ctrl+W pada macOS tetap diteruskan ke shell SSH.
        assert_eq!(
            classify_terminal_shortcut_platform(true, false, false, false, PhysicalKey::Char('c'), true),
            KeyDecision::PassToRemote
        );
        assert_eq!(
            classify_terminal_shortcut_platform(true, false, false, false, PhysicalKey::Char('w'), true),
            KeyDecision::PassToRemote
        );
        // Cmd+, di macOS dan Ctrl+, di non-macOS membuka Settings.
        assert_eq!(
            classify_terminal_shortcut_platform(false, false, false, true, PhysicalKey::Comma, true),
            KeyDecision::App(AppShortcut::Settings)
        );
        assert_eq!(
            classify_terminal_shortcut_platform(true, false, false, false, PhysicalKey::Comma, false),
            KeyDecision::App(AppShortcut::Settings)
        );
    }
}
