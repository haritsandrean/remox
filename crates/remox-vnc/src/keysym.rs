//! Pemetaan PhysicalKey dan teks ke X11 KeySym untuk pesan KeyEvent RFB.

use remox_platform::PhysicalKey;

pub const KEYSYM_CTRL_L: u32 = 0xFFE3;
pub const KEYSYM_ALT_L: u32 = 0xFFE9;
pub const KEYSYM_DELETE: u32 = 0xFFFF;
pub const KEYSYM_SUPER_L: u32 = 0xFFEB;
pub const KEYSYM_TAB: u32 = 0xFF09;
pub const KEYSYM_PRINT: u32 = 0xFF61;

/// Konversi karakter Unicode menjadi X11 KeySym (ASCII/Latin-1 langsung, Unicode lain `0x0100_0000 | cp`).
pub fn char_to_x11_keysym(ch: char) -> Option<u32> {
    let cp = ch as u32;
    if (0x20..=0x7E).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
        Some(cp)
    } else if cp > 0xFF {
        Some(0x0100_0000 | cp)
    } else {
        None
    }
}

fn text_first_keysym(text: Option<&str>) -> Option<u32> {
    let t = text?;
    let ch = t.chars().find(|ch| !ch.is_control())?;
    char_to_x11_keysym(ch)
}

/// Konversi `PhysicalKey` dan string teks opsional menjadi X11 KeySym.
pub fn physical_key_to_x11_keysym(pk: PhysicalKey, text: Option<&str>) -> Option<u32> {
    match pk {
        PhysicalKey::Enter | PhysicalKey::NumpadEnter => Some(0xFF0D),
        PhysicalKey::Backspace => Some(0xFF08),
        PhysicalKey::Tab => Some(0xFF09),
        PhysicalKey::Escape => Some(0xFF1B),
        PhysicalKey::Delete => Some(0xFFFF),
        PhysicalKey::Insert => Some(0xFF63),
        PhysicalKey::Home => Some(0xFF50),
        PhysicalKey::End => Some(0xFF57),
        PhysicalKey::PageUp => Some(0xFF55),
        PhysicalKey::PageDown => Some(0xFF56),
        PhysicalKey::ArrowLeft => Some(0xFF51),
        PhysicalKey::ArrowUp => Some(0xFF52),
        PhysicalKey::ArrowRight => Some(0xFF53),
        PhysicalKey::ArrowDown => Some(0xFF54),
        PhysicalKey::ShiftLeft => Some(0xFFE1),
        PhysicalKey::ShiftRight => Some(0xFFE2),
        PhysicalKey::ControlLeft => Some(0xFFE3),
        PhysicalKey::ControlRight => Some(0xFFE4),
        PhysicalKey::AltLeft => Some(0xFFE9),
        PhysicalKey::AltRight => Some(0xFFEA),
        PhysicalKey::SuperLeft => Some(0xFFEB),
        PhysicalKey::SuperRight => Some(0xFFEC),
        PhysicalKey::CapsLock => Some(0xFFE5),
        PhysicalKey::NumLock => Some(0xFF7F),
        PhysicalKey::ScrollLock => Some(0xFF14),
        PhysicalKey::PrintScreen => Some(KEYSYM_PRINT),
        PhysicalKey::ContextMenu => Some(0xFF67),
        PhysicalKey::Space => Some(0x0020),
        PhysicalKey::F(n) if (1..=24).contains(&n) => Some(0xFFBE + u32::from(n - 1)),
        PhysicalKey::F(_) => None,
        PhysicalKey::Numpad(d) if d <= 9 => Some(0xFFB0 + u32::from(d)),
        PhysicalKey::Numpad(_) => None,
        PhysicalKey::NumpadDecimal => Some(0xFFAE),
        PhysicalKey::NumpadAdd => Some(0xFFAB),
        PhysicalKey::NumpadSubtract => Some(0xFFAD),
        PhysicalKey::NumpadMultiply => Some(0xFFAA),
        PhysicalKey::NumpadDivide => Some(0xFFAF),
        PhysicalKey::Char(c) => text_first_keysym(text)
            .or_else(|| char_to_x11_keysym(c.to_ascii_lowercase()))
            .or_else(|| char_to_x11_keysym(c)),
        PhysicalKey::Digit(d) if d <= 9 => {
            text_first_keysym(text).or(Some(u32::from(b'0' + d)))
        }
        PhysicalKey::Digit(_) => None,
        PhysicalKey::Minus => text_first_keysym(text).or(Some(u32::from(b'-'))),
        PhysicalKey::Equal => text_first_keysym(text).or(Some(u32::from(b'='))),
        PhysicalKey::BracketLeft => text_first_keysym(text).or(Some(u32::from(b'['))),
        PhysicalKey::BracketRight => text_first_keysym(text).or(Some(u32::from(b']'))),
        PhysicalKey::Backslash | PhysicalKey::IntlBackslash => {
            text_first_keysym(text).or(Some(u32::from(b'\\')))
        }
        PhysicalKey::Semicolon => text_first_keysym(text).or(Some(u32::from(b';'))),
        PhysicalKey::Quote => text_first_keysym(text).or(Some(u32::from(b'\''))),
        PhysicalKey::Backquote => text_first_keysym(text).or(Some(u32::from(b'`'))),
        PhysicalKey::Comma => text_first_keysym(text).or(Some(u32::from(b','))),
        PhysicalKey::Period => text_first_keysym(text).or(Some(u32::from(b'.'))),
        PhysicalKey::Slash => text_first_keysym(text).or(Some(u32::from(b'/'))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_printable_shifted_punctuation_and_special_keys() {
        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::Digit(1), Some("!")), Some(b'!' as u32));
        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::Digit(1), None), Some(b'1' as u32));
        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::Slash, Some("?")), Some(b'?' as u32));
        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::CapsLock, None), Some(0xFFE5));
        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::Numpad(5), None), Some(0xFFB5));
    }
}
