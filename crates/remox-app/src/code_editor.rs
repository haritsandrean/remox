//! Enterprise live syntax-highlighted code editor engine (Opsi B) untuk SFTP Quick View / Edit.
//! Menyediakan deteksi bahasa otomatis, pewarnaan sintaks real-time, line numbers, undo/redo,
//! word-wrap/horizontal scroll, find bar, seleksi mouse/keyboard, dan rasterizer Subpixel LCD.

use cosmic_text::{
    Attrs, Buffer, CacheKeyFlags, Family, FontSystem, Hinting, Metrics, Shaping, SwashCache,
    SwashContent, Weight,
};
use slint::{Rgba8Pixel, SharedPixelBuffer};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;
use swash::scale::{Render, ScaleContext, Source, StrikeWith};
use swash::zeno::{Format, Vector};

use crate::term_render::uses_subpixel_lcd;

const JETBRAINS_MONO_TTF: &[u8] = include_bytes!("../assets/JetBrainsMono.ttf");
const MAX_UNDO_HISTORY: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyntaxLang {
    Yaml,
    Json,
    Toml,
    IniConf,
    Env,
    Shell,
    Python,
    Sql,
    XmlHtml,
    Rust,
    JsTs,
    Log,
    #[default]
    Plain,
}

impl SyntaxLang {
    pub fn detect(file_name: &str, first_line: &str) -> Self {
        let base = file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_name)
            .trim()
            .to_ascii_lowercase();

        if base == ".env" || base.starts_with(".env.") || base.ends_with(".env") {
            return Self::Env;
        }
        if matches!(
            base.as_str(),
            "dockerfile"
                | "makefile"
                | "hosts"
                | "fstab"
                | "crontab"
                | ".bashrc"
                | ".bash_profile"
                | ".zshrc"
                | ".zprofile"
                | ".profile"
        ) {
            return Self::Shell;
        }
        if matches!(
            base.as_str(),
            "sshd_config" | "ssh_config" | "nginx.conf" | "my.cnf" | "smb.conf"
        ) {
            return Self::IniConf;
        }

        if let Some((_, ext)) = base.rsplit_once('.') {
            match ext {
                "yml" | "yaml" => return Self::Yaml,
                "json" | "jsonc" | "geojson" => return Self::Json,
                "toml" => return Self::Toml,
                "ini" | "conf" | "cfg" | "cnf" | "service" | "socket" | "timer"
                | "target" | "mount" | "properties" | "rules" | "repo" => {
                    return Self::IniConf
                }
                "sh" | "bash" | "zsh" | "ksh" | "fish" => return Self::Shell,
                "py" | "pyi" | "pyw" => return Self::Python,
                "sql" | "ddl" | "dml" => return Self::Sql,
                "xml" | "html" | "htm" | "svg" | "plist" | "xhtml" => return Self::XmlHtml,
                "rs" => return Self::Rust,
                "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "css" | "scss" => {
                    return Self::JsTs
                }
                "log" | "out" => return Self::Log,
                _ => {}
            }
        }

        let fl = first_line.trim_start();
        if fl.starts_with("#!") {
            let lower = fl.to_ascii_lowercase();
            if lower.contains("python") {
                return Self::Python;
            }
            if lower.contains("sh") || lower.contains("bash") || lower.contains("zsh") {
                return Self::Shell;
            }
        }
        if fl.starts_with("<?xml") || fl.starts_with("<!DOCTYPE") || fl.starts_with('<') {
            if fl.contains('>') {
                return Self::XmlHtml;
            }
        }
        Self::Plain
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Yaml => "YAML",
            Self::Json => "JSON",
            Self::Toml => "TOML",
            Self::IniConf => "INI / Conf",
            Self::Env => "ENV",
            Self::Shell => "Shell",
            Self::Python => "Python",
            Self::Sql => "SQL",
            Self::XmlHtml => "XML / HTML",
            Self::Rust => "Rust",
            Self::JsTs => "JS / TS",
            Self::Log => "Log",
            Self::Plain => "Plain text",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenKind {
    #[default]
    Plain,
    Comment,
    Key,
    String,
    Number,
    Keyword,
    BoolNull,
    Operator,
    Variable,
    Section,
    Tag,
    LogError,
    LogWarn,
    LogInfo,
    LogTimestamp,
}

#[derive(Debug, Clone, Copy)]
struct SyntaxPalette {
    bg: [u8; 3],
    gutter_bg: [u8; 3],
    gutter_border: [u8; 3],
    gutter_fg: [u8; 3],
    gutter_active_fg: [u8; 3],
    active_line_bg: [u8; 3],
    selection_bg: [u8; 3],
    find_bg: [u8; 3],
    find_active_bg: [u8; 3],
    cursor: [u8; 3],
    scrollbar_track: [u8; 3],
    scrollbar_thumb: [u8; 3],
    plain: [u8; 3],
    comment: [u8; 3],
    key: [u8; 3],
    string: [u8; 3],
    number: [u8; 3],
    keyword: [u8; 3],
    bool_null: [u8; 3],
    operator: [u8; 3],
    variable: [u8; 3],
    section: [u8; 3],
    tag: [u8; 3],
    log_error: [u8; 3],
    log_warn: [u8; 3],
    log_info: [u8; 3],
    log_timestamp: [u8; 3],
}

impl SyntaxPalette {
    fn for_theme(light_mode: bool) -> Self {
        if light_mode {
            Self {
                bg: [255, 255, 255],
                gutter_bg: [247, 248, 250],
                gutter_border: [222, 228, 238],
                gutter_fg: [134, 146, 166],
                gutter_active_fg: [25, 35, 51],
                active_line_bg: [242, 246, 252],
                selection_bg: [191, 219, 254],
                find_bg: [254, 240, 138],
                find_active_bg: [251, 191, 36],
                cursor: [37, 99, 235],
                scrollbar_track: [243, 245, 249],
                scrollbar_thumb: [196, 204, 218],
                plain: [25, 35, 51],
                comment: [110, 122, 140],
                key: [17, 85, 204],
                string: [18, 122, 65],
                number: [180, 83, 9],
                keyword: [124, 58, 237],
                bool_null: [194, 65, 12],
                operator: [100, 116, 139],
                variable: [15, 118, 110],
                section: [37, 99, 235],
                tag: [185, 28, 28],
                log_error: [200, 30, 30],
                log_warn: [180, 83, 9],
                log_info: [29, 78, 216],
                log_timestamp: [100, 116, 139],
            }
        } else {
            Self {
                bg: [15, 16, 19],
                gutter_bg: [20, 21, 25],
                gutter_border: [40, 43, 52],
                gutter_fg: [94, 102, 118],
                gutter_active_fg: [215, 224, 240],
                active_line_bg: [24, 27, 34],
                selection_bg: [49, 78, 152],
                find_bg: [98, 74, 22],
                find_active_bg: [180, 126, 24],
                cursor: [107, 143, 255],
                scrollbar_track: [20, 21, 25],
                scrollbar_thumb: [66, 71, 84],
                plain: [228, 234, 242],
                comment: [112, 122, 138],
                key: [121, 192, 255],
                string: [134, 225, 154],
                number: [246, 185, 104],
                keyword: [198, 154, 255],
                bool_null: [255, 166, 115],
                operator: [138, 148, 166],
                variable: [103, 218, 218],
                section: [110, 168, 254],
                tag: [242, 139, 130],
                log_error: [255, 115, 115],
                log_warn: [247, 194, 84],
                log_info: [107, 168, 255],
                log_timestamp: [128, 140, 158],
            }
        }
    }

    fn color_for(self, kind: TokenKind) -> [u8; 3] {
        match kind {
            TokenKind::Plain => self.plain,
            TokenKind::Comment => self.comment,
            TokenKind::Key => self.key,
            TokenKind::String => self.string,
            TokenKind::Number => self.number,
            TokenKind::Keyword => self.keyword,
            TokenKind::BoolNull => self.bool_null,
            TokenKind::Operator => self.operator,
            TokenKind::Variable => self.variable,
            TokenKind::Section => self.section,
            TokenKind::Tag => self.tag,
            TokenKind::LogError => self.log_error,
            TokenKind::LogWarn => self.log_warn,
            TokenKind::LogInfo => self.log_info,
            TokenKind::LogTimestamp => self.log_timestamp,
        }
    }
}

fn fill_tokens(out: &mut [TokenKind], start: usize, end: usize, kind: TokenKind) {
    let hi = end.min(out.len());
    for slot in out.iter_mut().take(hi).skip(start) {
        *slot = kind;
    }
}

fn scan_quoted_end(chars: &[char], start: usize, quote: char) -> usize {
    let mut i = start + 1;
    let mut escaped = false;
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return i + 1;
        }
        i += 1;
    }
    chars.len()
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'
}

fn is_word_boundary(chars: &[char], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !is_ident_char(chars[start - 1]);
    let right_ok = end >= chars.len() || !is_ident_char(chars[end]);
    left_ok && right_ok
}

fn highlight_words_and_numbers(
    chars: &[char],
    out: &mut [TokenKind],
    start: usize,
    keywords: &[&str],
    bool_nulls: &[&str],
    case_insensitive: bool,
) {
    let mut i = start;
    while i < chars.len() {
        if out[i] != TokenKind::Plain {
            i += 1;
            continue;
        }
        let ch = chars[i];
        if ch.is_ascii_digit()
            && (i == 0 || (!chars[i - 1].is_ascii_alphanumeric() && chars[i - 1] != '_'))
        {
            let j_start = i;
            let mut j = i + 1;
            while j < chars.len()
                && (chars[j].is_ascii_hexdigit()
                    || matches!(chars[j], '.' | 'x' | 'X' | '_' | 'b' | 'o'))
            {
                j += 1;
            }
            fill_tokens(out, j_start, j, TokenKind::Number);
            i = j;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let j_start = i;
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if is_word_boundary(chars, j_start, j) {
                let word: String = chars[j_start..j].iter().collect();
                let is_bool = bool_nulls.iter().any(|w| {
                    if case_insensitive {
                        word.eq_ignore_ascii_case(w)
                    } else {
                        word == *w
                    }
                });
                let is_kw = !is_bool
                    && keywords.iter().any(|w| {
                        if case_insensitive {
                            word.eq_ignore_ascii_case(w)
                        } else {
                            word == *w
                        }
                    });
                if is_bool {
                    fill_tokens(out, j_start, j, TokenKind::BoolNull);
                } else if is_kw {
                    fill_tokens(out, j_start, j, TokenKind::Keyword);
                }
            }
            i = j;
            continue;
        }
        if matches!(ch, '{' | '}' | '[' | ']' | ':' | '=' | ';' | '|' | '&' | ',') {
            out[i] = TokenKind::Operator;
        }
        i += 1;
    }
}

/// Tokenisasi sintaks satu baris secara cepat (1 `TokenKind` per `char`).
pub fn tokenize_line(lang: SyntaxLang, line: &str) -> Vec<TokenKind> {
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut out = vec![TokenKind::Plain; len];
    if len == 0 || lang == SyntaxLang::Plain {
        return out;
    }

    let first_non_ws = chars.iter().position(|c| !c.is_whitespace()).unwrap_or(len);
    if first_non_ws == len {
        return out;
    }

    match lang {
        SyntaxLang::Log => {
            if chars.get(first_non_ws).is_some_and(|c| c.is_ascii_digit()) {
                let mut ts_end = first_non_ws;
                while ts_end < len
                    && (chars[ts_end].is_ascii_digit()
                        || matches!(
                            chars[ts_end],
                            '-' | ':' | 'T' | 'Z' | '.' | ',' | '+' | '/'
                        ))
                {
                    ts_end += 1;
                }
                if ts_end >= first_non_ws + 8 {
                    fill_tokens(&mut out, first_non_ws, ts_end, TokenKind::LogTimestamp);
                }
            }
            let lower: String = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
            for (pat, kind) in [
                ("fatal", TokenKind::LogError),
                ("panic", TokenKind::LogError),
                ("error", TokenKind::LogError),
                ("failed", TokenKind::LogError),
                ("crit", TokenKind::LogError),
                ("warn", TokenKind::LogWarn),
                ("warning", TokenKind::LogWarn),
                ("info", TokenKind::LogInfo),
                ("notice", TokenKind::LogInfo),
            ] {
                let mut search_from = 0;
                while let Some(rel) = lower[search_from..].find(pat) {
                    let byte_idx = search_from + rel;
                    let char_start = lower[..byte_idx].chars().count();
                    let char_end = char_start + pat.chars().count();
                    if is_word_boundary(&chars, char_start, char_end) {
                        fill_tokens(&mut out, char_start, char_end, kind);
                    }
                    search_from = byte_idx + pat.len();
                }
            }
            for (idx, ch) in chars.iter().enumerate() {
                if out[idx] == TokenKind::Plain && ch.is_ascii_digit() {
                    out[idx] = TokenKind::Number;
                }
            }
            return out;
        }
        SyntaxLang::XmlHtml => {
            if chars[first_non_ws..].starts_with(&['<', '!', '-', '-']) {
                fill_tokens(&mut out, first_non_ws, len, TokenKind::Comment);
                return out;
            }
            let mut i = 0;
            while i < len {
                if chars[i] == '"' || chars[i] == '\'' {
                    let end = scan_quoted_end(&chars, i, chars[i]);
                    fill_tokens(&mut out, i, end, TokenKind::String);
                    i = end;
                    continue;
                }
                if chars[i] == '<' {
                    out[i] = TokenKind::Operator;
                    let mut j = i + 1;
                    if j < len && (chars[j] == '/' || chars[j] == '?' || chars[j] == '!') {
                        out[j] = TokenKind::Operator;
                        j += 1;
                    }
                    let tag_start = j;
                    while j < len
                        && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '-' | '_' | ':'))
                    {
                        j += 1;
                    }
                    fill_tokens(&mut out, tag_start, j, TokenKind::Tag);
                    while j < len && chars[j] != '>' {
                        if chars[j] == '"' || chars[j] == '\'' {
                            let end = scan_quoted_end(&chars, j, chars[j]);
                            fill_tokens(&mut out, j, end, TokenKind::String);
                            j = end;
                        } else if chars[j].is_ascii_alphabetic() {
                            let attr_start = j;
                            while j < len && is_ident_char(chars[j]) && chars[j] != '=' {
                                j += 1;
                            }
                            fill_tokens(&mut out, attr_start, j, TokenKind::Key);
                        } else {
                            if chars[j] == '=' || chars[j] == '/' {
                                out[j] = TokenKind::Operator;
                            }
                            j += 1;
                        }
                    }
                    if j < len && chars[j] == '>' {
                        out[j] = TokenKind::Operator;
                    }
                    i = j + 1;
                    continue;
                }
                i += 1;
            }
            return out;
        }
        _ => {}
    }

    // Komentar seluruh baris untuk hash/semicolon/slash/dash
    let line_comment_prefix = match lang {
        SyntaxLang::Yaml | SyntaxLang::Toml | SyntaxLang::Env | SyntaxLang::Shell | SyntaxLang::Python => {
            chars[first_non_ws] == '#'
        }
        SyntaxLang::IniConf => chars[first_non_ws] == '#' || chars[first_non_ws] == ';',
        SyntaxLang::Sql => chars[first_non_ws..].starts_with(&['-', '-']) || chars[first_non_ws] == '#',
        SyntaxLang::Json | SyntaxLang::Rust | SyntaxLang::JsTs => {
            chars[first_non_ws..].starts_with(&['/', '/'])
        }
        _ => false,
    };
    if line_comment_prefix {
        fill_tokens(&mut out, first_non_ws, len, TokenKind::Comment);
        return out;
    }

    // Header section [section] atau [[array]] untuk INI/TOML/YAML document markers
    if matches!(lang, SyntaxLang::IniConf | SyntaxLang::Toml) && chars[first_non_ws] == '[' {
        fill_tokens(&mut out, first_non_ws, len, TokenKind::Section);
        return out;
    }
    if lang == SyntaxLang::Yaml
        && (chars[first_non_ws..].starts_with(&['-', '-', '-'])
            || chars[first_non_ws..].starts_with(&['.', '.', '.']))
    {
        fill_tokens(&mut out, first_non_ws, first_non_ws + 3, TokenKind::Section);
        return out;
    }

    // Tandai string literal & inline comment terlebih dahulu agar parser kunci/keyword aman
    let mut i = 0;
    while i < len {
        let ch = chars[i];
        if ch == '"' || ch == '\'' || (lang == SyntaxLang::Shell && ch == '`') {
            let end = scan_quoted_end(&chars, i, ch);
            fill_tokens(&mut out, i, end, TokenKind::String);
            i = end;
            continue;
        }
        let is_inline_comment = match lang {
            SyntaxLang::Yaml | SyntaxLang::Toml | SyntaxLang::Env | SyntaxLang::Shell | SyntaxLang::Python => {
                ch == '#' && (i == 0 || chars[i - 1].is_whitespace())
            }
            SyntaxLang::IniConf => (ch == '#' || ch == ';') && (i == 0 || chars[i - 1].is_whitespace()),
            SyntaxLang::Sql => chars[i..].starts_with(&['-', '-']),
            SyntaxLang::Json | SyntaxLang::Rust | SyntaxLang::JsTs => chars[i..].starts_with(&['/', '/']),
            _ => false,
        };
        if is_inline_comment {
            fill_tokens(&mut out, i, len, TokenKind::Comment);
            break;
        }
        if matches!(lang, SyntaxLang::Shell | SyntaxLang::Env | SyntaxLang::Yaml) && ch == '$' {
            let v_start = i;
            let mut j = i + 1;
            if j < len && chars[j] == '{' {
                while j < len && chars[j] != '}' {
                    j += 1;
                }
                if j < len {
                    j += 1;
                }
            } else {
                while j < len && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
            }
            if j > v_start + 1 {
                fill_tokens(&mut out, v_start, j, TokenKind::Variable);
                i = j;
                continue;
            }
        }
        i += 1;
    }

    // Deteksi key pada format key-value / JSON / YAML / TOML / INI / ENV / nginx-style conf
    match lang {
        SyntaxLang::Json => {
            if let Some(colon) = chars.iter().position(|&c| c == ':') {
                for j in first_non_ws..colon {
                    if out[j] == TokenKind::String {
                        out[j] = TokenKind::Key;
                    }
                }
                out[colon] = TokenKind::Operator;
            }
            highlight_words_and_numbers(&chars, &mut out, 0, &[], &["true", "false", "null"], false);
        }
        SyntaxLang::Yaml => {
            let mut key_start = first_non_ws;
            if chars[key_start] == '-' && chars.get(key_start + 1).is_some_and(|c| c.is_whitespace()) {
                out[key_start] = TokenKind::Operator;
                key_start += 1;
                while key_start < len && chars[key_start].is_whitespace() {
                    key_start += 1;
                }
            }
            let val_start = if let Some(rel_colon) = chars[key_start..]
                .iter()
                .enumerate()
                .find(|(idx, &c)| {
                    c == ':'
                        && out[key_start + idx] == TokenKind::Plain
                        && chars
                            .get(key_start + idx + 1)
                            .is_none_or(|n| n.is_whitespace())
                })
                .map(|(idx, _)| key_start + idx)
            {
                fill_tokens(&mut out, key_start, rel_colon, TokenKind::Key);
                out[rel_colon] = TokenKind::Operator;
                rel_colon + 1
            } else {
                first_non_ws
            };
            highlight_words_and_numbers(
                &chars,
                &mut out,
                val_start,
                &[],
                &["true", "false", "yes", "no", "on", "off", "null", "~"],
                true,
            );
        }
        SyntaxLang::Toml | SyntaxLang::Env => {
            let mut key_start = first_non_ws;
            if lang == SyntaxLang::Env && chars[first_non_ws..].starts_with(&['e', 'x', 'p', 'o', 'r', 't', ' ']) {
                fill_tokens(&mut out, first_non_ws, first_non_ws + 6, TokenKind::Keyword);
                key_start = first_non_ws + 7;
                while key_start < len && chars[key_start].is_whitespace() {
                    key_start += 1;
                }
            }
            let val_start = if let Some(eq_idx) = chars[key_start..]
                .iter()
                .enumerate()
                .find(|(idx, &c)| c == '=' && out[key_start + idx] == TokenKind::Plain)
                .map(|(idx, _)| key_start + idx)
            {
                fill_tokens(&mut out, key_start, eq_idx, TokenKind::Key);
                out[eq_idx] = TokenKind::Operator;
                eq_idx + 1
            } else {
                key_start
            };
            highlight_words_and_numbers(&chars, &mut out, val_start, &[], &["true", "false"], false);
        }
        SyntaxLang::IniConf => {
            if let Some(eq_idx) = chars[first_non_ws..]
                .iter()
                .enumerate()
                .find(|(idx, &c)| c == '=' && out[first_non_ws + idx] == TokenKind::Plain)
                .map(|(idx, _)| first_non_ws + idx)
            {
                fill_tokens(&mut out, first_non_ws, eq_idx, TokenKind::Key);
                out[eq_idx] = TokenKind::Operator;
                highlight_words_and_numbers(
                    &chars,
                    &mut out,
                    eq_idx + 1,
                    &[],
                    &["true", "false", "yes", "no", "on", "off"],
                    true,
                );
            } else {
                // Directive style (nginx.conf / sshd_config): directive arg1 arg2;
                let mut j = first_non_ws;
                while j < len && is_ident_char(chars[j]) && chars[j] != '{' && chars[j] != '}' {
                    j += 1;
                }
                if j > first_non_ws && out[first_non_ws] == TokenKind::Plain {
                    fill_tokens(&mut out, first_non_ws, j, TokenKind::Keyword);
                }
                highlight_words_and_numbers(
                    &chars,
                    &mut out,
                    j,
                    &["server", "location", "http", "events", "upstream", "Match", "Host"],
                    &["yes", "no", "on", "off", "true", "false"],
                    true,
                );
            }
        }
        SyntaxLang::Shell => {
            highlight_words_and_numbers(
                &chars,
                &mut out,
                first_non_ws,
                &[
                    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while",
                    "until", "case", "esac", "function", "export", "local", "readonly",
                    "return", "exit", "source", "echo", "printf", "set", "unset", "sudo",
                    "systemctl", "grep", "awk", "sed", "curl", "cat",
                ],
                &["true", "false"],
                false,
            );
        }
        SyntaxLang::Python => {
            highlight_words_and_numbers(
                &chars,
                &mut out,
                first_non_ws,
                &[
                    "def", "class", "import", "from", "as", "if", "elif", "else", "for",
                    "while", "in", "not", "and", "or", "return", "yield", "with", "try",
                    "except", "finally", "raise", "pass", "break", "continue", "async", "await",
                    "lambda", "print",
                ],
                &["True", "False", "None"],
                false,
            );
        }
        SyntaxLang::Sql => {
            highlight_words_and_numbers(
                &chars,
                &mut out,
                first_non_ws,
                &[
                    "SELECT", "FROM", "WHERE", "INSERT", "INTO", "VALUES", "UPDATE", "SET",
                    "DELETE", "CREATE", "ALTER", "DROP", "TABLE", "INDEX", "VIEW", "JOIN",
                    "INNER", "LEFT", "RIGHT", "ON", "GROUP", "BY", "ORDER", "HAVING",
                    "LIMIT", "OFFSET", "AS", "AND", "OR", "NOT", "IN", "IS", "EXISTS",
                    "DISTINCT", "COUNT", "SUM", "AVG", "BEGIN", "COMMIT", "ROLLBACK",
                ],
                &["TRUE", "FALSE", "NULL"],
                true,
            );
        }
        SyntaxLang::Rust => {
            highlight_words_and_numbers(
                &chars,
                &mut out,
                first_non_ws,
                &[
                    "fn", "let", "mut", "const", "static", "pub", "struct", "enum", "impl",
                    "trait", "for", "while", "loop", "if", "else", "match", "return", "use",
                    "mod", "crate", "self", "super", "async", "await", "where", "type", "in",
                    "as", "ref", "move",
                ],
                &["true", "false", "Some", "None", "Ok", "Err"],
                false,
            );
        }
        SyntaxLang::JsTs => {
            highlight_words_and_numbers(
                &chars,
                &mut out,
                first_non_ws,
                &[
                    "const", "let", "var", "function", "return", "if", "else", "for", "while",
                    "switch", "case", "break", "continue", "import", "from", "export",
                    "default", "class", "extends", "new", "async", "await", "try", "catch",
                    "finally", "throw", "type", "interface",
                ],
                &["true", "false", "null", "undefined"],
                false,
            );
        }
        SyntaxLang::XmlHtml | SyntaxLang::Log | SyntaxLang::Plain => {}
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct EditorPos {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisualRow {
    pub line_idx: usize,
    pub start_col: usize,
    pub end_col: usize,
    pub is_first_wrap: bool,
}

#[derive(Clone)]
struct EditorSnapshot {
    lines: Vec<String>,
    cursor: EditorPos,
    anchor: Option<EditorPos>,
}

pub struct CodeEditorDoc {
    pub lines: Vec<String>,
    pub cursor: EditorPos,
    pub anchor: Option<EditorPos>,
    pub lang: SyntaxLang,
    pub word_wrap: bool,
    pub scroll_top: usize,
    pub scroll_left: usize,
    undo_stack: Vec<EditorSnapshot>,
    redo_stack: Vec<EditorSnapshot>,
    pub find_query: String,
    pub find_matches: Vec<(usize, usize, usize)>,
    pub active_match_idx: Option<usize>,
}

impl Default for CodeEditorDoc {
    fn default() -> Self {
        Self::from_text("", "", true)
    }
}

impl CodeEditorDoc {
    pub fn from_text(file_name: &str, text: &str, word_wrap: bool) -> Self {
        let mut lines: Vec<String> = text.split('\n').map(ToString::to_string).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        let first_line = lines.first().map(String::as_str).unwrap_or("");
        let lang = SyntaxLang::detect(file_name, first_line);
        Self {
            lines,
            cursor: EditorPos::default(),
            anchor: None,
            lang,
            word_wrap,
            scroll_top: 0,
            scroll_left: 0,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            find_query: String::new(),
            find_matches: Vec::new(),
            active_match_idx: None,
        }
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn line_count(&self) -> usize {
        self.lines.len().max(1)
    }

    pub fn line_char_len(&self, line: usize) -> usize {
        self.lines
            .get(line)
            .map(|l| l.chars().count())
            .unwrap_or(0)
    }

    pub fn cursor_display(&self) -> String {
        format!("Ln {}, Col {}", self.cursor.line + 1, self.cursor.col + 1)
    }

    fn clamp_pos(&self, pos: EditorPos) -> EditorPos {
        let line = pos.line.min(self.lines.len().saturating_sub(1));
        let col = pos.col.min(self.line_char_len(line));
        EditorPos { line, col }
    }

    fn char_to_byte(s: &str, char_idx: usize) -> usize {
        if char_idx == 0 {
            return 0;
        }
        s.char_indices()
            .nth(char_idx)
            .map(|(b, _)| b)
            .unwrap_or(s.len())
    }

    pub fn visual_rows(&self, text_cols: usize) -> Vec<VisualRow> {
        let cols = text_cols.max(8);
        let mut out = Vec::with_capacity(self.lines.len());
        for (line_idx, line) in self.lines.iter().enumerate() {
            let len = line.chars().count();
            if !self.word_wrap || len <= cols {
                out.push(VisualRow {
                    line_idx,
                    start_col: 0,
                    end_col: len,
                    is_first_wrap: true,
                });
            } else {
                let mut start = 0;
                while start < len {
                    let end = (start + cols).min(len);
                    out.push(VisualRow {
                        line_idx,
                        start_col: start,
                        end_col: end,
                        is_first_wrap: start == 0,
                    });
                    start = end;
                }
            }
        }
        if out.is_empty() {
            out.push(VisualRow {
                line_idx: 0,
                start_col: 0,
                end_col: 0,
                is_first_wrap: true,
            });
        }
        out
    }

    fn cursor_visual_row_idx(&self, vrows: &[VisualRow]) -> usize {
        for (idx, vr) in vrows.iter().enumerate() {
            if vr.line_idx == self.cursor.line {
                let next_same_line = vrows
                    .get(idx + 1)
                    .is_some_and(|n| n.line_idx == self.cursor.line);
                if self.cursor.col >= vr.start_col
                    && (self.cursor.col < vr.end_col
                        || (!next_same_line && self.cursor.col <= vr.end_col))
                {
                    return idx;
                }
            }
        }
        vrows
            .iter()
            .rposition(|vr| vr.line_idx <= self.cursor.line)
            .unwrap_or(0)
    }

    pub fn selection_range(&self) -> Option<(EditorPos, EditorPos)> {
        let anchor = self.anchor?;
        let a = self.clamp_pos(anchor);
        let b = self.clamp_pos(self.cursor);
        if a == b {
            None
        } else if a < b {
            Some((a, b))
        } else {
            Some((b, a))
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        let (start, end) = self.selection_range()?;
        if start.line == end.line {
            let line = &self.lines[start.line];
            let b0 = Self::char_to_byte(line, start.col);
            let b1 = Self::char_to_byte(line, end.col);
            return Some(line[b0..b1].to_string());
        }
        let mut out = String::new();
        let first = &self.lines[start.line];
        out.push_str(&first[Self::char_to_byte(first, start.col)..]);
        for l in (start.line + 1)..end.line {
            out.push('\n');
            out.push_str(&self.lines[l]);
        }
        out.push('\n');
        let last = &self.lines[end.line];
        out.push_str(&last[..Self::char_to_byte(last, end.col)]);
        Some(out)
    }

    pub fn clear_selection(&mut self) {
        self.anchor = None;
    }

    pub fn select_all(&mut self) {
        let last_line = self.lines.len().saturating_sub(1);
        let last_col = self.line_char_len(last_line);
        self.anchor = Some(EditorPos { line: 0, col: 0 });
        self.cursor = EditorPos {
            line: last_line,
            col: last_col,
        };
    }

    pub fn select_word_at(&mut self, pos: EditorPos) {
        let p = self.clamp_pos(pos);
        let chars: Vec<char> = self.lines[p.line].chars().collect();
        if chars.is_empty() {
            self.anchor = None;
            self.cursor = p;
            return;
        }
        let idx = p.col.min(chars.len().saturating_sub(1));
        let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
        let target_is_word = is_word(chars[idx]);
        let mut start = idx;
        while start > 0
            && if target_is_word {
                is_word(chars[start - 1])
            } else {
                !chars[start - 1].is_whitespace() && !is_word(chars[start - 1])
            }
        {
            start -= 1;
        }
        let mut end = idx + 1;
        while end < chars.len()
            && if target_is_word {
                is_word(chars[end])
            } else {
                !chars[end].is_whitespace() && !is_word(chars[end])
            }
        {
            end += 1;
        }
        self.anchor = Some(EditorPos {
            line: p.line,
            col: start,
        });
        self.cursor = EditorPos {
            line: p.line,
            col: end,
        };
    }

    pub fn select_line_at(&mut self, line: usize) {
        let l = line.min(self.lines.len().saturating_sub(1));
        self.anchor = Some(EditorPos { line: l, col: 0 });
        if l + 1 < self.lines.len() {
            self.cursor = EditorPos {
                line: l + 1,
                col: 0,
            };
        } else {
            self.cursor = EditorPos {
                line: l,
                col: self.line_char_len(l),
            };
        }
    }

    pub fn set_cursor(&mut self, pos: EditorPos, extend_selection: bool) {
        let clamped = self.clamp_pos(pos);
        if extend_selection {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = clamped;
    }

    /// Hitung panjang byte UTF-8 dokumen (dengan pemisah LF) tanpa alokasi penuh.
    pub fn byte_len_lf(&self) -> usize {
        let content: usize = self.lines.iter().map(|l| l.len()).sum();
        content + self.lines.len().saturating_sub(1)
    }

    /// Bandingkan isi dokumen terhadap teks asli (LF) tanpa alokasi `String` baru.
    pub fn equals_text(&self, other: &str) -> bool {
        let mut iter = other.split('\n');
        for line in &self.lines {
            match iter.next() {
                Some(seg) if seg == line.as_str() => {}
                _ => return false,
            }
        }
        iter.next().is_none()
    }

    fn push_undo(&mut self) {
        self.undo_stack.push(EditorSnapshot {
            lines: self.lines.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        });
        if self.undo_stack.len() > MAX_UNDO_HISTORY {
            self.undo_stack.remove(0);
        }
        self.redo_stack.clear();
    }

    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        self.redo_stack.push(EditorSnapshot {
            lines: self.lines.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        });
        self.lines = prev.lines;
        self.cursor = self.clamp_pos(prev.cursor);
        self.anchor = prev.anchor.map(|p| self.clamp_pos(p));
        self.recompute_find_matches();
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        self.undo_stack.push(EditorSnapshot {
            lines: self.lines.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        });
        self.lines = next.lines;
        self.cursor = self.clamp_pos(next.cursor);
        self.anchor = next.anchor.map(|p| self.clamp_pos(p));
        self.recompute_find_matches();
        true
    }

    fn delete_range_no_undo(&mut self, start: EditorPos, end: EditorPos) {
        if start >= end {
            return;
        }
        if start.line == end.line {
            let line = &mut self.lines[start.line];
            let b0 = Self::char_to_byte(line, start.col);
            let b1 = Self::char_to_byte(line, end.col);
            line.replace_range(b0..b1, "");
        } else {
            let b0 = Self::char_to_byte(&self.lines[start.line], start.col);
            let b1 = Self::char_to_byte(&self.lines[end.line], end.col);
            let suffix = self.lines[end.line][b1..].to_string();
            self.lines[start.line].truncate(b0);
            self.lines[start.line].push_str(&suffix);
            self.lines.drain((start.line + 1)..=end.line);
        }
        self.cursor = start;
        self.anchor = None;
    }

    fn insert_text_no_undo(&mut self, raw: &str) {
        let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
        let parts: Vec<&str> = normalized.split('\n').collect();
        let line_idx = self.cursor.line;
        let b_pos = Self::char_to_byte(&self.lines[line_idx], self.cursor.col);
        if parts.len() == 1 {
            self.lines[line_idx].insert_str(b_pos, parts[0]);
            self.cursor.col += parts[0].chars().count();
        } else {
            let tail = self.lines[line_idx][b_pos..].to_string();
            self.lines[line_idx].truncate(b_pos);
            self.lines[line_idx].push_str(parts[0]);
            for (idx, mid) in parts.iter().enumerate().skip(1) {
                let mut row_str = (*mid).to_string();
                let is_last = idx + 1 == parts.len();
                if is_last {
                    row_str.push_str(&tail);
                    self.cursor = EditorPos {
                        line: line_idx + idx,
                        col: mid.chars().count(),
                    };
                }
                self.lines.insert(line_idx + idx, row_str);
            }
        }
    }

    pub fn insert_text(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        self.push_undo();
        if let Some((start, end)) = self.selection_range() {
            self.delete_range_no_undo(start, end);
        }
        self.insert_text_no_undo(s);
        self.recompute_find_matches();
    }

    pub fn insert_newline(&mut self) {
        self.push_undo();
        if let Some((start, end)) = self.selection_range() {
            self.delete_range_no_undo(start, end);
        }
        let line = &self.lines[self.cursor.line];
        let indent: String = line
            .chars()
            .take(self.cursor.col)
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        self.insert_text_no_undo(&format!("\n{indent}"));
        self.recompute_find_matches();
    }

    pub fn insert_tab(&mut self, shift: bool) {
        self.push_undo();
        if let Some((start, end)) = self.selection_range() {
            if start.line != end.line || shift {
                let last_line = if end.col == 0 && end.line > start.line {
                    end.line - 1
                } else {
                    end.line
                };
                for l in start.line..=last_line {
                    if shift {
                        let remove = self.lines[l]
                            .chars()
                            .take(2)
                            .take_while(|&c| c == ' ')
                            .count();
                        let remove = if remove == 0 && self.lines[l].starts_with('\t') {
                            1
                        } else {
                            remove
                        };
                        if remove > 0 {
                            self.lines[l].drain(..remove);
                        }
                    } else {
                        self.lines[l].insert_str(0, "  ");
                    }
                }
                self.cursor = self.clamp_pos(self.cursor);
                self.anchor = self.anchor.map(|p| self.clamp_pos(p));
                self.recompute_find_matches();
                return;
            }
            if !shift {
                self.delete_range_no_undo(start, end);
            }
        } else if shift {
            let line = &mut self.lines[self.cursor.line];
            let remove = line
                .chars()
                .take(2)
                .take_while(|&c| c == ' ')
                .count();
            let remove = if remove == 0 && line.starts_with('\t') {
                1
            } else {
                remove
            };
            if remove > 0 {
                line.drain(..remove);
                self.cursor.col = self.cursor.col.saturating_sub(remove);
            }
            self.recompute_find_matches();
            return;
        }
        self.insert_text_no_undo("  ");
        self.recompute_find_matches();
    }

    pub fn cut_selection(&mut self) -> Option<String> {
        let text = self.selected_text()?;
        let (start, end) = self.selection_range()?;
        self.push_undo();
        self.delete_range_no_undo(start, end);
        self.recompute_find_matches();
        Some(text)
    }

    pub fn backspace(&mut self, word: bool) {
        if let Some((start, end)) = self.selection_range() {
            self.push_undo();
            self.delete_range_no_undo(start, end);
            self.recompute_find_matches();
            return;
        }
        if self.cursor.line == 0 && self.cursor.col == 0 {
            return;
        }
        self.push_undo();
        let end = self.cursor;
        let start = if word {
            self.word_left_pos(self.cursor)
        } else if self.cursor.col > 0 {
            EditorPos {
                line: self.cursor.line,
                col: self.cursor.col - 1,
            }
        } else {
            let prev = self.cursor.line - 1;
            EditorPos {
                line: prev,
                col: self.line_char_len(prev),
            }
        };
        self.delete_range_no_undo(start, end);
        self.recompute_find_matches();
    }

    pub fn delete_forward(&mut self, word: bool) {
        if let Some((start, end)) = self.selection_range() {
            self.push_undo();
            self.delete_range_no_undo(start, end);
            self.recompute_find_matches();
            return;
        }
        let last_line = self.lines.len().saturating_sub(1);
        let last_col = self.line_char_len(last_line);
        if self.cursor.line == last_line && self.cursor.col >= last_col {
            return;
        }
        self.push_undo();
        let start = self.cursor;
        let end = if word {
            self.word_right_pos(self.cursor)
        } else if self.cursor.col < self.line_char_len(self.cursor.line) {
            EditorPos {
                line: self.cursor.line,
                col: self.cursor.col + 1,
            }
        } else {
            EditorPos {
                line: self.cursor.line + 1,
                col: 0,
            }
        };
        self.delete_range_no_undo(start, end);
        self.recompute_find_matches();
    }

    fn word_left_pos(&self, from: EditorPos) -> EditorPos {
        if from.col == 0 {
            if from.line == 0 {
                return from;
            }
            let prev = from.line - 1;
            return EditorPos {
                line: prev,
                col: self.line_char_len(prev),
            };
        }
        let chars: Vec<char> = self.lines[from.line].chars().collect();
        let mut c = from.col.min(chars.len());
        while c > 0 && chars[c - 1].is_whitespace() {
            c -= 1;
        }
        while c > 0 && (chars[c - 1].is_alphanumeric() || chars[c - 1] == '_') {
            c -= 1;
        }
        if c == from.col && c > 0 {
            c -= 1;
        }
        EditorPos {
            line: from.line,
            col: c,
        }
    }

    fn word_right_pos(&self, from: EditorPos) -> EditorPos {
        let chars: Vec<char> = self.lines[from.line].chars().collect();
        if from.col >= chars.len() {
            if from.line + 1 < self.lines.len() {
                return EditorPos {
                    line: from.line + 1,
                    col: 0,
                };
            }
            return from;
        }
        let mut c = from.col;
        while c < chars.len() && (chars[c].is_alphanumeric() || chars[c] == '_') {
            c += 1;
        }
        while c < chars.len() && chars[c].is_whitespace() {
            c += 1;
        }
        if c == from.col && c < chars.len() {
            c += 1;
        }
        EditorPos {
            line: from.line,
            col: c,
        }
    }

    pub fn move_left(&mut self, select: bool, word: bool) {
        if !select {
            if let Some((start, _)) = self.selection_range() {
                self.set_cursor(start, false);
                return;
            }
        }
        let target = if word {
            self.word_left_pos(self.cursor)
        } else if self.cursor.col > 0 {
            EditorPos {
                line: self.cursor.line,
                col: self.cursor.col - 1,
            }
        } else if self.cursor.line > 0 {
            let prev = self.cursor.line - 1;
            EditorPos {
                line: prev,
                col: self.line_char_len(prev),
            }
        } else {
            self.cursor
        };
        self.set_cursor(target, select);
    }

    pub fn move_right(&mut self, select: bool, word: bool) {
        if !select {
            if let Some((_, end)) = self.selection_range() {
                self.set_cursor(end, false);
                return;
            }
        }
        let len = self.line_char_len(self.cursor.line);
        let target = if word {
            self.word_right_pos(self.cursor)
        } else if self.cursor.col < len {
            EditorPos {
                line: self.cursor.line,
                col: self.cursor.col + 1,
            }
        } else if self.cursor.line + 1 < self.lines.len() {
            EditorPos {
                line: self.cursor.line + 1,
                col: 0,
            }
        } else {
            self.cursor
        };
        self.set_cursor(target, select);
    }

    pub fn move_up(&mut self, select: bool, text_cols: usize) {
        let vrows = self.visual_rows(text_cols);
        let cur_vr = self.cursor_visual_row_idx(&vrows);
        if cur_vr == 0 {
            if select {
                self.set_cursor(EditorPos { line: 0, col: 0 }, true);
            } else {
                self.clear_selection();
            }
            return;
        }
        let cur_col_in_vr = self.cursor.col.saturating_sub(vrows[cur_vr].start_col);
        let prev = vrows[cur_vr - 1];
        let target_col = (prev.start_col + cur_col_in_vr).min(prev.end_col);
        self.set_cursor(
            EditorPos {
                line: prev.line_idx,
                col: target_col,
            },
            select,
        );
    }

    pub fn move_down(&mut self, select: bool, text_cols: usize) {
        let vrows = self.visual_rows(text_cols);
        let cur_vr = self.cursor_visual_row_idx(&vrows);
        if cur_vr + 1 >= vrows.len() {
            let last_line = self.lines.len().saturating_sub(1);
            let last_col = self.line_char_len(last_line);
            if select {
                self.set_cursor(
                    EditorPos {
                        line: last_line,
                        col: last_col,
                    },
                    true,
                );
            } else {
                self.clear_selection();
            }
            return;
        }
        let cur_col_in_vr = self.cursor.col.saturating_sub(vrows[cur_vr].start_col);
        let next = vrows[cur_vr + 1];
        let target_col = (next.start_col + cur_col_in_vr).min(next.end_col);
        self.set_cursor(
            EditorPos {
                line: next.line_idx,
                col: target_col,
            },
            select,
        );
    }

    pub fn move_home(&mut self, select: bool, doc_bounds: bool) {
        if doc_bounds {
            self.set_cursor(EditorPos { line: 0, col: 0 }, select);
        } else {
            let first_non_ws = self.lines[self.cursor.line]
                .chars()
                .take_while(|c| c.is_whitespace())
                .count();
            let col = if self.cursor.col == first_non_ws {
                0
            } else {
                first_non_ws
            };
            self.set_cursor(
                EditorPos {
                    line: self.cursor.line,
                    col,
                },
                select,
            );
        }
    }

    pub fn move_end(&mut self, select: bool, doc_bounds: bool) {
        if doc_bounds {
            let last_line = self.lines.len().saturating_sub(1);
            self.set_cursor(
                EditorPos {
                    line: last_line,
                    col: self.line_char_len(last_line),
                },
                select,
            );
        } else {
            self.set_cursor(
                EditorPos {
                    line: self.cursor.line,
                    col: self.line_char_len(self.cursor.line),
                },
                select,
            );
        }
    }

    pub fn move_page(&mut self, delta: isize, select: bool, text_cols: usize) {
        let vrows = self.visual_rows(text_cols);
        let cur_vr = self.cursor_visual_row_idx(&vrows);
        let target_vr = if delta < 0 {
            cur_vr.saturating_sub(delta.unsigned_abs())
        } else {
            (cur_vr + delta as usize).min(vrows.len().saturating_sub(1))
        };
        let cur_col_in_vr = self.cursor.col.saturating_sub(vrows[cur_vr].start_col);
        let row = vrows[target_vr];
        self.set_cursor(
            EditorPos {
                line: row.line_idx,
                col: (row.start_col + cur_col_in_vr).min(row.end_col),
            },
            select,
        );
    }

    pub fn set_find_query(&mut self, q: &str) {
        self.find_query = q.to_string();
        self.recompute_find_matches();
        if !self.find_matches.is_empty() {
            let idx = self
                .find_matches
                .iter()
                .position(|&(l, c, _)| l > self.cursor.line || (l == self.cursor.line && c >= self.cursor.col))
                .unwrap_or(0);
            self.active_match_idx = Some(idx);
        } else {
            self.active_match_idx = None;
        }
    }

    pub fn recompute_find_matches(&mut self) {
        self.find_matches.clear();
        if self.find_query.is_empty() {
            self.active_match_idx = None;
            return;
        }
        let q_lower = self.find_query.to_lowercase();
        let q_chars = self.find_query.chars().count();
        for (line_idx, line) in self.lines.iter().enumerate() {
            let line_lower = line.to_lowercase();
            let mut from = 0;
            while let Some(pos) = line_lower[from..].find(&q_lower) {
                let byte_pos = from + pos;
                let char_col = line_lower[..byte_pos].chars().count();
                self.find_matches.push((line_idx, char_col, q_chars));
                let step = line_lower[byte_pos..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(1);
                from = byte_pos + step;
                if from > line_lower.len() {
                    break;
                }
            }
        }
        if self.find_matches.is_empty() {
            self.active_match_idx = None;
        } else if let Some(idx) = self.active_match_idx {
            if idx >= self.find_matches.len() {
                self.active_match_idx = Some(0);
            }
        }
    }

    pub fn find_next(&mut self) -> bool {
        if self.find_matches.is_empty() {
            self.active_match_idx = None;
            return false;
        }
        let next_idx = match self.active_match_idx {
            Some(i) => (i + 1) % self.find_matches.len(),
            None => 0,
        };
        self.active_match_idx = Some(next_idx);
        let (line, col, len) = self.find_matches[next_idx];
        self.anchor = Some(EditorPos { line, col });
        self.cursor = EditorPos {
            line,
            col: col + len,
        };
        true
    }

    pub fn find_prev(&mut self) -> bool {
        if self.find_matches.is_empty() {
            self.active_match_idx = None;
            return false;
        }
        let prev_idx = match self.active_match_idx {
            Some(i) => (i + self.find_matches.len() - 1) % self.find_matches.len(),
            None => self.find_matches.len() - 1,
        };
        self.active_match_idx = Some(prev_idx);
        let (line, col, len) = self.find_matches[prev_idx];
        self.anchor = Some(EditorPos { line, col });
        self.cursor = EditorPos {
            line,
            col: col + len,
        };
        true
    }

    pub fn find_status_text(&self) -> String {
        if self.find_query.is_empty() {
            String::new()
        } else if self.find_matches.is_empty() {
            "0 results".to_string()
        } else if let Some(i) = self.active_match_idx {
            format!("{} of {}", i + 1, self.find_matches.len())
        } else {
            format!("{} results", self.find_matches.len())
        }
    }

    pub fn ensure_cursor_visible(&mut self, visible_rows: usize, text_cols: usize) {
        let vis_rows = visible_rows.max(1);
        let vrows = self.visual_rows(text_cols);
        let max_scroll = vrows.len().saturating_sub(vis_rows);
        let cur_vr = self.cursor_visual_row_idx(&vrows);
        if cur_vr < self.scroll_top {
            self.scroll_top = cur_vr;
        } else if cur_vr >= self.scroll_top + vis_rows {
            self.scroll_top = cur_vr + 1 - vis_rows;
        }
        self.scroll_top = self.scroll_top.min(max_scroll);

        if self.word_wrap {
            self.scroll_left = 0;
        } else {
            let cols = text_cols.max(8);
            if self.cursor.col < self.scroll_left {
                self.scroll_left = self.cursor.col;
            } else if self.cursor.col >= self.scroll_left + cols {
                self.scroll_left = self.cursor.col + 1 - cols;
            }
        }
    }

    pub fn scroll_by(
        &mut self,
        delta_rows: isize,
        delta_cols: isize,
        visible_rows: usize,
        text_cols: usize,
    ) {
        let vrows = self.visual_rows(text_cols);
        let max_top = vrows.len().saturating_sub(visible_rows.max(1));
        if delta_rows < 0 {
            self.scroll_top = self.scroll_top.saturating_sub(delta_rows.unsigned_abs());
        } else {
            self.scroll_top = (self.scroll_top + delta_rows as usize).min(max_top);
        }
        if self.word_wrap {
            self.scroll_left = 0;
        } else {
            let max_line = self
                .lines
                .iter()
                .map(|l| l.chars().count())
                .max()
                .unwrap_or(0);
            let max_left = max_line.saturating_sub(text_cols.max(8).saturating_sub(4));
            if delta_cols < 0 {
                self.scroll_left = self.scroll_left.saturating_sub(delta_cols.unsigned_abs());
            } else {
                self.scroll_left = (self.scroll_left + delta_cols as usize).min(max_left);
            }
        }
    }

    pub fn scroll_to_ratio(&mut self, ratio: f32, visible_rows: usize, text_cols: usize) {
        let vrows = self.visual_rows(text_cols);
        let max_top = vrows.len().saturating_sub(visible_rows.max(1));
        let r = ratio.clamp(0.0, 1.0);
        self.scroll_top = ((max_top as f32) * r).round() as usize;
        self.scroll_top = self.scroll_top.min(max_top);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EditorLayout {
    pub phys_w: usize,
    pub phys_h: usize,
    pub font_px: f32,
    pub cell_w: usize,
    pub cell_h: usize,
    pub baseline: i32,
    pub gutter_w: usize,
    pub text_x0: usize,
    pub pad_y: usize,
    pub scrollbar_w: usize,
    pub visible_rows: usize,
    pub text_cols: usize,
}

#[derive(Clone)]
struct CachedGlyph {
    left: i32,
    top: i32,
    width: usize,
    height: usize,
    content: SwashContent,
    data: Vec<u8>,
}

struct SrgbTables {
    to_lin: [f32; 256],
    to_srgb: [u8; 4096],
}

fn srgb_tables() -> &'static SrgbTables {
    static TABLES: OnceLock<SrgbTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut to_lin = [0.0f32; 256];
        for (i, slot) in to_lin.iter_mut().enumerate() {
            *slot = (i as f32 / 255.0).powf(2.2);
        }
        let mut to_srgb = [0u8; 4096];
        for (i, slot) in to_srgb.iter_mut().enumerate() {
            *slot = ((i as f32 / 4095.0).powf(1.0 / 2.2) * 255.0)
                .round()
                .clamp(0.0, 255.0) as u8;
        }
        SrgbTables { to_lin, to_srgb }
    })
}

#[inline]
fn lin_to_srgb_u8(v: f32) -> u8 {
    let idx = (v.clamp(0.0, 1.0) * 4095.0).round() as usize;
    srgb_tables().to_srgb[idx.min(4095)]
}

/// Rasterizer `cosmic-text` + `swash` Subpixel LCD khusus code editor SFTP.
pub struct CodeEditorRenderer {
    font_system: FontSystem,
    swash_cache: SwashCache,
    swash_scale_ctx: ScaleContext,
    glyph_cache: HashMap<(char, bool, u32, bool), Option<Rc<CachedGlyph>>>,
    advance_cache: HashMap<u32, usize>,
    last_scale_px: u32,
    pub font_size_pt: f32,
}

impl Default for CodeEditorRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeEditorRenderer {
    pub fn new() -> Self {
        let mut db = cosmic_text::fontdb::Database::new();
        db.load_font_data(JETBRAINS_MONO_TTF.to_vec());
        let font_system = FontSystem::new_with_locale_and_db("en-US".to_string(), db);
        Self {
            font_system,
            swash_cache: SwashCache::new(),
            swash_scale_ctx: ScaleContext::new(),
            glyph_cache: HashMap::with_capacity(256),
            advance_cache: HashMap::with_capacity(8),
            last_scale_px: 0,
            font_size_pt: 13.0,
        }
    }

    pub fn set_font_size_pt(&mut self, pt: f32) {
        self.font_size_pt = pt.clamp(10.0, 24.0);
    }

    fn measure_cell_width(&mut self, font_px: f32) -> usize {
        let size_key = font_px.round() as u32;
        if let Some(&w) = self.advance_cache.get(&size_key) {
            return w;
        }
        let metrics = Metrics::new(font_px, font_px * 1.44);
        let mut buf = Buffer::new(&mut self.font_system, metrics);
        buf.set_hinting(Hinting::Enabled);
        let attrs = Attrs::new()
            .family(Family::Name("JetBrains Mono"))
            .weight(Weight::NORMAL);
        buf.set_text("M", &attrs, Shaping::Advanced, None);
        buf.shape_until_scroll(&mut self.font_system, false);
        let mut measured = None;
        if let Some(run) = buf.layout_runs().next() {
            if let Some(g) = run.glyphs.first() {
                if g.w.is_finite() && g.w > 4.0 {
                    measured = Some(g.w.round() as usize);
                }
            }
        }
        let cell_w = measured.unwrap_or_else(|| (font_px * 0.60).round() as usize).max(6);
        self.advance_cache.insert(size_key, cell_w);
        cell_w
    }

    pub fn layout_metrics(
        &mut self,
        phys_w: u32,
        phys_h: u32,
        scale_factor: f32,
        line_count: usize,
    ) -> EditorLayout {
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let w = phys_w.max(160) as usize;
        let h = phys_h.max(120) as usize;
        let font_px = (self.font_size_pt * scale).round().clamp(10.0, 48.0);
        let cell_w = self.measure_cell_width(font_px);
        let cell_h = (font_px * 1.44).round().max(14.0) as usize;
        let baseline = (font_px * 1.10).round() as i32;
        let digits = line_count.max(1).to_string().len().max(3);
        let gutter_pad = (10.0 * scale).round() as usize;
        let gutter_w = gutter_pad * 2 + digits * cell_w;
        let text_pad = (12.0 * scale).round() as usize;
        let text_x0 = gutter_w + text_pad;
        let pad_y = (10.0 * scale).round() as usize;
        let scrollbar_w = (10.0 * scale).round().max(6.0) as usize;
        let inner_h = h.saturating_sub(pad_y * 2);
        let inner_w = w.saturating_sub(text_x0 + scrollbar_w + text_pad / 2);
        let visible_rows = (inner_h / cell_h).max(1);
        let text_cols = (inner_w / cell_w).max(8);

        EditorLayout {
            phys_w: w,
            phys_h: h,
            font_px,
            cell_w,
            cell_h,
            baseline,
            gutter_w,
            text_x0,
            pad_y,
            scrollbar_w,
            visible_rows,
            text_cols,
        }
    }

    fn get_or_rasterize(
        &mut self,
        ch: char,
        bold: bool,
        font_px: f32,
        subpixel_lcd: bool,
    ) -> Option<Rc<CachedGlyph>> {
        let size_key = font_px.round() as u32;
        if self.last_scale_px != size_key || self.glyph_cache.len() > 2048 {
            self.glyph_cache.clear();
            self.swash_cache = SwashCache::new();
            self.swash_scale_ctx = ScaleContext::new();
            self.last_scale_px = size_key;
        }
        let key = (ch, bold, size_key, subpixel_lcd);
        if let Some(cached) = self.glyph_cache.get(&key) {
            return cached.clone();
        }

        let metrics = Metrics::new(font_px, (font_px * 1.44).round().max(14.0));
        let mut buf = Buffer::new(&mut self.font_system, metrics);
        buf.set_hinting(Hinting::Enabled);
        let mut s = [0u8; 4];
        let text = ch.encode_utf8(&mut s);
        let attrs = Attrs::new()
            .family(Family::Name("JetBrains Mono"))
            .weight(if bold { Weight::BOLD } else { Weight::NORMAL });
        buf.set_text(text, &attrs, Shaping::Advanced, None);
        buf.shape_until_scroll(&mut self.font_system, false);

        let mut out: Option<Rc<CachedGlyph>> = None;
        if let Some(run) = buf.layout_runs().next() {
            if let Some(glyph) = run.glyphs.first() {
                let phys = glyph.physical((0.0, 0.0), 1.0);
                let img = if subpixel_lcd {
                    self.font_system
                        .get_font(phys.cache_key.font_id, phys.cache_key.font_weight)
                        .and_then(|font| {
                            let swash_font = font.as_swash();
                            let wght_var = swash_font
                                .variations()
                                .find_by_tag(swash::Tag::from_be_bytes(*b"wght"));
                            let mut scaler = self
                                .swash_scale_ctx
                                .builder(swash_font)
                                .size(f32::from_bits(phys.cache_key.font_size_bits))
                                .hint(!phys.cache_key.flags.contains(CacheKeyFlags::DISABLE_HINTING));
                            if let Some(variation) = wght_var {
                                scaler = scaler.normalized_coords(
                                    swash_font.variations().normalized_coords([(
                                        swash::Tag::from_be_bytes(*b"wght"),
                                        f32::from(phys.cache_key.font_weight.0)
                                            .clamp(variation.min_value(), variation.max_value()),
                                    )]),
                                );
                            }
                            let mut scaler = scaler.build();
                            let offset = Vector::new(
                                phys.cache_key.x_bin.as_float(),
                                phys.cache_key.y_bin.as_float(),
                            );
                            Render::new(&[
                                Source::ColorOutline(0),
                                Source::ColorBitmap(StrikeWith::BestFit),
                                Source::Outline,
                            ])
                            .format(Format::Subpixel)
                            .offset(offset)
                            .render(&mut scaler, phys.cache_key.glyph_id)
                        })
                } else {
                    None
                };

                if let Some(img) = img {
                    out = Some(Rc::new(CachedGlyph {
                        left: img.placement.left + phys.x,
                        top: img.placement.top - phys.y,
                        width: img.placement.width as usize,
                        height: img.placement.height as usize,
                        content: img.content,
                        data: img.data,
                    }));
                } else if let Some(img) =
                    self.swash_cache.get_image(&mut self.font_system, phys.cache_key)
                {
                    out = Some(Rc::new(CachedGlyph {
                        left: img.placement.left + phys.x,
                        top: img.placement.top - phys.y,
                        width: img.placement.width as usize,
                        height: img.placement.height as usize,
                        content: img.content,
                        data: img.data.clone(),
                    }));
                }
            }
        }

        self.glyph_cache.insert(key, out.clone());
        out
    }

    pub fn is_on_vertical_scrollbar(
        &mut self,
        logical_x: f32,
        phys_w: u32,
        scale_factor: f32,
    ) -> bool {
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let px = (logical_x * scale).round() as usize;
        let sb_w = (10.0 * scale).round().max(6.0) as usize;
        px >= (phys_w as usize).saturating_sub(sb_w + 4)
    }

    pub fn pixel_to_pos(
        &mut self,
        doc: &CodeEditorDoc,
        logical_x: f32,
        logical_y: f32,
        phys_w: u32,
        phys_h: u32,
        scale_factor: f32,
    ) -> EditorPos {
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let lay = self.layout_metrics(phys_w, phys_h, scale, doc.line_count());
        let vrows = doc.visual_rows(lay.text_cols);
        let px = (logical_x.max(0.0) * scale).round() as usize;
        let py = (logical_y.max(0.0) * scale).round() as usize;

        let rel_row = py.saturating_sub(lay.pad_y) / lay.cell_h;
        let vr_idx = (doc.scroll_top + rel_row).min(vrows.len().saturating_sub(1));
        let vr = vrows[vr_idx];

        let rel_x = px.saturating_sub(lay.text_x0);
        let half_cell = lay.cell_w / 2;
        let col_offset = (rel_x + half_cell) / lay.cell_w;
        let abs_col = if doc.word_wrap {
            (vr.start_col + col_offset).min(vr.end_col)
        } else {
            (doc.scroll_left + col_offset).min(vr.end_col)
        };
        EditorPos {
            line: vr.line_idx,
            col: abs_col,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_to_pixel_buffer(
        &mut self,
        doc: &CodeEditorDoc,
        phys_w: u32,
        phys_h: u32,
        scale_factor: f32,
        light_mode: bool,
        cursor_blink_on: bool,
        show_cursor: bool,
    ) -> SharedPixelBuffer<Rgba8Pixel> {
        let lay = self.layout_metrics(phys_w, phys_h, scale_factor, doc.line_count());
        let mut pixel_buf =
            SharedPixelBuffer::<Rgba8Pixel>::new(lay.phys_w as u32, lay.phys_h as u32);
        let bytes = pixel_buf.make_mut_bytes();
        let pal = SyntaxPalette::for_theme(light_mode);
        let subpixel_lcd = uses_subpixel_lcd(scale_factor);
        let is_dark_bg = !light_mode;

        // Latar utama editor
        fill_rect(bytes, lay.phys_w, 0, 0, lay.phys_w, lay.phys_h, pal.bg);
        // Latar gutter line numbers + garis pemisah 1px
        fill_rect(
            bytes,
            lay.phys_w,
            0,
            0,
            lay.gutter_w,
            lay.phys_h,
            pal.gutter_bg,
        );
        fill_rect(
            bytes,
            lay.phys_w,
            lay.gutter_w,
            0,
            lay.gutter_w + 1,
            lay.phys_h,
            pal.gutter_border,
        );

        let vrows = doc.visual_rows(lay.text_cols);
        let selection = doc.selection_range();
        let text_area_right = lay.phys_w.saturating_sub(lay.scrollbar_w);
        let start_vr = doc.scroll_top.min(vrows.len().saturating_sub(1));
        let max_vis = lay.visible_rows + 1;

        let mut token_cache: HashMap<usize, Vec<TokenKind>> = HashMap::new();
        let gutter_pad = (10.0 * scale_factor.max(0.5)).round() as usize;

        for (slot, vr) in vrows.iter().skip(start_vr).take(max_vis).enumerate() {
            let y0 = lay.pad_y + slot * lay.cell_h;
            if y0 >= lay.phys_h {
                break;
            }
            let y1 = (y0 + lay.cell_h).min(lay.phys_h);
            let is_active_line = vr.line_idx == doc.cursor.line;
            if is_active_line {
                fill_rect(
                    bytes,
                    lay.phys_w,
                    lay.gutter_w + 1,
                    y0,
                    text_area_right,
                    y1,
                    pal.active_line_bg,
                );
            }

            // Gambar nomor baris rata kanan di gutter
            if vr.is_first_wrap {
                let num_str = (vr.line_idx + 1).to_string();
                let num_len = num_str.chars().count();
                let right_x = lay.gutter_w.saturating_sub(gutter_pad);
                let num_x0 = right_x.saturating_sub(num_len * lay.cell_w);
                let num_color = if is_active_line {
                    pal.gutter_active_fg
                } else {
                    pal.gutter_fg
                };
                for (ci, ch) in num_str.chars().enumerate() {
                    if let Some(glyph) =
                        self.get_or_rasterize(ch, is_active_line, lay.font_px, subpixel_lcd)
                    {
                        let cx = (num_x0 + ci * lay.cell_w) as i32 + glyph.left;
                        let cy = y0 as i32 + lay.baseline - glyph.top;
                        blend_glyph(
                            bytes,
                            lay.phys_w,
                            lay.phys_h,
                            cx,
                            cy,
                            &glyph,
                            num_color,
                            lay.font_px,
                            is_dark_bg,
                        );
                    }
                }
            }

            let line_str = &doc.lines[vr.line_idx];
            let line_chars: Vec<char> = line_str.chars().collect();
            let tokens = token_cache
                .entry(vr.line_idx)
                .or_insert_with(|| tokenize_line(doc.lang, line_str));

            let view_start_col = if doc.word_wrap {
                vr.start_col
            } else {
                doc.scroll_left
            };
            let view_end_col = if doc.word_wrap {
                vr.end_col
            } else {
                (doc.scroll_left + lay.text_cols).min(line_chars.len())
            };

            // Sorot seleksi teks & hasil Find pada baris visual ini
            for c_abs in view_start_col..=view_end_col {
                let c_rel = c_abs - view_start_col;
                let x0 = lay.text_x0 + c_rel * lay.cell_w;
                if x0 >= text_area_right {
                    break;
                }
                let x1 = (x0 + lay.cell_w).min(text_area_right);

                if c_abs < view_end_col {
                    let is_selected = selection.is_some_and(|(s, e)| {
                        let p = EditorPos {
                            line: vr.line_idx,
                            col: c_abs,
                        };
                        p >= s && p < e
                    });
                    if is_selected {
                        fill_rect(bytes, lay.phys_w, x0, y0, x1, y1, pal.selection_bg);
                    } else if let Some(match_idx) = doc.find_matches.iter().position(|&(ml, mc, mlen)| {
                        ml == vr.line_idx && c_abs >= mc && c_abs < mc + mlen
                    }) {
                        let bg = if Some(match_idx) == doc.active_match_idx {
                            pal.find_active_bg
                        } else {
                            pal.find_bg
                        };
                        fill_rect(bytes, lay.phys_w, x0, y0, x1, y1, bg);
                    }

                    let ch = line_chars[c_abs];
                    if ch != ' ' && ch != '\t' && ch != '\0' {
                        let kind = tokens.get(c_abs).copied().unwrap_or(TokenKind::Plain);
                        let bold = matches!(
                            kind,
                            TokenKind::Keyword
                                | TokenKind::Section
                                | TokenKind::LogError
                                | TokenKind::LogWarn
                        );
                        let fg = pal.color_for(kind);
                        if let Some(glyph) =
                            self.get_or_rasterize(ch, bold, lay.font_px, subpixel_lcd)
                        {
                            blend_glyph(
                                bytes,
                                lay.phys_w,
                                lay.phys_h,
                                x0 as i32 + glyph.left,
                                y0 as i32 + lay.baseline - glyph.top,
                                &glyph,
                                fg,
                                lay.font_px,
                                is_dark_bg,
                            );
                        }
                    }
                }

                // Gambar kursor vertikal 2px bila berada di posisi kolom ini
                if show_cursor
                    && cursor_blink_on
                    && vr.line_idx == doc.cursor.line
                    && doc.cursor.col == c_abs
                    && (c_abs < view_end_col
                        || c_abs == view_end_col && (c_abs == line_chars.len() || doc.word_wrap))
                {
                    let cw = ((2.0 * scale_factor.max(0.5)).round() as usize).max(2);
                    let cx1 = (x0 + cw).min(text_area_right);
                    fill_rect(bytes, lay.phys_w, x0, y0 + 1, cx1, y1.saturating_sub(1), pal.cursor);
                }
            }
        }

        // Scrollbar vertikal bila isi melebihi tinggi viewport
        if vrows.len() > lay.visible_rows {
            let track_x0 = lay.phys_w.saturating_sub(lay.scrollbar_w);
            fill_rect(
                bytes,
                lay.phys_w,
                track_x0,
                0,
                lay.phys_w,
                lay.phys_h,
                pal.scrollbar_track,
            );
            let total = vrows.len() as f32;
            let vis = lay.visible_rows as f32;
            let thumb_h = ((vis / total) * (lay.phys_h as f32))
                .max(24.0)
                .min(lay.phys_h as f32) as usize;
            let max_top = vrows.len().saturating_sub(lay.visible_rows).max(1) as f32;
            let ratio = (doc.scroll_top as f32 / max_top).clamp(0.0, 1.0);
            let thumb_y0 = (((lay.phys_h - thumb_h) as f32) * ratio).round() as usize;
            fill_rect(
                bytes,
                lay.phys_w,
                track_x0 + 2,
                thumb_y0,
                lay.phys_w.saturating_sub(2),
                (thumb_y0 + thumb_h).min(lay.phys_h),
                pal.scrollbar_thumb,
            );
        }

        pixel_buf
    }
}

fn fill_rect(
    buf: &mut [u8],
    stride_w: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    rgb: [u8; 3],
) {
    let rx0 = x0.min(stride_w);
    let rx1 = x1.min(stride_w);
    if rx0 >= rx1 || y0 >= y1 {
        return;
    }
    for y in y0..y1 {
        let row_off = y * stride_w;
        for x in rx0..rx1 {
            let idx = (row_off + x) * 4;
            if idx + 3 >= buf.len() {
                break;
            }
            buf[idx] = rgb[0];
            buf[idx + 1] = rgb[1];
            buf[idx + 2] = rgb[2];
            buf[idx + 3] = 255;
        }
    }
}

#[inline]
fn boost_glyph_alpha(alpha_u8: u8, font_px: f32, is_dark_bg: bool) -> f32 {
    let raw = f32::from(alpha_u8) / 255.0;
    if font_px <= 16.5 {
        raw.powf(if is_dark_bg { 0.80 } else { 0.90 })
    } else {
        raw
    }
}

#[allow(clippy::too_many_arguments)]
fn blend_glyph(
    buf: &mut [u8],
    stride_w: usize,
    max_h: usize,
    dst_x0: i32,
    dst_y0: i32,
    glyph: &CachedGlyph,
    fg: [u8; 3],
    font_px: f32,
    is_dark_bg: bool,
) {
    match glyph.content {
        SwashContent::Mask => {
            let tbl = srgb_tables();
            let fg_r = tbl.to_lin[usize::from(fg[0])];
            let fg_g = tbl.to_lin[usize::from(fg[1])];
            let fg_b = tbl.to_lin[usize::from(fg[2])];
            for gy in 0..glyph.height {
                let dy = dst_y0 + gy as i32;
                if dy < 0 || dy >= max_h as i32 {
                    continue;
                }
                let row_off = (dy as usize) * stride_w;
                for gx in 0..glyph.width {
                    let dx = dst_x0 + gx as i32;
                    if dx < 0 || dx >= stride_w as i32 {
                        continue;
                    }
                    let alpha_u8 = glyph.data[gy * glyph.width + gx];
                    if alpha_u8 == 0 {
                        continue;
                    }
                    let idx = (row_off + (dx as usize)) * 4;
                    if alpha_u8 == 255 {
                        buf[idx] = fg[0];
                        buf[idx + 1] = fg[1];
                        buf[idx + 2] = fg[2];
                    } else {
                        let a = boost_glyph_alpha(alpha_u8, font_px, is_dark_bg);
                        let inv = 1.0 - a;
                        let bg_r = tbl.to_lin[usize::from(buf[idx])];
                        let bg_g = tbl.to_lin[usize::from(buf[idx + 1])];
                        let bg_b = tbl.to_lin[usize::from(buf[idx + 2])];
                        buf[idx] = lin_to_srgb_u8(fg_r * a + bg_r * inv);
                        buf[idx + 1] = lin_to_srgb_u8(fg_g * a + bg_g * inv);
                        buf[idx + 2] = lin_to_srgb_u8(fg_b * a + bg_b * inv);
                    }
                    buf[idx + 3] = 255;
                }
            }
        }
        SwashContent::SubpixelMask => {
            let tbl = srgb_tables();
            let fg_r = tbl.to_lin[usize::from(fg[0])];
            let fg_g = tbl.to_lin[usize::from(fg[1])];
            let fg_b = tbl.to_lin[usize::from(fg[2])];
            for gy in 0..glyph.height {
                let dy = dst_y0 + gy as i32;
                if dy < 0 || dy >= max_h as i32 {
                    continue;
                }
                let row_off = (dy as usize) * stride_w;
                for gx in 0..glyph.width {
                    let dx = dst_x0 + gx as i32;
                    if dx < 0 || dx >= stride_w as i32 {
                        continue;
                    }
                    let s_idx = (gy * glyph.width + gx) * 4;
                    if s_idx + 3 >= glyph.data.len() {
                        continue;
                    }
                    let cov_r = glyph.data[s_idx];
                    let cov_g = glyph.data[s_idx + 1];
                    let cov_b = glyph.data[s_idx + 2];
                    if cov_r == 0 && cov_g == 0 && cov_b == 0 {
                        continue;
                    }
                    let idx = (row_off + (dx as usize)) * 4;
                    if cov_r == 255 && cov_g == 255 && cov_b == 255 {
                        buf[idx] = fg[0];
                        buf[idx + 1] = fg[1];
                        buf[idx + 2] = fg[2];
                    } else {
                        let ar = boost_glyph_alpha(cov_r, font_px, is_dark_bg);
                        let ag = boost_glyph_alpha(cov_g, font_px, is_dark_bg);
                        let ab = boost_glyph_alpha(cov_b, font_px, is_dark_bg);
                        let bg_r = tbl.to_lin[usize::from(buf[idx])];
                        let bg_g = tbl.to_lin[usize::from(buf[idx + 1])];
                        let bg_b = tbl.to_lin[usize::from(buf[idx + 2])];
                        buf[idx] = lin_to_srgb_u8(fg_r * ar + bg_r * (1.0 - ar));
                        buf[idx + 1] = lin_to_srgb_u8(fg_g * ag + bg_g * (1.0 - ag));
                        buf[idx + 2] = lin_to_srgb_u8(fg_b * ab + bg_b * (1.0 - ab));
                    }
                    buf[idx + 3] = 255;
                }
            }
        }
        SwashContent::Color => {
            for gy in 0..glyph.height {
                let dy = dst_y0 + gy as i32;
                if dy < 0 || dy >= max_h as i32 {
                    continue;
                }
                let row_off = (dy as usize) * stride_w;
                for gx in 0..glyph.width {
                    let dx = dst_x0 + gx as i32;
                    if dx < 0 || dx >= stride_w as i32 {
                        continue;
                    }
                    let s_idx = (gy * glyph.width + gx) * 4;
                    if s_idx + 3 >= glyph.data.len() {
                        continue;
                    }
                    let alpha = u16::from(glyph.data[s_idx + 3]);
                    if alpha == 0 {
                        continue;
                    }
                    let idx = (row_off + (dx as usize)) * 4;
                    let sr = u16::from(glyph.data[s_idx]);
                    let sg = u16::from(glyph.data[s_idx + 1]);
                    let sb = u16::from(glyph.data[s_idx + 2]);
                    let inv = 255 - alpha;
                    buf[idx] = ((sr * alpha + u16::from(buf[idx]) * inv) / 255) as u8;
                    buf[idx + 1] = ((sg * alpha + u16::from(buf[idx + 1]) * inv) / 255) as u8;
                    buf[idx + 2] = ((sb * alpha + u16::from(buf[idx + 2]) * inv) / 255) as u8;
                    buf[idx + 3] = 255;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_languages_from_extensions_filenames_and_shebangs() {
        assert_eq!(SyntaxLang::detect("docker-compose.yml", ""), SyntaxLang::Yaml);
        assert_eq!(SyntaxLang::detect("config.json", ""), SyntaxLang::Json);
        assert_eq!(SyntaxLang::detect("Cargo.toml", ""), SyntaxLang::Toml);
        assert_eq!(SyntaxLang::detect("/etc/nginx/nginx.conf", ""), SyntaxLang::IniConf);
        assert_eq!(SyntaxLang::detect("remox.service", ""), SyntaxLang::IniConf);
        assert_eq!(SyntaxLang::detect(".env.production", ""), SyntaxLang::Env);
        assert_eq!(SyntaxLang::detect("deploy.sh", ""), SyntaxLang::Shell);
        assert_eq!(SyntaxLang::detect("app.log", ""), SyntaxLang::Log);
        assert_eq!(SyntaxLang::detect("pom.xml", ""), SyntaxLang::XmlHtml);
        assert_eq!(SyntaxLang::detect("query.sql", ""), SyntaxLang::Sql);
        assert_eq!(
            SyntaxLang::detect("run-job", "#!/usr/bin/env bash"),
            SyntaxLang::Shell
        );
        assert_eq!(
            SyntaxLang::detect("worker", "#!/usr/bin/python3"),
            SyntaxLang::Python
        );
        assert_eq!(SyntaxLang::detect("README.txt", "hello world"), SyntaxLang::Plain);
    }

    #[test]
    fn tokenizes_yaml_json_conf_shell_env_xml_and_log() {
        let yaml_toks = tokenize_line(SyntaxLang::Yaml, "  port: 22 # ssh");
        assert_eq!(yaml_toks[2], TokenKind::Key);
        assert_eq!(yaml_toks[8], TokenKind::Number);
        assert_eq!(yaml_toks[11], TokenKind::Comment);

        let json_toks = tokenize_line(SyntaxLang::Json, "  \"enabled\": true");
        assert_eq!(json_toks[2], TokenKind::Key);
        assert_eq!(json_toks[13], TokenKind::BoolNull);

        let ini_sect = tokenize_line(SyntaxLang::IniConf, "[Service]");
        assert_eq!(ini_sect[0], TokenKind::Section);

        let env_toks = tokenize_line(SyntaxLang::Env, "DB_HOST=\"10.0.0.1\"");
        assert_eq!(env_toks[0], TokenKind::Key);
        assert_eq!(env_toks[8], TokenKind::String);

        let sh_toks = tokenize_line(SyntaxLang::Shell, "if [ -n \"$HOME\" ]; then");
        assert_eq!(sh_toks[0], TokenKind::Keyword);
        assert_eq!(sh_toks[9], TokenKind::String);

        let xml_toks = tokenize_line(SyntaxLang::XmlHtml, "<server port=\"8080\"/>");
        assert_eq!(xml_toks[1], TokenKind::Tag);
        assert_eq!(xml_toks[8], TokenKind::Key);
        assert_eq!(xml_toks[13], TokenKind::String);

        let log_toks = tokenize_line(
            SyntaxLang::Log,
            "2026-12-17T14:00:00Z ERROR connection refused WARN retry",
        );
        assert_eq!(log_toks[0], TokenKind::LogTimestamp);
        assert_eq!(log_toks[21], TokenKind::LogError);
        assert_eq!(log_toks[46], TokenKind::LogWarn);
    }

    #[test]
    fn editing_auto_indent_tab_selection_undo_redo_and_word_ops() {
        let mut doc = CodeEditorDoc::from_text("app.yml", "server:\n  port: 8080", true);
        doc.set_cursor(EditorPos { line: 1, col: 12 }, false);
        doc.insert_newline();
        assert_eq!(doc.lines[2], "  ");
        doc.insert_text("host: localhost");
        assert_eq!(doc.lines[2], "  host: localhost");

        assert!(doc.undo());
        assert_eq!(doc.lines[2], "  ");
        assert!(doc.redo());
        assert_eq!(doc.lines[2], "  host: localhost");

        doc.select_all();
        assert!(doc.selected_text().unwrap().contains("host: localhost"));
        doc.insert_tab(false);
        assert!(doc.lines[0].starts_with("  server:"));
        doc.insert_tab(true);
        assert!(doc.lines[0].starts_with("server:"));

        doc.set_cursor(EditorPos { line: 2, col: 17 }, false);
        doc.backspace(true);
        assert_eq!(doc.lines[2], "  host: ");
    }

    #[test]
    fn find_matches_and_navigation_wrap_cleanly() {
        let mut doc = CodeEditorDoc::from_text(
            "nginx.conf",
            "listen 80;\nserver_name app.local;\nlisten 443 ssl;",
            true,
        );
        doc.set_find_query("LISTEN");
        assert_eq!(doc.find_matches.len(), 2);
        assert_eq!(doc.find_status_text(), "1 of 2");
        assert!(doc.find_next());
        assert_eq!(doc.cursor.line, 2);
        assert!(doc.find_next());
        assert_eq!(doc.cursor.line, 0);
        assert!(doc.find_prev());
        assert_eq!(doc.cursor.line, 2);
    }

    #[test]
    fn word_wrap_pixel_mapping_and_subpixel_render_work_in_dark_and_light() {
        let mut doc = CodeEditorDoc::from_text(
            "sshd_config",
            "# Remox test\nPort 2222\nPermitRootLogin no\nVeryLongLineWithoutBreaksForTestingWrapBehavior1234567890",
            true,
        );
        let mut renderer = CodeEditorRenderer::new();
        let lay = renderer.layout_metrics(420, 260, 1.0, doc.line_count());
        let vrows = doc.visual_rows(lay.text_cols);
        assert!(vrows.len() > doc.line_count(), "long line must wrap cleanly");

        for light_mode in [false, true] {
            let buf = renderer.render_to_pixel_buffer(&doc, 420, 260, 1.0, light_mode, true, true);
            assert_eq!(buf.width(), 420);
            assert_eq!(buf.height(), 260);
            let pal = SyntaxPalette::for_theme(light_mode);
            let has_text = buf
                .as_bytes()
                .chunks_exact(4)
                .any(|px| px[..3] != pal.bg && px[..3] != pal.gutter_bg);
            assert!(has_text);
        }

        let pos = renderer.pixel_to_pos(
            &doc,
            (lay.text_x0 + lay.cell_w * 3) as f32,
            (lay.pad_y + lay.cell_h) as f32,
            420,
            260,
            1.0,
        );
        doc.set_cursor(pos, false);
        assert_eq!(doc.cursor.line, 1);
    }
}
