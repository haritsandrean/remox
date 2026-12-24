//! Rasterizer terminal `cosmic-text` dengan tema, highlight seleksi, highlight find, dan zoom font.

use cosmic_text::{
    Attrs, Buffer, CacheKeyFlags, Family, FontSystem, Hinting, Metrics, Shaping, SwashCache,
    SwashContent, Weight,
};
use remox_ssh::{TerminalSnapshot, DEFAULT_BG, DEFAULT_FG};
use slint::{Rgba8Pixel, SharedPixelBuffer};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;
use swash::scale::{Render, ScaleContext, Source, StrikeWith};
use swash::zeno::{Format, Vector};

const JETBRAINS_MONO_TTF: &[u8] = include_bytes!("../assets/JetBrainsMono.ttf");

/// Tiga tema warna terminal yang dapat diganti langsung dari toolbar tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TerminalThemeKind {
    #[default]
    GraphiteDark,
    Light,
    DarkTui,
}

#[derive(Debug, Clone, Copy)]
struct TerminalPalette {
    bg: [u8; 3],
    fg: [u8; 3],
    cursor_bg: [u8; 3],
    cursor_fg: [u8; 3],
    selection_bg: [u8; 3],
    find_bg: [u8; 3],
    find_fg: [u8; 3],
}

impl TerminalThemeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::GraphiteDark => "Graphite",
            Self::Light => "Light",
            Self::DarkTui => "Dark TUI",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::GraphiteDark => Self::Light,
            Self::Light => Self::DarkTui,
            Self::DarkTui => Self::GraphiteDark,
        }
    }

    pub fn from_label(label: &str) -> Self {
        let lower = label.trim().to_ascii_lowercase();
        if lower.contains("light") {
            Self::Light
        } else if lower.contains("dark tui") || lower == "dark" {
            Self::DarkTui
        } else {
            Self::GraphiteDark
        }
    }

    fn palette(self) -> TerminalPalette {
        match self {
            Self::GraphiteDark => TerminalPalette {
                bg: [15, 16, 19],
                fg: [230, 237, 243],
                cursor_bg: [107, 143, 255],
                cursor_fg: [15, 16, 19],
                selection_bg: [38, 79, 120],
                find_bg: [210, 153, 34],
                find_fg: [15, 16, 19],
            },
            Self::Light => TerminalPalette {
                bg: [255, 255, 255],
                fg: [24, 24, 27],
                cursor_bg: [37, 99, 235],
                cursor_fg: [255, 255, 255],
                selection_bg: [191, 219, 254],
                find_bg: [253, 224, 71],
                find_fg: [24, 24, 27],
            },
            Self::DarkTui => TerminalPalette {
                bg: [10, 12, 16],
                fg: [220, 232, 245],
                cursor_bg: [56, 189, 248],
                cursor_fg: [10, 12, 16],
                selection_bg: [30, 68, 110],
                find_bg: [234, 179, 8],
                find_fg: [10, 12, 16],
            },
        }
    }

    pub fn cursor_accent_rgb(self) -> [u8; 3] {
        self.palette().cursor_bg
    }
}

/// Posisi dan ukuran overlay kursor terminal dalam koordinat logis (`dp`) agar blink tidak memicu re-render bitmap penuh.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CursorOverlayRect {
    pub visible: bool,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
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

/// Renderer terminal CPU ber-cache glyph dengan dukungan zoom font, subpixel LCD 100% DPI, seleksi teks, dan highlight find.
pub struct TerminalRenderer {
    font_system: FontSystem,
    swash_cache: SwashCache,
    swash_scale_ctx: ScaleContext,
    glyph_cache: HashMap<(char, bool, u32, bool), Option<Rc<CachedGlyph>>>,
    advance_cache: HashMap<u32, usize>,
    last_scale_px: u32,
    pub font_size_pt: f32,
    pub theme: TerminalThemeKind,
}

impl Default for TerminalRenderer {
    fn default() -> Self {
        Self::new()
    }
}

/// Gunakan rasterisasi subpixel RGB LCD hanya pada monitor DPI rendah (mis. 1080p 100%) agar tidak fringing di HiDPI/Retina.
#[inline]
pub fn uses_subpixel_lcd(scale_factor: f32) -> bool {
    !scale_factor.is_finite() || scale_factor <= 1.15
}

pub fn padding_for_scale(scale_factor: f32) -> (usize, usize) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
        scale_factor
    } else {
        1.0
    };
    let pad_x = (12.0 * scale).round() as usize;
    let pad_y = (8.0 * scale).round() as usize;
    (pad_x, pad_y)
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

impl TerminalRenderer {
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
            font_size_pt: 14.0,
            theme: TerminalThemeKind::GraphiteDark,
        }
    }

    pub fn set_font_size_pt(&mut self, pt: f32) {
        self.font_size_pt = pt.clamp(9.0, 28.0);
    }

    fn measure_cell_width(&mut self, font_px: f32) -> usize {
        let size_key = font_px.round() as u32;
        if let Some(&w) = self.advance_cache.get(&size_key) {
            return w;
        }
        let metrics = Metrics::new(font_px, font_px * 1.38);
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

    pub fn metrics_for_scale(&mut self, scale_factor: f32) -> (f32, usize, usize, i32) {
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let font_px = (self.font_size_pt * scale).round().clamp(9.0, 56.0);
        let cell_w = self.measure_cell_width(font_px);
        let cell_h = (font_px * 1.38).round().max(12.0) as usize;
        let baseline = (font_px * 1.06).round() as i32;
        (font_px, cell_w, cell_h, baseline)
    }

    /// Hitung geometri overlay kursor terminal dalam koordinat logis (`dp`).
    pub fn cursor_overlay_rect(
        &mut self,
        snap: &TerminalSnapshot,
        scale_factor: f32,
        cursor_blink_on: bool,
    ) -> CursorOverlayRect {
        if !cursor_blink_on
            || !snap.cursor_visible
            || snap.display_offset != 0
            || snap.cursor_row >= snap.rows
            || snap.cursor_col >= snap.cols
        {
            return CursorOverlayRect {
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
            };
        }
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let (_, cell_w, cell_h, _) = self.metrics_for_scale(scale);
        let (pad_x, pad_y) = padding_for_scale(scale);
        CursorOverlayRect {
            visible: true,
            x: (pad_x + snap.cursor_col * cell_w) as f32 / scale,
            y: (pad_y + snap.cursor_row * cell_h) as f32 / scale,
            w: cell_w as f32 / scale,
            h: cell_h as f32 / scale,
        }
    }

    /// Hitung dimensi kolom & baris yang pas di ukuran piksel fisik viewport.
    pub fn grid_dimensions_for_pixels(
        &mut self,
        phys_w: u32,
        phys_h: u32,
        scale_factor: f32,
    ) -> (usize, usize) {
        let (_, cell_w, cell_h, _) = self.metrics_for_scale(scale_factor);
        let (pad_x, pad_y) = padding_for_scale(scale_factor);
        let inner_w = (phys_w as usize).saturating_sub(pad_x * 2);
        let inner_h = (phys_h as usize).saturating_sub(pad_y * 2);
        let cols = (inner_w / cell_w).max(20);
        let rows = (inner_h / cell_h).max(8);
        (cols, rows)
    }

    /// Petakan posisi pointer logis (`dp`) menjadi koordinat sel `(col, row)`.
    pub fn pixel_to_cell(
        &mut self,
        logical_x: f32,
        logical_y: f32,
        scale_factor: f32,
        snap: &TerminalSnapshot,
    ) -> (usize, usize) {
        let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
            scale_factor
        } else {
            1.0
        };
        let (_, cell_w, cell_h, _) = self.metrics_for_scale(scale);
        let (pad_x, pad_y) = padding_for_scale(scale);
        let px = ((logical_x.max(0.0) * scale).round() as usize).saturating_sub(pad_x);
        let py = ((logical_y.max(0.0) * scale).round() as usize).saturating_sub(pad_y);
        let col = (px / cell_w).min(snap.cols.saturating_sub(1));
        let row = (py / cell_h).min(snap.rows.saturating_sub(1));
        (col, row)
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

        let metrics = Metrics::new(font_px, (font_px * 1.38).round().max(12.0));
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

    /// Gambar seluruh snapshot terminal beserta seleksi mouse, find highlight, dan kursor.
    pub fn render_to_pixel_buffer(
        &mut self,
        snap: &TerminalSnapshot,
        phys_w: u32,
        phys_h: u32,
        scale_factor: f32,
        selection: Option<((usize, i32), (usize, i32))>,
        find_matches: &[(usize, usize, usize)],
        cursor_blink_on: bool,
    ) -> SharedPixelBuffer<Rgba8Pixel> {
        let w = phys_w.max(64) as usize;
        let h = phys_h.max(64) as usize;
        let mut pixel_buf = SharedPixelBuffer::<Rgba8Pixel>::new(w as u32, h as u32);
        let bytes = pixel_buf.make_mut_bytes();

        let pal = self.theme.palette();
        for px in bytes.chunks_exact_mut(4) {
            px[0] = pal.bg[0];
            px[1] = pal.bg[1];
            px[2] = pal.bg[2];
            px[3] = 255;
        }

        let norm_sel = selection.map(|(a, b)| {
            if (a.1, a.0) <= (b.1, b.0) {
                (a, b)
            } else {
                (b, a)
            }
        });

        let clamped_sel = norm_sel.and_then(|sel| clamp_visual_selection(snap, sel));

        let (font_px, cell_w, cell_h, baseline) = self.metrics_for_scale(scale_factor);
        let (pad_x, pad_y) = padding_for_scale(scale_factor);
        let subpixel_lcd = uses_subpixel_lcd(scale_factor);
        let draw_w = w.saturating_sub(pad_x);
        let draw_h = h.saturating_sub(pad_y);
        let max_rows = snap.rows.min((draw_h / cell_h) + 1);
        let max_cols = snap.cols.min((draw_w / cell_w) + 1);

        // Indeks highlight find per baris agar kompleksitas tidak menjadi O(cells * matches).
        let mut find_by_row: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        for &(mr, mc, mlen) in find_matches {
            find_by_row.entry(mr).or_default().push((mc, mc.saturating_add(mlen)));
        }

        for r in 0..max_rows {
            let row_finds = find_by_row.get(&r).map(Vec::as_slice).unwrap_or(&[]);
            let grid_line = (r as i32) - (snap.display_offset as i32);
            let row_last_col = if clamped_sel.is_some() {
                row_last_content_col(snap, r)
            } else {
                None
            };
            let y0 = pad_y + r * cell_h;
            if y0 >= h {
                break;
            }
            let y1 = (y0 + cell_h).min(h);
            for c in 0..max_cols {
                let cell = &snap.cells[r * snap.cols + c];
                let x0 = pad_x + c * cell_w;
                if x0 >= w {
                    break;
                }
                let x1 = (x0 + cell_w).min(w);

                let base_fg = if cell.fg == DEFAULT_FG { pal.fg } else { cell.fg };
                let base_bg = if cell.bg == DEFAULT_BG { pal.bg } else { cell.bg };

                let is_selected = clamped_sel
                    .map(|(s, e)| is_cell_selected_in_content(c, grid_line, s, e, row_last_col))
                    .unwrap_or(false);
                let is_find = !row_finds.is_empty()
                    && row_finds.iter().any(|&(mc0, mc1)| c >= mc0 && c < mc1);
                let is_cursor = cursor_blink_on
                    && snap.display_offset == 0
                    && snap.cursor_visible
                    && r == snap.cursor_row
                    && c == snap.cursor_col;

                let (fg, bg) = if is_cursor {
                    (pal.cursor_fg, pal.cursor_bg)
                } else if is_selected {
                    (base_fg, pal.selection_bg)
                } else if is_find {
                    (pal.find_fg, pal.find_bg)
                } else {
                    (base_fg, base_bg)
                };

                if bg != pal.bg {
                    fill_rect(bytes, w, x0, y0, x1, y1, bg);
                }
                if cell.underline {
                    let uy = y1.saturating_sub(2);
                    fill_rect(bytes, w, x0, uy, x1, y1.saturating_sub(1), fg);
                }
                if cell.ch != ' ' && cell.ch != '\0' {
                    if let Some(glyph) =
                        self.get_or_rasterize(cell.ch, cell.bold, font_px, subpixel_lcd)
                    {
                        blend_glyph(
                            bytes,
                            w,
                            h,
                            x0 as i32 + glyph.left,
                            y0 as i32 + baseline - glyph.top,
                            &glyph,
                            fg,
                            font_px,
                            pal.bg[0] < 128,
                        );
                    }
                }
            }
        }

        pixel_buf
    }
}

fn is_cell_selected(col: usize, line: i32, start: (usize, i32), end: (usize, i32)) -> bool {
    if line < start.1 || line > end.1 {
        return false;
    }
    if start.1 == end.1 {
        col >= start.0 && col <= end.0
    } else if line == start.1 {
        col >= start.0
    } else if line == end.1 {
        col <= end.0
    } else {
        true
    }
}

fn row_last_content_col(snap: &TerminalSnapshot, row: usize) -> Option<usize> {
    if row >= snap.rows || snap.cols == 0 {
        return None;
    }
    let base = row * snap.cols;
    (0..snap.cols)
        .rev()
        .find(|&c| {
            let cell = &snap.cells[base + c];
            (cell.ch != ' ' && cell.ch != '\0') || cell.bg != DEFAULT_BG
        })
}

fn clamp_visual_selection(
    snap: &TerminalSnapshot,
    norm_sel: ((usize, i32), (usize, i32)),
) -> Option<((usize, i32), (usize, i32))> {
    let (start, mut end) = norm_sel;
    if snap.rows == 0 || snap.cols == 0 {
        return None;
    }
    let off = snap.display_offset as i32;
    let vp_top_line = -off;
    let vp_bot_line = (snap.rows as i32) - 1 - off;

    if snap.display_offset == 0 {
        let last_row = (0..snap.rows).rev().find(|&r| row_last_content_col(snap, r).is_some())?;
        let max_line = (last_row as i32) - off;
        if start.1 > max_line {
            return None;
        }
        if end.1 > max_line {
            let last_col = row_last_content_col(snap, last_row).unwrap_or(0);
            end = (last_col, max_line);
        }
    } else if end.1 <= vp_bot_line {
        let visible_last = (0..snap.rows)
            .rev()
            .find(|&r| {
                let line = (r as i32) - off;
                line >= start.1 && line <= end.1 && row_last_content_col(snap, r).is_some()
            });
        match visible_last {
            Some(last_row) => {
                let max_line = (last_row as i32) - off;
                if end.1 > max_line {
                    let last_col = row_last_content_col(snap, last_row).unwrap_or(0);
                    end = (last_col, max_line);
                }
            }
            None if start.1 >= vp_top_line => return None,
            None => {}
        }
    }

    if (start.1, start.0) > (end.1, end.0) {
        None
    } else {
        Some((start, end))
    }
}

fn is_cell_selected_in_content(
    col: usize,
    line: i32,
    start: (usize, i32),
    end: (usize, i32),
    row_last_content: Option<usize>,
) -> bool {
    if !is_cell_selected(col, line, start, end) {
        return false;
    }
    match row_last_content {
        Some(last_col) => col <= last_col,
        None => line > start.1 && line < end.1 && col == 0,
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
    for y in y0..y1 {
        let row_off = y * stride_w;
        for x in x0..x1 {
            let idx = (row_off + x) * 4;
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
    use remox_ssh::TerminalEngine;

    #[test]
    fn renders_all_three_themes_with_selection_and_find_highlights() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 40, 12);
        rt.block_on(async {
            engine.feed_bytes_async(b"remox-preview ok\r\n").await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        let matches = snap.find_matches("remox");
        assert_eq!(matches, vec![(0, 0, 5)]);

        let mut renderer = TerminalRenderer::new();
        renderer.set_font_size_pt(14.0);
        for theme in [
            TerminalThemeKind::GraphiteDark,
            TerminalThemeKind::Light,
            TerminalThemeKind::DarkTui,
        ] {
            renderer.theme = theme;
            let buf = renderer.render_to_pixel_buffer(
                &snap,
                320,
                160,
                1.0,
                Some(((6, 0), (12, 0))),
                &matches,
                true,
            );
            assert_eq!(buf.width(), 320);
            assert_eq!(buf.height(), 160);
            let bytes = buf.as_bytes();
            let last_px = &bytes[bytes.len() - 4..];
            assert_eq!(last_px[..3], theme.palette().bg);
        }
    }

    #[test]
    fn loads_jetbrains_mono_font_and_rasterizes_glyph() {
        let mut renderer = TerminalRenderer::new();
        let loaded = renderer.font_system.db().faces().any(|f| {
            f.families
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("JetBrains Mono"))
        });
        assert!(loaded, "JetBrains Mono wajib dimuat ke FontSystem");
        assert!(renderer.get_or_rasterize('A', false, 14.0, true).is_some());
        assert!(renderer.get_or_rasterize('A', false, 14.0, false).is_some());
    }

    #[test]
    fn padding_offsets_cell_selection_and_handles_small_buffers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 20, 4);
        rt.block_on(async {
            engine.feed_bytes_async(b"ABCDE\r\n").await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        let mut renderer = TerminalRenderer::new();
        let (_, cell_w, _, _) = renderer.metrics_for_scale(1.0);
        let (pad_x, pad_y) = padding_for_scale(1.0);
        assert_eq!(renderer.pixel_to_cell(0.0, 0.0, 1.0, &snap), (0, 0));
        assert_eq!(
            renderer.pixel_to_cell((pad_x + cell_w * 2 + 1) as f32, (pad_y + 1) as f32, 1.0, &snap),
            (2, 0)
        );
        let tiny = renderer.render_to_pixel_buffer(&snap, 64, 64, 1.0, None, &[], true);
        assert_eq!(tiny.width(), 64);
        assert_eq!(tiny.height(), 64);
    }

    #[test]
    fn zoom_out_sizes_have_uniform_line_spacing_and_complete_glyphs_at_125_dpi() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 80, 12);
        rt.block_on(async {
            engine
                .feed_bytes_async(
                    b"*** System restart required ***\r\n\
                      Last login: Mon Dec  7 16:17:05 2026 from 198.51.100.46\r\n\
                      ops@app-host-01:~$ sudo -i\r\n\
                      [sudo: authenticate] Password:\r\n\
                      root@app-host-01:~#\r\n",
                )
                .await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        let mut renderer = TerminalRenderer::new();
        let scale = 1.25_f32;
        let bg = renderer.theme.palette().bg;

        for pt in [10.0_f32, 11.0, 12.0, 13.0, 14.0] {
            renderer.set_font_size_pt(pt);
            let (font_px, cell_w, cell_h, baseline) = renderer.metrics_for_scale(scale);
            let (pad_x, pad_y) = padding_for_scale(scale);
            let buf = renderer.render_to_pixel_buffer(&snap, 960, 420, scale, None, &[], false);
            let w = buf.width() as usize;
            let bytes = buf.as_bytes();

            // Pastikan kelima baris login nyata ter-render dalam slot masing-masing tanpa terpotong.
            for row in 0..5 {
                let y0 = pad_y + row * cell_h;
                let has_pixels = (0..cell_h).any(|dy| {
                    let y = y0 + dy;
                    (pad_x..(pad_x + cell_w * 30).min(w)).any(|x| {
                        let idx = (y * w + x) * 4;
                        bytes[idx..idx + 3] != bg
                    })
                });
                assert!(has_pixels, "pt={pt} baris login {row} harus memiliki piksel");
            }

            // Pastikan kisi berhuruf identik memiliki jarak y persis = cell_h (nol scanline hilang)
            let h_engine = TerminalEngine::new(rt.handle(), 20, 6);
            rt.block_on(async {
                h_engine.feed_bytes_async(b"H\r\nH\r\nH\r\nH\r\nH\r\n").await;
                h_engine.flush().await;
            });
            let h_snap = h_engine.snapshot();
            let h_buf = renderer.render_to_pixel_buffer(&h_snap, 320, 240, scale, None, &[], false);
            let hw = h_buf.width() as usize;
            let hbytes = h_buf.as_bytes();
            let mut h_tops = Vec::new();
            for row in 0..5 {
                let y0 = pad_y + row * cell_h;
                let first_y = (0..cell_h)
                    .map(|dy| y0 + dy)
                    .find(|&y| (pad_x..(pad_x + cell_w)).any(|x| hbytes[(y * hw + x) * 4..][..3] != bg))
                    .expect("huruf H wajib ter-render");
                h_tops.push(first_y);
            }
            for pair in h_tops.windows(2) {
                assert_eq!(pair[1] - pair[0], cell_h, "pt={pt} selisih baris H wajib tepat cell_h");
            }

            // Pastikan batang horizontal atas huruf 'P' pada "Password:" (row 3, col 21) tidak terpotong
            let p_glyph = renderer
                .get_or_rasterize('P', false, font_px, uses_subpixel_lcd(scale))
                .expect("'P' wajib ter-rasterize");
            assert!(p_glyph.width > 0 && p_glyph.height >= 7, "pt={pt}");
            let p_x0 = (pad_x + 21 * cell_w) as i32 + p_glyph.left;
            let p_y0 = (pad_y + 3 * cell_h) as i32 + baseline - p_glyph.top;
            assert!(p_y0 >= 0 && p_x0 >= 0);
            let top_row_lit = (0..p_glyph.width as i32)
                .filter(|&gx| {
                    let idx = ((p_y0 as usize) * w + (p_x0 + gx) as usize) * 4;
                    bytes[idx] > bg[0] + 40
                })
                .count();
            assert!(
                top_row_lit >= 3,
                "pt={pt} font_px={font_px} batang atas 'P' terlalu tipis/hilang ({top_row_lit} px)"
            );
        }
    }

    #[test]
    fn crisp_hinted_glyphs_and_uniform_spacing_at_100_dpi() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 80, 10);
        rt.block_on(async {
            engine
                .feed_bytes_async(b"H\r\nH\r\nH\r\nPassword:\r\n")
                .await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        let mut renderer = TerminalRenderer::new();
        let scale = 1.0_f32;
        let bg = renderer.theme.palette().bg;

        for pt in [12.0_f32, 13.0, 14.0] {
            renderer.set_font_size_pt(pt);
            let (font_px, cell_w, cell_h, baseline) = renderer.metrics_for_scale(scale);
            let (pad_x, pad_y) = padding_for_scale(scale);
            let buf = renderer.render_to_pixel_buffer(&snap, 640, 260, scale, None, &[], false);
            let w = buf.width() as usize;
            let bytes = buf.as_bytes();

            let mut h_tops = Vec::new();
            for row in 0..3 {
                let y0 = pad_y + row * cell_h;
                let first_y = (0..cell_h)
                    .map(|dy| y0 + dy)
                    .find(|&y| (pad_x..(pad_x + cell_w)).any(|x| bytes[(y * w + x) * 4..][..3] != bg))
                    .expect("huruf H wajib ter-render pada 100% DPI");
                h_tops.push(first_y);
            }
            for pair in h_tops.windows(2) {
                assert_eq!(
                    pair[1] - pair[0],
                    cell_h,
                    "pt={pt} jarak antar baris H pada 100% DPI wajib tepat cell_h"
                );
            }

            let p_glyph = renderer
                .get_or_rasterize('P', false, font_px, uses_subpixel_lcd(scale))
                .expect("'P' wajib ter-rasterize pada 100% DPI");
            assert!(p_glyph.width > 0 && p_glyph.height >= 7, "pt={pt}");
            let p_x0 = pad_x as i32 + p_glyph.left;
            let p_y0 = (pad_y + 3 * cell_h) as i32 + baseline - p_glyph.top;
            assert!(p_y0 >= 0 && p_x0 >= 0);
            let top_row_lit = (0..p_glyph.width as i32)
                .filter(|&gx| {
                    let idx = ((p_y0 as usize) * w + (p_x0 + gx) as usize) * 4;
                    bytes[idx] > bg[0] + 40
                })
                .count();
            assert!(
                top_row_lit >= 3,
                "pt={pt} font_px={font_px} batang atas 'P' terlalu tipis/hilang pada 100% DPI ({top_row_lit} px)"
            );
        }
    }

    #[test]
    fn stem_boost_enhances_100_dpi_midtones_without_bleed() {
        assert_eq!(boost_glyph_alpha(0, 14.0, true), 0.0);
        assert_eq!(boost_glyph_alpha(255, 14.0, true), 1.0);
        let dark_100 = boost_glyph_alpha(128, 14.0, true);
        let light_100 = boost_glyph_alpha(128, 14.0, false);
        let hi_dpi = boost_glyph_alpha(128, 22.0, true);
        assert!(dark_100 > light_100);
        assert!(light_100 > hi_dpi);
        assert!((hi_dpi - (128.0 / 255.0)).abs() < 1e-6);
    }

    #[test]
    fn scrollback_line_selection_projects_onto_scrolled_viewport() {
        assert!(super::is_cell_selected(3, -5, (2, -10), (5, 0)));
        assert!(!super::is_cell_selected(1, -10, (2, -10), (5, 0)));
        assert!(!super::is_cell_selected(6, 0, (2, -10), (5, 0)));
        let vp_top_line = (0_i32) - (10_i32);
        assert!(super::is_cell_selected(2, vp_top_line, (2, -10), (5, 0)));
    }

    #[test]
    fn subpixel_lcd_active_at_100_dpi_and_disabled_at_hidpi() {
        assert!(uses_subpixel_lcd(1.0));
        assert!(uses_subpixel_lcd(1.1));
        assert!(!uses_subpixel_lcd(1.25));
        assert!(!uses_subpixel_lcd(2.0));

        let mut renderer = TerminalRenderer::new();
        let sub_glyph = renderer
            .get_or_rasterize('M', false, 14.0, true)
            .expect("glyph 'M' subpixel wajib tersedia pada 100% DPI");
        assert_eq!(sub_glyph.content, SwashContent::SubpixelMask);

        let gray_glyph = renderer
            .get_or_rasterize('M', false, 18.0, false)
            .expect("glyph 'M' mask wajib tersedia pada HiDPI");
        assert_eq!(gray_glyph.content, SwashContent::Mask);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 20, 4);
        rt.block_on(async {
            engine.feed_bytes_async(b"Subpixel100%\r\n").await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        for theme in [TerminalThemeKind::GraphiteDark, TerminalThemeKind::Light] {
            renderer.theme = theme;
            let buf = renderer.render_to_pixel_buffer(&snap, 320, 120, 1.0, None, &[], false);
            let bg = theme.palette().bg;
            let has_subpixel_tint = buf.as_bytes().chunks_exact(4).any(|px| {
                px[..3] != bg && (px[0] != px[1] || px[1] != px[2])
            });
            assert!(has_subpixel_tint, "theme {:?} wajib merasterisasi subpixel RGB", theme);
        }
    }

    #[test]
    fn cursor_overlay_rect_tracks_cell_geometry_and_visibility() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 40, 12);
        rt.block_on(async {
            engine.feed_bytes_async(b"AB\r\nC").await;
            engine.flush().await;
        });
        let mut snap = engine.snapshot();
        let mut renderer = TerminalRenderer::new();

        // Blink off -> tersembunyi.
        assert!(!renderer.cursor_overlay_rect(&snap, 1.0, false).visible);

        // Sedang scrollback -> tersembunyi.
        snap.display_offset = 1;
        assert!(!renderer.cursor_overlay_rect(&snap, 1.0, true).visible);

        // cursor_visible = false -> tersembunyi.
        snap.display_offset = 0;
        snap.cursor_visible = false;
        assert!(!renderer.cursor_overlay_rect(&snap, 1.0, true).visible);

        // Aktif pada 1.0 dan 1.25 DPI: posisi logis tepat di (pad_x + col*cell_w)/scale.
        snap.cursor_visible = true;
        for scale in [1.0_f32, 1.25_f32] {
            let (_, cw, ch, _) = renderer.metrics_for_scale(scale);
            let (px, py) = padding_for_scale(scale);
            let rect = renderer.cursor_overlay_rect(&snap, scale, true);
            assert!(rect.visible);
            assert!((rect.x - (px + snap.cursor_col * cw) as f32 / scale).abs() < 1e-4);
            assert!((rect.y - (py + snap.cursor_row * ch) as f32 / scale).abs() < 1e-4);
            assert!((rect.w - cw as f32 / scale).abs() < 1e-4);
            assert!((rect.h - ch as f32 / scale).abs() < 1e-4);
        }
    }

    #[test]
    fn visual_selection_clamps_empty_bottom_and_trims_right_margin() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 40, 12);
        rt.block_on(async {
            engine.feed_bytes_async(b"ABC\r\n\r\nXYZ").await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        let mut renderer = TerminalRenderer::new();
        renderer.set_font_size_pt(14.0);
        let scale = 1.0_f32;
        let (_, cell_w, cell_h, _) = renderer.metrics_for_scale(scale);
        let (pad_x, pad_y) = padding_for_scale(scale);
        let pal = renderer.theme.palette();

        let pixel_rgb = |buf: &SharedPixelBuffer<Rgba8Pixel>, r: usize, c: usize| -> [u8; 3] {
            let w = buf.width() as usize;
            let px = pad_x + c * cell_w + cell_w / 2;
            let py = pad_y + r * cell_h + cell_h - 1;
            let idx = (py * w + px) * 4;
            let b = buf.as_bytes();
            [b[idx], b[idx + 1], b[idx + 2]]
        };

        // Drag dari (0, 0) sampai pojok kanan-bawah kosong (39, 10)
        let buf = renderer.render_to_pixel_buffer(
            &snap,
            600,
            320,
            scale,
            Some(((0, 0), (39, 10))),
            &[],
            false,
        );
        // Baris 0 ("ABC"): kolom 0..=2 terseleksi, kolom 5 tidak terseleksi.
        assert_eq!(pixel_rgb(&buf, 0, 2), pal.selection_bg);
        assert_eq!(pixel_rgb(&buf, 0, 5), pal.bg);
        // Baris 1 (baris kosong internal): hanya kolom 0 penanda newline, kolom 1 tidak.
        assert_eq!(pixel_rgb(&buf, 1, 0), pal.selection_bg);
        assert_eq!(pixel_rgb(&buf, 1, 1), pal.bg);
        // Baris 2 ("XYZ"): kolom 2 terseleksi, kolom 4 tidak.
        assert_eq!(pixel_rgb(&buf, 2, 2), pal.selection_bg);
        assert_eq!(pixel_rgb(&buf, 2, 4), pal.bg);
        // Baris kosong di bawah prompt (baris 5): tidak ada highlight sama sekali.
        assert_eq!(pixel_rgb(&buf, 5, 0), pal.bg);

        // Seleksi murni di area kosong bawah tidak mewarnai apa pun.
        let empty_buf = renderer.render_to_pixel_buffer(
            &snap,
            600,
            320,
            scale,
            Some(((0, 5), (20, 10))),
            &[],
            false,
        );
        assert!(!empty_buf
            .as_bytes()
            .chunks_exact(4)
            .any(|p| p[..3] == pal.selection_bg));
    }
}
