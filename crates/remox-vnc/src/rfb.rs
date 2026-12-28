//! Encoder/decoder pesan dan framebuffer RFB 3.3-3.8+ (Raw, CopyRect, RRE, Hextile, Zlib, Tight, TightPNG, ZRLE, DesktopSize/ExtendedDesktopSize, DesktopName, ContinuousUpdates, Fence, QEMUExtendedKey, ExtendedClipboard).

use crate::framebuffer::VncFrameBuffer;
use crate::security::VncReader;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress};
use std::io::{Cursor, Write as _};
use tokio_util::sync::CancellationToken;

pub const ENCODING_RAW: i32 = 0;
pub const ENCODING_COPYRECT: i32 = 1;
pub const ENCODING_RRE: i32 = 2;
pub const ENCODING_HEXTILE: i32 = 5;
pub const ENCODING_ZLIB: i32 = 6;
pub const ENCODING_TIGHT: i32 = 7;
pub const ENCODING_ZRLE: i32 = 16;
pub const ENCODING_QUALITY_LEVEL_6: i32 = -26;
pub const ENCODING_QUALITY_LEVEL_9: i32 = -23;
pub const ENCODING_DESKTOP_SIZE: i32 = -223;
pub const ENCODING_LAST_RECT: i32 = -224;
pub const ENCODING_COMPRESS_LEVEL_1: i32 = -255;
pub const ENCODING_COMPRESS_LEVEL_2: i32 = -254;
pub const ENCODING_QEMU_EXTENDED_KEY: i32 = -258;
pub const ENCODING_TIGHT_PNG: i32 = -260;
pub const ENCODING_DESKTOP_NAME: i32 = -307;
pub const ENCODING_EXTENDED_DESKTOP_SIZE: i32 = -308;
pub const ENCODING_FENCE: i32 = -312;
pub const ENCODING_CONTINUOUS_UPDATES: i32 = -313;
pub const ENCODING_EXTENDED_CLIPBOARD: i32 = -1063131698; // 0xc0a1e5ce

pub const CLIENT_MSG_SET_PIXEL_FORMAT: u8 = 0;
pub const CLIENT_MSG_SET_ENCODINGS: u8 = 2;
pub const CLIENT_MSG_FB_UPDATE_REQUEST: u8 = 3;
pub const CLIENT_MSG_KEY_EVENT: u8 = 4;
pub const CLIENT_MSG_POINTER_EVENT: u8 = 5;
pub const CLIENT_MSG_CLIENT_CUT_TEXT: u8 = 6;
pub const CLIENT_MSG_ENABLE_CONTINUOUS_UPDATES: u8 = 150;
pub const CLIENT_MSG_FENCE: u8 = 248;
pub const CLIENT_MSG_SET_DESKTOP_SIZE: u8 = 251;
pub const CLIENT_MSG_QEMU_EXTENDED: u8 = 255;

pub const SERVER_MSG_FB_UPDATE: u8 = 0;
pub const SERVER_MSG_SET_COLOUR_MAP: u8 = 1;
pub const SERVER_MSG_BELL: u8 = 2;
pub const SERVER_MSG_SERVER_CUT_TEXT: u8 = 3;
pub const SERVER_MSG_END_CONTINUOUS_UPDATES: u8 = 150;
pub const SERVER_MSG_FENCE: u8 = 248;
pub const SERVER_MSG_XVP: u8 = 250;

pub const EXT_CLIP_FORMAT_TEXT: u32 = 1;
pub const EXT_CLIP_ACTION_CAPS: u32 = 1 << 24;
pub const EXT_CLIP_ACTION_REQUEST: u32 = 1 << 25;
pub const EXT_CLIP_ACTION_PEEK: u32 = 1 << 26;
pub const EXT_CLIP_ACTION_NOTIFY: u32 = 1 << 27;
pub const EXT_CLIP_ACTION_PROVIDE: u32 = 1 << 28;

const MAX_ZLIB_CHUNK_OUT: usize = 32 * 1024 * 1024;
const MAX_DIMENSION: u16 = 8192;

#[derive(Debug, Clone, Copy)]
pub struct RfbPixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl RfbPixelFormat {
    /// Pixel format kanonik Remox: 32bpp little-endian depth 24 (`[R, G, B, 0]`).
    pub const fn canonical_rgba32() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 0,
            green_shift: 8,
            blue_shift: 16,
        }
    }

    pub fn from_wire(buf: &[u8; 16]) -> Self {
        Self {
            bits_per_pixel: buf[0],
            depth: buf[1],
            big_endian: buf[2] != 0,
            true_colour: buf[3] != 0,
            red_max: u16::from_be_bytes([buf[4], buf[5]]),
            green_max: u16::from_be_bytes([buf[6], buf[7]]),
            blue_max: u16::from_be_bytes([buf[8], buf[9]]),
            red_shift: buf[10],
            green_shift: buf[11],
            blue_shift: buf[12],
        }
    }

    pub fn to_wire(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = self.bits_per_pixel;
        out[1] = self.depth;
        out[2] = u8::from(self.big_endian);
        out[3] = u8::from(self.true_colour);
        out[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        out[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        out[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        out[10] = self.red_shift;
        out[11] = self.green_shift;
        out[12] = self.blue_shift;
        out
    }
}

pub struct RfbClientState {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
    pub zlib: Decompress,
    pub zrle: Decompress,
    pub tight_zlibs: [Decompress; 4],
    pub supports_extended_desktop_size: bool,
    pub supports_qemu_extended_key: bool,
    pub supports_continuous_updates: bool,
    pub enabled_continuous_updates: bool,
    pub supports_fence: bool,
    pub ext_clip_server_text: bool,
    pub ext_clip_server_actions: u32,
    pub last_screen_id: u32,
    pub last_screen_flags: u32,
}

impl RfbClientState {
    pub fn new(width: u16, height: u16) -> Result<Self, String> {
        let w = width.clamp(1, MAX_DIMENSION);
        let h = height.clamp(1, MAX_DIMENSION);
        let rgba: Vec<u8> = [15u8, 16, 19, 255]
            .iter()
            .copied()
            .cycle()
            .take(usize::from(w) * usize::from(h) * 4)
            .collect();
        Ok(Self {
            width: w,
            height: h,
            rgba,
            zlib: Decompress::new(true),
            zrle: Decompress::new(true),
            tight_zlibs: [
                Decompress::new(true),
                Decompress::new(true),
                Decompress::new(true),
                Decompress::new(true),
            ],
            supports_extended_desktop_size: false,
            supports_qemu_extended_key: false,
            supports_continuous_updates: false,
            enabled_continuous_updates: false,
            supports_fence: false,
            ext_clip_server_text: false,
            ext_clip_server_actions: 0,
            last_screen_id: 0,
            last_screen_flags: 0,
        })
    }

    pub fn resize(&mut self, new_w: u16, new_h: u16) {
        let nw = new_w.clamp(1, MAX_DIMENSION);
        let nh = new_h.clamp(1, MAX_DIMENSION);
        if nw == self.width && nh == self.height {
            return;
        }
        let mut next: Vec<u8> = [15u8, 16, 19, 255]
            .iter()
            .copied()
            .cycle()
            .take(usize::from(nw) * usize::from(nh) * 4)
            .collect();
        let copy_w = usize::from(self.width.min(nw));
        let copy_h = usize::from(self.height.min(nh));
        for row in 0..copy_h {
            let src_off = row * usize::from(self.width) * 4;
            let dst_off = row * usize::from(nw) * 4;
            next[dst_off..dst_off + copy_w * 4]
                .copy_from_slice(&self.rgba[src_off..src_off + copy_w * 4]);
        }
        self.width = nw;
        self.height = nh;
        self.rgba = next;
    }

    #[inline]
    pub fn put_pixel(&mut self, x: u16, y: u16, rgb: [u8; 3]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let idx = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
        self.rgba[idx] = rgb[0];
        self.rgba[idx + 1] = rgb[1];
        self.rgba[idx + 2] = rgb[2];
        self.rgba[idx + 3] = 255;
    }

    pub fn fill_rect(&mut self, rx: u16, ry: u16, rw: u16, rh: u16, rgb: [u8; 3]) {
        let x0 = rx.min(self.width);
        let y0 = ry.min(self.height);
        let x1 = rx.saturating_add(rw).min(self.width);
        let y1 = ry.saturating_add(rh).min(self.height);
        for y in y0..y1 {
            let row_base = usize::from(y) * usize::from(self.width) * 4;
            for x in x0..x1 {
                let idx = row_base + usize::from(x) * 4;
                self.rgba[idx] = rgb[0];
                self.rgba[idx + 1] = rgb[1];
                self.rgba[idx + 2] = rgb[2];
                self.rgba[idx + 3] = 255;
            }
        }
    }

    pub fn apply_raw(&mut self, rx: u16, ry: u16, rw: u16, rh: u16, raw: &[u8]) -> Result<(), String> {
        let expected = usize::from(rw) * usize::from(rh) * 4;
        if raw.len() < expected {
            return Err(format!("RFB Raw payload underflow: {} < {expected}", raw.len()));
        }
        for row in 0..rh {
            let dy = ry.saturating_add(row);
            if dy >= self.height {
                break;
            }
            for col in 0..rw {
                let dx = rx.saturating_add(col);
                if dx >= self.width {
                    break;
                }
                let src = (usize::from(row) * usize::from(rw) + usize::from(col)) * 4;
                let dst = (usize::from(dy) * usize::from(self.width) + usize::from(dx)) * 4;
                self.rgba[dst] = raw[src];
                self.rgba[dst + 1] = raw[src + 1];
                self.rgba[dst + 2] = raw[src + 2];
                self.rgba[dst + 3] = 255;
            }
        }
        Ok(())
    }

    pub fn apply_copyrect(&mut self, dx: u16, dy: u16, rw: u16, rh: u16, sx: u16, sy: u16) {
        if rw == 0 || rh == 0 {
            return;
        }
        let max_w = usize::from(self.width);
        let max_h = usize::from(self.height);
        let w = usize::from(rw);
        let h = usize::from(rh);
        let mut temp = vec![0u8; w * h * 4];
        for row in 0..h {
            let src_y = usize::from(sy) + row;
            if src_y >= max_h {
                continue;
            }
            for col in 0..w {
                let src_x = usize::from(sx) + col;
                if src_x >= max_w {
                    continue;
                }
                let s_idx = (src_y * max_w + src_x) * 4;
                let t_idx = (row * w + col) * 4;
                temp[t_idx..t_idx + 4].copy_from_slice(&self.rgba[s_idx..s_idx + 4]);
            }
        }
        for row in 0..h {
            let dst_y = usize::from(dy) + row;
            if dst_y >= max_h {
                continue;
            }
            for col in 0..w {
                let dst_x = usize::from(dx) + col;
                if dst_x >= max_w {
                    continue;
                }
                let t_idx = (row * w + col) * 4;
                let d_idx = (dst_y * max_w + dst_x) * 4;
                self.rgba[d_idx..d_idx + 4].copy_from_slice(&temp[t_idx..t_idx + 4]);
            }
        }
    }

    pub fn apply_zrle_data(
        &mut self,
        rx: u16,
        ry: u16,
        rw: u16,
        rh: u16,
        data: &[u8],
    ) -> Result<(), String> {
        let mut pos = 0usize;
        let mut ty = 0u16;
        while ty < rh {
            let th = (rh - ty).min(64);
            let mut tx = 0u16;
            while tx < rw {
                let tw = (rw - tx).min(64);
                pos = decode_zrle_tile(
                    self,
                    rx.saturating_add(tx),
                    ry.saturating_add(ty),
                    tw,
                    th,
                    data,
                    pos,
                )?;
                tx += tw;
            }
            ty += th;
        }
        Ok(())
    }

    pub fn publish_to(&self, fb: &VncFrameBuffer) {
        fb.publish_rgba(
            u32::from(self.width),
            u32::from(self.height),
            self.rgba.clone(),
        );
    }

    pub fn apply_rgb24(&mut self, rx: u16, ry: u16, rw: u16, rh: u16, rgb: &[u8]) {
        self.apply_packed_pixels(rx, ry, rw, rh, rgb, 3);
    }

    pub fn apply_packed_pixels(
        &mut self,
        rx: u16,
        ry: u16,
        rw: u16,
        rh: u16,
        data: &[u8],
        channels: usize,
    ) {
        self.apply_packed_pixels_with_stride(rx, ry, rw, rh, rw, data, channels);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_packed_pixels_with_stride(
        &mut self,
        rx: u16,
        ry: u16,
        rw: u16,
        rh: u16,
        src_stride_px: u16,
        data: &[u8],
        channels: usize,
    ) {
        if channels == 0 || rw == 0 || rh == 0 || src_stride_px < rw {
            return;
        }
        let Some(needed) = usize::from(src_stride_px)
            .checked_mul(usize::from(rh))
            .and_then(|px| px.checked_mul(channels))
        else {
            return;
        };
        if data.len() < needed {
            return;
        }
        for row in 0..rh {
            let dy = match ry.checked_add(row) {
                Some(v) if v < self.height => v,
                _ => break,
            };
            for col in 0..rw {
                let dx = match rx.checked_add(col) {
                    Some(v) if v < self.width => v,
                    _ => break,
                };
                let src = (usize::from(row) * usize::from(src_stride_px) + usize::from(col)) * channels;
                let dst = (usize::from(dy) * usize::from(self.width) + usize::from(dx)) * 4;
                match channels {
                    1 => {
                        let g = data[src];
                        self.rgba[dst] = g;
                        self.rgba[dst + 1] = g;
                        self.rgba[dst + 2] = g;
                        self.rgba[dst + 3] = 255;
                    }
                    2 => {
                        let g = data[src];
                        self.rgba[dst] = g;
                        self.rgba[dst + 1] = g;
                        self.rgba[dst + 2] = g;
                        self.rgba[dst + 3] = 255;
                    }
                    _ => {
                        self.rgba[dst] = data[src];
                        self.rgba[dst + 1] = data[src + 1];
                        self.rgba[dst + 2] = data[src + 2];
                        self.rgba[dst + 3] = 255;
                    }
                }
            }
        }
    }

    pub fn apply_tight_gradient(
        &mut self,
        rx: u16,
        ry: u16,
        rw: u16,
        rh: u16,
        data: &[u8],
    ) -> Result<(), String> {
        let w = usize::from(rw);
        let h = usize::from(rh);
        if data.len() < w * h * 3 {
            return Err(format!(
                "RFB Tight gradient payload underflow: {} < {}",
                data.len(),
                w * h * 3
            ));
        }
        let mut rgb = vec![0u8; w * h * 3];
        let mut src = 0usize;
        if h > 0 {
            let mut left = [0u8; 3];
            for x in 0..w {
                for c in 0..3 {
                    let v = data[src].wrapping_add(left[c]);
                    src += 1;
                    rgb[x * 3 + c] = v;
                    left[c] = v;
                }
            }
        }
        for y in 1..h {
            let mut left = [0u8; 3];
            let mut upper_left = [0u8; 3];
            for x in 0..w {
                for c in 0..3 {
                    let upper = rgb[((y - 1) * w + x) * 3 + c];
                    let pred = (i32::from(left[c]) + i32::from(upper) - i32::from(upper_left[c]))
                        .clamp(0, 255) as u8;
                    let v = data[src].wrapping_add(pred);
                    src += 1;
                    rgb[(y * w + x) * 3 + c] = v;
                    upper_left[c] = upper;
                    left[c] = v;
                }
            }
        }
        self.apply_rgb24(rx, ry, rw, rh, &rgb);
        Ok(())
    }
}

fn read_u32_be(buf: &[u8]) -> u32 {
    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])
}

fn inflate_persistent(dec: &mut Decompress, compressed: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 32768];
    let mut in_off = 0usize;
    loop {
        let before_in = dec.total_in();
        let before_out = dec.total_out();
        let status = dec
            .decompress(&compressed[in_off..], &mut chunk, FlushDecompress::Sync)
            .map_err(|e| format!("RFB zlib decompression failed: {e}"))?;
        let consumed = (dec.total_in() - before_in) as usize;
        let produced = (dec.total_out() - before_out) as usize;
        in_off += consumed;
        if out.len().saturating_add(produced) > MAX_ZLIB_CHUNK_OUT {
            return Err("RFB zlib decoded payload exceeds 32 MiB safety limit".to_string());
        }
        out.extend_from_slice(&chunk[..produced]);
        if in_off >= compressed.len() && produced < chunk.len() {
            break;
        }
        if consumed == 0 && produced == 0 {
            match status {
                flate2::Status::Ok | flate2::Status::StreamEnd => break,
                flate2::Status::BufError => break,
            }
        }
    }
    Ok(out)
}

#[inline]
fn take_cpixel(data: &[u8], pos: &mut usize) -> Result<[u8; 3], String> {
    if *pos + 3 > data.len() {
        return Err("RFB ZRLE truncated cpixel".to_string());
    }
    let px = [data[*pos], data[*pos + 1], data[*pos + 2]];
    *pos += 3;
    Ok(px)
}

#[inline]
fn take_byte(data: &[u8], pos: &mut usize) -> Result<u8, String> {
    if *pos >= data.len() {
        return Err("RFB ZRLE truncated byte".to_string());
    }
    let b = data[*pos];
    *pos += 1;
    Ok(b)
}

fn take_rle_length(data: &[u8], pos: &mut usize) -> Result<usize, String> {
    let mut len = 1usize;
    loop {
        let b = take_byte(data, pos)?;
        len = len.saturating_add(usize::from(b));
        if b != 255 {
            break;
        }
    }
    Ok(len)
}

fn decode_zrle_tile(
    state: &mut RfbClientState,
    tile_x: u16,
    tile_y: u16,
    tw: u16,
    th: u16,
    data: &[u8],
    mut pos: usize,
) -> Result<usize, String> {
    let subenc = take_byte(data, &mut pos)?;
    let total_pixels = usize::from(tw) * usize::from(th);

    if subenc == 0 {
        // Raw
        for dy in 0..th {
            for dx in 0..tw {
                let px = take_cpixel(data, &mut pos)?;
                state.put_pixel(tile_x + dx, tile_y + dy, px);
            }
        }
        return Ok(pos);
    }

    if subenc == 1 {
        // Solid tile
        let px = take_cpixel(data, &mut pos)?;
        state.fill_rect(tile_x, tile_y, tw, th, px);
        return Ok(pos);
    }

    if (2..=16).contains(&subenc) {
        // Packed palette
        let p_len = usize::from(subenc);
        let mut palette = Vec::with_capacity(p_len);
        for _ in 0..p_len {
            palette.push(take_cpixel(data, &mut pos)?);
        }
        let bits = if p_len == 2 {
            1usize
        } else if p_len <= 4 {
            2
        } else {
            4
        };
        let mask = (1u8 << bits) - 1;
        for dy in 0..th {
            let mut bit_buf = 0u8;
            let mut bits_avail = 0usize;
            for dx in 0..tw {
                if bits_avail == 0 {
                    bit_buf = take_byte(data, &mut pos)?;
                    bits_avail = 8;
                }
                bits_avail -= bits;
                let idx = usize::from((bit_buf >> bits_avail) & mask);
                if let Some(&px) = palette.get(idx) {
                    state.put_pixel(tile_x + dx, tile_y + dy, px);
                }
            }
        }
        return Ok(pos);
    }

    if subenc == 128 {
        // Plain RLE
        let mut written = 0usize;
        while written < total_pixels {
            let px = take_cpixel(data, &mut pos)?;
            let run = take_rle_length(data, &mut pos)?;
            for _ in 0..run {
                if written >= total_pixels {
                    break;
                }
                let dx = (written % usize::from(tw)) as u16;
                let dy = (written / usize::from(tw)) as u16;
                state.put_pixel(tile_x + dx, tile_y + dy, px);
                written += 1;
            }
        }
        return Ok(pos);
    }

    if subenc >= 130 {
        // Palette RLE
        let p_len = usize::from(subenc - 128);
        let mut palette = Vec::with_capacity(p_len);
        for _ in 0..p_len {
            palette.push(take_cpixel(data, &mut pos)?);
        }
        let mut written = 0usize;
        while written < total_pixels {
            let b = take_byte(data, &mut pos)?;
            let idx = usize::from(b & 0x7F);
            let run = if (b & 0x80) != 0 {
                take_rle_length(data, &mut pos)?
            } else {
                1
            };
            let px = palette.get(idx).copied().unwrap_or([0, 0, 0]);
            for _ in 0..run {
                if written >= total_pixels {
                    break;
                }
                let dx = (written % usize::from(tw)) as u16;
                let dy = (written / usize::from(tw)) as u16;
                state.put_pixel(tile_x + dx, tile_y + dy, px);
                written += 1;
            }
        }
        return Ok(pos);
    }

    Err(format!("Unsupported RFB ZRLE subencoding {subenc}"))
}

async fn decode_hextile_rect(
    state: &mut RfbClientState,
    transport: &mut VncReader,
    rx: u16,
    ry: u16,
    rw: u16,
    rh: u16,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let mut bg = [0u8, 0u8, 0u8];
    let mut fg = [255u8, 255u8, 255u8];
    let mut ty = 0u16;
    while ty < rh {
        let th = (rh - ty).min(16);
        let mut tx = 0u16;
        while tx < rw {
            let tw = (rw - tx).min(16);
            let mut sub_b = [0u8; 1];
            transport.read_exact_cancel(&mut sub_b, cancel).await?;
            let sub = sub_b[0];
            if (sub & 0x01) != 0 {
                let mut raw = vec![0u8; usize::from(tw) * usize::from(th) * 4];
                transport.read_exact_cancel(&mut raw, cancel).await?;
                state.apply_raw(rx + tx, ry + ty, tw, th, &raw)?;
            } else {
                if (sub & 0x02) != 0 {
                    let mut px = [0u8; 4];
                    transport.read_exact_cancel(&mut px, cancel).await?;
                    bg = [px[0], px[1], px[2]];
                }
                state.fill_rect(rx + tx, ry + ty, tw, th, bg);
                if (sub & 0x04) != 0 {
                    let mut px = [0u8; 4];
                    transport.read_exact_cancel(&mut px, cancel).await?;
                    fg = [px[0], px[1], px[2]];
                }
                if (sub & 0x08) != 0 {
                    let mut n_b = [0u8; 1];
                    transport.read_exact_cancel(&mut n_b, cancel).await?;
                    let n_sub = usize::from(n_b[0]);
                    let coloured = (sub & 0x10) != 0;
                    let rec_sz = if coloured { 6 } else { 2 };
                    let mut sbuf = vec![0u8; n_sub * rec_sz];
                    transport.read_exact_cancel(&mut sbuf, cancel).await?;
                    for i in 0..n_sub {
                        let base = i * rec_sz;
                        let col = if coloured {
                            [sbuf[base], sbuf[base + 1], sbuf[base + 2]]
                        } else {
                            fg
                        };
                        let xy = sbuf[base + rec_sz - 2];
                        let wh = sbuf[base + rec_sz - 1];
                        let sx = u16::from((xy >> 4) & 0x0F);
                        let sy = u16::from(xy & 0x0F);
                        let sw = u16::from(((wh >> 4) & 0x0F) + 1);
                        let sh = u16::from((wh & 0x0F) + 1);
                        state.fill_rect(rx + tx + sx, ry + ty + sy, sw, sh, col);
                    }
                }
            }
            tx += tw;
        }
        ty += th;
    }
    Ok(())
}

async fn read_tight_compact_data(
    transport: &mut VncReader,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let mut b0 = [0u8; 1];
    transport.read_exact_cancel(&mut b0, cancel).await?;
    let mut len = usize::from(b0[0] & 0x7F);
    if (b0[0] & 0x80) != 0 {
        let mut b1 = [0u8; 1];
        transport.read_exact_cancel(&mut b1, cancel).await?;
        len |= usize::from(b1[0] & 0x7F) << 7;
        if (b1[0] & 0x80) != 0 {
            let mut b2 = [0u8; 1];
            transport.read_exact_cancel(&mut b2, cancel).await?;
            len |= usize::from(b2[0]) << 14;
        }
    }
    if len > MAX_ZLIB_CHUNK_OUT {
        return Err("RFB Tight payload exceeds 32 MiB safety limit".to_string());
    }
    let mut buf = vec![0u8; len];
    if !buf.is_empty() {
        transport.read_exact_cancel(&mut buf, cancel).await?;
    }
    Ok(buf)
}

async fn read_tight_filter_data(
    state: &mut RfbClientState,
    transport: &mut VncReader,
    uncompressed_len: usize,
    stream_id: usize,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    if uncompressed_len == 0 {
        return Ok(Vec::new());
    }
    if uncompressed_len < 12 {
        let mut buf = vec![0u8; uncompressed_len];
        transport.read_exact_cancel(&mut buf, cancel).await?;
        return Ok(buf);
    }
    let comp = read_tight_compact_data(transport, cancel).await?;
    inflate_persistent(&mut state.tight_zlibs[stream_id], &comp)
}

async fn decode_tight_rect(
    state: &mut RfbClientState,
    transport: &mut VncReader,
    rx: u16,
    ry: u16,
    rw: u16,
    rh: u16,
    allow_png: bool,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let mut ctl_b = [0u8; 1];
    transport.read_exact_cancel(&mut ctl_b, cancel).await?;
    let ctl = ctl_b[0];
    for i in 0..4 {
        if ((ctl >> i) & 1) != 0 {
            state.tight_zlibs[i] = Decompress::new(true);
        }
    }
    let mode = ctl >> 4;
    if mode == 0x08 {
        // FillRect: 3-byte TPIXEL [R, G, B]
        let mut px = [0u8; 3];
        transport.read_exact_cancel(&mut px, cancel).await?;
        state.fill_rect(rx, ry, rw, rh, px);
        return Ok(());
    }
    if mode == 0x09 {
        // JPEG (batasi dimensi decoder agar tidak memicu OOM).
        let data = read_tight_compact_data(transport, cancel).await?;
        let opts = zune_jpeg::zune_core::options::DecoderOptions::default()
            .set_max_width(usize::from(MAX_DIMENSION))
            .set_max_height(usize::from(MAX_DIMENSION));
        let mut dec = zune_jpeg::JpegDecoder::new_with_options(Cursor::new(&data), opts);
        let pixels = dec
            .decode()
            .map_err(|e| format!("RFB Tight JPEG decode failed: {e}"))?;
        let info = dec
            .info()
            .ok_or_else(|| "RFB Tight JPEG missing image info".to_string())?;
        let w = info.width;
        let h = info.height;
        if w == 0 || h == 0 || w > MAX_DIMENSION || h > MAX_DIMENSION {
            return Err(format!("RFB Tight JPEG dimensions {w}x{h} out of bounds."));
        }
        let px_count = usize::from(w) * usize::from(h);
        let channels = pixels.len() / px_count;
        state.apply_packed_pixels_with_stride(rx, ry, w.min(rw), h.min(rh), w, &pixels, channels.max(1));
        return Ok(());
    }
    if mode == 0x0A {
        if !allow_png {
            return Err("PNG received in non-TightPNG rect".to_string());
        }
        let data = read_tight_compact_data(transport, cancel).await?;
        let limits = png::Limits {
            bytes: MAX_ZLIB_CHUNK_OUT,
        };
        let mut dec = png::Decoder::new_with_limits(Cursor::new(&data), limits);
        dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = dec
            .read_info()
            .map_err(|e| format!("RFB TightPNG header decode failed: {e}"))?;
        let buf_len = reader
            .output_buffer_size()
            .ok_or_else(|| "RFB TightPNG buffer size overflow".to_string())?;
        if buf_len > MAX_ZLIB_CHUNK_OUT {
            return Err(format!("RFB TightPNG decoded buffer too large ({buf_len} bytes)."));
        }
        let mut buf = vec![0u8; buf_len];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|e| format!("RFB TightPNG frame decode failed: {e}"))?;
        if info.width == 0
            || info.height == 0
            || info.width > u32::from(MAX_DIMENSION)
            || info.height > u32::from(MAX_DIMENSION)
        {
            return Err(format!(
                "RFB TightPNG dimensions {}x{} out of bounds.",
                info.width, info.height
            ));
        }
        let channels = match info.color_type {
            png::ColorType::Grayscale => 1,
            png::ColorType::GrayscaleAlpha => 2,
            png::ColorType::Rgb => 3,
            png::ColorType::Rgba => 4,
            _ => 3,
        };
        let src_w = info.width as u16;
        let src_h = info.height as u16;
        state.apply_packed_pixels_with_stride(
            rx,
            ry,
            src_w.min(rw),
            src_h.min(rh),
            src_w,
            &buf[..info.buffer_size()],
            channels,
        );
        return Ok(());
    }
    if (mode & 0x08) != 0 {
        return Err(format!("Unsupported RFB Tight compression mode {mode:#x}"));
    }

    let stream_id = usize::from(mode & 0x03);
    let filter = if (mode & 0x04) != 0 {
        let mut fb = [0u8; 1];
        transport.read_exact_cancel(&mut fb, cancel).await?;
        fb[0]
    } else {
        0
    };

    match filter {
        0 => {
            // CopyFilter
            let len = usize::from(rw) * usize::from(rh) * 3;
            let data = read_tight_filter_data(state, transport, len, stream_id, cancel).await?;
            if data.len() < len {
                return Err(format!("RFB Tight Copy payload underflow: {} < {len}", data.len()));
            }
            state.apply_rgb24(rx, ry, rw, rh, &data);
        }
        1 => {
            // PaletteFilter
            let mut nc_b = [0u8; 1];
            transport.read_exact_cancel(&mut nc_b, cancel).await?;
            let num_colors = usize::from(nc_b[0]) + 1;
            let mut palette = vec![0u8; num_colors * 3];
            transport.read_exact_cancel(&mut palette, cancel).await?;
            let w = usize::from(rw);
            let h = usize::from(rh);
            let row_bytes = if num_colors <= 2 { w.div_ceil(8) } else { w };
            let len = row_bytes * h;
            let data = read_tight_filter_data(state, transport, len, stream_id, cancel).await?;
            if data.len() < len {
                return Err(format!("RFB Tight Palette underflow: {} < {len}", data.len()));
            }
            let mut rgb = vec![0u8; w * h * 3];
            if num_colors <= 2 {
                for y in 0..h {
                    for x in 0..w {
                        let idx = usize::from((data[y * row_bytes + x / 8] >> (7 - (x % 8))) & 1);
                        let p = idx * 3;
                        let dst = (y * w + x) * 3;
                        if p + 2 < palette.len() {
                            rgb[dst..dst + 3].copy_from_slice(&palette[p..p + 3]);
                        }
                    }
                }
            } else {
                for i in 0..(w * h) {
                    let p = usize::from(data[i]) * 3;
                    let dst = i * 3;
                    if p + 2 < palette.len() {
                        rgb[dst..dst + 3].copy_from_slice(&palette[p..p + 3]);
                    }
                }
            }
            state.apply_rgb24(rx, ry, rw, rh, &rgb);
        }
        2 => {
            // GradientFilter
            let len = usize::from(rw) * usize::from(rh) * 3;
            let data = read_tight_filter_data(state, transport, len, stream_id, cancel).await?;
            state.apply_tight_gradient(rx, ry, rw, rh, &data)?;
        }
        other => {
            return Err(format!("Unsupported RFB Tight filter {other}"));
        }
    }
    Ok(())
}

async fn decode_rre_rect(
    state: &mut RfbClientState,
    transport: &mut VncReader,
    rx: u16,
    ry: u16,
    rw: u16,
    rh: u16,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let mut hdr = [0u8; 8];
    transport.read_exact_cancel(&mut hdr, cancel).await?;
    let n_sub = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if n_sub > 1_000_000 {
        return Err(format!("RFB RRE subrectangle count too large ({n_sub})."));
    }
    state.fill_rect(rx, ry, rw, rh, [hdr[4], hdr[5], hdr[6]]);
    for _ in 0..n_sub {
        let mut sub = [0u8; 12];
        transport.read_exact_cancel(&mut sub, cancel).await?;
        let sx = u16::from_be_bytes([sub[4], sub[5]]);
        let sy = u16::from_be_bytes([sub[6], sub[7]]);
        let sw = u16::from_be_bytes([sub[8], sub[9]]);
        let sh = u16::from_be_bytes([sub[10], sub[11]]);
        state.fill_rect(
            rx.saturating_add(sx),
            ry.saturating_add(sy),
            sw,
            sh,
            [sub[0], sub[1], sub[2]],
        );
    }
    Ok(())
}

pub enum ServerMessageOutcome {
    FramebufferUpdated {
        resize_event: Option<(u16, u16)>,
        desktop_name: Option<String>,
    },
    ClipboardText(String),
    ExtendedClipboardCaps,
    ExtendedClipboardRequestText,
    ExtendedClipboardPeek,
    ExtendedClipboardNotifyText,
    EndOfContinuousUpdates {
        first_time: bool,
    },
    FenceRequest {
        flags: u32,
        payload: Vec<u8>,
    },
    Bell,
    None,
}

/// Baca dan terapkan satu pesan RFB dari server.
pub async fn read_and_process_server_message(
    transport: &mut VncReader,
    state: &mut RfbClientState,
    fb: &VncFrameBuffer,
    cancel: &CancellationToken,
) -> Result<ServerMessageOutcome, String> {
    let mut msg_type = [0u8; 1];
    transport.read_exact_cancel(&mut msg_type, cancel).await?;
    match msg_type[0] {
        SERVER_MSG_FB_UPDATE => {
            let mut hdr = [0u8; 3];
            transport.read_exact_cancel(&mut hdr, cancel).await?;
            let n_rects = u16::from_be_bytes([hdr[1], hdr[2]]);
            let mut resize_event = None;
            let mut desktop_name = None;

            for _ in 0..n_rects {
                let mut rect_hdr = [0u8; 12];
                transport.read_exact_cancel(&mut rect_hdr, cancel).await?;
                let rx = u16::from_be_bytes([rect_hdr[0], rect_hdr[1]]);
                let ry = u16::from_be_bytes([rect_hdr[2], rect_hdr[3]]);
                let rw = u16::from_be_bytes([rect_hdr[4], rect_hdr[5]]);
                let rh = u16::from_be_bytes([rect_hdr[6], rect_hdr[7]]);
                let encoding = i32::from_be_bytes([
                    rect_hdr[8],
                    rect_hdr[9],
                    rect_hdr[10],
                    rect_hdr[11],
                ]);

                // Validasi batas rectangle pada encoding piksel untuk mencegah OOM dan overflow u16.
                let is_pseudo = matches!(
                    encoding,
                    ENCODING_DESKTOP_SIZE
                        | ENCODING_EXTENDED_DESKTOP_SIZE
                        | ENCODING_DESKTOP_NAME
                        | ENCODING_QEMU_EXTENDED_KEY
                        | ENCODING_LAST_RECT
                );
                if !is_pseudo {
                    let end_x = u32::from(rx) + u32::from(rw);
                    let end_y = u32::from(ry) + u32::from(rh);
                    if end_x > u32::from(state.width) || end_y > u32::from(state.height) {
                        return Err(format!(
                            "RFB rectangle ({rx},{ry} {rw}x{rh}) exceeds framebuffer {}x{}.",
                            state.width, state.height
                        ));
                    }
                }

                match encoding {
                    ENCODING_RAW => {
                        let byte_len = usize::from(rw)
                            .checked_mul(usize::from(rh))
                            .and_then(|px| px.checked_mul(4))
                            .filter(|&n| n <= MAX_ZLIB_CHUNK_OUT)
                            .ok_or_else(|| "RFB RAW rectangle exceeds size limit.".to_string())?;
                        let mut raw = vec![0u8; byte_len];
                        transport.read_exact_cancel(&mut raw, cancel).await?;
                        state.apply_raw(rx, ry, rw, rh, &raw)?;
                    }
                    ENCODING_COPYRECT => {
                        let mut src = [0u8; 4];
                        transport.read_exact_cancel(&mut src, cancel).await?;
                        let sx = u16::from_be_bytes([src[0], src[1]]);
                        let sy = u16::from_be_bytes([src[2], src[3]]);
                        state.apply_copyrect(rx, ry, rw, rh, sx, sy);
                    }
                    ENCODING_RRE => {
                        decode_rre_rect(state, transport, rx, ry, rw, rh, cancel).await?;
                    }
                    ENCODING_HEXTILE => {
                        decode_hextile_rect(state, transport, rx, ry, rw, rh, cancel).await?;
                    }
                    ENCODING_ZLIB => {
                        let mut len_b = [0u8; 4];
                        transport.read_exact_cancel(&mut len_b, cancel).await?;
                        let comp_len = read_u32_be(&len_b) as usize;
                        if comp_len > MAX_ZLIB_CHUNK_OUT {
                            return Err("RFB Zlib block too large".to_string());
                        }
                        let mut comp = vec![0u8; comp_len];
                        transport.read_exact_cancel(&mut comp, cancel).await?;
                        let raw = inflate_persistent(&mut state.zlib, &comp)?;
                        state.apply_raw(rx, ry, rw, rh, &raw)?;
                    }
                    ENCODING_TIGHT => {
                        decode_tight_rect(state, transport, rx, ry, rw, rh, false, cancel).await?;
                    }
                    ENCODING_TIGHT_PNG => {
                        decode_tight_rect(state, transport, rx, ry, rw, rh, true, cancel).await?;
                    }
                    ENCODING_ZRLE => {
                        let mut len_b = [0u8; 4];
                        transport.read_exact_cancel(&mut len_b, cancel).await?;
                        let comp_len = read_u32_be(&len_b) as usize;
                        if comp_len > MAX_ZLIB_CHUNK_OUT {
                            return Err("RFB ZRLE block too large".to_string());
                        }
                        let mut comp = vec![0u8; comp_len];
                        transport.read_exact_cancel(&mut comp, cancel).await?;
                        let dec = inflate_persistent(&mut state.zrle, &comp)?;
                        state.apply_zrle_data(rx, ry, rw, rh, &dec)?;
                    }
                    ENCODING_DESKTOP_SIZE => {
                        state.resize(rw, rh);
                        resize_event = Some((state.width, state.height));
                    }
                    ENCODING_EXTENDED_DESKTOP_SIZE => {
                        state.supports_extended_desktop_size = true;
                        let mut sc_hdr = [0u8; 4];
                        transport.read_exact_cancel(&mut sc_hdr, cancel).await?;
                        let count = usize::from(sc_hdr[0]);
                        let mut screens = vec![0u8; count * 16];
                        if !screens.is_empty() {
                            transport.read_exact_cancel(&mut screens, cancel).await?;
                            state.last_screen_id = u32::from_be_bytes([
                                screens[0], screens[1], screens[2], screens[3],
                            ]);
                            state.last_screen_flags = u32::from_be_bytes([
                                screens[12], screens[13], screens[14], screens[15],
                            ]);
                        }
                        state.resize(rw, rh);
                        resize_event = Some((state.width, state.height));
                    }
                    ENCODING_DESKTOP_NAME => {
                        let mut len_b = [0u8; 4];
                        transport.read_exact_cancel(&mut len_b, cancel).await?;
                        let nlen = read_u32_be(&len_b) as usize;
                        if nlen > 4096 {
                            return Err(format!("RFB desktop name too long ({nlen} bytes)."));
                        }
                        let mut nbuf = vec![0u8; nlen];
                        if !nbuf.is_empty() {
                            transport.read_exact_cancel(&mut nbuf, cancel).await?;
                        }
                        desktop_name = Some(String::from_utf8_lossy(&nbuf).trim().to_string());
                    }
                    ENCODING_QEMU_EXTENDED_KEY => {
                        state.supports_qemu_extended_key = true;
                    }
                    ENCODING_LAST_RECT => break,
                    other => {
                        return Err(format!("Unsupported RFB encoding {other}"));
                    }
                }
            }
            state.publish_to(fb);
            Ok(ServerMessageOutcome::FramebufferUpdated {
                resize_event,
                desktop_name,
            })
        }
        SERVER_MSG_SET_COLOUR_MAP => {
            let mut hdr = [0u8; 5];
            transport.read_exact_cancel(&mut hdr, cancel).await?;
            let count = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut skip = vec![0u8; count * 6];
            if !skip.is_empty() {
                transport.read_exact_cancel(&mut skip, cancel).await?;
            }
            Ok(ServerMessageOutcome::None)
        }
        SERVER_MSG_BELL => Ok(ServerMessageOutcome::Bell),
        SERVER_MSG_SERVER_CUT_TEXT => {
            let mut hdr = [0u8; 7];
            transport.read_exact_cancel(&mut hdr, cancel).await?;
            let signed_len = i32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            if signed_len < 0 {
                let ext_len = signed_len.unsigned_abs() as usize;
                if ext_len < 4 {
                    let mut skip = vec![0u8; ext_len];
                    if !skip.is_empty() {
                        transport.read_exact_cancel(&mut skip, cancel).await?;
                    }
                    return Ok(ServerMessageOutcome::None);
                }
                let mut f_b = [0u8; 4];
                transport.read_exact_cancel(&mut f_b, cancel).await?;
                let flags = u32::from_be_bytes(f_b);
                let formats = flags & 0x0000_FFFF;
                let actions = flags & 0xFF00_0000;
                let rem_len = ext_len - 4;
                if rem_len > MAX_ZLIB_CHUNK_OUT {
                    return Err(format!("RFB extended clipboard payload too large ({rem_len} bytes)."));
                }
                let mut rest = vec![0u8; rem_len];
                if !rest.is_empty() {
                    transport.read_exact_cancel(&mut rest, cancel).await?;
                }
                if (actions & EXT_CLIP_ACTION_CAPS) != 0 {
                    state.ext_clip_server_text = (formats & EXT_CLIP_FORMAT_TEXT) != 0;
                    state.ext_clip_server_actions = actions;
                    return Ok(ServerMessageOutcome::ExtendedClipboardCaps);
                }
                if actions == EXT_CLIP_ACTION_REQUEST && (formats & EXT_CLIP_FORMAT_TEXT) != 0 {
                    return Ok(ServerMessageOutcome::ExtendedClipboardRequestText);
                }
                if actions == EXT_CLIP_ACTION_PEEK {
                    return Ok(ServerMessageOutcome::ExtendedClipboardPeek);
                }
                if actions == EXT_CLIP_ACTION_NOTIFY && (formats & EXT_CLIP_FORMAT_TEXT) != 0 {
                    return Ok(ServerMessageOutcome::ExtendedClipboardNotifyText);
                }
                if actions == EXT_CLIP_ACTION_PROVIDE && (formats & EXT_CLIP_FORMAT_TEXT) != 0 {
                    let mut inf = Decompress::new(true);
                    let raw = inflate_persistent(&mut inf, &rest)?;
                    let mut pos = 0usize;
                    let mut text_out = None;
                    for bit in 0..16 {
                        if (formats & (1 << bit)) == 0 {
                            continue;
                        }
                        if pos + 4 > raw.len() {
                            break;
                        }
                        let sz = u32::from_be_bytes([
                            raw[pos],
                            raw[pos + 1],
                            raw[pos + 2],
                            raw[pos + 3],
                        ]) as usize;
                        pos += 4;
                        let end = pos.saturating_add(sz).min(raw.len());
                        if (1 << bit) == EXT_CLIP_FORMAT_TEXT {
                            let s = String::from_utf8_lossy(&raw[pos..end]).to_string();
                            let trimmed = s
                                .trim_end_matches('\0')
                                .replace("\r\n", "\n")
                                .replace('\r', "\n");
                            text_out = Some(trimmed);
                        }
                        pos = end;
                    }
                    if let Some(t) = text_out {
                        return Ok(ServerMessageOutcome::ClipboardText(t));
                    }
                }
                return Ok(ServerMessageOutcome::None);
            }

            let len = signed_len as usize;
            let capped = len.min(8 * 1024 * 1024);
            let mut buf = vec![0u8; capped];
            if !buf.is_empty() {
                transport.read_exact_cancel(&mut buf, cancel).await?;
            }
            if len > capped {
                let mut rem = len - capped;
                let mut sink = [0u8; 4096];
                while rem > 0 {
                    let step = rem.min(sink.len());
                    transport
                        .read_exact_cancel(&mut sink[..step], cancel)
                        .await?;
                    rem -= step;
                }
            }
            let txt = match std::str::from_utf8(&buf) {
                Ok(s) => s.to_string(),
                Err(_) => buf.iter().map(|&b| char::from(b)).collect(),
            };
            Ok(ServerMessageOutcome::ClipboardText(
                txt.replace("\r\n", "\n").replace('\r', "\n"),
            ))
        }
        SERVER_MSG_END_CONTINUOUS_UPDATES => {
            let first_time = !state.supports_continuous_updates;
            state.supports_continuous_updates = true;
            if first_time {
                state.enabled_continuous_updates = true;
            }
            Ok(ServerMessageOutcome::EndOfContinuousUpdates { first_time })
        }
        SERVER_MSG_FENCE => {
            let mut hdr = [0u8; 8];
            transport.read_exact_cancel(&mut hdr, cancel).await?;
            let flags = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            let len = usize::from(hdr[7]);
            if len > 64 {
                return Err(format!("RFB Fence payload exceeds 64 bytes ({len})."));
            }
            let mut payload = vec![0u8; len];
            if !payload.is_empty() {
                transport.read_exact_cancel(&mut payload, cancel).await?;
            }
            state.supports_fence = true;
            Ok(ServerMessageOutcome::FenceRequest { flags, payload })
        }
        SERVER_MSG_XVP => {
            let mut hdr = [0u8; 3];
            transport.read_exact_cancel(&mut hdr, cancel).await?;
            Ok(ServerMessageOutcome::None)
        }
        other => Err(format!("Unknown RFB server message type {other}")),
    }
}

pub fn encode_set_pixel_format(pf: RfbPixelFormat) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(CLIENT_MSG_SET_PIXEL_FORMAT);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&pf.to_wire());
    out
}

pub fn encode_set_encodings(encodings: &[i32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + encodings.len() * 4);
    out.push(CLIENT_MSG_SET_ENCODINGS);
    out.push(0);
    out.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for enc in encodings {
        out.extend_from_slice(&enc.to_be_bytes());
    }
    out
}

pub fn encode_fb_update_request(
    incremental: bool,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = CLIENT_MSG_FB_UPDATE_REQUEST;
    out[1] = u8::from(incremental);
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out[6..8].copy_from_slice(&width.to_be_bytes());
    out[8..10].copy_from_slice(&height.to_be_bytes());
    out
}

pub fn encode_key_event(down: bool, keysym: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = CLIENT_MSG_KEY_EVENT;
    out[1] = u8::from(down);
    out[4..8].copy_from_slice(&keysym.to_be_bytes());
    out
}

pub fn encode_pointer_event(button_mask: u8, x: u16, y: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = CLIENT_MSG_POINTER_EVENT;
    out[1] = button_mask;
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out
}

pub fn encode_client_cut_text(text: &str) -> Vec<u8> {
    // Sesuai RFC 6143 §7.5.6, pemisah baris pada ClientCutText menggunakan LF tunggal.
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let bytes: Vec<u8> = normalized
        .chars()
        .map(|c| {
            let cp = c as u32;
            if cp <= 0xFF {
                cp as u8
            } else {
                b'?'
            }
        })
        .collect();
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.push(CLIENT_MSG_CLIENT_CUT_TEXT);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&bytes);
    out
}

pub fn encode_set_desktop_size(
    width: u16,
    height: u16,
    screen_id: u32,
    screen_flags: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.push(CLIENT_MSG_SET_DESKTOP_SIZE);
    out.push(0);
    out.extend_from_slice(&width.clamp(64, MAX_DIMENSION).to_be_bytes());
    out.extend_from_slice(&height.clamp(64, MAX_DIMENSION).to_be_bytes());
    out.push(1); // number-of-screens
    out.push(0);
    out.extend_from_slice(&screen_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&width.clamp(64, MAX_DIMENSION).to_be_bytes());
    out.extend_from_slice(&height.clamp(64, MAX_DIMENSION).to_be_bytes());
    out.extend_from_slice(&screen_flags.to_be_bytes());
    out
}

pub fn encode_qemu_extended_key_event(down: bool, keysym: u32, code: u16, extended: bool) -> [u8; 12] {
    let rfb_keycode = if extended && (code & 0x7F) == code {
        u32::from(code | 0x80)
    } else if extended {
        u32::from(code) | 0x80
    } else {
        u32::from(code)
    };
    let mut out = [0u8; 12];
    out[0] = CLIENT_MSG_QEMU_EXTENDED;
    out[1] = 0;
    out[2..4].copy_from_slice(&u16::from(down).to_be_bytes());
    out[4..8].copy_from_slice(&keysym.to_be_bytes());
    out[8..12].copy_from_slice(&rfb_keycode.to_be_bytes());
    out
}

pub fn encode_enable_continuous_updates(
    enable: bool,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = CLIENT_MSG_ENABLE_CONTINUOUS_UPDATES;
    out[1] = u8::from(enable);
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out[6..8].copy_from_slice(&width.to_be_bytes());
    out[8..10].copy_from_slice(&height.to_be_bytes());
    out
}

pub fn encode_client_fence(flags: u32, payload: &[u8]) -> Vec<u8> {
    let capped = &payload[..payload.len().min(64)];
    let mut out = Vec::with_capacity(9 + capped.len());
    out.push(CLIENT_MSG_FENCE);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(capped.len() as u8);
    out.extend_from_slice(capped);
    out
}

fn encode_extended_clipboard_packet(body: &[u8]) -> Vec<u8> {
    let signed_len = -(body.len() as i32);
    let mut out = Vec::with_capacity(8 + body.len());
    out.push(CLIENT_MSG_CLIENT_CUT_TEXT);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&signed_len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub fn encode_extended_clipboard_caps_text() -> Vec<u8> {
    let flags = EXT_CLIP_ACTION_CAPS
        | EXT_CLIP_ACTION_REQUEST
        | EXT_CLIP_ACTION_PEEK
        | EXT_CLIP_ACTION_NOTIFY
        | EXT_CLIP_ACTION_PROVIDE
        | EXT_CLIP_FORMAT_TEXT;
    let mut body = [0u8; 8];
    body[0..4].copy_from_slice(&flags.to_be_bytes());
    encode_extended_clipboard_packet(&body)
}

pub fn encode_extended_clipboard_action(action: u32, formats: u32) -> Vec<u8> {
    let flags = (action & 0xFF00_0000) | (formats & 0x0000_FFFF);
    encode_extended_clipboard_packet(&flags.to_be_bytes())
}

pub fn encode_extended_clipboard_provide_text(text: &str) -> Result<Vec<u8>, String> {
    let normalized = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let mut raw = Vec::with_capacity(4 + normalized.len() + 1);
    let byte_len = normalized.len() + 1;
    raw.extend_from_slice(&(byte_len as u32).to_be_bytes());
    raw.extend_from_slice(normalized.as_bytes());
    raw.push(0);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw)
        .map_err(|e| format!("ExtendedClipboard deflate failed: {e}"))?;
    let comp = enc
        .finish()
        .map_err(|e| format!("ExtendedClipboard finish failed: {e}"))?;

    let flags = EXT_CLIP_ACTION_PROVIDE | EXT_CLIP_FORMAT_TEXT;
    let mut body = Vec::with_capacity(4 + comp.len());
    body.extend_from_slice(&flags.to_be_bytes());
    body.extend_from_slice(&comp);
    Ok(encode_extended_clipboard_packet(&body))
}
