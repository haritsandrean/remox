//! Triple-buffer / latest-frame-wins RGBA untuk frame desktop jarak jauh IronRDP.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Satu frame bitmap RGBA8 siap unggah ke tekstur atau software image Slint.
#[derive(Debug, Clone)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub generation: u64,
}

impl RgbaFrame {
    pub fn solid(width: u32, height: u32, color: [u8; 4]) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for px in rgba.chunks_exact_mut(4) {
            px.copy_from_slice(&color);
        }
        Self {
            width: w,
            height: h,
            rgba,
            generation: 0,
        }
    }
}

/// Penyimpan frame terbaru (latest-frame-wins) agar decoder cepat tidak menumpuk antrean UI.
#[derive(Clone)]
pub struct LatestFrameBuffer {
    inner: Arc<RwLock<RgbaFrame>>,
    generation: Arc<AtomicU64>,
}

impl LatestFrameBuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            inner: Arc::new(RwLock::new(RgbaFrame::solid(width, height, [13, 17, 23, 255]))),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Kembalikan dimensi `(width, height)` frame RDP terbaru agar pemetaan koordinat mouse akurat.
    pub fn dimensions(&self) -> (u32, u32) {
        self.inner
            .read()
            .map(|g| (g.width, g.height))
            .unwrap_or_else(|e| {
                let g = e.into_inner();
                (g.width, g.height)
            })
    }

    /// Tulis frame RGBA baru dan naikkan penghitung generasi hanya bila frame valid.
    pub fn publish_rgba(&self, width: u32, height: u32, rgba: Vec<u8>) -> u64 {
        let Some(expected_len) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return self.generation();
        };
        if width > 0 && height > 0 && rgba.len() == expected_len {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            *guard = RgbaFrame {
                width,
                height,
                rgba,
                generation: next_gen,
            };
            return next_gen;
        }
        self.generation()
    }

    pub fn snapshot(&self) -> RgbaFrame {
        self.inner
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }
}

/// Hitung ukuran desktop RDP fisik dari ukuran logis Slint dan faktor skala DPI monitor.
/// Lebar dipastikan genap (syarat `[MS-RDPEDISP]`) serta dijaga pada `[320..8192]`.
pub fn compute_physical_desktop_size(
    logical_width: f32,
    logical_height: f32,
    scale_factor: f32,
) -> (u16, u16) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.25 {
        scale_factor
    } else {
        1.0
    };
    let raw_w = (logical_width.max(320.0) * scale).round() as i32;
    let raw_h = (logical_height.max(240.0) * scale).round() as i32;
    let mut w = raw_w.clamp(320, 8192) as u16;
    if w % 2 == 1 {
        w = w.saturating_sub(1).max(320);
    }
    let h = raw_h.clamp(240, 8192) as u16;
    (w, h)
}

/// Hasilkan frame uji lokal offline agar jalur render framebuffer, DPI, dan mouse/scancode di Slint
/// tetap bisa diuji visual sebelum tersambung ke server Windows nyata.
pub fn render_demo_frame(
    buf: &LatestFrameBuffer,
    width: u16,
    height: u16,
    scale_percent: u32,
    cursor_x: u16,
    cursor_y: u16,
    tick: u64,
    last_scancode: Option<(u16, bool, bool)>,
) {
    let w = usize::from(width.max(64));
    let h = usize::from(height.max(64));
    let mut rgba = vec![0u8; w * h * 4];
    let _ = (scale_percent, last_scancode);

    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            let border = x < 3 || y < 3 || x + 3 >= w || y + 3 >= h;
            let grid = (x % 64 == 0) || (y % 64 == 0);
            let banner = y < 44;
            let mut color = if border {
                [56u8, 139, 253, 255]
            } else if banner {
                [22, 27, 34, 255]
            } else if grid {
                [33, 38, 45, 255]
            } else {
                // Gradien halus untuk menguji reproduksi warna RGBA 32-bit tanpa artefak stride.
                let r = 14 + ((x * 24) / w.max(1)) as u8;
                let g = 20 + ((y * 28) / h.max(1)) as u8;
                let b = 30 + (((x + y + (tick as usize * 8)) % 64) / 3) as u8;
                [r, g, b, 255]
            };

            // Crosshair posisi pointer terakhir di tahap RDP.
            let dx = x.abs_diff(usize::from(cursor_x));
            let dy = y.abs_diff(usize::from(cursor_y));
            if (dx <= 10 && dy <= 1) || (dy <= 10 && dx <= 1) {
                color = [240, 246, 252, 255];
            }

            rgba[idx..idx + 4].copy_from_slice(&color);
        }
    }

    buf.publish_rgba(w as u32, h as u32, rgba);
}
