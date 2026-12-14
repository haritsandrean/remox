//! Framebuffer latest-frame-wins untuk renderer VNC tanpa alokasi ulang pada thread UI.

use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct VncRgbaFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub generation: u64,
}

#[derive(Debug, Clone)]
pub struct VncFrameBuffer {
    inner: Arc<RwLock<VncRgbaFrame>>,
}

impl VncFrameBuffer {
    pub fn new(width: u32, height: u32) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let rgba: Vec<u8> = [15u8, 16, 19, 255]
            .iter()
            .copied()
            .cycle()
            .take((w as usize) * (h as usize) * 4)
            .collect();
        Self {
            inner: Arc::new(RwLock::new(VncRgbaFrame {
                width: w,
                height: h,
                rgba,
                generation: 0,
            })),
        }
    }

    pub fn publish_rgba(&self, width: u32, height: u32, rgba: Vec<u8>) -> u64 {
        let mut guard = self.inner.write().expect("vnc framebuffer lock poisoned");
        let next_gen = guard.generation.wrapping_add(1);
        guard.width = width.max(1);
        guard.height = height.max(1);
        guard.rgba = rgba;
        guard.generation = next_gen;
        next_gen
    }

    pub fn dimensions(&self) -> (u32, u32) {
        let guard = self.inner.read().expect("vnc framebuffer lock poisoned");
        (guard.width, guard.height)
    }

    pub fn generation(&self) -> u64 {
        self.inner
            .read()
            .expect("vnc framebuffer lock poisoned")
            .generation
    }

    pub fn snapshot(&self) -> VncRgbaFrame {
        self.inner
            .read()
            .expect("vnc framebuffer lock poisoned")
            .clone()
    }
}
