//! Pengelola tata letak Multi-Pane Split View (2–6 pane terminal) dengan preset responsif dan zoom per pane.

use std::time::Instant;

pub const MAX_SPLIT_PANES: usize = 6;
pub const SPLIT_PANE_HEADER_H: f32 = 26.0;
pub const SPLIT_PANE_GAP: f32 = 4.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitLayoutPreset {
    #[default]
    Auto,
    Columns,
    Rows,
    MainStack,
}

impl SplitLayoutPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Columns => "columns",
            Self::Rows => "rows",
            Self::MainStack => "main_stack",
        }
    }

    pub fn from_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "columns" | "cols" | "vertical" => Self::Columns,
            "rows" | "horizontal" => Self::Rows,
            "main_stack" | "main" | "focus" => Self::MainStack,
            _ => Self::Auto,
        }
    }
}

/// Persegi panjang ternormalisasi `[0.0 .. 1.0]` di dalam stage terminal.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SplitRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Hitung koordinat normalisasi `[0.0..1.0]` untuk `1..=6` pane tanpa menyisakan celah kosong.
pub fn compute_split_rects(count: usize, preset: SplitLayoutPreset) -> Vec<SplitRect> {
    let n = count.min(MAX_SPLIT_PANES);
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![SplitRect {
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
        }];
    }

    match preset {
        SplitLayoutPreset::Columns => {
            let w = 1.0 / (n as f32);
            (0..n)
                .map(|i| SplitRect {
                    x: (i as f32) * w,
                    y: 0.0,
                    w,
                    h: 1.0,
                })
                .collect()
        }
        SplitLayoutPreset::Rows => {
            let h = 1.0 / (n as f32);
            (0..n)
                .map(|i| SplitRect {
                    x: 0.0,
                    y: (i as f32) * h,
                    w: 1.0,
                    h,
                })
                .collect()
        }
        SplitLayoutPreset::MainStack => {
            let main_w = 0.56_f32;
            let side_w = 1.0 - main_w;
            let stack_n = n - 1;
            let stack_h = 1.0 / (stack_n as f32);
            let mut rects = Vec::with_capacity(n);
            rects.push(SplitRect {
                x: 0.0,
                y: 0.0,
                w: main_w,
                h: 1.0,
            });
            for i in 0..stack_n {
                rects.push(SplitRect {
                    x: main_w,
                    y: (i as f32) * stack_h,
                    w: side_w,
                    h: stack_h,
                });
            }
            rects
        }
        SplitLayoutPreset::Auto => match n {
            2 => compute_split_rects(2, SplitLayoutPreset::Columns),
            3 => vec![
                SplitRect {
                    x: 0.0,
                    y: 0.0,
                    w: 0.5,
                    h: 0.5,
                },
                SplitRect {
                    x: 0.5,
                    y: 0.0,
                    w: 0.5,
                    h: 0.5,
                },
                SplitRect {
                    x: 0.0,
                    y: 0.5,
                    w: 1.0,
                    h: 0.5,
                },
            ],
            4 => vec![
                SplitRect { x: 0.0, y: 0.0, w: 0.5, h: 0.5 },
                SplitRect { x: 0.5, y: 0.0, w: 0.5, h: 0.5 },
                SplitRect { x: 0.0, y: 0.5, w: 0.5, h: 0.5 },
                SplitRect { x: 0.5, y: 0.5, w: 0.5, h: 0.5 },
            ],
            5 => {
                // Baris atas 3 pane (1/3 lebar), baris bawah 2 pane (1/2 lebar): layar penuh 100%.
                let top_w = 1.0 / 3.0;
                vec![
                    SplitRect { x: 0.0, y: 0.0, w: top_w, h: 0.5 },
                    SplitRect { x: top_w, y: 0.0, w: top_w, h: 0.5 },
                    SplitRect { x: top_w * 2.0, y: 0.0, w: 1.0 - top_w * 2.0, h: 0.5 },
                    SplitRect { x: 0.0, y: 0.5, w: 0.5, h: 0.5 },
                    SplitRect { x: 0.5, y: 0.5, w: 0.5, h: 0.5 },
                ]
            }
            _ => {
                let col_w = 1.0 / 3.0;
                let mut rects = Vec::with_capacity(6);
                for row in 0..2 {
                    let y = (row as f32) * 0.5;
                    rects.push(SplitRect { x: 0.0, y, w: col_w, h: 0.5 });
                    rects.push(SplitRect { x: col_w, y, w: col_w, h: 0.5 });
                    rects.push(SplitRect { x: col_w * 2.0, y, w: 1.0 - col_w * 2.0, h: 0.5 });
                }
                rects
            }
        },
    }
}

/// Hitung ukuran piksel fisik kanvas terminal di dalam sebuah tile (memperhitungkan header 26 px & margin 4 px).
pub fn pane_canvas_physical_size(
    stage_logical_w: f32,
    stage_logical_h: f32,
    rect: SplitRect,
    scale: f32,
) -> (u32, u32) {
    let sc = if scale.is_finite() && scale > 0.25 {
        scale
    } else {
        1.0
    };
    let tile_w = (stage_logical_w * rect.w - SPLIT_PANE_GAP).max(40.0);
    let tile_h = (stage_logical_h * rect.h - SPLIT_PANE_GAP).max(40.0);
    let canvas_w = (tile_w - 2.0).max(64.0);
    let canvas_h = (tile_h - SPLIT_PANE_HEADER_H - 2.0).max(48.0);
    (
        (canvas_w * sc).round().max(64.0) as u32,
        (canvas_h * sc).round().max(64.0) as u32,
    )
}

#[derive(Default)]
pub struct SplitState {
    pub active: bool,
    pub preset: SplitLayoutPreset,
    pub pane_tab_ids: Vec<String>,
    pub zoomed_tab_id: Option<String>,
    pub pending_layout_commit: Option<Instant>,
    pub exiting_until: Option<Instant>,
}

impl SplitState {
    pub fn contains(&self, tab_id: &str) -> bool {
        self.pane_tab_ids.iter().any(|id| id == tab_id)
    }

    pub fn slot_of(&self, tab_id: &str) -> Option<usize> {
        self.pane_tab_ids.iter().position(|id| id == tab_id)
    }

    pub fn toggle_zoom(&mut self, tab_id: &str) {
        if !self.contains(tab_id) {
            return;
        }
        if self.zoomed_tab_id.as_deref() == Some(tab_id) {
            self.zoomed_tab_id = None;
        } else {
            self.zoomed_tab_id = Some(tab_id.to_string());
        }
    }

    /// Tambahkan `tab_id` ke grid jika belum ada dan slot masih di bawah `MAX_SPLIT_PANES`.
    pub fn add_tab(&mut self, tab_id: String) -> bool {
        if self.contains(&tab_id) || self.pane_tab_ids.len() >= MAX_SPLIT_PANES {
            return false;
        }
        self.pane_tab_ids.push(tab_id);
        true
    }

    /// Hapus `tab_id` dari grid; kembalikan `true` bila sisa pane `< 2` sehingga split harus berhenti.
    pub fn remove_tab(&mut self, tab_id: &str) -> bool {
        let before = self.pane_tab_ids.len();
        self.pane_tab_ids.retain(|id| id != tab_id);
        if self.zoomed_tab_id.as_deref() == Some(tab_id) {
            self.zoomed_tab_id = None;
        }
        before != self.pane_tab_ids.len() && self.pane_tab_ids.len() < 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_rects_cover_full_stage_without_gaps_across_all_counts_and_presets() {
        for preset in [
            SplitLayoutPreset::Auto,
            SplitLayoutPreset::Columns,
            SplitLayoutPreset::Rows,
            SplitLayoutPreset::MainStack,
        ] {
            for count in 1..=MAX_SPLIT_PANES {
                let rects = compute_split_rects(count, preset);
                assert_eq!(rects.len(), count, "preset={preset:?} count={count}");
                let area: f32 = rects.iter().map(|r| r.w * r.h).sum();
                assert!(
                    (area - 1.0).abs() < 1e-4,
                    "luas total wajib 1.0 untuk preset={preset:?} count={count} (got {area})"
                );
                for r in &rects {
                    assert!(r.x >= -1e-5 && r.y >= -1e-5);
                    assert!(r.x + r.w <= 1.0 + 1e-4);
                    assert!(r.y + r.h <= 1.0 + 1e-4);
                    assert!(r.w > 0.05 && r.h > 0.05);
                }
            }
        }

        // Khusus 5 pane Auto: 3 di atas + 2 di bawah penuh 100%
        let r5 = compute_split_rects(5, SplitLayoutPreset::Auto);
        assert_eq!(r5.iter().filter(|r| (r.y - 0.0).abs() < 1e-4).count(), 3);
        assert_eq!(r5.iter().filter(|r| (r.y - 0.5).abs() < 1e-4).count(), 2);
    }

    #[test]
    fn pane_canvas_physical_size_accounts_for_header_and_dpi() {
        let r = SplitRect { x: 0.0, y: 0.0, w: 0.5, h: 0.5 };
        let (pw1, ph1) = pane_canvas_physical_size(1200.0, 800.0, r, 1.0);
        let (pw2, ph2) = pane_canvas_physical_size(1200.0, 800.0, r, 1.25);
        assert!(pw1 > 500 && ph1 > 340);
        assert!(pw2 > pw1 && ph2 > ph1);
    }

    #[test]
    fn split_state_enforces_cap_zoom_and_auto_unsplit() {
        let mut st = SplitState::default();
        for i in 1..=7 {
            let added = st.add_tab(format!("t{i}"));
            assert_eq!(added, i <= MAX_SPLIT_PANES);
        }
        assert_eq!(st.pane_tab_ids.len(), MAX_SPLIT_PANES);
        st.toggle_zoom("t2");
        assert_eq!(st.zoomed_tab_id.as_deref(), Some("t2"));
        st.toggle_zoom("t2");
        assert_eq!(st.zoomed_tab_id, None);

        // Hapus sampai tersisa 2 -> belum unsplit
        for i in 3..=6 {
            assert!(!st.remove_tab(&format!("t{i}")));
        }
        assert_eq!(st.pane_tab_ids, vec!["t1", "t2"]);
        // Hapus 1 lagi -> tersisa 1 -> wajib trigger auto-unsplit
        assert!(st.remove_tab("t1"));
    }
}
