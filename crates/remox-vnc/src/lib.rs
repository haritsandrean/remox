//! Klien VNC/RFB 3.8 native dengan dukungan RealVNC RA2/RA2_256, VeNCrypt TLS, VncAuth, dan decoding RFB inti.

pub mod client;
pub mod framebuffer;
pub mod keysym;
pub mod rfb;
pub mod security;

pub use client::{
    VncAuthPrompt, VncCommand, VncConnectConfig, VncEvent, VncSessionHandle, VncState,
    VncTrustDecision, VncTrustPrompt,
};
pub use framebuffer::{VncFrameBuffer, VncRgbaFrame};
pub use keysym::{
    physical_key_to_x11_keysym, KEYSYM_ALT_L, KEYSYM_CTRL_L, KEYSYM_DELETE, KEYSYM_PRINT,
    KEYSYM_SUPER_L, KEYSYM_TAB,
};
