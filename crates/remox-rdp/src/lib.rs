//! Adaptor RDP berbasis IronRDP dengan latest-frame-wins buffer dan teardown non-blocking.

pub mod client;
pub mod framebuffer;

pub use client::{
    build_local_file_entries, collect_top_level_staged_paths, decode_cliprdr_text,
    fingerprint_der_sha256, is_rdp_dot_username, probe_netbios_name_udp,
    read_local_file_contents_response, resolve_rdp_desktop_params, resolve_rdp_server_name_live,
    resolve_rdp_username, sanitize_staged_relative_components, LocalClipFile, RdpCertDecision,
    RdpCertPrompt, RdpCommand, RdpConnectConfig, RdpEvent, RdpKeyChord, RdpSessionHandle, RdpState,
};
pub use framebuffer::{
    compute_physical_desktop_size, render_demo_frame, LatestFrameBuffer, RgbaFrame,
};
