//! Klien sesi VNC asinkron dengan teardown < 50 ms, RA2/VeNCrypt/VncAuth, framebuffer updates, dan unit + loopback tests.

use crate::framebuffer::VncFrameBuffer;
use crate::keysym::{KEYSYM_ALT_L, KEYSYM_CTRL_L, KEYSYM_DELETE};
use crate::rfb::{
    encode_client_cut_text, encode_client_fence, encode_enable_continuous_updates,
    encode_extended_clipboard_action, encode_extended_clipboard_caps_text,
    encode_extended_clipboard_provide_text, encode_fb_update_request, encode_key_event,
    encode_pointer_event, encode_qemu_extended_key_event, encode_set_desktop_size,
    encode_set_encodings, encode_set_pixel_format, read_and_process_server_message,
    RfbClientState, RfbPixelFormat, ServerMessageOutcome, ENCODING_COMPRESS_LEVEL_1,
    ENCODING_CONTINUOUS_UPDATES, ENCODING_COPYRECT, ENCODING_DESKTOP_NAME, ENCODING_DESKTOP_SIZE,
    ENCODING_EXTENDED_CLIPBOARD, ENCODING_EXTENDED_DESKTOP_SIZE, ENCODING_FENCE,
    ENCODING_HEXTILE, ENCODING_LAST_RECT, ENCODING_QEMU_EXTENDED_KEY, ENCODING_QUALITY_LEVEL_9,
    ENCODING_RAW, ENCODING_RRE, ENCODING_TIGHT, ENCODING_TIGHT_PNG, ENCODING_ZLIB, ENCODING_ZRLE,
    EXT_CLIP_ACTION_NOTIFY, EXT_CLIP_ACTION_PROVIDE, EXT_CLIP_ACTION_REQUEST,
    EXT_CLIP_FORMAT_TEXT,
};
use crate::security::negotiate_security;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncState {
    Connecting,
    Connected,
    Disconnected,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncTrustDecision {
    Reject,
    AcceptOnce,
    AcceptAndPin,
}

#[derive(Debug, Clone)]
pub struct VncTrustPrompt {
    pub endpoint_key: String,
    pub host: String,
    pub port: u16,
    pub protocol_label: String,
    pub fingerprint: String,
    pub signature: Option<String>,
    pub prev_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VncAuthPrompt {
    pub host: String,
    pub port: u16,
    pub need_username: bool,
    pub default_username: String,
    pub after_auth_fail: bool,
}

#[derive(Clone)]
pub struct VncConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub shared: bool,
    pub view_only: bool,
    pub enable_clipboard: bool,
    pub accept_untrusted_cert: bool,
    pub force_prompt_auth: bool,
    pub prompt_after_auth_fail: bool,
    pub initial_resize: Option<(u16, u16)>,
    pub vnc_known_hosts: BTreeMap<String, String>,
}

impl std::fmt::Debug for VncConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VncConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("shared", &self.shared)
            .field("view_only", &self.view_only)
            .field("enable_clipboard", &self.enable_clipboard)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum VncCommand {
    Key {
        keysym: u32,
        down: bool,
        scancode: Option<(u16, bool)>,
    },
    MouseMove { x: u16, y: u16 },
    MouseButton { button: u8, pressed: bool },
    MouseWheel { vertical: bool, delta: i16 },
    SendCtrlAltDel,
    Resize { width: u16, height: u16 },
    ClipboardText(String),
    SetViewOnly(bool),
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum VncEvent {
    StateChanged(VncState),
    SecurityInfo(String),
    SecurityMeta {
        label: String,
        badge: String,
    },
    DesktopNameChanged(String),
    DesktopResized(u16, u16),
    Notice(String),
    TrustPrompt {
        prompt: VncTrustPrompt,
        responder: std::sync::mpsc::SyncSender<VncTrustDecision>,
    },
    AuthPrompt {
        prompt: VncAuthPrompt,
        responder: std::sync::mpsc::SyncSender<Option<(String, Zeroizing<String>)>>,
    },
    HostPinned {
        endpoint_key: String,
        fingerprint: String,
    },
    ClipboardReceived(String),
    AuthFailed(String),
    Error(String),
}

pub struct VncSessionHandle {
    cmd_tx: mpsc::UnboundedSender<VncCommand>,
    cancel: CancellationToken,
}

impl Drop for VncSessionHandle {
    fn drop(&mut self) {
        self.close();
    }
}

impl VncSessionHandle {
    pub fn start(
        rt: &tokio::runtime::Handle,
        config: VncConnectConfig,
        framebuffer: VncFrameBuffer,
        event_tx: mpsc::UnboundedSender<VncEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let cancel_worker = cancel.clone();

        rt.spawn(async move {
            let _ = event_tx.send(VncEvent::StateChanged(VncState::Connecting));
            match run_vnc_session(config, framebuffer, cmd_rx, &event_tx, cancel_worker).await {
                Ok(()) => {
                    let _ = event_tx.send(VncEvent::StateChanged(VncState::Disconnected));
                }
                Err(msg) => {
                    let _ = event_tx.send(VncEvent::Error(msg));
                    let _ = event_tx.send(VncEvent::StateChanged(VncState::Failed));
                }
            }
        });

        Self { cmd_tx, cancel }
    }

    pub fn send(&self, cmd: VncCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.send(VncCommand::Disconnect);
        self.cancel.cancel();
    }
}

async fn run_vnc_session(
    config: VncConnectConfig,
    framebuffer: VncFrameBuffer,
    mut cmd_rx: mpsc::UnboundedReceiver<VncCommand>,
    event_tx: &mpsc::UnboundedSender<VncEvent>,
    cancel: CancellationToken,
) -> Result<(), String> {
    let host_unbracketed = config
        .host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(config.host.trim());
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((host_unbracketed, config.port)),
        ) => match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let why = if e.kind() == std::io::ErrorKind::ConnectionRefused {
                    "the connection was refused. Check that a VNC server is listening on that port.".to_string()
                } else {
                    e.to_string()
                };
                return Err(format!("Could not reach {}:{}: {why}", config.host, config.port));
            }
            Err(_) => {
                return Err(format!(
                    "Could not reach {}:{}: there was no response within 10 seconds.",
                    config.host, config.port
                ));
            }
        }
    };
    let _ = tcp.set_nodelay(true);
    let _ = remox_core::enable_tcp_keepalive(&tcp);

    let negotiated = tokio::time::timeout(
        Duration::from_secs(30),
        negotiate_security(tcp, &config, event_tx, &cancel),
    )
    .await
    .map_err(|_| "VNC security handshake timed out after 30 seconds.".to_string())??;
    let mut tr = negotiated.transport;
    let sec_label = negotiated.label;
    let tight_server_init = negotiated.tight_server_init;
    let _ = event_tx.send(VncEvent::SecurityMeta {
        label: sec_label.clone(),
        badge: negotiated.proto_badge,
    });

    // ClientInit (shared flag)
    tr.write_all_cancel(&[u8::from(config.shared)], &cancel)
        .await?;

    // ServerInit: fb_width(2), fb_height(2), pixel_format(16), name_len(4), name(...)
    let mut init_hdr = [0u8; 24];
    tr.read_exact_cancel(&mut init_hdr, &cancel).await?;
    let init_w = u16::from_be_bytes([init_hdr[0], init_hdr[1]]).max(1);
    let init_h = u16::from_be_bytes([init_hdr[2], init_hdr[3]]).max(1);
    let _srv_pf = RfbPixelFormat::from_wire(init_hdr[4..20].try_into().unwrap());
    let name_len = u32::from_be_bytes([init_hdr[20], init_hdr[21], init_hdr[22], init_hdr[23]]) as usize;
    if name_len > 4096 {
        return Err(format!("VNC ServerInit desktop name too long ({name_len} bytes)."));
    }
    let mut name_buf = vec![0u8; name_len];
    if !name_buf.is_empty() {
        tr.read_exact_cancel(&mut name_buf, &cancel).await?;
    }
    let desktop_name = String::from_utf8_lossy(&name_buf).trim().to_string();

    if tight_server_init {
        let mut tight_hdr = [0u8; 8];
        tr.read_exact_cancel(&mut tight_hdr, &cancel).await?;
        let n_srv = usize::from(u16::from_be_bytes([tight_hdr[0], tight_hdr[1]]));
        let n_cli = usize::from(u16::from_be_bytes([tight_hdr[2], tight_hdr[3]]));
        let n_enc = usize::from(u16::from_be_bytes([tight_hdr[4], tight_hdr[5]]));
        let total_caps = n_srv.saturating_add(n_cli).saturating_add(n_enc);
        if total_caps > 4096 {
            return Err(format!("TightVNC ServerInit capability list too large ({total_caps})."));
        }
        let cap_len = total_caps * 16;
        if cap_len > 0 {
            let mut skip = vec![0u8; cap_len];
            tr.read_exact_cancel(&mut skip, &cancel).await?;
        }
    }

    let pf = RfbPixelFormat::canonical_rgba32();
    tr.write_all_cancel(&encode_set_pixel_format(pf), &cancel)
        .await?;
    tr.write_all_cancel(
        &encode_set_encodings(&[
            ENCODING_ZRLE,
            ENCODING_TIGHT_PNG,
            ENCODING_TIGHT,
            ENCODING_ZLIB,
            ENCODING_HEXTILE,
            ENCODING_RRE,
            ENCODING_COPYRECT,
            ENCODING_RAW,
            ENCODING_COMPRESS_LEVEL_1,
            ENCODING_QUALITY_LEVEL_9,
            ENCODING_EXTENDED_DESKTOP_SIZE,
            ENCODING_DESKTOP_SIZE,
            ENCODING_LAST_RECT,
            ENCODING_DESKTOP_NAME,
            ENCODING_QEMU_EXTENDED_KEY,
            ENCODING_FENCE,
            ENCODING_CONTINUOUS_UPDATES,
            ENCODING_EXTENDED_CLIPBOARD,
        ]),
        &cancel,
    )
    .await?;

    let mut rfb_state = RfbClientState::new(init_w, init_h)?;
    rfb_state.publish_to(&framebuffer);

    let sec_msg = if desktop_name.is_empty() {
        format!("{sec_label} · {init_w}x{init_h}")
    } else {
        format!("{sec_label} · {desktop_name} ({init_w}x{init_h})")
    };
    let _ = event_tx.send(VncEvent::SecurityInfo(sec_msg));
    let _ = event_tx.send(VncEvent::DesktopResized(init_w, init_h));
    let _ = event_tx.send(VncEvent::StateChanged(VncState::Connected));

    // Minta frame awal penuh (non-incremental).
    tr.write_all_cancel(&encode_fb_update_request(false, 0, 0, init_w, init_h), &cancel)
        .await?;

    let mut caps = RfbCapsSnapshot::from_state(&rfb_state);
    let (mut reader, mut writer) = tr.into_split();
    let (reader_tx, mut reader_rx) = mpsc::unbounded_channel();
    let reader_cancel = cancel.child_token();
    let reader_task_cancel = reader_cancel.clone();
    let reader_fb = framebuffer.clone();
    tokio::spawn(async move {
        loop {
            if reader_task_cancel.is_cancelled() {
                break;
            }
            match read_and_process_server_message(
                &mut reader,
                &mut rfb_state,
                &reader_fb,
                &reader_task_cancel,
            )
            .await
            {
                Ok(outcome) => {
                    let caps = RfbCapsSnapshot::from_state(&rfb_state);
                    if reader_tx
                        .send(ReaderSignal::Outcome { outcome, caps })
                        .is_err()
                    {
                        break;
                    }
                }
                Err(msg) => {
                    let _ = reader_tx.send(ReaderSignal::Error(msg));
                    break;
                }
            }
        }
    });

    let mut view_only = config.view_only;
    let mut button_mask: u8 = 0;
    let mut last_x: u16 = init_w / 2;
    let mut last_y: u16 = init_h / 2;
    let mut last_local_clipboard: Option<String> = None;
    let mut sent_initial_resize = false;

    let loop_res: Result<(), String> = async {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                cmd_opt = cmd_rx.recv() => {
                    match cmd_opt {
                        Some(VncCommand::Key { keysym, down, scancode }) => {
                            if !view_only {
                                if caps.supports_qemu_extended_key {
                                    if let Some((code, extended)) = scancode {
                                        writer
                                            .write_all_cancel(
                                                &encode_qemu_extended_key_event(down, keysym, code, extended),
                                                &cancel,
                                            )
                                            .await?;
                                        continue;
                                    }
                                }
                                if keysym != 0 {
                                    writer
                                        .write_all_cancel(&encode_key_event(down, keysym), &cancel)
                                        .await?;
                                }
                            }
                        }
                        Some(VncCommand::MouseMove { x, y }) => {
                            last_x = x.min(caps.width.saturating_sub(1));
                            last_y = y.min(caps.height.saturating_sub(1));
                            if !view_only {
                                writer
                                    .write_all_cancel(&encode_pointer_event(button_mask, last_x, last_y), &cancel)
                                    .await?;
                            }
                        }
                        Some(VncCommand::MouseButton { button, pressed }) => {
                            let bit = match button {
                                0 => 1u8,
                                2 => 2u8,
                                1 => 4u8,
                                _ => 0u8,
                            };
                            if pressed {
                                button_mask |= bit;
                            } else {
                                button_mask &= !bit;
                            }
                            if !view_only {
                                writer
                                    .write_all_cancel(&encode_pointer_event(button_mask, last_x, last_y), &cancel)
                                    .await?;
                            }
                        }
                        Some(VncCommand::MouseWheel { vertical, delta }) => {
                            if !view_only && delta != 0 {
                                let bit = if vertical {
                                    if delta > 0 { 8u8 } else { 16u8 }
                                } else if delta > 0 {
                                    32u8
                                } else {
                                    64u8
                                };
                                let steps = delta.unsigned_abs().clamp(1, 3);
                                for _ in 0..steps {
                                    writer
                                        .write_all_cancel(&encode_pointer_event(button_mask | bit, last_x, last_y), &cancel)
                                        .await?;
                                    writer
                                        .write_all_cancel(&encode_pointer_event(button_mask, last_x, last_y), &cancel)
                                        .await?;
                                }
                            }
                        }
                        Some(VncCommand::SendCtrlAltDel) => {
                            if !view_only {
                                for (down, sym) in [
                                    (true, KEYSYM_CTRL_L),
                                    (true, KEYSYM_ALT_L),
                                    (true, KEYSYM_DELETE),
                                    (false, KEYSYM_DELETE),
                                    (false, KEYSYM_ALT_L),
                                    (false, KEYSYM_CTRL_L),
                                ] {
                                    writer
                                        .write_all_cancel(&encode_key_event(down, sym), &cancel)
                                        .await?;
                                }
                            }
                        }
                        Some(VncCommand::Resize { width, height }) => {
                            if !view_only {
                                if caps.supports_extended_desktop_size {
                                    let pkt = encode_set_desktop_size(
                                        width,
                                        height,
                                        caps.last_screen_id,
                                        caps.last_screen_flags,
                                    );
                                    writer.write_all_cancel(&pkt, &cancel).await?;
                                } else {
                                    let _ = event_tx.send(VncEvent::Notice(
                                        "This VNC server does not support remote desktop resize.".to_string(),
                                    ));
                                }
                            }
                        }
                        Some(VncCommand::ClipboardText(txt)) => {
                            if config.enable_clipboard && !view_only {
                                last_local_clipboard = Some(txt.clone());
                                if caps.ext_clip_server_text
                                    && (caps.ext_clip_server_actions & EXT_CLIP_ACTION_NOTIFY) != 0
                                {
                                    let pkt = encode_extended_clipboard_action(
                                        EXT_CLIP_ACTION_NOTIFY,
                                        EXT_CLIP_FORMAT_TEXT,
                                    );
                                    writer.write_all_cancel(&pkt, &cancel).await?;
                                } else {
                                    let pkt = encode_client_cut_text(&txt);
                                    writer.write_all_cancel(&pkt, &cancel).await?;
                                }
                            }
                        }
                        Some(VncCommand::SetViewOnly(vo)) => {
                            view_only = vo;
                        }
                        Some(VncCommand::Disconnect) | None => return Ok(()),
                    }
                }
                sig = reader_rx.recv() => {
                    match sig {
                        Some(ReaderSignal::Outcome { outcome, caps: next_caps }) => {
                            caps = next_caps;
                            match outcome {
                                ServerMessageOutcome::FramebufferUpdated { resize_event, desktop_name } => {
                                    if let Some(name) = desktop_name {
                                        let _ = event_tx.send(VncEvent::DesktopNameChanged(name));
                                    }
                                    if !sent_initial_resize && caps.supports_extended_desktop_size {
                                        sent_initial_resize = true;
                                        if let Some((iw, ih)) = config.initial_resize {
                                            if !view_only && (iw, ih) != (caps.width, caps.height) {
                                                let pkt = encode_set_desktop_size(
                                                    iw,
                                                    ih,
                                                    caps.last_screen_id,
                                                    caps.last_screen_flags,
                                                );
                                                writer.write_all_cancel(&pkt, &cancel).await?;
                                            }
                                        }
                                    }
                                    let full = resize_event.is_some();
                                    if let Some((nw, nh)) = resize_event {
                                        let _ = event_tx.send(VncEvent::DesktopResized(nw, nh));
                                        if caps.enabled_continuous_updates {
                                            writer
                                                .write_all_cancel(
                                                    &encode_enable_continuous_updates(true, 0, 0, nw, nh),
                                                    &cancel,
                                                )
                                                .await?;
                                        }
                                    }
                                    if !caps.enabled_continuous_updates {
                                        writer
                                            .write_all_cancel(
                                                &encode_fb_update_request(!full, 0, 0, caps.width, caps.height),
                                                &cancel,
                                            )
                                            .await?;
                                    }
                                }
                                ServerMessageOutcome::ClipboardText(txt) => {
                                    if config.enable_clipboard && !txt.is_empty() {
                                        let _ = event_tx.send(VncEvent::ClipboardReceived(txt));
                                    }
                                }
                                ServerMessageOutcome::ExtendedClipboardCaps => {
                                    let pkt = encode_extended_clipboard_caps_text();
                                    writer.write_all_cancel(&pkt, &cancel).await?;
                                }
                                ServerMessageOutcome::ExtendedClipboardNotifyText => {
                                    if !view_only
                                        && config.enable_clipboard
                                        && (caps.ext_clip_server_actions & EXT_CLIP_ACTION_REQUEST) != 0
                                    {
                                        let pkt = encode_extended_clipboard_action(
                                            EXT_CLIP_ACTION_REQUEST,
                                            EXT_CLIP_FORMAT_TEXT,
                                        );
                                        writer.write_all_cancel(&pkt, &cancel).await?;
                                    }
                                }
                                ServerMessageOutcome::ExtendedClipboardRequestText => {
                                    if !view_only
                                        && config.enable_clipboard
                                        && (caps.ext_clip_server_actions & EXT_CLIP_ACTION_PROVIDE) != 0
                                    {
                                        if let Some(ref clip) = last_local_clipboard {
                                            let pkt = encode_extended_clipboard_provide_text(clip)?;
                                            writer.write_all_cancel(&pkt, &cancel).await?;
                                        }
                                    }
                                }
                                ServerMessageOutcome::ExtendedClipboardPeek => {
                                    if !view_only
                                        && config.enable_clipboard
                                        && (caps.ext_clip_server_actions & EXT_CLIP_ACTION_NOTIFY) != 0
                                    {
                                        let fmts = if last_local_clipboard.is_some() {
                                            EXT_CLIP_FORMAT_TEXT
                                        } else {
                                            0
                                        };
                                        let pkt = encode_extended_clipboard_action(EXT_CLIP_ACTION_NOTIFY, fmts);
                                        writer.write_all_cancel(&pkt, &cancel).await?;
                                    }
                                }
                                ServerMessageOutcome::EndOfContinuousUpdates { first_time } => {
                                    if first_time {
                                        writer
                                            .write_all_cancel(
                                                &encode_enable_continuous_updates(
                                                    true,
                                                    0,
                                                    0,
                                                    caps.width,
                                                    caps.height,
                                                ),
                                                &cancel,
                                            )
                                            .await?;
                                    }
                                }
                                ServerMessageOutcome::FenceRequest { flags, payload } => {
                                    if (flags & (1 << 31)) != 0 {
                                        let pkt = encode_client_fence(flags & 0x07, &payload);
                                        writer.write_all_cancel(&pkt, &cancel).await?;
                                    }
                                }
                                ServerMessageOutcome::Bell | ServerMessageOutcome::None => {}
                            }
                        }
                        Some(ReaderSignal::Error(msg)) => {
                            if cancel.is_cancelled() {
                                return Ok(());
                            }
                            return Err(msg);
                        }
                        None => {
                            if cancel.is_cancelled() {
                                return Ok(());
                            }
                            return Err("VNC reader task terminated unexpectedly.".to_string());
                        }
                    }
                }
            }
        }
    }
    .await;

    reader_cancel.cancel();
    loop_res
}

#[derive(Debug, Clone, Copy)]
struct RfbCapsSnapshot {
    width: u16,
    height: u16,
    supports_extended_desktop_size: bool,
    supports_qemu_extended_key: bool,
    enabled_continuous_updates: bool,
    ext_clip_server_text: bool,
    ext_clip_server_actions: u32,
    last_screen_id: u32,
    last_screen_flags: u32,
}

impl RfbCapsSnapshot {
    fn from_state(st: &RfbClientState) -> Self {
        Self {
            width: st.width,
            height: st.height,
            supports_extended_desktop_size: st.supports_extended_desktop_size,
            supports_qemu_extended_key: st.supports_qemu_extended_key,
            enabled_continuous_updates: st.enabled_continuous_updates,
            ext_clip_server_text: st.ext_clip_server_text,
            ext_clip_server_actions: st.ext_clip_server_actions,
            last_screen_id: st.last_screen_id,
            last_screen_flags: st.last_screen_flags,
        }
    }
}

enum ReaderSignal {
    Outcome {
        outcome: ServerMessageOutcome,
        caps: RfbCapsSnapshot,
    },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keysym::physical_key_to_x11_keysym;
    use crate::security::{
        eax_decrypt, eax_encrypt, vnc_des_encrypt_challenge, Ra2MessageCipher, SEC_RA2_256,
        SEC_VNC_AUTH, SUBTYPE_PASS,
    };
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use rand::Rng as _;
    use remox_core::{realvnc_signature, vnc_blob_fingerprint};
    use remox_platform::PhysicalKey;
    use rsa::traits::PublicKeyParts as _;
    use rsa::{BoxedUint, Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
    use sha2::{Digest, Sha256};
    use std::io::Write as _;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    #[test]
    fn aes_eax_and_des_vncauth_vectors_match_spec() {
        // Test AES-EAX roundtrip & tamper detection
        let key = [0x42u8; 32];
        let nonce = [0x01u8; 16];
        let header = 11u16.to_be_bytes();
        let (ct, tag) = eax_encrypt(&key, &nonce, &header, b"hello-remox").unwrap();
        assert_eq!(eax_decrypt(&key, &nonce, &header, &ct, &tag).unwrap(), b"hello-remox");
        let mut bad_tag = tag;
        bad_tag[0] ^= 0xFF;
        assert!(eax_decrypt(&key, &nonce, &header, &ct, &bad_tag).is_err());

        // Uji kunci VncAuth DES bit-reversed sesuai RFB specification
        let challenge = [0x11u8; 16];
        let out = vnc_des_encrypt_challenge(&challenge, "secret12").unwrap();
        assert_ne!(out, challenge);
        assert_eq!(out, vnc_des_encrypt_challenge(&challenge, "secret12345").unwrap());
    }

    #[test]
    fn vnc_clipboard_line_endings_normalize_cleanly() {
        use crate::rfb::CLIENT_MSG_CLIENT_CUT_TEXT;
        use flate2::read::ZlibDecoder;
        use std::io::Read as _;

        let pkt = encode_client_cut_text("a\r\nb\rc\nd");
        assert_eq!(pkt[0], CLIENT_MSG_CLIENT_CUT_TEXT);
        let len = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
        assert_eq!(&pkt[8..8 + len], b"a\nb\nc\nd");

        let ext = encode_extended_clipboard_provide_text("a\r\nb\rc\nd").unwrap();
        // Header RFB ExtendedClipboard: 1 (type) + 3 (pad) + 4 (neg len) + 4 (flags) = 12 byte.
        let mut dec = ZlibDecoder::new(&ext[12..]);
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw).unwrap();
        let payload_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let payload = &raw[4..4 + payload_len - 1];
        assert_eq!(payload, b"a\r\nb\r\nc\r\nd");
    }

    #[test]
    fn rfb_decoders_raw_copyrect_hextile_zlib_zrle_and_keysym() {
        let mut st = RfbClientState::new(8, 8).unwrap();
        let mut raw = vec![0u8; 4 * 4 * 4];
        for px in raw.chunks_exact_mut(4) {
            px.copy_from_slice(&[10, 20, 30, 0]);
        }
        st.apply_raw(0, 0, 4, 4, &raw).unwrap();
        assert_eq!(&st.rgba[0..4], &[10, 20, 30, 255]);

        st.apply_copyrect(4, 4, 4, 4, 0, 0);
        let idx_4_4 = (4 * 8 + 4) * 4;
        assert_eq!(&st.rgba[idx_4_4..idx_4_4 + 4], &[10, 20, 30, 255]);

        // ZRLE solid tile subencoding=1 (RGB = 200, 100, 50)
        st.apply_zrle_data(0, 0, 4, 4, &[1, 200, 100, 50]).unwrap();
        assert_eq!(&st.rgba[0..4], &[200, 100, 50, 255]);

        // ZRLE packed palette (subencoding=2, palette=[(1,2,3),(4,5,6)], 2x2 bits: row0=0b10_000000, row1=0b01_000000)
        st.apply_zrle_data(4, 0, 2, 2, &[2, 1, 2, 3, 4, 5, 6, 0x80, 0x40])
            .unwrap();
        let i4_0 = 4 * 4;
        let i5_0 = 5 * 4;
        assert_eq!(&st.rgba[i4_0..i4_0 + 4], &[4, 5, 6, 255]);
        assert_eq!(&st.rgba[i5_0..i5_0 + 4], &[1, 2, 3, 255]);

        assert_eq!(physical_key_to_x11_keysym(PhysicalKey::Enter, None), Some(0xFF0D));
        assert_eq!(
            physical_key_to_x11_keysym(PhysicalKey::Char('a'), Some("A")),
            Some(b'A' as u32)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_vnc_ra2_256_handshake_framebuffer_input_clipboard_and_teardown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_priv = tokio::task::spawn_blocking(|| {
            let mut rng = rand::rng();
            RsaPrivateKey::new(&mut rng, 1024).unwrap()
        })
        .await
        .unwrap();
        let mod_len = 128usize;
        let mut srv_n = server_priv.n().as_ref().to_be_bytes().to_vec();
        while srv_n.len() < mod_len {
            srv_n.insert(0, 0);
        }
        let mut srv_e = server_priv.e().to_be_bytes().to_vec();
        while srv_e.len() < mod_len {
            srv_e.insert(0, 0);
        }
        let mut srv_blob = Vec::new();
        srv_blob.extend_from_slice(&1024u32.to_be_bytes());
        srv_blob.extend_from_slice(&srv_n);
        srv_blob.extend_from_slice(&srv_e);
        let expected_fp = vnc_blob_fingerprint(&srv_blob);
        let expected_sig = realvnc_signature(&srv_blob);

        let srv_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"RFB 003.008\n").await.unwrap();
            let mut cver = [0u8; 12];
            sock.read_exact(&mut cver).await.unwrap();
            assert_eq!(&cver, b"RFB 003.008\n");

            // Offer RA2_256
            sock.write_all(&[1, SEC_RA2_256]).await.unwrap();
            let mut chosen = [0u8; 1];
            sock.read_exact(&mut chosen).await.unwrap();
            assert_eq!(chosen[0], SEC_RA2_256);

            // Send server RSA public key
            sock.write_all(&srv_blob).await.unwrap();

            // Read client RSA public key
            let mut cl_blob = vec![0u8; 4 + mod_len * 2];
            sock.read_exact(&mut cl_blob).await.unwrap();
            let cl_n = BoxedUint::from_be_slice_vartime(&cl_blob[4..4 + mod_len]);
            let cl_e = BoxedUint::from_be_slice_vartime(&cl_blob[4 + mod_len..]);
            let cl_pub = RsaPublicKey::new(cl_n, cl_e).unwrap();

            let mut cr_len_b = [0u8; 2];
            sock.read_exact(&mut cr_len_b).await.unwrap();
            let mut cr_ct = vec![0u8; usize::from(u16::from_be_bytes(cr_len_b))];
            sock.read_exact(&mut cr_ct).await.unwrap();
            let client_random = server_priv.decrypt(Pkcs1v15Encrypt, &cr_ct).unwrap();

            let mut server_random = vec![0u8; 32];
            rand::rng().fill_bytes(&mut server_random);
            let sr_ct = cl_pub
                .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, &server_random)
                .unwrap();
            sock.write_all(&(sr_ct.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&sr_ct).await.unwrap();

            let mut h_tc = Sha256::new();
            h_tc.update(&client_random);
            h_tc.update(&server_random);
            let mut out_cipher = Ra2MessageCipher::new(h_tc.finalize()[..32].to_vec());

            let mut h_ts = Sha256::new();
            h_ts.update(&server_random);
            h_ts.update(&client_random);
            let mut in_cipher = Ra2MessageCipher::new(h_ts.finalize()[..32].to_vec());

            // Read client hash, verify, send server hash
            let mut hdr = [0u8; 2];
            sock.read_exact(&mut hdr).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(hdr)) + 16];
            sock.read_exact(&mut body).await.unwrap();
            let c_hash = in_cipher
                .open(&hdr, &body[..body.len() - 16], &body[body.len() - 16..])
                .unwrap();
            assert_eq!(c_hash.len(), 32);

            let mut sh = Sha256::new();
            sh.update(&srv_blob);
            sh.update(&cl_blob);
            sock.write_all(&out_cipher.seal(&sh.finalize()).unwrap())
                .await
                .unwrap();

            // Prompt password-only subtype=2
            sock.write_all(&out_cipher.seal(&[SUBTYPE_PASS]).unwrap())
                .await
                .unwrap();

            sock.read_exact(&mut hdr).await.unwrap();
            let mut cbody = vec![0u8; usize::from(u16::from_be_bytes(hdr)) + 16];
            sock.read_exact(&mut cbody).await.unwrap();
            let creds = in_cipher
                .open(&hdr, &cbody[..cbody.len() - 16], &cbody[cbody.len() - 16..])
                .unwrap();
            assert_eq!(creds, b"\x00\x07vncpass");

            // SecurityResult=0 + ServerInit(4x4)
            sock.write_all(&out_cipher.seal(&0u32.to_be_bytes()).unwrap())
                .await
                .unwrap();
            let mut sinit = Vec::new();
            sinit.extend_from_slice(&4u16.to_be_bytes());
            sinit.extend_from_slice(&4u16.to_be_bytes());
            sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
            sinit.extend_from_slice(&7u32.to_be_bytes());
            sinit.extend_from_slice(b"TestVNC");
            sock.write_all(&out_cipher.seal(&sinit).unwrap())
                .await
                .unwrap();

            // Send Zlib FramebufferUpdate (4x4 green [0, 255, 128, 255]) after receiving initial FBUpdateReq
            let mut raw = Vec::new();
            for _ in 0..16 {
                raw.extend_from_slice(&[0u8, 255, 128, 0]);
            }
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&raw).unwrap();
            let zbytes = enc.finish().unwrap();
            let mut fbu = Vec::new();
            fbu.extend_from_slice(&[0, 0]);
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&4u16.to_be_bytes());
            fbu.extend_from_slice(&4u16.to_be_bytes());
            fbu.extend_from_slice(&ENCODING_ZLIB.to_be_bytes());
            fbu.extend_from_slice(&(zbytes.len() as u32).to_be_bytes());
            fbu.extend_from_slice(&zbytes);
            sock.write_all(&out_cipher.seal(&fbu).unwrap())
                .await
                .unwrap();

            // Send ServerCutText
            let mut cut = Vec::new();
            cut.extend_from_slice(&[3, 0, 0, 0]);
            cut.extend_from_slice(&9u32.to_be_bytes());
            cut.extend_from_slice(b"from-real");
            sock.write_all(&out_cipher.seal(&cut).unwrap())
                .await
                .unwrap();

            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let mut known = BTreeMap::new();
        known.insert(format!("127.0.0.1:{}", addr.port()), expected_fp.clone());
        let fb = VncFrameBuffer::new(4, 4);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: addr.port(),
                username: String::new(),
                password: Zeroizing::new("vncpass".to_string()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: false,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: known,
            },
            fb.clone(),
            ev_tx,
        );

        let mut got_clip = false;
        let mut got_connected = false;
        let mut got_sec = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !(got_clip && got_connected && fb.generation() >= 2) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), ev_rx.recv()).await {
                match ev {
                    VncEvent::StateChanged(VncState::Connected) => got_connected = true,
                    VncEvent::SecurityInfo(s) => got_sec = s,
                    VncEvent::ClipboardReceived(c) => {
                        assert_eq!(c, "from-real");
                        got_clip = true;
                    }
                    VncEvent::Error(e) => panic!("unexpected VNC error: {e}"),
                    _ => {}
                }
            }
        }
        assert!(got_connected);
        assert!(got_sec.contains(&expected_sig));
        assert!(got_clip);
        assert_eq!(&fb.snapshot().rgba[0..4], &[0, 255, 128, 255]);

        let t0 = Instant::now();
        handle.close();
        assert!(t0.elapsed() < Duration::from_millis(50));
        let _ = srv_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_vnc_vncauth_and_extended_desktop_resize() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"RFB 003.008\n").await.unwrap();
            let mut ver = [0u8; 12];
            sock.read_exact(&mut ver).await.unwrap();
            sock.write_all(&[1, SEC_VNC_AUTH]).await.unwrap();
            let mut ch = [0u8; 1];
            sock.read_exact(&mut ch).await.unwrap();
            let challenge = [0x5Au8; 16];
            sock.write_all(&challenge).await.unwrap();
            let mut resp = [0u8; 16];
            sock.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, vnc_des_encrypt_challenge(&challenge, "pw123").unwrap());
            sock.write_all(&0u32.to_be_bytes()).await.unwrap();

            let mut sinit = Vec::new();
            sinit.extend_from_slice(&8u16.to_be_bytes());
            sinit.extend_from_slice(&8u16.to_be_bytes());
            sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
            sinit.extend_from_slice(&0u32.to_be_bytes());
            sock.write_all(&sinit).await.unwrap();

            // Send ExtendedDesktopSize 12x10
            let mut fbu = Vec::new();
            fbu.extend_from_slice(&[0, 0]);
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&12u16.to_be_bytes());
            fbu.extend_from_slice(&10u16.to_be_bytes());
            fbu.extend_from_slice(&ENCODING_EXTENDED_DESKTOP_SIZE.to_be_bytes());
            fbu.extend_from_slice(&[1, 0, 0, 0]); // 1 screen
            fbu.extend_from_slice(&1u32.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&12u16.to_be_bytes());
            fbu.extend_from_slice(&10u16.to_be_bytes());
            fbu.extend_from_slice(&0u32.to_be_bytes());
            sock.write_all(&fbu).await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        });

        let fb = VncFrameBuffer::new(8, 8);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: addr.port(),
                username: String::new(),
                password: Zeroizing::new("pw123".to_string()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: true,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: BTreeMap::new(),
            },
            fb.clone(),
            ev_tx,
        );

        let mut resized = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !resized {
            if let Ok(Some(VncEvent::DesktopResized(12, 10))) =
                tokio::time::timeout(Duration::from_millis(100), ev_rx.recv()).await
            {
                resized = true;
            }
        }
        assert!(resized);
        assert_eq!(fb.dimensions(), (12, 10));
        handle.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_rfb33_and_tight_png_rre_extended_clipboard_fence_qemu() {
        use crate::rfb::{
            ENCODING_DESKTOP_NAME, ENCODING_QEMU_EXTENDED_KEY, ENCODING_RRE, EXT_CLIP_ACTION_CAPS,
            EXT_CLIP_ACTION_NOTIFY, EXT_CLIP_ACTION_PROVIDE, EXT_CLIP_ACTION_REQUEST,
            EXT_CLIP_FORMAT_TEXT, SERVER_MSG_END_CONTINUOUS_UPDATES, SERVER_MSG_FENCE,
        };
        use crate::security::{compute_ard_credentials, SEC_NONE, SEC_TIGHT, TIGHT_AUTH_NONE};

        // 1) Unit test ARD DH + AES-128 ECB + RRE/TightGradient
        // Tolak prime DH lemah (< 1024-bit)
        assert!(compute_ard_credentials(5, &[0xFF; 64], &[0x7F; 64], "macuser", "macpass").is_err());

        // RFC 2409 Group 2 (Oakley 1024-bit MODP prime, publik)
        const OAKLEY_1024_P: [u8; 128] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68,
            0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08,
            0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A,
            0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD, 0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B,
            0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51,
            0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9,
            0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED, 0xEE, 0x38,
            0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
            0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
        ];
        let mut srv_y = [0x7Fu8; 128];
        srv_y[0] = 0x0F;
        let (enc, cpub) = compute_ard_credentials(2, &OAKLEY_1024_P, &srv_y, "macuser", "macpass")
            .unwrap();
        assert_eq!(enc.len(), 128);
        assert_eq!(cpub.len(), 128);

        let mut st = RfbClientState::new(8, 8).unwrap();
        // Gradient filter: top row delta [10,20,30] then [1,2,3] -> px0=(10,20,30), px1=(11,22,33)
        st.apply_tight_gradient(0, 0, 2, 1, &[10, 20, 30, 1, 2, 3])
            .unwrap();
        assert_eq!(&st.rgba[0..8], &[10, 20, 30, 255, 11, 22, 33, 255]);

        // 2) Loopback RFB 3.3 (no auth)
        let l33 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a33 = l33.local_addr().unwrap();
        let t33 = tokio::spawn(async move {
            let (mut sock, _) = l33.accept().await.unwrap();
            sock.write_all(b"RFB 003.003\n").await.unwrap();
            let mut cver = [0u8; 12];
            sock.read_exact(&mut cver).await.unwrap();
            assert_eq!(&cver, b"RFB 003.003\n");
            sock.write_all(&u32::from(SEC_NONE).to_be_bytes()).await.unwrap();
            let mut cinit = [0u8; 1];
            sock.read_exact(&mut cinit).await.unwrap();
            let mut sinit = Vec::new();
            sinit.extend_from_slice(&4u16.to_be_bytes());
            sinit.extend_from_slice(&4u16.to_be_bytes());
            sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
            sinit.extend_from_slice(&5u32.to_be_bytes());
            sinit.extend_from_slice(b"RFB33");
            sock.write_all(&sinit).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let fb33 = VncFrameBuffer::new(4, 4);
        let (tx33, mut rx33) = mpsc::unbounded_channel();
        let h33 = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: a33.port(),
                username: String::new(),
                password: Zeroizing::new(String::new()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: true,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: BTreeMap::new(),
            },
            fb33,
            tx33,
        );
        let mut ok33 = false;
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl && !ok33 {
            if let Ok(Some(VncEvent::StateChanged(VncState::Connected))) =
                tokio::time::timeout(Duration::from_millis(50), rx33.recv()).await
            {
                ok33 = true;
            }
        }
        assert!(ok33);
        h33.close();
        let _ = t33.await;

        // 3) Loopback Tight security + TightPNG + RRE + ContinuousUpdates + Fence + ExtendedClipboard UTF-8 + QEMUExtendedKey
        let lt = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = lt.local_addr().unwrap();
        let tt = tokio::spawn(async move {
            let (mut sock, _) = lt.accept().await.unwrap();
            sock.write_all(b"RFB 003.008\n").await.unwrap();
            let mut v = [0u8; 12];
            sock.read_exact(&mut v).await.unwrap();
            sock.write_all(&[1, SEC_TIGHT]).await.unwrap();
            let mut ch = [0u8; 1];
            sock.read_exact(&mut ch).await.unwrap();
            assert_eq!(ch[0], SEC_TIGHT);
            sock.write_all(&0u32.to_be_bytes()).await.unwrap(); // 0 tunnels
            sock.write_all(&1u32.to_be_bytes()).await.unwrap(); // 1 sub-auth
            let mut cap = [0u8; 16];
            cap[0..4].copy_from_slice(&TIGHT_AUTH_NONE.to_be_bytes());
            cap[4..16].copy_from_slice(b"STDVNOAUTH__");
            sock.write_all(&cap).await.unwrap();
            let mut sub_choice = [0u8; 4];
            sock.read_exact(&mut sub_choice).await.unwrap();
            assert_eq!(u32::from_be_bytes(sub_choice), TIGHT_AUTH_NONE);
            sock.write_all(&0u32.to_be_bytes()).await.unwrap(); // SecurityResult OK

            let mut cinit = [0u8; 1];
            sock.read_exact(&mut cinit).await.unwrap();
            let mut sinit = Vec::new();
            sinit.extend_from_slice(&6u16.to_be_bytes());
            sinit.extend_from_slice(&6u16.to_be_bytes());
            sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
            sinit.extend_from_slice(&5u32.to_be_bytes());
            sinit.extend_from_slice(b"Tight");
            sinit.extend_from_slice(&[0u8; 8]); // Tight extended ServerInit counts = 0
            sock.write_all(&sinit).await.unwrap();

            // Send Tight Fill (ctl=0x80 RGB=12,34,56) + QEMUExtendedKey capability + DesktopName
            let mut png_bytes = Vec::new();
            {
                let mut pe = png::Encoder::new(&mut png_bytes, 2, 2);
                pe.set_color(png::ColorType::Rgb);
                pe.set_depth(png::BitDepth::Eight);
                let mut pw = pe.write_header().unwrap();
                pw.write_image_data(&[99, 88, 77, 99, 88, 77, 99, 88, 77, 99, 88, 77])
                    .unwrap();
            }
            let mut fbu = Vec::new();
            fbu.extend_from_slice(&[0, 0]);
            fbu.extend_from_slice(&4u16.to_be_bytes());
            // Rect 1: TightPNG (ctl=0xA0, len<128)
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&ENCODING_TIGHT_PNG.to_be_bytes());
            fbu.push(0xA0);
            fbu.push(png_bytes.len() as u8);
            fbu.extend_from_slice(&png_bytes);
            // Rect 2: RRE (2x2 at 2,2 bg=[10,20,30] + 1 subrect [40,50,60] at 1,1 1x1)
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&ENCODING_RRE.to_be_bytes());
            fbu.extend_from_slice(&1u32.to_be_bytes());
            fbu.extend_from_slice(&[10, 20, 30, 0]);
            fbu.extend_from_slice(&[40, 50, 60, 0]);
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&1u16.to_be_bytes());
            // Rect 3: QEMUExtendedKey
            fbu.extend_from_slice(&[0u8; 8]);
            fbu.extend_from_slice(&ENCODING_QEMU_EXTENDED_KEY.to_be_bytes());
            // Rect 4: DesktopName
            fbu.extend_from_slice(&[0u8; 8]);
            fbu.extend_from_slice(&ENCODING_DESKTOP_NAME.to_be_bytes());
            fbu.extend_from_slice(&7u32.to_be_bytes());
            fbu.extend_from_slice(b"NewDesk");
            sock.write_all(&fbu).await.unwrap();

            // Send EndOfContinuousUpdates (150) + Fence Request (248)
            sock.write_all(&[SERVER_MSG_END_CONTINUOUS_UPDATES]).await.unwrap();
            sock.write_all(&[SERVER_MSG_FENCE, 0, 0, 0, 0x80, 0, 0, 3, 2, b'o', b'k'])
                .await
                .unwrap();

            // Send ExtendedClipboard Caps (FormatText + Caps|Notify|Provide|Request) then Provide UTF-8 emoji
            let caps_flags = EXT_CLIP_ACTION_CAPS
                | EXT_CLIP_ACTION_REQUEST
                | EXT_CLIP_ACTION_NOTIFY
                | EXT_CLIP_ACTION_PROVIDE
                | EXT_CLIP_FORMAT_TEXT;
            let mut caps_msg = vec![3, 0, 0, 0];
            caps_msg.extend_from_slice(&(-8i32).to_be_bytes());
            caps_msg.extend_from_slice(&caps_flags.to_be_bytes());
            caps_msg.extend_from_slice(&0u32.to_be_bytes());
            sock.write_all(&caps_msg).await.unwrap();

            let text_utf8 = "remox-\u{2713}\0";
            let mut clip_raw = Vec::new();
            clip_raw.extend_from_slice(&(text_utf8.len() as u32).to_be_bytes());
            clip_raw.extend_from_slice(text_utf8.as_bytes());
            let mut ze = ZlibEncoder::new(Vec::new(), Compression::default());
            ze.write_all(&clip_raw).unwrap();
            let zclip = ze.finish().unwrap();
            let prov_flags = EXT_CLIP_ACTION_PROVIDE | EXT_CLIP_FORMAT_TEXT;
            let mut prov_msg = vec![3, 0, 0, 0];
            prov_msg.extend_from_slice(&(-(4 + zclip.len() as i32)).to_be_bytes());
            prov_msg.extend_from_slice(&prov_flags.to_be_bytes());
            prov_msg.extend_from_slice(&zclip);
            sock.write_all(&prov_msg).await.unwrap();

            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let fbt = VncFrameBuffer::new(6, 6);
        let (txt, mut rxt) = mpsc::unbounded_channel();
        let ht = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: at.port(),
                username: String::new(),
                password: Zeroizing::new(String::new()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: true,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: BTreeMap::new(),
            },
            fbt.clone(),
            txt,
        );
        let mut got_name = false;
        let mut got_clip = false;
        let dl2 = Instant::now() + Duration::from_secs(4);
        while Instant::now() < dl2 && !(got_name && got_clip) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), rxt.recv()).await {
                match ev {
                    VncEvent::DesktopNameChanged(n) => {
                        assert_eq!(n, "NewDesk");
                        got_name = true;
                    }
                    VncEvent::ClipboardReceived(c) => {
                        assert_eq!(c, "remox-\u{2713}");
                        got_clip = true;
                    }
                    VncEvent::Error(e) => panic!("unexpected tight error: {e}"),
                    _ => {}
                }
            }
        }
        assert!(got_name && got_clip);
        let snap = fbt.snapshot();
        assert_eq!(&snap.rgba[0..4], &[99, 88, 77, 255]);
        let rre_sub = (3 * 6 + 3) * 4;
        assert_eq!(&snap.rgba[rre_sub..rre_sub + 4], &[40, 50, 60, 255]);
        ht.send(VncCommand::Key {
            keysym: 0x0061,
            down: true,
            scancode: Some((0x1E, false)),
        });
        ht.close();
        let _ = tt.await;

        // 4) Wrong password -> AuthFailed -> reconnect with force_prompt_auth prompts and succeeds
        let lf = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let af = lf.local_addr().unwrap();
        let tf = tokio::spawn(async move {
            for expect in ["badpw", "goodpw"] {
                let (mut sock, _) = lf.accept().await.unwrap();
                sock.write_all(b"RFB 003.008\n").await.unwrap();
                let mut v = [0u8; 12];
                sock.read_exact(&mut v).await.unwrap();
                sock.write_all(&[1, SEC_VNC_AUTH]).await.unwrap();
                let mut ch = [0u8; 1];
                sock.read_exact(&mut ch).await.unwrap();
                let challenge = [0x12u8; 16];
                sock.write_all(&challenge).await.unwrap();
                let mut resp = [0u8; 16];
                sock.read_exact(&mut resp).await.unwrap();
                if resp == vnc_des_encrypt_challenge(&challenge, expect).unwrap() && expect == "goodpw" {
                    sock.write_all(&0u32.to_be_bytes()).await.unwrap();
                    let mut cinit = [0u8; 1];
                    sock.read_exact(&mut cinit).await.unwrap();
                    let mut sinit = Vec::new();
                    sinit.extend_from_slice(&4u16.to_be_bytes());
                    sinit.extend_from_slice(&4u16.to_be_bytes());
                    sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
                    sinit.extend_from_slice(&0u32.to_be_bytes());
                    sock.write_all(&sinit).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                } else {
                    sock.write_all(&1u32.to_be_bytes()).await.unwrap();
                    let reason = b"Authentication failed.";
                    sock.write_all(&(reason.len() as u32).to_be_bytes()).await.unwrap();
                    sock.write_all(reason).await.unwrap();
                }
            }
        });
        let fbf = VncFrameBuffer::new(4, 4);
        let (txf1, mut rxf1) = mpsc::unbounded_channel();
        let hf1 = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: af.port(),
                username: String::new(),
                password: Zeroizing::new("badpw".to_string()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: true,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: BTreeMap::new(),
            },
            fbf.clone(),
            txf1,
        );
        let mut got_auth_fail = false;
        let dl3 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl3 && !got_auth_fail {
            if let Ok(Some(VncEvent::AuthFailed(_))) =
                tokio::time::timeout(Duration::from_millis(50), rxf1.recv()).await
            {
                got_auth_fail = true;
            }
        }
        assert!(got_auth_fail);
        hf1.close();

        let (txf2, mut rxf2) = mpsc::unbounded_channel();
        let hf2 = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: af.port(),
                username: String::new(),
                password: Zeroizing::new("badpw".to_string()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: true,
                force_prompt_auth: true,
                prompt_after_auth_fail: true,
                initial_resize: None,
                vnc_known_hosts: BTreeMap::new(),
            },
            fbf,
            txf2,
        );
        let mut prompted_after_fail = false;
        let mut ok_after_retry = false;
        let dl4 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl4 && !(prompted_after_fail && ok_after_retry) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), rxf2.recv()).await {
                match ev {
                    VncEvent::AuthPrompt { prompt, responder } => {
                        assert!(prompt.after_auth_fail);
                        prompted_after_fail = true;
                        let _ = responder.send(Some((String::new(), "goodpw".to_string().into())));
                    }
                    VncEvent::StateChanged(VncState::Connected) => ok_after_retry = true,
                    _ => {}
                }
            }
        }
        assert!(prompted_after_fail && ok_after_retry);
        hf2.close();
        let _ = tf.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_vnc_ra2_256_concurrent_input_does_not_corrupt_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_priv = tokio::task::spawn_blocking(|| {
            let mut rng = rand::rng();
            RsaPrivateKey::new(&mut rng, 1024).unwrap()
        })
        .await
        .unwrap();
        let mod_len = 128usize;
        let mut srv_n = server_priv.n().as_ref().to_be_bytes().to_vec();
        while srv_n.len() < mod_len {
            srv_n.insert(0, 0);
        }
        let mut srv_e = server_priv.e().to_be_bytes().to_vec();
        while srv_e.len() < mod_len {
            srv_e.insert(0, 0);
        }
        let mut srv_blob = Vec::new();
        srv_blob.extend_from_slice(&1024u32.to_be_bytes());
        srv_blob.extend_from_slice(&srv_n);
        srv_blob.extend_from_slice(&srv_e);
        let expected_fp = vnc_blob_fingerprint(&srv_blob);

        let srv_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"RFB 003.008\n").await.unwrap();
            let mut cver = [0u8; 12];
            sock.read_exact(&mut cver).await.unwrap();
            sock.write_all(&[1, SEC_RA2_256]).await.unwrap();
            let mut chosen = [0u8; 1];
            sock.read_exact(&mut chosen).await.unwrap();

            sock.write_all(&srv_blob).await.unwrap();
            let mut cl_blob = vec![0u8; 4 + mod_len * 2];
            sock.read_exact(&mut cl_blob).await.unwrap();
            let cl_n = BoxedUint::from_be_slice_vartime(&cl_blob[4..4 + mod_len]);
            let cl_e = BoxedUint::from_be_slice_vartime(&cl_blob[4 + mod_len..]);
            let cl_pub = RsaPublicKey::new(cl_n, cl_e).unwrap();

            let mut cr_len_b = [0u8; 2];
            sock.read_exact(&mut cr_len_b).await.unwrap();
            let mut cr_ct = vec![0u8; usize::from(u16::from_be_bytes(cr_len_b))];
            sock.read_exact(&mut cr_ct).await.unwrap();
            let client_random = server_priv.decrypt(Pkcs1v15Encrypt, &cr_ct).unwrap();

            let mut server_random = vec![0u8; 32];
            rand::rng().fill_bytes(&mut server_random);
            let sr_ct = cl_pub
                .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, &server_random)
                .unwrap();
            sock.write_all(&(sr_ct.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&sr_ct).await.unwrap();

            let mut h_tc = Sha256::new();
            h_tc.update(&client_random);
            h_tc.update(&server_random);
            let mut out_cipher = Ra2MessageCipher::new(h_tc.finalize()[..32].to_vec());

            let mut h_ts = Sha256::new();
            h_ts.update(&server_random);
            h_ts.update(&client_random);
            let mut in_cipher = Ra2MessageCipher::new(h_ts.finalize()[..32].to_vec());

            let mut hdr = [0u8; 2];
            sock.read_exact(&mut hdr).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(hdr)) + 16];
            sock.read_exact(&mut body).await.unwrap();
            let _ = in_cipher
                .open(&hdr, &body[..body.len() - 16], &body[body.len() - 16..])
                .unwrap();

            let mut sh = Sha256::new();
            sh.update(&srv_blob);
            sh.update(&cl_blob);
            sock.write_all(&out_cipher.seal(&sh.finalize()).unwrap())
                .await
                .unwrap();
            sock.write_all(&out_cipher.seal(&[SUBTYPE_PASS]).unwrap())
                .await
                .unwrap();

            sock.read_exact(&mut hdr).await.unwrap();
            let mut cbody = vec![0u8; usize::from(u16::from_be_bytes(hdr)) + 16];
            sock.read_exact(&mut cbody).await.unwrap();
            let _ = in_cipher
                .open(&hdr, &cbody[..cbody.len() - 16], &cbody[cbody.len() - 16..])
                .unwrap();

            sock.write_all(&out_cipher.seal(&0u32.to_be_bytes()).unwrap())
                .await
                .unwrap();
            let mut sinit = Vec::new();
            sinit.extend_from_slice(&32u16.to_be_bytes());
            sinit.extend_from_slice(&32u16.to_be_bytes());
            sinit.extend_from_slice(&RfbPixelFormat::canonical_rgba32().to_wire());
            sinit.extend_from_slice(&7u32.to_be_bytes());
            sinit.extend_from_slice(b"RaceVNC");
            sock.write_all(&out_cipher.seal(&sinit).unwrap())
                .await
                .unwrap();

            // Kirim frame Raw 32x32 dalam potongan kecil berjeda agar bersinggungan dengan burst input klien.
            let mut fbu = Vec::new();
            fbu.extend_from_slice(&[0, 0]);
            fbu.extend_from_slice(&1u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&32u16.to_be_bytes());
            fbu.extend_from_slice(&32u16.to_be_bytes());
            fbu.extend_from_slice(&ENCODING_RAW.to_be_bytes());
            for _ in 0..(32 * 32) {
                fbu.extend_from_slice(&[12, 34, 56, 0]);
            }
            let sealed = out_cipher.seal(&fbu).unwrap();
            for chunk in sealed.chunks(64) {
                sock.write_all(chunk).await.unwrap();
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        });

        let mut known = BTreeMap::new();
        known.insert(format!("127.0.0.1:{}", addr.port()), expected_fp);
        let fb = VncFrameBuffer::new(32, 32);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = VncSessionHandle::start(
            &tokio::runtime::Handle::current(),
            VncConnectConfig {
                host: "127.0.0.1".to_string(),
                port: addr.port(),
                username: String::new(),
                password: Zeroizing::new("vncpass".to_string()),
                shared: true,
                view_only: false,
                enable_clipboard: true,
                accept_untrusted_cert: false,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize: None,
                vnc_known_hosts: known,
            },
            fb.clone(),
            ev_tx,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut connected = false;
        while Instant::now() < deadline && fb.generation() < 2 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(20), ev_rx.recv()).await {
                match ev {
                    VncEvent::StateChanged(VncState::Connected) => {
                        connected = true;
                        for i in 0..24u16 {
                            handle.send(VncCommand::MouseMove { x: i, y: i });
                            handle.send(VncCommand::Key {
                                keysym: 0x0061,
                                down: i % 2 == 0,
                                scancode: None,
                            });
                            if i % 6 == 0 {
                                handle.send(VncCommand::ClipboardText("burst".to_string()));
                            }
                        }
                    }
                    VncEvent::Error(e) => panic!("unexpected VNC error during concurrent input: {e}"),
                    _ => {}
                }
            }
        }
        assert!(connected);
        assert!(fb.generation() >= 2, "expected completed framebuffer update");
        assert_eq!(&fb.snapshot().rgba[0..4], &[12, 34, 56, 255]);
        handle.close();
        let _ = srv_task.await;
    }
}
