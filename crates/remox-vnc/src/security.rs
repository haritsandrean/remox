//! Negosiasi keamanan RFB 3.3/3.7/3.8+: None, VncAuth (DES), Tight (16), ARD (30), RealVNC RA2/RA2_256 (RSA + AES-EAX), RA2ne, dan VeNCrypt X.509 TLS.

use crate::client::{
    VncAuthPrompt, VncConnectConfig, VncEvent, VncTrustDecision, VncTrustPrompt,
};
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use des::Des;
use md5::Md5;
use num_bigint::BigUint;
use rand::Rng as _;
use remox_core::{realvnc_signature, vnc_blob_fingerprint};
use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize as _, Zeroizing};

pub const SEC_INVALID: u8 = 0;
pub const SEC_NONE: u8 = 1;
pub const SEC_VNC_AUTH: u8 = 2;
pub const SEC_RA2: u8 = 5;
pub const SEC_RA2_NE: u8 = 6;
pub const SEC_TIGHT: u8 = 16;
pub const SEC_VENCRYPT: u8 = 19;
pub const SEC_ARD: u8 = 30;
pub const SEC_RA2_256: u8 = 129;
pub const SEC_RA2_NE_256: u8 = 130;

pub const TIGHT_AUTH_NONE: u32 = 1;
pub const TIGHT_AUTH_VNC: u32 = 2;
pub const TIGHT_AUTH_UNIX: u32 = 129;

pub const SUBTYPE_USER_PASS: u8 = 1;
pub const SUBTYPE_PASS: u8 = 2;

pub const VENCRYPT_PLAIN: u32 = 256;
pub const VENCRYPT_X509_NONE: u32 = 260;
pub const VENCRYPT_X509_VNC: u32 = 261;
pub const VENCRYPT_X509_PLAIN: u32 = 262;

pub struct NegotiatedSecurity {
    pub transport: VncTransport,
    pub label: String,
    pub proto_badge: String,
    pub tight_server_init: bool,
}

const MIN_KEY_BITS: u32 = 1024;
const MAX_KEY_BITS: u32 = 4096;
const RA2_MAX_MESSAGE: usize = 8192;
const TAG_SIZE: usize = 16;

// ── AES-EAX (`vnc_security.py` parity) ──────────────────────────────────────

fn aes_encrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<(), String> {
    let mut arr = Array::from(*block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key)
                .map_err(|e| format!("invalid AES-128 key: {e}"))?;
            c.encrypt_block(&mut arr);
        }
        32 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|e| format!("invalid AES-256 key: {e}"))?;
            c.encrypt_block(&mut arr);
        }
        other => return Err(format!("unsupported AES key length {other}")),
    }
    *block = arr.into();
    Ok(())
}

fn cmac_dbl(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let next_carry = (block[i] >> 7) & 1;
        out[i] = (block[i] << 1) | carry;
        carry = next_carry;
    }
    if (block[0] & 0x80) != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn cmac_aes(key: &[u8], msg: &[u8]) -> Result<[u8; 16], String> {
    let mut l = [0u8; 16];
    aes_encrypt_block(key, &mut l)?;
    let k1 = cmac_dbl(&l);
    let k2 = cmac_dbl(&k1);

    let n_blocks = if msg.is_empty() {
        1
    } else {
        msg.len().div_ceil(16)
    };
    let complete_last = !msg.is_empty() && (msg.len() % 16 == 0);

    let mut x = [0u8; 16];
    for idx in 0..(n_blocks - 1) {
        let blk = &msg[idx * 16..(idx + 1) * 16];
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        aes_encrypt_block(key, &mut x)?;
    }

    let mut last = [0u8; 16];
    let tail = &msg[(n_blocks - 1) * 16..];
    last[..tail.len()].copy_from_slice(tail);
    if complete_last {
        for i in 0..16 {
            last[i] ^= k1[i];
        }
    } else {
        last[tail.len()] = 0x80;
        for i in 0..16 {
            last[i] ^= k2[i];
        }
    }
    for i in 0..16 {
        x[i] ^= last[i];
    }
    aes_encrypt_block(key, &mut x)?;
    Ok(x)
}

fn omac(key: &[u8], tweak: u8, data: &[u8]) -> Result<[u8; 16], String> {
    let mut msg = Vec::with_capacity(16 + data.len());
    msg.extend_from_slice(&[0u8; 15]);
    msg.push(tweak);
    msg.extend_from_slice(data);
    cmac_aes(key, &msg)
}

fn aes_ctr(key: &[u8], iv: [u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut ctr = u128::from_be_bytes(iv);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut ks = ctr.to_be_bytes();
        aes_encrypt_block(key, &mut ks)?;
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    Ok(out)
}

#[inline]
fn xor3(a: &[u8; 16], b: &[u8; 16], c: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i] ^ c[i];
    }
    out
}

#[inline]
fn const_time_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn eax_encrypt(
    key: &[u8],
    nonce: &[u8; 16],
    header: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), String> {
    let n = omac(key, 0, nonce)?;
    let ciphertext = aes_ctr(key, n, plaintext)?;
    let h_mac = omac(key, 1, header)?;
    let c_mac = omac(key, 2, &ciphertext)?;
    Ok((ciphertext, xor3(&n, &h_mac, &c_mac)))
}

pub fn eax_decrypt(
    key: &[u8],
    nonce: &[u8; 16],
    header: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, String> {
    let n = omac(key, 0, nonce)?;
    let h_mac = omac(key, 1, header)?;
    let c_mac = omac(key, 2, ciphertext)?;
    let expected = xor3(&n, &h_mac, &c_mac);
    if !const_time_eq_16(&expected, tag) {
        return Err(
            "The VNC server sent a corrupted encrypted message. The connection may be tampered with."
                .to_string(),
        );
    }
    aes_ctr(key, n, ciphertext)
}

pub struct Ra2MessageCipher {
    key: Zeroizing<Vec<u8>>,
    counter: u128,
}

impl Ra2MessageCipher {
    pub fn new(key: Vec<u8>) -> Self {
        Self {
            key: Zeroizing::new(key),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; 16] {
        let nonce = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        nonce
    }

    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        if data.is_empty() {
            let header = 0u16.to_be_bytes();
            let nonce = self.next_nonce();
            let (ct, tag) = eax_encrypt(&self.key, &nonce, &header, &[])?;
            out.extend_from_slice(&header);
            out.extend_from_slice(&ct);
            out.extend_from_slice(&tag);
            return Ok(out);
        }
        for chunk in data.chunks(RA2_MAX_MESSAGE) {
            let header = (chunk.len() as u16).to_be_bytes();
            let nonce = self.next_nonce();
            let (ct, tag) = eax_encrypt(&self.key, &nonce, &header, chunk)?;
            out.extend_from_slice(&header);
            out.extend_from_slice(&ct);
            out.extend_from_slice(&tag);
        }
        Ok(out)
    }

    pub fn open(&mut self, header: &[u8; 2], ciphertext: &[u8], tag: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = self.next_nonce();
        eax_decrypt(&self.key, &nonce, header, ciphertext, tag)
    }
}

/// Enkripsi tantangan 16 byte VncAuth (DES 8-byte key dengan urutan bit tiap byte dibalik sesuai RFB).
pub fn vnc_des_encrypt_challenge(challenge: &[u8; 16], password: &str) -> Result<[u8; 16], String> {
    let pw = password.as_bytes();
    let mut key = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        let b = pw.get(i).copied().unwrap_or(0);
        key[i] = b.reverse_bits();
    }
    let cipher = Des::new_from_slice(&key[..]).map_err(|e| format!("DES key init failed: {e}"))?;
    let mut out = *challenge;
    let mut blk1 = Array::from([
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]);
    let mut blk2 = Array::from([
        out[8], out[9], out[10], out[11], out[12], out[13], out[14], out[15],
    ]);
    cipher.encrypt_block(&mut blk1);
    cipher.encrypt_block(&mut blk2);
    out[0..8].copy_from_slice(&blk1);
    out[8..16].copy_from_slice(&blk2);
    Ok(out)
}

// ── Transport wrapper ────────────────────────────────────────────────────────

pub enum VncTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Ra2 {
        tcp: TcpStream,
        in_cipher: Ra2MessageCipher,
        out_cipher: Ra2MessageCipher,
        read_buf: Vec<u8>,
        read_pos: usize,
    },
}

/// Paruh pembaca yang terpisah agar task pembaca RFB/RA2 tidak dibatalkan oleh `tokio::select!`.
pub enum VncReader {
    Plain(tokio::net::tcp::OwnedReadHalf),
    Tls(tokio::io::ReadHalf<TlsStream<TcpStream>>),
    Ra2 {
        tcp: tokio::net::tcp::OwnedReadHalf,
        in_cipher: Ra2MessageCipher,
        read_buf: Vec<u8>,
        read_pos: usize,
    },
}

/// Paruh penulis yang terpisah untuk mengirim input dan kontrol ke server VNC.
pub enum VncWriter {
    Plain(tokio::net::tcp::OwnedWriteHalf),
    Tls(tokio::io::WriteHalf<TlsStream<TcpStream>>),
    Ra2 {
        tcp: tokio::net::tcp::OwnedWriteHalf,
        out_cipher: Ra2MessageCipher,
    },
}

async fn read_ra2_bytes<S>(
    tcp: &mut S,
    in_cipher: &mut Ra2MessageCipher,
    read_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    buf: &mut [u8],
    cancel: &CancellationToken,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut written = 0usize;
    while written < buf.len() {
        if *read_pos < read_buf.len() {
            let avail = read_buf.len() - *read_pos;
            let take = avail.min(buf.len() - written);
            buf[written..written + take].copy_from_slice(&read_buf[*read_pos..*read_pos + take]);
            *read_pos += take;
            written += take;
            if *read_pos == read_buf.len() {
                read_buf.clear();
                *read_pos = 0;
            }
        } else {
            let mut hdr = [0u8; 2];
            read_exact_stream(tcp, &mut hdr, cancel).await?;
            let msg_len = usize::from(u16::from_be_bytes(hdr));
            let mut body = vec![0u8; msg_len + TAG_SIZE];
            read_exact_stream(tcp, &mut body, cancel).await?;
            let plain = in_cipher.open(&hdr, &body[..msg_len], &body[msg_len..])?;
            *read_buf = plain;
            *read_pos = 0;
        }
    }
    Ok(())
}

async fn write_ra2_bytes<S>(
    tcp: &mut S,
    out_cipher: &mut Ra2MessageCipher,
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<(), String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let sealed = out_cipher.seal(data)?;
    write_all_stream(tcp, &sealed, cancel).await
}

impl VncTransport {
    pub fn into_split(self) -> (VncReader, VncWriter) {
        match self {
            Self::Plain(tcp) => {
                let (r, w) = tcp.into_split();
                (VncReader::Plain(r), VncWriter::Plain(w))
            }
            Self::Tls(tls) => {
                let (r, w) = tokio::io::split(*tls);
                (VncReader::Tls(r), VncWriter::Tls(w))
            }
            Self::Ra2 {
                tcp,
                in_cipher,
                out_cipher,
                read_buf,
                read_pos,
            } => {
                let (r, w) = tcp.into_split();
                (
                    VncReader::Ra2 {
                        tcp: r,
                        in_cipher,
                        read_buf,
                        read_pos,
                    },
                    VncWriter::Ra2 { tcp: w, out_cipher },
                )
            }
        }
    }

    pub async fn read_exact_cancel(
        &mut self,
        buf: &mut [u8],
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if buf.is_empty() {
            return Ok(());
        }
        match self {
            Self::Plain(tcp) => read_exact_stream(tcp, buf, cancel).await,
            Self::Tls(tls) => read_exact_stream(tls.as_mut(), buf, cancel).await,
            Self::Ra2 {
                tcp,
                in_cipher,
                read_buf,
                read_pos,
                ..
            } => read_ra2_bytes(tcp, in_cipher, read_buf, read_pos, buf, cancel).await,
        }
    }

    pub async fn write_all_cancel(
        &mut self,
        data: &[u8],
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Plain(tcp) => write_all_stream(tcp, data, cancel).await,
            Self::Tls(tls) => write_all_stream(tls.as_mut(), data, cancel).await,
            Self::Ra2 {
                tcp, out_cipher, ..
            } => write_ra2_bytes(tcp, out_cipher, data, cancel).await,
        }
    }
}

impl VncReader {
    pub async fn read_exact_cancel(
        &mut self,
        buf: &mut [u8],
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if buf.is_empty() {
            return Ok(());
        }
        match self {
            Self::Plain(tcp) => read_exact_stream(tcp, buf, cancel).await,
            Self::Tls(tls) => read_exact_stream(tls, buf, cancel).await,
            Self::Ra2 {
                tcp,
                in_cipher,
                read_buf,
                read_pos,
            } => read_ra2_bytes(tcp, in_cipher, read_buf, read_pos, buf, cancel).await,
        }
    }
}

impl VncWriter {
    pub async fn write_all_cancel(
        &mut self,
        data: &[u8],
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Plain(tcp) => write_all_stream(tcp, data, cancel).await,
            Self::Tls(tls) => write_all_stream(tls, data, cancel).await,
            Self::Ra2 { tcp, out_cipher } => write_ra2_bytes(tcp, out_cipher, data, cancel).await,
        }
    }
}

async fn read_exact_stream<S>(
    stream: &mut S,
    buf: &mut [u8],
    cancel: &CancellationToken,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    tokio::select! {
        _ = cancel.cancelled() => Err("VNC session cancelled.".to_string()),
        res = stream.read_exact(buf) => {
            res.map(|_| ()).map_err(|e| format!("VNC connection closed: {e}"))
        }
    }
}

async fn write_all_stream<S>(
    stream: &mut S,
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<(), String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    tokio::select! {
        _ = cancel.cancelled() => Err("VNC session cancelled.".to_string()),
        res = stream.write_all(data) => {
            res.map_err(|e| format!("VNC write failed: {e}"))
        }
    }
}

fn read_u32_be(b: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*b)
}

async fn read_rfb_string(
    tr: &mut VncTransport,
    cancel: &CancellationToken,
) -> Result<String, String> {
    let mut lb = [0u8; 4];
    tr.read_exact_cancel(&mut lb, cancel).await?;
    let len = read_u32_be(&lb) as usize;
    if len > 4096 {
        return Err(format!("RFB string too long ({len} bytes)."));
    }
    let mut msg = vec![0u8; len];
    if !msg.is_empty() {
        tr.read_exact_cancel(&mut msg, cancel).await?;
    }
    Ok(String::from_utf8_lossy(&msg).trim().to_string())
}

fn pad_big_endian(bytes: &[u8], target_len: usize) -> Vec<u8> {
    if bytes.len() == target_len {
        return bytes.to_vec();
    }
    if bytes.len() > target_len {
        return bytes[bytes.len() - target_len..].to_vec();
    }
    let mut out = vec![0u8; target_len];
    out[target_len - bytes.len()..].copy_from_slice(bytes);
    out
}

fn verify_host_identity(
    config: &VncConnectConfig,
    event_tx: &mpsc::UnboundedSender<VncEvent>,
    cancel: &CancellationToken,
    proto_label: &str,
    raw_blob: &[u8],
    signature_hint: Option<String>,
) -> Result<String, String> {
    let fp = vnc_blob_fingerprint(raw_blob);
    let endpoint_key = remox_core::normalize_endpoint_key(&config.host, config.port);
    let prev = config.vnc_known_hosts.get(&endpoint_key).cloned();
    if prev.as_deref() == Some(fp.as_str()) {
        return Ok(fp);
    }
    // Pin mismatch tidak pernah boleh dilewati oleh accept_untrusted_cert.
    if prev.is_none() && config.accept_untrusted_cert {
        return Ok(fp);
    }

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    event_tx
        .send(VncEvent::TrustPrompt {
            prompt: VncTrustPrompt {
                endpoint_key: endpoint_key.clone(),
                host: config.host.clone(),
                port: config.port,
                protocol_label: proto_label.to_string(),
                fingerprint: fp.clone(),
                signature: signature_hint,
                prev_fingerprint: prev,
            },
            responder: tx,
        })
        .map_err(|_| "VNC UI closed while verifying server identity.".to_string())?;

    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        if cancel.is_cancelled() {
            return Err("VNC session cancelled.".to_string());
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(VncTrustDecision::AcceptAndPin) => {
                let _ = event_tx.send(VncEvent::HostPinned {
                    endpoint_key,
                    fingerprint: fp.clone(),
                });
                return Ok(fp);
            }
            Ok(VncTrustDecision::AcceptOnce) => return Ok(fp),
            Ok(VncTrustDecision::Reject)
            | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("VNC server identity was rejected by user.".to_string());
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if std::time::Instant::now() >= deadline {
                    return Err("Timed out waiting for VNC identity verification.".to_string());
                }
            }
        }
    }
}

async fn prompt_vnc_credentials(
    config: &VncConnectConfig,
    event_tx: &mpsc::UnboundedSender<VncEvent>,
    cancel: &CancellationToken,
    need_username: bool,
) -> Result<(String, Zeroizing<String>), String> {
    let has_pw = !config.force_prompt_auth && !config.password.as_str().is_empty();
    let has_user = !need_username || !config.username.trim().is_empty();
    if has_pw && has_user {
        return Ok((
            config.username.trim().to_string(),
            config.password.clone(),
        ));
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    event_tx
        .send(VncEvent::AuthPrompt {
            prompt: VncAuthPrompt {
                host: config.host.clone(),
                port: config.port,
                need_username,
                default_username: config.username.trim().to_string(),
                after_auth_fail: config.prompt_after_auth_fail,
            },
            responder: tx,
        })
        .map_err(|_| "VNC UI closed while requesting credentials.".to_string())?;

    tokio::task::spawn_blocking({
        let cancel = cancel.clone();
        move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            loop {
                if cancel.is_cancelled() {
                    return Err("VNC sign-in cancelled.".to_string());
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(Some(creds)) => return Ok(creds),
                    Ok(None) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("VNC sign-in cancelled by user.".to_string());
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if std::time::Instant::now() >= deadline {
                            return Err("VNC sign-in timed out.".to_string());
                        }
                    }
                }
            }
        }
    })
    .await
    .map_err(|e| format!("VNC credential prompt join error: {e}"))?
}

fn select_best_security(types: &[u8]) -> Option<u8> {
    const PREF: &[u8] = &[
        SEC_RA2_256,
        SEC_RA2,
        SEC_VENCRYPT,
        SEC_RA2_NE_256,
        SEC_RA2_NE,
        SEC_ARD,
        SEC_TIGHT,
        SEC_VNC_AUTH,
        SEC_NONE,
    ];
    PREF.iter().copied().find(|t| types.contains(t))
}

fn parse_rfb_banner(banner: &[u8; 12]) -> Result<(u16, u16), String> {
    if !banner.starts_with(b"RFB ")
        || banner[7] != b'.'
        || !(banner[11] == b'\n' || banner[11] == b'\0')
    {
        return Err("The server did not answer as a VNC server. Check the host and port.".to_string());
    }
    let maj_str = std::str::from_utf8(&banner[4..7])
        .map_err(|_| "The server did not answer as a VNC server. Check the host and port.".to_string())?;
    let min_str = std::str::from_utf8(&banner[8..11])
        .map_err(|_| "The server did not answer as a VNC server. Check the host and port.".to_string())?;
    let maj: u16 = maj_str
        .parse()
        .map_err(|_| "The server did not answer as a VNC server. Check the host and port.".to_string())?;
    let min: u16 = min_str
        .parse()
        .map_err(|_| "The server did not answer as a VNC server. Check the host and port.".to_string())?;
    Ok((maj, min))
}

pub fn compute_ard_credentials(
    generator: u16,
    prime: &[u8],
    server_pub: &[u8],
    username: &str,
    password: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let key_len = prime.len();
    if key_len < 128 || key_len > 1024 || server_pub.len() != key_len {
        return Err("ARD server sent invalid or weak Diffie-Hellman parameters (minimum 1024-bit).".to_string());
    }
    let p = BigUint::from_bytes_be(prime);
    let g = BigUint::from(generator);
    let srv_y = BigUint::from_bytes_be(server_pub);
    let one = BigUint::from(1u8);
    let two = BigUint::from(2u8);
    if p <= two || g < two || g >= p || srv_y <= one || srv_y >= &p - &one {
        return Err("ARD server sent unsafe Diffie-Hellman group parameters.".to_string());
    }
    let mut priv_bytes = Zeroizing::new(vec![0u8; key_len]);
    {
        let mut rng = rand::rng();
        rng.fill_bytes(&mut priv_bytes);
    }
    if let Some(first) = priv_bytes.first_mut() {
        *first |= 0x01;
    }
    let priv_x = BigUint::from_bytes_be(&priv_bytes);
    let client_pub = pad_big_endian(&g.modpow(&priv_x, &p).to_bytes_be(), key_len);
    let mut shared = Zeroizing::new(pad_big_endian(&srv_y.modpow(&priv_x, &p).to_bytes_be(), key_len));

    let mut aes_key = Zeroizing::new(Md5::digest(&shared[..]).to_vec());
    shared.zeroize();
    let mut plain = Zeroizing::new([0u8; 128]);
    {
        let mut rng = rand::rng();
        rng.fill_bytes(&mut plain[..]);
    }
    let user_b = username.as_bytes();
    let u_len = user_b.len().min(63);
    plain[..u_len].copy_from_slice(&user_b[..u_len]);
    plain[u_len] = 0;
    let pass_b = password.as_bytes();
    let p_len = pass_b.len().min(63);
    plain[64..64 + p_len].copy_from_slice(&pass_b[..p_len]);
    plain[64 + p_len] = 0;

    let mut enc = Vec::with_capacity(128);
    for chunk in plain.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        aes_encrypt_block(&aes_key, &mut blk)?;
        enc.extend_from_slice(&blk);
    }
    aes_key.zeroize();
    Ok((enc, client_pub))
}

#[derive(Debug)]
struct VncTlsVerifier {
    provider_algs: rustls::crypto::WebPkiSupportedAlgorithms,
    config: VncConnectConfig,
    event_tx: mpsc::UnboundedSender<VncEvent>,
    cancel: CancellationToken,
}

impl ServerCertVerifier for VncTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let run = || {
            verify_host_identity(
                &self.config,
                &self.event_tx,
                &self.cancel,
                "VeNCrypt X.509 TLS",
                end_entity.as_ref(),
                None,
            )
        };
        let res = if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(run)
        } else {
            run()
        };
        match res {
            Ok(_) => Ok(ServerCertVerified::assertion()),
            Err(reason) => Err(rustls::Error::General(reason)),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider_algs.supported_schemes()
    }
}

async fn check_security_result(
    tr: &mut VncTransport,
    config: &VncConnectConfig,
    event_tx: &mpsc::UnboundedSender<VncEvent>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let mut res_b = [0u8; 4];
    tr.read_exact_cancel(&mut res_b, cancel).await?;
    let status = read_u32_be(&res_b);
    if status == 0 {
        return Ok(());
    }
    let reason = read_rfb_string(tr, cancel)
        .await
        .unwrap_or_else(|_| "Authentication rejected by VNC server.".to_string());
    let msg = if reason.is_empty() {
        format!("VNC authentication failed for {}:{}.", config.host, config.port)
    } else {
        format!("VNC authentication failed: {reason}")
    };
    let _ = event_tx.send(VncEvent::AuthFailed(msg.clone()));
    Err(msg)
}

/// Jalankan handshake versi RFB 3.3/3.7/3.8+ dan negosiasi keamanan.
pub async fn negotiate_security(
    tcp: TcpStream,
    config: &VncConnectConfig,
    event_tx: &mpsc::UnboundedSender<VncEvent>,
    cancel: &CancellationToken,
) -> Result<NegotiatedSecurity, String> {
    let mut tr = VncTransport::Plain(tcp);
    let mut ver = [0u8; 12];
    tr.read_exact_cancel(&mut ver, cancel).await?;
    let (maj, min) = parse_rfb_banner(&ver)?;
    let is_rfb_33 = maj < 3 || (maj == 3 && min < 7);
    let is_rfb_37 = maj == 3 && min == 7;

    let chosen = if is_rfb_33 {
        tr.write_all_cancel(b"RFB 003.003\n", cancel).await?;
        let mut t_b = [0u8; 4];
        tr.read_exact_cancel(&mut t_b, cancel).await?;
        let t_u32 = read_u32_be(&t_b);
        if t_u32 == 0 {
            let reason = read_rfb_string(&mut tr, cancel).await?;
            return Err(format!("VNC server rejected connection: {reason}"));
        }
        u8::try_from(t_u32).map_err(|_| format!("Unsupported RFB 3.3 security type {t_u32}"))?
    } else {
        if is_rfb_37 {
            tr.write_all_cancel(b"RFB 003.007\n", cancel).await?;
        } else {
            tr.write_all_cancel(b"RFB 003.008\n", cancel).await?;
        }
        let mut count_b = [0u8; 1];
        tr.read_exact_cancel(&mut count_b, cancel).await?;
        let n_types = usize::from(count_b[0]);
        if n_types == 0 {
            if is_rfb_37 {
                return Err("VNC server rejected connection.".to_string());
            }
            let reason = read_rfb_string(&mut tr, cancel).await?;
            return Err(format!("VNC server rejected connection: {reason}"));
        }
        let mut types = vec![0u8; n_types];
        tr.read_exact_cancel(&mut types, cancel).await?;

        let selected = select_best_security(&types)
            .ok_or_else(|| format!("No supported VNC security type offered by server: {types:?}"))?;
        tr.write_all_cancel(&[selected], cancel).await?;
        selected
    };

    // Tolak downgrade ke metode tanpa autentikasi/enkripsi terverifikasi untuk host yang sudah di-pin.
    let endpoint_key = remox_core::normalize_endpoint_key(&config.host, config.port);
    if config.vnc_known_hosts.contains_key(&endpoint_key)
        && !matches!(chosen, SEC_RA2 | SEC_RA2_256 | SEC_VENCRYPT)
    {
        return Err(format!(
            "Security downgrade refused: {endpoint_key} is pinned in vnc_known_hosts, but server offered unpinned security type {chosen}."
        ));
    }

    match chosen {
        SEC_NONE => {
            if !is_rfb_33 && !is_rfb_37 {
                check_security_result(&mut tr, config, event_tx, cancel).await?;
            }
            Ok(NegotiatedSecurity {
                transport: tr,
                label: if is_rfb_33 {
                    "RFB 3.3 (None - unencrypted)".to_string()
                } else {
                    "RFB 3.8 (None - unencrypted)".to_string()
                },
                proto_badge: "VNC".to_string(),
                tight_server_init: false,
            })
        }
        SEC_VNC_AUTH => {
            let mut challenge = [0u8; 16];
            tr.read_exact_cancel(&mut challenge, cancel).await?;
            let (_, pw) = prompt_vnc_credentials(config, event_tx, cancel, false).await?;
            let response = vnc_des_encrypt_challenge(&challenge, &pw)?;
            tr.write_all_cancel(&response, cancel).await?;
            check_security_result(&mut tr, config, event_tx, cancel).await?;
            Ok(NegotiatedSecurity {
                transport: tr,
                label: "RFB (VncAuth DES)".to_string(),
                proto_badge: "VNC".to_string(),
                tight_server_init: false,
            })
        }
        SEC_TIGHT => {
            let mut nt_b = [0u8; 4];
            tr.read_exact_cancel(&mut nt_b, cancel).await?;
            let num_tunnels = read_u32_be(&nt_b) as usize;
            if num_tunnels > 0 {
                let mut has_notunnel = false;
                let mut is_siemens = false;
                for _ in 0..num_tunnels.min(64) {
                    let mut cap = [0u8; 16];
                    tr.read_exact_cancel(&mut cap, cancel).await?;
                    let code = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
                    if code == 0 && &cap[4..8] == b"TGHT" && &cap[8..16] == b"NOTUNNEL" {
                        has_notunnel = true;
                    }
                    if code == 1 && &cap[4..8] == b"SICR" && &cap[8..16] == b"SCHANNEL" {
                        is_siemens = true;
                    }
                }
                if !has_notunnel && !is_siemens {
                    return Err("TightVNC server requires an unsupported tunnel type.".to_string());
                }
                tr.write_all_cancel(&0u32.to_be_bytes(), cancel).await?;
            }
            let mut na_b = [0u8; 4];
            tr.read_exact_cancel(&mut na_b, cancel).await?;
            let num_auth = read_u32_be(&na_b) as usize;
            if num_auth == 0 {
                check_security_result(&mut tr, config, event_tx, cancel).await?;
                return Ok(NegotiatedSecurity {
                    transport: tr,
                    label: "TightVNC (None)".to_string(),
                    proto_badge: "VNC".to_string(),
                    tight_server_init: true,
                });
            }
            let mut offered: Vec<u32> = Vec::with_capacity(num_auth.min(64));
            for _ in 0..num_auth.min(64) {
                let mut cap = [0u8; 16];
                tr.read_exact_cancel(&mut cap, cancel).await?;
                offered.push(u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]));
            }
            let chosen_sub = [TIGHT_AUTH_VNC, TIGHT_AUTH_UNIX, TIGHT_AUTH_NONE]
                .into_iter()
                .find(|t| offered.contains(t))
                .ok_or_else(|| format!("Unsupported TightVNC sub-auth types: {offered:?}"))?;
            tr.write_all_cancel(&chosen_sub.to_be_bytes(), cancel)
                .await?;
            match chosen_sub {
                TIGHT_AUTH_NONE => {
                    check_security_result(&mut tr, config, event_tx, cancel).await?;
                    Ok(NegotiatedSecurity {
                        transport: tr,
                        label: "TightVNC (NoAuth)".to_string(),
                        proto_badge: "VNC".to_string(),
                        tight_server_init: true,
                    })
                }
                TIGHT_AUTH_VNC => {
                    let mut challenge = [0u8; 16];
                    tr.read_exact_cancel(&mut challenge, cancel).await?;
                    let (_, pw) = prompt_vnc_credentials(config, event_tx, cancel, false).await?;
                    let response = vnc_des_encrypt_challenge(&challenge, &pw)?;
                    tr.write_all_cancel(&response, cancel).await?;
                    check_security_result(&mut tr, config, event_tx, cancel).await?;
                    Ok(NegotiatedSecurity {
                        transport: tr,
                        label: "TightVNC (VncAuth)".to_string(),
                        proto_badge: "VNC".to_string(),
                        tight_server_init: true,
                    })
                }
                TIGHT_AUTH_UNIX => {
                    let (user, pw) = prompt_vnc_credentials(config, event_tx, cancel, true).await?;
                    let ub = user.as_bytes();
                    let pb = pw.as_bytes();
                    let mut msg = Vec::with_capacity(8 + ub.len() + pb.len());
                    msg.extend_from_slice(&(ub.len() as u32).to_be_bytes());
                    msg.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    msg.extend_from_slice(ub);
                    msg.extend_from_slice(pb);
                    tr.write_all_cancel(&msg, cancel).await?;
                    check_security_result(&mut tr, config, event_tx, cancel).await?;
                    Ok(NegotiatedSecurity {
                        transport: tr,
                        label: "TightVNC (UnixLogin)".to_string(),
                        proto_badge: "VNC".to_string(),
                        tight_server_init: true,
                    })
                }
                _ => unreachable!(),
            }
        }
        SEC_ARD => {
            let mut hdr = [0u8; 4];
            tr.read_exact_cancel(&mut hdr, cancel).await?;
            let gen_v = u16::from_be_bytes([hdr[0], hdr[1]]);
            let key_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
            if !(128..=1024).contains(&key_len) {
                return Err(format!("ARD server sent unsupported key length {key_len}"));
            }
            let mut prime = vec![0u8; key_len];
            let mut srv_pub = vec![0u8; key_len];
            tr.read_exact_cancel(&mut prime, cancel).await?;
            tr.read_exact_cancel(&mut srv_pub, cancel).await?;
            let (user, pw) = prompt_vnc_credentials(config, event_tx, cancel, true).await?;
            let (enc, cli_pub) = tokio::task::spawn_blocking(move || {
                compute_ard_credentials(gen_v, &prime, &srv_pub, &user, &pw)
            })
            .await
            .map_err(|e| format!("ARD crypto task failed: {e}"))??;
            let mut payload = Vec::with_capacity(enc.len() + cli_pub.len());
            payload.extend_from_slice(&enc);
            payload.extend_from_slice(&cli_pub);
            tr.write_all_cancel(&payload, cancel).await?;
            check_security_result(&mut tr, config, event_tx, cancel).await?;
            Ok(NegotiatedSecurity {
                transport: tr,
                label: "Apple Remote Desktop (DH + AES-128)".to_string(),
                proto_badge: "VNC · ARD".to_string(),
                tight_server_init: false,
            })
        }
        SEC_RA2 | SEC_RA2_256 | SEC_RA2_NE | SEC_RA2_NE_256 => {
            let encrypt_session = matches!(chosen, SEC_RA2 | SEC_RA2_256);
            let is_256 = matches!(chosen, SEC_RA2_256 | SEC_RA2_NE_256);
            let key_len = if is_256 { 32usize } else { 16usize };
            let proto_name = match chosen {
                SEC_RA2_256 => "RA2_256 (AES-256)",
                SEC_RA2 => "RA2 (AES-128)",
                SEC_RA2_NE_256 => "RA2ne_256 (Auth-only)",
                _ => "RA2ne (Auth-only)",
            };

            let mut bits_b = [0u8; 4];
            tr.read_exact_cancel(&mut bits_b, cancel).await?;
            let server_bits = read_u32_be(&bits_b);
            if !(MIN_KEY_BITS..=MAX_KEY_BITS).contains(&server_bits) {
                return Err(format!(
                    "The VNC server sent an encryption key of {server_bits} bits, outside the safe range."
                ));
            }
            let mod_size = ((server_bits + 7) / 8) as usize;
            let mut server_n_raw = vec![0u8; mod_size];
            let mut server_e_raw = vec![0u8; mod_size];
            tr.read_exact_cancel(&mut server_n_raw, cancel).await?;
            tr.read_exact_cancel(&mut server_e_raw, cancel).await?;

            let mut server_blob = Vec::with_capacity(4 + mod_size * 2);
            server_blob.extend_from_slice(&bits_b);
            server_blob.extend_from_slice(&server_n_raw);
            server_blob.extend_from_slice(&server_e_raw);

            let sig = realvnc_signature(&server_blob);
            let fp = tokio::task::spawn_blocking({
                let cfg = config.clone();
                let ev_tx = event_tx.clone();
                let cancel = cancel.clone();
                let blob = server_blob.clone();
                let sig = sig.clone();
                move || {
                    verify_host_identity(
                        &cfg,
                        &ev_tx,
                        &cancel,
                        proto_name,
                        &blob,
                        Some(sig),
                    )
                }
            })
            .await
            .map_err(|e| format!("VNC host check failed: {e}"))??;

            let server_n = BoxedUint::from_be_slice_vartime(&server_n_raw);
            let server_e = BoxedUint::from_be_slice_vartime(&server_e_raw);
            if server_n.bit_width() < MIN_KEY_BITS {
                return Err(format!(
                    "The VNC server sent a weak RSA modulus ({} bits, minimum {MIN_KEY_BITS}).",
                    server_n.bit_width()
                ));
            }
            let server_pub = RsaPublicKey::new(server_n, server_e)
                .map_err(|e| format!("Invalid VNC server RSA key: {e}"))?;

            let client_priv = tokio::task::spawn_blocking(move || {
                let mut rng = rand::rng();
                RsaPrivateKey::new(&mut rng, server_bits as usize)
            })
            .await
            .map_err(|e| format!("RSA keygen join error: {e}"))?
            .map_err(|e| format!("Client RSA key generation failed: {e}"))?;

            let client_n_raw = pad_big_endian(&client_priv.n().as_ref().to_be_bytes(), mod_size);
            let client_e_raw = pad_big_endian(&client_priv.e().to_be_bytes(), mod_size);
            let mut client_blob = Vec::with_capacity(4 + mod_size * 2);
            client_blob.extend_from_slice(&bits_b);
            client_blob.extend_from_slice(&client_n_raw);
            client_blob.extend_from_slice(&client_e_raw);
            tr.write_all_cancel(&client_blob, cancel).await?;

            let mut client_random = Zeroizing::new(vec![0u8; key_len]);
            {
                let mut rng = rand::rng();
                rng.fill_bytes(&mut client_random);
            }
            let cr_for_enc = client_random.clone();
            let sp_for_enc = server_pub.clone();
            let encrypted_cr = tokio::task::spawn_blocking(move || {
                let mut rng = rand::rng();
                sp_for_enc.encrypt(&mut rng, Pkcs1v15Encrypt, &cr_for_enc)
            })
            .await
            .map_err(|e| format!("RSA encrypt join error: {e}"))?
            .map_err(|e| format!("RSA encrypt failed: {e}"))?;
            let mut msg_cr = Vec::with_capacity(2 + encrypted_cr.len());
            msg_cr.extend_from_slice(&(encrypted_cr.len() as u16).to_be_bytes());
            msg_cr.extend_from_slice(&encrypted_cr);
            tr.write_all_cancel(&msg_cr, cancel).await?;

            let mut sr_len_b = [0u8; 2];
            tr.read_exact_cancel(&mut sr_len_b, cancel).await?;
            let sr_len = usize::from(u16::from_be_bytes(sr_len_b));
            if sr_len != mod_size {
                return Err("The VNC server answered key exchange with an unexpected length.".to_string());
            }
            let mut sr_ct = vec![0u8; sr_len];
            tr.read_exact_cancel(&mut sr_ct, cancel).await?;
            let server_random = Zeroizing::new(
                tokio::task::spawn_blocking(move || client_priv.decrypt(Pkcs1v15Encrypt, &sr_ct))
                    .await
                    .map_err(|e| format!("RSA decrypt join error: {e}"))?
                    .map_err(|_| "The VNC server key exchange could not be decrypted.".to_string())?,
            );
            if server_random.len() != key_len {
                return Err("The VNC server key exchange has an unexpected size.".to_string());
            }

            let (to_client_key, to_server_key, out_hash, expected_in_hash) = if is_256 {
                let mut h_tc = Sha256::new();
                h_tc.update(&client_random);
                h_tc.update(&server_random);
                let k_tc = h_tc.finalize()[..key_len].to_vec();

                let mut h_ts = Sha256::new();
                h_ts.update(&server_random);
                h_ts.update(&client_random);
                let k_ts = h_ts.finalize()[..key_len].to_vec();

                let mut ho = Sha256::new();
                ho.update(&client_blob);
                ho.update(&server_blob);
                let out_h = ho.finalize().to_vec();

                let mut hi = Sha256::new();
                hi.update(&server_blob);
                hi.update(&client_blob);
                let exp_h = hi.finalize().to_vec();

                (k_tc, k_ts, out_h, exp_h)
            } else {
                let mut h_tc = Sha1::new();
                h_tc.update(&client_random);
                h_tc.update(&server_random);
                let k_tc = h_tc.finalize()[..key_len].to_vec();

                let mut h_ts = Sha1::new();
                h_ts.update(&server_random);
                h_ts.update(&client_random);
                let k_ts = h_ts.finalize()[..key_len].to_vec();

                let mut ho = Sha1::new();
                ho.update(&client_blob);
                ho.update(&server_blob);
                let out_h = ho.finalize().to_vec();

                let mut hi = Sha1::new();
                hi.update(&server_blob);
                hi.update(&client_blob);
                let exp_h = hi.finalize().to_vec();

                (k_tc, k_ts, out_h, exp_h)
            };

            let tcp = match tr {
                VncTransport::Plain(t) => t,
                _ => return Err("Unexpected transport during RA2 setup.".to_string()),
            };
            let mut ra2_tr = VncTransport::Ra2 {
                tcp,
                in_cipher: Ra2MessageCipher::new(to_client_key),
                out_cipher: Ra2MessageCipher::new(to_server_key),
                read_buf: Vec::new(),
                read_pos: 0,
            };

            ra2_tr.write_all_cancel(&out_hash, cancel).await?;
            let mut srv_hash = vec![0u8; expected_in_hash.len()];
            ra2_tr.read_exact_cancel(&mut srv_hash, cancel).await?;
            let mut hash_diff = 0u8;
            for i in 0..expected_in_hash.len() {
                hash_diff |= srv_hash[i] ^ expected_in_hash[i];
            }
            if hash_diff != 0 {
                return Err(
                    "The VNC server failed the key check. The connection may be intercepted."
                        .to_string(),
                );
            }

            let mut sub_b = [0u8; 1];
            ra2_tr.read_exact_cancel(&mut sub_b, cancel).await?;
            let subtype = sub_b[0];
            if subtype != SUBTYPE_USER_PASS && subtype != SUBTYPE_PASS {
                return Err(format!(
                    "The VNC server asked for an unknown sign-in method ({subtype})."
                ));
            }
            let need_user = subtype == SUBTYPE_USER_PASS;
            let (username, password) =
                prompt_vnc_credentials(config, event_tx, cancel, need_user).await?;
            let user_b = if need_user { username.as_bytes() } else { &[] };
            let pass_b = password.as_bytes();
            if user_b.len() > 255 || pass_b.len() > 255 {
                return Err("The username or password is longer than 255 bytes.".to_string());
            }
            let mut creds_msg = Vec::with_capacity(2 + user_b.len() + pass_b.len());
            creds_msg.push(user_b.len() as u8);
            creds_msg.extend_from_slice(user_b);
            creds_msg.push(pass_b.len() as u8);
            creds_msg.extend_from_slice(pass_b);
            ra2_tr.write_all_cancel(&creds_msg, cancel).await?;

            let mut active_tr = if encrypt_session {
                ra2_tr
            } else {
                match ra2_tr {
                    VncTransport::Ra2 { tcp, .. } => VncTransport::Plain(tcp),
                    _ => unreachable!(),
                }
            };
            check_security_result(&mut active_tr, config, event_tx, cancel).await?;
            let badge = match chosen {
                SEC_RA2_256 => "VNC · AES-256",
                SEC_RA2 => "VNC · AES-128",
                _ => "VNC",
            };
            Ok(NegotiatedSecurity {
                transport: active_tr,
                label: format!("{proto_name} [{sig}] ({fp})"),
                proto_badge: badge.to_string(),
                tight_server_init: false,
            })
        }
        SEC_VENCRYPT => {
            let mut srv_ver = [0u8; 2];
            tr.read_exact_cancel(&mut srv_ver, cancel).await?;
            if srv_ver != [0, 2] {
                return Err(format!(
                    "Unsupported VeNCrypt server version {}.{}.",
                    srv_ver[0], srv_ver[1]
                ));
            }
            tr.write_all_cancel(&[0, 2], cancel).await?;
            let mut status_b = [0u8; 1];
            tr.read_exact_cancel(&mut status_b, cancel).await?;
            if status_b[0] != 0 {
                return Err("VeNCrypt version rejected by server.".to_string());
            }
            let mut n_sub_b = [0u8; 1];
            tr.read_exact_cancel(&mut n_sub_b, cancel).await?;
            let n_sub = usize::from(n_sub_b[0]);
            let mut subs = Vec::with_capacity(n_sub);
            for _ in 0..n_sub {
                let mut sb = [0u8; 4];
                tr.read_exact_cancel(&mut sb, cancel).await?;
                subs.push(read_u32_be(&sb));
            }
            let chosen_sub = [
                VENCRYPT_X509_PLAIN,
                VENCRYPT_X509_VNC,
                VENCRYPT_X509_NONE,
                VENCRYPT_PLAIN,
            ]
            .into_iter()
            .find(|s| subs.contains(s))
            .ok_or_else(|| format!("Unsupported VeNCrypt subtypes: {subs:?}"))?;

            tr.write_all_cancel(&chosen_sub.to_be_bytes(), cancel)
                .await?;
            let mut ack = [0u8; 1];
            tr.read_exact_cancel(&mut ack, cancel).await?;
            if ack[0] != 1 {
                return Err("VNC server declined chosen VeNCrypt subtype.".to_string());
            }

            let mut active_tr = if matches!(
                chosen_sub,
                VENCRYPT_X509_PLAIN | VENCRYPT_X509_VNC | VENCRYPT_X509_NONE
            ) {
                let tcp = match tr {
                    VncTransport::Plain(t) => t,
                    _ => return Err("Unexpected transport before VeNCrypt TLS.".to_string()),
                };
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let verifier = Arc::new(VncTlsVerifier {
                    provider_algs: provider.signature_verification_algorithms,
                    config: config.clone(),
                    event_tx: event_tx.clone(),
                    cancel: cancel.clone(),
                });
                let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| format!("TLS protocol config error: {e}"))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
                let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
                let sni_host = config
                    .host
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(config.host.trim())
                    .to_string();
                let server_name = ServerName::try_from(sni_host)
                    .map_err(|_| format!("Invalid VNC hostname for TLS SNI: '{}'", config.host.trim()))?;
                let tls_stream = tokio::select! {
                    _ = cancel.cancelled() => return Err("VNC session cancelled.".to_string()),
                    res = connector.connect(server_name, tcp) => {
                        res.map_err(|e| format!("VeNCrypt TLS handshake failed: {e}"))?
                    }
                };
                VncTransport::Tls(Box::new(tls_stream))
            } else {
                tr
            };

            match chosen_sub {
                VENCRYPT_X509_PLAIN | VENCRYPT_PLAIN => {
                    let (user, pw) =
                        prompt_vnc_credentials(config, event_tx, cancel, true).await?;
                    let ub = user.as_bytes();
                    let pb = pw.as_bytes();
                    let mut auth_msg = Vec::with_capacity(8 + ub.len() + pb.len());
                    auth_msg.extend_from_slice(&(ub.len() as u32).to_be_bytes());
                    auth_msg.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    auth_msg.extend_from_slice(ub);
                    auth_msg.extend_from_slice(pb);
                    active_tr.write_all_cancel(&auth_msg, cancel).await?;
                    check_security_result(&mut active_tr, config, event_tx, cancel).await?;
                    let label = if chosen_sub == VENCRYPT_X509_PLAIN {
                        "VeNCrypt X509Plain (TLS)"
                    } else {
                        "VeNCrypt Plain"
                    };
                    let badge = if chosen_sub == VENCRYPT_X509_PLAIN {
                        "VNC · TLS"
                    } else {
                        "VNC"
                    };
                    Ok(NegotiatedSecurity {
                        transport: active_tr,
                        label: label.to_string(),
                        proto_badge: badge.to_string(),
                        tight_server_init: false,
                    })
                }
                VENCRYPT_X509_VNC => {
                    let mut challenge = [0u8; 16];
                    active_tr.read_exact_cancel(&mut challenge, cancel).await?;
                    let (_, pw) =
                        prompt_vnc_credentials(config, event_tx, cancel, false).await?;
                    let resp = vnc_des_encrypt_challenge(&challenge, &pw)?;
                    active_tr.write_all_cancel(&resp, cancel).await?;
                    check_security_result(&mut active_tr, config, event_tx, cancel).await?;
                    Ok(NegotiatedSecurity {
                        transport: active_tr,
                        label: "VeNCrypt X509Vnc (TLS)".to_string(),
                        proto_badge: "VNC · TLS".to_string(),
                        tight_server_init: false,
                    })
                }
                VENCRYPT_X509_NONE => {
                    check_security_result(&mut active_tr, config, event_tx, cancel).await?;
                    Ok(NegotiatedSecurity {
                        transport: active_tr,
                        label: "VeNCrypt X509None (TLS)".to_string(),
                        proto_badge: "VNC · TLS".to_string(),
                        tight_server_init: false,
                    })
                }
                _ => unreachable!(),
            }
        }
        other => Err(format!("Unsupported VNC security type {other}")),
    }
}
