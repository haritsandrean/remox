//! SSH Port Forwarding (`-L`, `-R`, `-D` SOCKS5 RFC 1928) atas channel `russh`.

use crate::client::{SpikeClientHandler, SshEvent};
use remox_core::PortForwardRule;
use russh::client;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

const MAX_TUNNEL_CONNS: usize = 64;

fn is_loopback_bind(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::TimedOut
    ) || matches!(err.raw_os_error(), Some(24 | 23 | 105))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatusUpdate {
    pub id: String,
    pub active: bool,
    pub bound_port: u16,
    pub active_conns: u32,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct RemoteForwardTarget {
    pub id: String,
    pub bind_host: String,
    pub target_host: String,
    pub target_port: u16,
    pub bound_port: u16,
    pub active_conns: Arc<AtomicU32>,
    pub event_tx: mpsc::UnboundedSender<SshEvent>,
    pub cancel: CancellationToken,
}

/// Penjaga RAII agar jumlah koneksi aktif pada sebuah tunnel selalu akurat saat selesai atau dibatalkan.
pub struct ConnCounterGuard {
    id: String,
    bound_port: u16,
    counter: Arc<AtomicU32>,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    cancel: CancellationToken,
}

impl ConnCounterGuard {
    pub fn new(
        id: String,
        bound_port: u16,
        counter: Arc<AtomicU32>,
        event_tx: mpsc::UnboundedSender<SshEvent>,
        cancel: CancellationToken,
    ) -> Self {
        let count = counter.fetch_add(1, Ordering::AcqRel) + 1;
        if !cancel.is_cancelled() {
            let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                id: id.clone(),
                active: true,
                bound_port,
                active_conns: count,
                error: None,
            }));
        }
        Self {
            id,
            bound_port,
            counter,
            event_tx,
            cancel,
        }
    }
}

impl Drop for ConnCounterGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        let count = prev.saturating_sub(1);
        // Jangan mengembalikan status UI ke active=true bila tunnel sudah dihentikan.
        if !self.cancel.is_cancelled() {
            let _ = self.event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                id: self.id.clone(),
                active: true,
                bound_port: self.bound_port,
                active_conns: count,
                error: None,
            }));
        }
    }
}

/// Kirim balasan status SOCKS5 RFC 1928 (`0x00` = succeeded, `0x05` = refused, `0x07` = cmd unsupported, `0x08` = atyp unsupported).
pub async fn send_socks5_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    rep: u8,
) -> Result<(), String> {
    let pkt = [0x05u8, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream
        .write_all(&pkt)
        .await
        .map_err(|e| format!("SOCKS5 reply write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS5 reply flush failed: {e}"))
}

/// Jalankan handshake SOCKS5 (No-Auth `0x00`, command `CONNECT` `0x01`, alamat IPv4/Domain/IPv6).
pub async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(String, u16), String> {
    let mut ver_nmethods = [0u8; 2];
    stream
        .read_exact(&mut ver_nmethods)
        .await
        .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
    if ver_nmethods[0] != 0x05 {
        return Err(format!("Unsupported SOCKS version: {}", ver_nmethods[0]));
    }
    let nmethods = ver_nmethods[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        stream
            .read_exact(&mut methods)
            .await
            .map_err(|e| format!("SOCKS5 methods read failed: {e}"))?;
    }
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        let _ = stream.flush().await;
        return Err("SOCKS5 client does not accept no-auth (0x00).".to_string());
    }
    stream
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| format!("SOCKS5 method reply failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS5 method flush failed: {e}"))?;

    let mut req_hdr = [0u8; 4];
    stream
        .read_exact(&mut req_hdr)
        .await
        .map_err(|e| format!("SOCKS5 request header failed: {e}"))?;
    if req_hdr[0] != 0x05 {
        return Err("Invalid SOCKS5 request version.".to_string());
    }
    if req_hdr[1] != 0x01 {
        let _ = send_socks5_reply(stream, 0x07).await;
        return Err(format!("Unsupported SOCKS5 command {}.", req_hdr[1]));
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("SOCKS5 IPv4 read failed: {e}"))?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SOCKS5 domain length read failed: {e}"))?;
            let mut dom = vec![0u8; len_buf[0] as usize];
            stream
                .read_exact(&mut dom)
                .await
                .map_err(|e| format!("SOCKS5 domain read failed: {e}"))?;
            String::from_utf8(dom)
                .map_err(|_| "SOCKS5 domain name is not valid UTF-8.".to_string())?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("SOCKS5 IPv6 read failed: {e}"))?;
            Ipv6Addr::from(ip).to_string()
        }
        other => {
            let _ = send_socks5_reply(stream, 0x08).await;
            return Err(format!("Unsupported SOCKS5 address type {other}."));
        }
    };

    let mut port_buf = [0u8; 2];
    stream
        .read_exact(&mut port_buf)
        .await
        .map_err(|e| format!("SOCKS5 port read failed: {e}"))?;
    let port = u16::from_be_bytes(port_buf);
    if port == 0 || host.is_empty() {
        let _ = send_socks5_reply(stream, 0x05).await;
        return Err("Invalid SOCKS5 destination host/port.".to_string());
    }
    Ok((host, port))
}

fn normalized_bind_host(raw: &str) -> &str {
    let t = raw.trim();
    if t.is_empty() {
        "127.0.0.1"
    } else {
        t
    }
}

/// Jalankan listener TCP lokal untuk aturan `-L` (`direct-tcpip`).
pub(crate) fn spawn_local_forward(
    rule: PortForwardRule,
    handle: Arc<client::Handle<SpikeClientHandler>>,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let bind_host = normalized_bind_host(&rule.bind_host).to_string();
        let listener = match TcpListener::bind((bind_host.as_str(), rule.bind_port)).await {
            Ok(l) => l,
            Err(e) => {
                let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                    id: rule.id,
                    active: false,
                    bound_port: 0,
                    active_conns: 0,
                    error: Some(format!("Bind {}:{} failed: {e}", bind_host, rule.bind_port)),
                }));
                return;
            }
        };
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(rule.bind_port);
        let active_conns = Arc::new(AtomicU32::new(0));
        let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
            id: rule.id.clone(),
            active: true,
            bound_port,
            active_conns: 0,
            error: None,
        }));

        let conn_sem = Arc::new(Semaphore::new(MAX_TUNNEL_CONNS));
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let (mut tcp, peer) = match accepted {
                Ok(pair) => pair,
                Err(e) if is_transient_accept_error(&e) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                Err(_) => break,
            };
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let h = Arc::clone(&handle);
            let target_host = rule.target_host.trim().to_string();
            let target_port = rule.target_port;
            let rule_id = rule.id.clone();
            let counter = Arc::clone(&active_conns);
            let ev_tx = event_tx.clone();
            let conn_cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _guard = ConnCounterGuard::new(rule_id, bound_port, counter, ev_tx, conn_cancel.clone());
                let ch = tokio::select! {
                    _ = conn_cancel.cancelled() => return,
                    res = tokio::time::timeout(
                        Duration::from_secs(10),
                        h.channel_open_direct_tcpip(
                            target_host,
                            target_port as u32,
                            peer.ip().to_string(),
                            peer.port() as u32,
                        ),
                    ) => match res {
                        Ok(Ok(ch)) => ch,
                        _ => return,
                    }
                };
                let mut ch_stream = ch.into_stream();
                tokio::select! {
                    _ = conn_cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch_stream) => {}
                }
            });
        }

        let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
            id: rule.id,
            active: false,
            bound_port: 0,
            active_conns: 0,
            error: None,
        }));
    });
}

/// Jalankan proxy SOCKS5 lokal untuk aturan `-D` (`direct-tcpip`).
pub(crate) fn spawn_dynamic_socks5(
    rule: PortForwardRule,
    handle: Arc<client::Handle<SpikeClientHandler>>,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let bind_host = normalized_bind_host(&rule.bind_host).to_string();
        if !is_loopback_bind(&bind_host) {
            let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                id: rule.id,
                active: false,
                bound_port: 0,
                active_conns: 0,
                error: Some(format!(
                    "Unauthenticated SOCKS5 (-D) is restricted to loopback addresses (refused '{bind_host}')."
                )),
            }));
            return;
        }
        let listener = match TcpListener::bind((bind_host.as_str(), rule.bind_port)).await {
            Ok(l) => l,
            Err(e) => {
                let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                    id: rule.id,
                    active: false,
                    bound_port: 0,
                    active_conns: 0,
                    error: Some(format!("SOCKS5 bind {}:{} failed: {e}", bind_host, rule.bind_port)),
                }));
                return;
            }
        };
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(rule.bind_port);
        let active_conns = Arc::new(AtomicU32::new(0));
        let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
            id: rule.id.clone(),
            active: true,
            bound_port,
            active_conns: 0,
            error: None,
        }));

        let conn_sem = Arc::new(Semaphore::new(MAX_TUNNEL_CONNS));
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let (mut tcp, peer) = match accepted {
                Ok(pair) => pair,
                Err(e) if is_transient_accept_error(&e) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                Err(_) => break,
            };
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let h = Arc::clone(&handle);
            let rule_id = rule.id.clone();
            let counter = Arc::clone(&active_conns);
            let ev_tx = event_tx.clone();
            let conn_cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _guard = ConnCounterGuard::new(rule_id, bound_port, counter, ev_tx, conn_cancel.clone());
                let (dst_host, dst_port) = tokio::select! {
                    _ = conn_cancel.cancelled() => return,
                    res = tokio::time::timeout(Duration::from_secs(10), socks5_handshake(&mut tcp)) => match res {
                        Ok(Ok(target)) => target,
                        _ => return,
                    }
                };
                let ch = tokio::select! {
                    _ = conn_cancel.cancelled() => return,
                    res = tokio::time::timeout(
                        Duration::from_secs(10),
                        h.channel_open_direct_tcpip(
                            dst_host,
                            dst_port as u32,
                            peer.ip().to_string(),
                            peer.port() as u32,
                        ),
                    ) => match res {
                        Ok(Ok(ch)) => ch,
                        _ => {
                            let _ = send_socks5_reply(&mut tcp, 0x05).await;
                            return;
                        }
                    }
                };
                if send_socks5_reply(&mut tcp, 0x00).await.is_err() {
                    return;
                }
                let mut ch_stream = ch.into_stream();
                tokio::select! {
                    _ = conn_cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch_stream) => {}
                }
            });
        }

        let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
            id: rule.id,
            active: false,
            bound_port: 0,
            active_conns: 0,
            error: None,
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_loopback_bind_accepts_only_loopback_hosts() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("127.0.0.42"));
        assert!(is_loopback_bind("::1"));
        assert!(is_loopback_bind("[::1]"));
        assert!(is_loopback_bind("localhost"));
        assert!(is_loopback_bind("LOCALHOST"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind("::"));
        assert!(!is_loopback_bind("192.168.1.10"));
        assert!(!is_loopback_bind("example.com"));
    }

    #[tokio::test]
    async fn socks5_handshake_parses_ipv4_domain_and_ipv6() {
        // IPv4 CONNECT 192.0.2.10:8080
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv_task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut choice = [0u8; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [0x05, 0x00]);
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 10, 0x1F, 0x90])
            .await
            .unwrap();
        assert_eq!(
            srv_task.await.unwrap().unwrap(),
            ("192.0.2.10".to_string(), 8080)
        );

        // Domain CONNECT app.example.test:443
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv_task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        client.read_exact(&mut choice).await.unwrap();
        let domain = b"app.example.test";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        assert_eq!(
            srv_task.await.unwrap().unwrap(),
            ("app.example.test".to_string(), 443)
        );

        // IPv6 CONNECT [2001:db8::1]:9000
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv_task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        client.read_exact(&mut choice).await.unwrap();
        let ip6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut req6 = vec![0x05, 0x01, 0x00, 0x04];
        req6.extend_from_slice(&ip6.octets());
        req6.extend_from_slice(&9000u16.to_be_bytes());
        client.write_all(&req6).await.unwrap();
        assert_eq!(
            srv_task.await.unwrap().unwrap(),
            ("2001:db8::1".to_string(), 9000)
        );
    }

    #[tokio::test]
    async fn socks5_handshake_rejects_unsupported_command_and_version() {
        // Invalid version 4
        let (mut client, mut server) = tokio::io::duplex(128);
        client.write_all(&[0x04, 0x01]).await.unwrap();
        assert!(socks5_handshake(&mut server).await.is_err());

        // Unsupported BIND command 0x02 sends reply 0x07
        let (mut client, mut server) = tokio::io::duplex(128);
        let srv_task = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut choice = [0u8; 2];
        client.read_exact(&mut choice).await.unwrap();
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x07);
        assert!(srv_task.await.unwrap().is_err());
    }
}
