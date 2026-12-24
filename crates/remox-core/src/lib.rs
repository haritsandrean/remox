//! Model domain, validasi batas penulisan, kebijakan SSH/RDP/VNC, dan utilitas kripto fingerprint Remox.

pub mod models;
pub mod policy;

pub use models::{
    AppSettings, Credential, PortForwardKind, PortForwardRule, Session, Snippet,
    WorkspaceSnapshot,
};
pub use policy::{
    format_port_forward_spec, known_host_entry, normalize_endpoint_key, parse_jump_spec,
    parse_ssh_options, realvnc_signature, sanitize_rdp_label, validate_port_forward,
    validate_session, vnc_blob_fingerprint, PolicyError, SshOptionCategory, SshOptionEntry,
    SshOptionOp,
};

#[cfg(unix)]
pub fn enable_tcp_keepalive<S: std::os::fd::AsFd>(sock: &S) -> std::io::Result<()> {
    let ka = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    socket2::SockRef::from(sock).set_tcp_keepalive(&ka)
}

#[cfg(windows)]
pub fn enable_tcp_keepalive<S: std::os::windows::io::AsSocket>(sock: &S) -> std::io::Result<()> {
    let ka = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    socket2::SockRef::from(sock).set_tcp_keepalive(&ka)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_tcp_keepalive_configures_loopback_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        enable_tcp_keepalive(&stream).expect("TCP keepalive should succeed on loopback socket");
    }
}
