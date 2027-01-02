use std::time::Duration;
use socket2::SockRef;
use tokio::net::{TcpListener, TcpStream};

pub const EXPRESS_LANE_NOTSENT_LOWAT_BYTES: usize = 16 * 1024;
pub const DATA_LANE_NOTSENT_LOWAT_BYTES: usize = 128 * 1024;
pub const SERVER_DATA_LANE_NOTSENT_LOWAT_BYTES: usize = 768 * 1024;

pub const fn lane_notsent_lowat_bytes(is_express_lane: bool) -> usize {
    if is_express_lane {
        EXPRESS_LANE_NOTSENT_LOWAT_BYTES
    } else {
        DATA_LANE_NOTSENT_LOWAT_BYTES
    }
}

pub const fn server_lane_notsent_lowat_bytes(is_express_lane: bool) -> usize {
    if is_express_lane {
        EXPRESS_LANE_NOTSENT_LOWAT_BYTES
    } else {
        SERVER_DATA_LANE_NOTSENT_LOWAT_BYTES
    }
}

pub fn bind_dual_stack_tcp_listener(addr: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_reuse_address(true);
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    TcpListener::from_std(sock.into())
}

pub const fn should_apply_dscp_ef(is_express_lane: bool, dscp_ef_opt_in: bool) -> bool {
    is_express_lane && dscp_ef_opt_in
}

pub fn tune_lane_tcp(stream: &TcpStream, is_express_lane: bool, dscp_ef: bool) {
    tune_lane_tcp_with_lowat(
        stream,
        lane_notsent_lowat_bytes(is_express_lane),
        should_apply_dscp_ef(is_express_lane, dscp_ef),
    );
}

pub fn tune_server_lane_tcp(stream: &TcpStream, is_express_lane: bool, dscp_ef: bool) {
    tune_lane_tcp_with_lowat(
        stream,
        server_lane_notsent_lowat_bytes(is_express_lane),
        should_apply_dscp_ef(is_express_lane, dscp_ef),
    );
}

/// Best-effort UDP socket buffer sizing (clamped by kernel `rmem_max`/`wmem_max`).
pub fn configure_udp_socket_buffers(sock: &socket2::Socket, bytes: usize) {
    let _ = sock.set_recv_buffer_size(bytes);
    let _ = sock.set_send_buffer_size(bytes);
}

/// Applies DSCP EF (`0xb8` / `184`) to a UDP socket only when explicitly opted in.
pub fn apply_dscp_ef_udp(sock: &socket2::Socket, is_v6: bool, dscp_ef: bool) {
    if !dscp_ef {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let tos: libc::c_int = 184;
        let (level, opt) = if is_v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        } else {
            (libc::IPPROTO_IP, libc::IP_TOS)
        };
        unsafe {
            let _ = libc::setsockopt(
                fd,
                level,
                opt,
                (&tos as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, is_v6);
    }
}

fn tune_lane_tcp_with_lowat(stream: &TcpStream, lowat_bytes: usize, apply_dscp_ef: bool) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&ka);

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let lowat = lowat_bytes as libc::c_int;
        let user_timeout_ms: libc::c_int = 45_000;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&lowat as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&user_timeout_ms as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let bbr = b"bbr";
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                bbr.as_ptr().cast(),
                bbr.len() as libc::socklen_t,
            );
            if apply_dscp_ef {
                let is_v6 = stream
                    .peer_addr()
                    .or_else(|_| stream.local_addr())
                    .is_ok_and(|a| a.is_ipv6());
                let tos: libc::c_int = 184; // DSCP EF (46 << 2)
                let (level, opt) = if is_v6 {
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                } else {
                    (libc::IPPROTO_IP, libc::IP_TOS)
                };
                let _ = libc::setsockopt(
                    fd,
                    level,
                    opt,
                    (&tos as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (lowat_bytes, apply_dscp_ef);
}

pub fn raw_socket_fd(stream: &TcpStream) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        Some(stream.as_raw_fd())
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        None
    }
}

/// Returns the number of bytes currently queued in the kernel TCP send buffer (`TIOCOUTQ`).
pub fn socket_unsent_bytes(raw_fd: Option<i32>) -> usize {
    #[cfg(target_os = "linux")]
    {
        let Some(fd) = raw_fd else { return 0 };
        let mut outq: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut outq) };
        if rc == 0 && outq > 0 {
            outq as usize
        } else {
            0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = raw_fd;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dscp_ef_is_disabled_by_default_and_express_only_when_opted_in() {
        assert!(!should_apply_dscp_ef(true, false));
        assert!(!should_apply_dscp_ef(false, false));
        assert!(!should_apply_dscp_ef(false, true));
        assert!(should_apply_dscp_ef(true, true));
    }
}
