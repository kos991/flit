use std::time::Duration;
use socket2::SockRef;
use tokio::net::TcpStream;

pub const EXPRESS_LANE_NOTSENT_LOWAT_BYTES: usize = 16 * 1024;
pub const DATA_LANE_NOTSENT_LOWAT_BYTES: usize = 128 * 1024;

pub const fn lane_notsent_lowat_bytes(is_express_lane: bool) -> usize {
    if is_express_lane {
        EXPRESS_LANE_NOTSENT_LOWAT_BYTES
    } else {
        DATA_LANE_NOTSENT_LOWAT_BYTES
    }
}

pub fn tune_lane_tcp(stream: &TcpStream, is_express_lane: bool) {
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
        let lowat = lane_notsent_lowat_bytes(is_express_lane) as libc::c_int;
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
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = is_express_lane;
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
