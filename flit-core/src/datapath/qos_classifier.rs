//! CAKE diffserv4 flow policy. Only an exclusive outer socket may be marked.
use crate::contracts::{FlowQosSummary, QOS_MARK_MASK, QosClass};
use flit_routing::ConnectionInfo;
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

const DEFAULT_BULK_BYTES: u64 = 64 * 1024 * 1024;
static BULK_BYTES: LazyLock<u64> = LazyLock::new(|| {
    std::env::var("FLIT_QOS_BULK_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_BULK_BYTES)
});

pub(crate) fn bulk_threshold() -> u64 {
    *BULK_BYTES
}

static VOICE: AtomicU64 = AtomicU64::new(0);
static VIDEO: AtomicU64 = AtomicU64::new(0);
static BEST_EFFORT: AtomicU64 = AtomicU64::new(0);
static DEMOTIONS: AtomicU64 = AtomicU64::new(0);
static TOS_OK: AtomicU64 = AtomicU64::new(0);
static TOS_ERR: AtomicU64 = AtomicU64::new(0);
static MARK_ERR: AtomicU64 = AtomicU64::new(0);
static UNAVAILABLE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct QosSnapshot {
    pub voice_flows: u64,
    pub video_flows: u64,
    pub best_effort_flows: u64,
    pub bulk_demotions: u64,
    pub tos_apply_ok: u64,
    pub tos_apply_err: u64,
    pub mark_apply_err: u64,
    pub outer_fd_unavailable: u64,
}

pub fn qos_snapshot() -> QosSnapshot {
    QosSnapshot {
        voice_flows: VOICE.load(Relaxed),
        video_flows: VIDEO.load(Relaxed),
        best_effort_flows: BEST_EFFORT.load(Relaxed),
        bulk_demotions: DEMOTIONS.load(Relaxed),
        tos_apply_ok: TOS_OK.load(Relaxed),
        tos_apply_err: TOS_ERR.load(Relaxed),
        mark_apply_err: MARK_ERR.load(Relaxed),
        outer_fd_unavailable: UNAVAILABLE.load(Relaxed),
    }
}

fn classify(protocol: &str, port: u16, dscp: Option<u8>, first_len: Option<usize>) -> QosClass {
    use QosClass::*;
    let hinted = QosClass::from_dscp(dscp.unwrap_or(0));
    if hinted != BestEffort {
        return hinted;
    }
    match (protocol, port) {
        (_, 53 | 3478 | 5349 | 5060 | 5061) | ("tcp", 22) | ("udp", 123) => Voice,
        (_, 554 | 1935) | ("udp", 3479..=3481 | 5004 | 5005 | 8801..=8810) => Video,
        // Avoid promoting short QUIC control packets on ordinary web flows.
        ("udp", port) if !matches!(port, 80 | 443) && matches!(first_len, Some(1..=256)) => Voice,
        _ => BestEffort,
    }
}

fn socket_option<const N: usize>(fd: RawFd, opt: i32) -> io::Result<[u8; N]> {
    let mut value = [0u8; N];
    let mut len = N as libc::socklen_t;
    // Kernel writes at most len bytes to the initialized output buffer.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != N {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(value)
}

pub fn read_socket_cookie(fd: RawFd) -> Option<u64> {
    socket_option(fd, libc::SO_COOKIE)
        .ok()
        .map(u64::from_ne_bytes)
        .filter(|&v| v != 0)
}

fn set_int(fd: RawFd, level: i32, option: i32, value: libc::c_int) -> io::Result<()> {
    // setsockopt copies the integer before returning.
    if unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&raw const value).cast(),
            size_of_val(&value) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn apply_socket_qos_tos(fd: RawFd, is_ipv6: bool, qos: QosClass) -> io::Result<()> {
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TOS)
    };
    let result = set_int(fd, level, opt, qos.ip_tos_byte() as libc::c_int);
    let counter = if result.is_ok() { &TOS_OK } else { &TOS_ERR };
    counter.fetch_add(1, Relaxed);
    result
}

fn merge_mark(mark: u32, class: QosClass) -> u32 {
    (mark & !QOS_MARK_MASK) | class.fwmark_bits()
}

fn update_mark(fd: RawFd, class: QosClass) -> io::Result<()> {
    let old = u32::from_ne_bytes(socket_option(fd, libc::SO_MARK)?);
    let new = merge_mark(old, class);
    if new != old {
        set_int(fd, libc::SOL_SOCKET, libc::SO_MARK, new as i32)?
    }
    Ok(())
}

// A duplicate pins the socket across asynchronous cancellation and FD reuse.
// Only the guard owns this lease, never the recent-flow ring.
struct Lease {
    fd: OwnedFd,
    v6: bool,
}
impl Lease {
    fn acquire(fd: RawFd) -> Option<Self> {
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if copy < 0 {
            return None;
        }
        // fcntl returned a new descriptor exclusively owned by this lease.
        let fd = unsafe { OwnedFd::from_raw_fd(copy) };
        let v6 = match i32::from_ne_bytes(socket_option(copy, libc::SO_DOMAIN).ok()?) {
            libc::AF_INET => false,
            libc::AF_INET6 => true,
            _ => return None,
        };
        Some(Self { fd, v6 })
    }

    fn apply(&self, class: QosClass) -> bool {
        let fd = self.fd.as_raw_fd();
        let tos = apply_socket_qos_tos(fd, self.v6, class);
        let mark = update_mark(fd, class);
        if mark.is_err() {
            MARK_ERR.fetch_add(1, Relaxed);
        }
        tos.is_ok() && mark.is_ok()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.apply(QosClass::BestEffort) {
            // A carrier that cannot be sanitized must not serve another flow.
            unsafe {
                libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
    }
}

pub(crate) struct Binding {
    class: QosClass,
    socket: Option<Lease>,
    multiplexed: bool,
}

impl Binding {
    pub fn new(flow: &ConnectionInfo, first_len: Option<usize>, fd: Option<RawFd>) -> Self {
        let class = classify(flow.protocol, flow.dst_port, flow.dscp, first_len);
        let socket = fd.and_then(Lease::acquire);
        if let Some(socket) = &socket {
            socket.apply(class);
        }
        Self {
            class,
            socket,
            multiplexed: false,
        }
    }

    pub fn multiplexed(flow: &ConnectionInfo, first_len: Option<usize>) -> Self {
        let class = classify(flow.protocol, flow.dst_port, flow.dscp, first_len);
        Self {
            class,
            socket: None,
            multiplexed: true,
        }
    }

    pub fn start(&self) -> FlowQos {
        match self.class {
            QosClass::Voice => {
                VOICE.fetch_add(1, Relaxed);
            }
            QosClass::Video => {
                VIDEO.fetch_add(1, Relaxed);
            }
            QosClass::BestEffort => {
                BEST_EFFORT.fetch_add(1, Relaxed);
            }
            QosClass::Bulk => {}
        }
        if self.socket.is_none() && !self.multiplexed {
            UNAVAILABLE.fetch_add(1, Relaxed);
        }
        FlowQos {
            initial: self.class,
            bytes: AtomicU64::new(0),
            limit: bulk_threshold(),
            cookie: self
                .socket
                .as_ref()
                .and_then(|s| read_socket_cookie(s.fd.as_raw_fd())),
        }
    }
}

pub(crate) struct FlowQos {
    initial: QosClass,
    bytes: AtomicU64,
    limit: u64,
    cookie: Option<u64>,
}

impl FlowQos {
    pub fn account(&self, n: u64, binding: &Binding) {
        if self.initial == QosClass::Bulk || self.bytes.load(Relaxed) >= self.limit {
            return;
        }
        // Saturate so even simultaneous uploads and downloads cross only once.
        let before = self.bytes.fetch_update(Relaxed, Relaxed, |old| {
            (old < self.limit).then(|| old.saturating_add(n).min(self.limit))
        });
        if before.is_ok_and(|old| n >= self.limit - old) {
            DEMOTIONS.fetch_add(1, Relaxed);
            if let Some(socket) = &binding.socket {
                socket.apply(QosClass::Bulk);
            }
        }
    }

    pub fn summary(&self) -> FlowQosSummary {
        let demoted = self.initial != QosClass::Bulk && self.bytes.load(Relaxed) >= self.limit;
        let class = if demoted {
            QosClass::Bulk
        } else {
            self.initial
        };
        summary(class, demoted, self.cookie)
    }
}

fn summary(class: QosClass, demoted_bulk: bool, socket_cookie: Option<u64>) -> FlowQosSummary {
    FlowQosSummary {
        qos_class: class,
        dscp: class.dscp_value(),
        cake_tin: class.cake_tin_name().into(),
        demoted_bulk,
        socket_cookie,
    }
}

pub(crate) fn rejected(flow: &ConnectionInfo) -> FlowQosSummary {
    summary(
        classify(flow.protocol, flow.dst_port, flow.dscp, None),
        false,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::QOS_ROUTING_MARK_TPROXY;
    use QosClass::*;

    #[test]
    fn classify_interactive_media_web_and_dscp() {
        for (proto, port, size, want) in [
            ("tcp", 53, None, Voice),
            ("udp", 3478, Some(400), Voice),
            ("udp", 9999, Some(256), Voice),
            ("udp", 9999, Some(257), BestEffort),
            ("udp", 5004, Some(80), Video),
            ("tcp", 554, None, Video),
            ("tcp", 443, None, BestEffort),
            ("udp", 443, Some(50), BestEffort),
        ] {
            assert_eq!(classify(proto, port, None, size), want);
        }
        for c in [Voice, Video, Bulk] {
            assert_eq!(classify("tcp", 443, Some(c.dscp_value()), None), c);
        }
    }

    #[test]
    fn mark_preserves_routing_and_unrelated_bits() {
        let base = 0x8000_0001 | QOS_ROUTING_MARK_TPROXY;
        assert_eq!((0x200 | Voice.fwmark_bits()) & 0x200, 0x200);
        for class in [Voice, Video, Bulk, BestEffort] {
            let marked = merge_mark(base | QOS_MARK_MASK, class);
            assert_eq!(marked, base | class.fwmark_bits());
            assert_eq!(merge_mark(marked, BestEffort), base);
        }
    }

    #[test]
    fn udp_loopback_tos_cookie_and_reuse() -> io::Result<()> {
        let before = qos_snapshot();
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let sock = std::net::UdpSocket::bind(host)?;
            sock.connect(sock.local_addr()?)?;
            let fd = sock.as_raw_fd();
            let v6 = sock.local_addr()?.is_ipv6();
            let read = || -> io::Result<u32> {
                let s = socket2::SockRef::from(&sock);
                if v6 { s.tclass_v6() } else { s.tos_v4() }
            };
            let cookie = read_socket_cookie(fd).unwrap();
            for class in [Voice, Video, Bulk, BestEffort] {
                apply_socket_qos_tos(fd, v6, class)?;
                assert_eq!(read()?, u32::from(class.ip_tos_byte()));
            }
            let lease = Lease::acquire(fd).unwrap();
            assert_eq!(cookie, read_socket_cookie(lease.fd.as_raw_fd()).unwrap());
            // SO_MARK requires CAP_NET_RAW or CAP_NET_ADMIN. Test the kernel
            // mark path when granted, and TOS/reset on every Linux run.
            let base = 0x200 | 0x40;
            let can_mark = match set_int(fd, libc::SOL_SOCKET, libc::SO_MARK, base) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => false,
                Err(e) => return Err(e),
            };
            lease.apply(Voice);
            let mark = || socket_option(fd, libc::SO_MARK).map(u32::from_ne_bytes);
            if can_mark {
                assert_eq!(mark()?, base as u32 | Voice.fwmark_bits());
            }
            assert_eq!(read()?, 184);
            drop(lease);
            assert_eq!(read()?, 0);
            if can_mark {
                assert_eq!(mark()?, base as u32);
            }
        }
        assert!(read_socket_cookie(-1).is_none());
        assert!(apply_socket_qos_tos(-1, false, Video).is_err());
        let after = qos_snapshot();
        assert!(after.tos_apply_ok >= before.tos_apply_ok + 12);
        assert!(after.tos_apply_err > before.tos_apply_err);
        Ok(())
    }

    #[test]
    fn demote_at_configured_boundary_without_an_outer_fd() {
        let binding = Binding {
            class: Video,
            socket: None,
            multiplexed: false,
        };
        let mut state = binding.start();
        state.limit = 100;
        state.account(99, &binding);
        assert_eq!(state.summary().qos_class, Video);
        state.account(1, &binding);
        state.account(u64::MAX, &binding);
        assert_eq!(state.summary().qos_class, Bulk);
        assert!(state.summary().demoted_bulk);
        assert_eq!(state.summary().socket_cookie, None);
    }

    #[test]
    fn multiplexed_binding_skips_outer_fd_unavailable() {
        let before = qos_snapshot();
        let flow = ConnectionInfo {
            domain: None,
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            src_ip: "192.168.0.10".parse().unwrap(),
            src_port: 12345,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        let binding = Binding::multiplexed(&flow, None);
        let state = binding.start();
        assert_eq!(state.summary().qos_class, BestEffort);
        let after = qos_snapshot();
        assert_eq!(after.best_effort_flows, before.best_effort_flows + 1);
        assert_eq!(after.outer_fd_unavailable, before.outer_fd_unavailable);
    }
}
