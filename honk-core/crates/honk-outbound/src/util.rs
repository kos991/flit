//! Low-level outbound networking helpers.

use std::io;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::TcpStream;

const EINPROGRESS: i32 = libc::EINPROGRESS;

/// A failed TCP connect to the proxy endpoint, before any proxy handshake.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct ProxyConnectFailure(#[source] io::Error);

static BYPASS_MARK: OnceLock<u32> = OnceLock::new();
static PROXY_TCP_PROFILE: OnceLock<ProxyTcpProfile> = OnceLock::new();

/// Connection policy for the proxy endpoint sockets of this process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyTcpProfile {
    #[default]
    Configured,
    LossTolerant,
}

pub fn init_proxy_tcp_profile(profile: ProxyTcpProfile) -> io::Result<()> {
    if *PROXY_TCP_PROFILE.get_or_init(|| profile) != profile {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "proxy TCP profile is already initialized"));
    }
    Ok(())
}

pub fn proxy_tcp_profile() -> ProxyTcpProfile {
    PROXY_TCP_PROFILE.get().copied().unwrap_or_default()
}

impl ProxyTcpProfile {
    /// Effective VLESS TCP transport path under this profile.
    pub(crate) fn vless_tcp_path(
        self,
        config: &honk_config::node::VlessConfig,
    ) -> honk_config::node::VlessTcpPath {
        use honk_config::node::VlessTcpPath;
        match self {
            Self::Configured => config.tcp_path(),
            Self::LossTolerant => {
                if config.is_vision() || config.transport.is_xhttp() {
                    return VlessTcpPath::Direct;
                }
                match config.tcp_path() {
                    VlessTcpPath::H2 => VlessTcpPath::Direct,
                    path => path,
                }
            }
        }
    }

    /// Effective VLESS Mux.Cool TCP stream cap per physical carrier under this profile.
    pub(crate) fn vless_tcp_mux_concurrency(
        self,
        config: &honk_config::node::VlessConfig,
    ) -> Option<usize> {
        use honk_config::node::{VlessMultiplex, VlessTcpPath};
        if self.vless_tcp_path(config) != VlessTcpPath::Cool {
            return None;
        }
        match self {
            Self::Configured => match config.multiplex {
                VlessMultiplex::Xray { tcp: Some(limit), .. } => Some(limit.get() as usize),
                _ => None,
            },
            Self::LossTolerant => Some(1),
        }
    }

    /// Effective VLESS Mux.Cool UDP stream cap on dedicated XUDP carriers.
    pub(crate) fn vless_udp_mux_concurrency(self, limit: usize) -> usize {
        match self {
            Self::Configured => limit,
            Self::LossTolerant => 1,
        }
    }

    /// Idle lifetime before pruning or rotating warm VLESS Mux.Cool carriers.
    pub(crate) fn vless_cool_idle_timeout(self) -> Duration {
        match self {
            Self::Configured => Duration::from_secs(180),
            Self::LossTolerant => Duration::from_secs(40),
        }
    }

    /// Effective VMess Mux.Cool TCP stream cap per physical carrier under this profile.
    pub(crate) fn vmess_tcp_mux_concurrency(
        self,
        config: &honk_config::node::VmessConfig,
    ) -> Option<usize> {
        use honk_config::node::VlessMultiplex;
        match self {
            Self::Configured => match config.multiplex {
                VlessMultiplex::Xray { tcp: Some(limit), .. } => Some(limit.get() as usize),
                VlessMultiplex::Off
                | VlessMultiplex::H2 { .. }
                | VlessMultiplex::Xray { tcp: None, .. } => None,
            },
            Self::LossTolerant => {
                if config.transport.is_xhttp() {
                    return None;
                }
                match config.multiplex {
                    VlessMultiplex::Xray { tcp: Some(_), .. } => Some(1),
                    VlessMultiplex::Off
                    | VlessMultiplex::H2 { .. }
                    | VlessMultiplex::Xray { tcp: None, .. } => None,
                }
            }
        }
    }

    pub(crate) fn uses_vmess_mux(self, config: &honk_config::node::VmessConfig) -> bool {
        self.vmess_tcp_mux_concurrency(config).is_some()
    }

    /// Effective VMess Mux.Cool UDP stream cap on dedicated XUDP carriers.
    pub(crate) fn vmess_udp_mux_concurrency(self, limit: usize) -> usize {
        match self {
            Self::Configured => limit,
            Self::LossTolerant => 1,
        }
    }

    /// Effective VMess UDP path for `port` (`0` for warm capability checks).
    pub(crate) fn vmess_udp_path(
        self,
        config: &honk_config::node::VmessConfig,
        port: u16,
    ) -> Option<honk_config::node::VmessUdpPath> {
        match self {
            Self::Configured => config.udp_path(port),
            Self::LossTolerant => {
                if config.transport.is_xhttp() {
                    return None;
                }
                config.udp_path(port)
            }
        }
    }

    pub(crate) fn vmess_cool_max_session_age(self) -> Duration {
        match self {
            Self::Configured => Duration::from_secs(1800),
            Self::LossTolerant => Duration::from_secs(240),
        }
    }

    pub(crate) fn vmess_cool_idle_timeout(self) -> Duration {
        match self {
            Self::Configured => Duration::from_secs(180),
            Self::LossTolerant => Duration::from_secs(40),
        }
    }
}

/// Process-wide mark for originated sockets; initialize before startup network I/O.
pub fn init_bypass_mark(mark: u32) -> io::Result<()> {
    if *BYPASS_MARK.get_or_init(|| mark) != mark {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket bypass mark is already initialized to a different value",
        ));
    }
    Ok(())
}

/// Effective process mark, retaining the legacy default for standalone users.
pub fn bypass_mark() -> u32 {
    BYPASS_MARK
        .get()
        .copied()
        .unwrap_or(honk_ebpf_common::DAE_BYPASS_MARK)
}

/// Set `SO_MARK` best-effort. In production honk runs as root (eBPF load
/// requires it) so the mark always applies; unprivileged environments (CI,
/// local tests) get EPERM, where we log once and continue unmarked — the
/// bypass is irrelevant there because no eBPF datapath is loaded.
/// Non-EPERM errors are real failures and propagate.
#[cfg(target_os = "linux")]
pub fn set_mark_best_effort(socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    set_mark_result_best_effort(socket.set_mark(mark))
}

/// Apply the best-effort `SO_MARK` error contract to an already attempted
/// mark operation. This is also the deterministic injection seam for callers.
#[cfg(target_os = "linux")]
pub fn set_mark_result_best_effort(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                tracing::debug!("SO_MARK denied (unprivileged); continuing without bypass mark");
            });
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Apply TCP keepalive tuning (idle 15s, interval 10s, 3 probes) via
/// socket2's safe API — no raw setsockopt. The first probe must fire well
/// inside a server's idle-kill window (AnyTLS servers drop idle sessions
/// around 30s): with a 60s first probe, warm mux sessions silently became
/// corpses that only a real flow would discover (mihomo #1891).
#[cfg(target_os = "linux")]
fn apply_tcp_keepalive(socket: &socket2::Socket) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

/// Create a nonblocking TCP socket for `addr`, nodelay + keepalive tuned,
/// optionally `SO_MARK`ed so the eBPF datapath treats it as control-plane
/// traffic and does not re-route it.
fn new_tcp_socket(addr: &SocketAddr, mark: Option<u32>, proxy: bool) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = mark {
            set_mark_best_effort(&socket, mark)?;
        }
        apply_tcp_keepalive(&socket)?;
        if proxy && proxy_tcp_profile() == ProxyTcpProfile::LossTolerant {
            apply_proxy_tcp_recovery(&socket)?;
        }
    }
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn apply_proxy_tcp_recovery(socket: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    let set = |option, value: &[u8]| {
        // SAFETY: the option buffer remains valid for this synchronous call.
        let result = unsafe {
            libc::setsockopt(fd, libc::IPPROTO_TCP, option, value.as_ptr().cast(), value.len() as _)
        };
        if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    };
    set(libc::TCP_USER_TIMEOUT, &30_000u32.to_ne_bytes())?;
    set(libc::TCP_NOTSENT_LOWAT, &131_072u32.to_ne_bytes())?;
    if let Err(err) = set(libc::TCP_CONGESTION, b"bbr\0") {
        if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EPERM | libc::EACCES)) {
            return Err(err);
        }
        static REPORT: std::sync::Once = std::sync::Once::new();
        REPORT.call_once(|| tracing::info!(%err, "BBR is unavailable for proxy sockets; using the kernel default"));
    }
    Ok(())
}

/// Create a TCP stream to `addr`, optionally setting `SO_MARK` before the
/// handshake so the local eBPF datapath treats it as control-plane traffic
/// and does not re-route it.
pub async fn connect_marked_addr(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_addr_observed(addr, mark, connect_timeout, false).await
}

async fn connect_marked_addr_observed(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    use crate::runtime::flow_observation::{
        ResolutionLocation, TransportAttempt, TransportError, TransportStatus,
    };
    let mut attempt = TransportAttempt::start(Some(addr), ResolutionLocation::Unknown);
    let result = connect_marked_addr_inner(addr, mark, connect_timeout, proxy).await;
    if let Some(attempt) = &mut attempt {
        attempt.finish(
            if result.is_ok() {
                TransportStatus::Succeeded
            } else {
                TransportStatus::Failed
            },
            result.as_ref().err().map(|error| match error.kind() {
                io::ErrorKind::TimedOut => TransportError::Timeout,
                io::ErrorKind::ConnectionRefused => TransportError::ConnectionRefused,
                _ => TransportError::ConnectFailed,
            }),
        );
    }
    result
}

async fn connect_marked_addr_inner(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    let socket = new_tcp_socket(&addr, mark, proxy)?;
    let connect_error = |error: io::Error| {
        if proxy
            && matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        {
            io::Error::new(error.kind(), ProxyConnectFailure(error))
        } else {
            error
        }
    };
    match socket.connect(&addr.into()) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = socket.into();
            TcpStream::from_std(std_stream)
        }
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(EINPROGRESS) =>
        {
            let std_stream: std::net::TcpStream = socket.into();
            let stream = TcpStream::from_std(std_stream)?;
            tokio::time::timeout(connect_timeout, stream.writable())
                .await
                .map_err(|_| {
                    connect_error(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))
                })??;
            if let Some(e) = stream.take_error()? {
                return Err(connect_error(e));
            }
            Ok(stream)
        }
        Err(e) => Err(connect_error(e)),
    }
}

/// Resolve `addr` (`host:port`) and connect to the first available address
/// with the given optional `SO_MARK`.
pub async fn connect_marked(
    addr: &str,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_inner(addr, mark, connect_timeout, false).await
}

async fn connect_marked_inner(
    addr: &str,
    mark: Option<u32>,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    // Server hostnames are resolved through the bootstrap resolver when one
    // is configured, so proxy-server DNS does not depend on the regular
    // (potentially self-intercepted) DNS path — see `bootstrap` module docs.
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
    let resolution = crate::bootstrap::resolve(host);
    // Lookup observation enlarges the resolver future embedded by every dial
    // wrapper above this one; inert builds keep their unboxed resolver.
    #[cfg(feature = "flow-observation")]
    let resolution = Box::pin(resolution);
    let (resolution, selection) =
        crate::runtime::flow_observation::observe_resolution(resolution).await;
    let addrs: Vec<_> = resolution?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    // Address fallback stays inside one authoritative node; policy selection
    // and its dial-admission accounting remain unchanged.
    crate::address_race::race_resolved_addrs(&addrs, |addr| {
        let selection = &selection;
        async move {
            if let Some(selection) = selection {
                selection.selected_ip(addr.ip());
            }
            connect_marked_addr_observed(addr, mark, connect_timeout, proxy).await
        }
    })
    .await
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

/// Connect to the first of the already-resolved `addrs` that accepts, racing
/// them the way [`connect_marked`] does.
pub async fn connect_marked_resolved(
    addrs: &[SocketAddr],
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    crate::address_race::race_resolved_addrs(addrs, |addr| {
        connect_marked_addr(addr, mark, connect_timeout)
    })
    .await
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

/// Connect to a proxy server from the control plane, bypassing eBPF re-routing.
pub async fn connect_outbound(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    connect_marked(addr, Some(bypass_mark()), connect_timeout).await
}

/// Connect to a fresh proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    connect_marked_inner(addr, Some(bypass_mark()), connect_timeout, true).await
}

/// Connect to an already-resolved proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy_addr(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_addr_observed(addr, Some(bypass_mark()), connect_timeout, true).await
}

/// Bind a UDP socket with `SO_MARK` set so the local eBPF datapath treats it
/// as control-plane traffic and does not re-route it (Go dae `SoMarkFromDae`
/// parity).  Use for every UDP socket the control plane originates — proxy
/// relay sockets, direct UDP, DNS upstream — otherwise `wan_egress` would
/// classify and redirect the packets back into daens, creating a loop.
/// Single bypass-mark implementation shared with `quic::marked_udp_socket`.
pub fn marked_udp_socket(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    marked_udp_socket_with_mark(bind_addr, bypass_mark())
}

pub(crate) fn marked_udp_socket_with_mark(
    bind_addr: SocketAddr,
    mark: u32,
) -> io::Result<std::net::UdpSocket> {
    let domain = if bind_addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    set_mark_best_effort(&socket, mark)?;
    // QUIC throughput is buffer-bound: the default 208 KiB rmem caps a
    // ~1ms-RTT path at ~2 Gbps (quic-go sets ~7 MiB and lands dae at ~3
    // Gbps). Request 8 MiB; the kernel clamps to 2×rmem_max, and honk-core
    // raises rmem_max/wmem_max at startup when auto-config is enabled.
    // Best-effort: sockets that don't need it (DNS queries) waste nothing
    // because buffers grow on demand.
    #[cfg(target_os = "linux")]
    {
        const QUIC_SOCK_BUF: usize = 8 << 20;
        let _ = socket.set_recv_buffer_size(QUIC_SOCK_BUF);
        let _ = socket.set_send_buffer_size(QUIC_SOCK_BUF);
    }
    socket.bind(&bind_addr.into())?;
    Ok(socket.into())
}

/// [`marked_udp_socket`] as a tokio socket.
pub async fn udp_marked_bind(bind_addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(marked_udp_socket(bind_addr)?)
}

#[cfg(all(test, target_os = "linux"))]
mod tcp_profile_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn loss_tolerant_tcp_profile_sets_deadline_and_queue_limit() -> io::Result<()> {
        let socket = new_tcp_socket(&"127.0.0.1:1".parse().unwrap(), None, true)?;
        apply_proxy_tcp_recovery(&socket)?;
        let get = |option| {
            let mut value = 0u32;
            let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
            // SAFETY: value/size are writable for this synchronous call.
            let result = unsafe {
                libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, option,
                    (&raw mut value).cast(), &mut size)
            };
            if result == 0 { Ok(value) } else { Err(io::Error::last_os_error()) }
        };
        assert_eq!(get(libc::TCP_USER_TIMEOUT)?, 30_000);
        assert_eq!(get(libc::TCP_NOTSENT_LOWAT)?, 131_072);
        Ok(())
    }

    #[test]
    fn loss_tolerant_profile_unifies_vless_and_vmess_mux1_without_affecting_configured_mode() {
        use honk_config::node::{
            StreamTransportOptions, Udp443Policy, VlessConfig, VlessMultiplex, VlessTcpPath,
            VmessConfig, VmessUdpPath,
        };
        let vless_mux = VlessConfig {
            multiplex: VlessMultiplex::xray(8, 4, Udp443Policy::Allow),
            ..Default::default()
        };
        let vless_h2 = VlessConfig {
            multiplex: VlessMultiplex::H2 { padding: false },
            ..Default::default()
        };
        let vless_vision = VlessConfig {
            flow: Some("xtls-rprx-vision".to_owned()),
            multiplex: VlessMultiplex::xray(8, 4, Udp443Policy::Allow),
            ..Default::default()
        };
        let vless_xhttp = VlessConfig {
            transport: StreamTransportOptions {
                transport: "xhttp".to_owned(),
                ..Default::default()
            },
            multiplex: VlessMultiplex::xray(8, 4, Udp443Policy::Allow),
            ..Default::default()
        };
        let vless_xhttp_h2 = VlessConfig {
            transport: StreamTransportOptions {
                transport: "xhttp".to_owned(),
                ..Default::default()
            },
            multiplex: VlessMultiplex::H2 { padding: false },
            ..Default::default()
        };
        assert_eq!(ProxyTcpProfile::Configured.vless_tcp_path(&vless_mux), VlessTcpPath::Cool);
        assert_eq!(ProxyTcpProfile::Configured.vless_tcp_path(&vless_h2), VlessTcpPath::H2);
        assert_eq!(ProxyTcpProfile::Configured.vless_tcp_path(&vless_xhttp_h2), VlessTcpPath::H2);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_path(&vless_mux), VlessTcpPath::Cool);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_path(&vless_h2), VlessTcpPath::Direct);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_path(&vless_vision), VlessTcpPath::Direct);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_path(&vless_xhttp), VlessTcpPath::Direct);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_path(&vless_xhttp_h2), VlessTcpPath::Direct);
        assert_eq!(ProxyTcpProfile::Configured.vless_tcp_mux_concurrency(&vless_mux), Some(8));
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_mux_concurrency(&vless_mux), Some(1));
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_mux_concurrency(&vless_vision), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_tcp_mux_concurrency(&vless_xhttp), None);
        assert_eq!(ProxyTcpProfile::Configured.vless_udp_mux_concurrency(4), 4);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_udp_mux_concurrency(4), 1);
        assert_eq!(ProxyTcpProfile::LossTolerant.vless_cool_idle_timeout(), Duration::from_secs(40));

        let dmit_like = VmessConfig {
            multiplex: VlessMultiplex::xray(8, 0, Udp443Policy::Allow),
            ..Default::default()
        };
        let bwg_like = VmessConfig::default();
        let bwg_ws_like = VmessConfig {
            transport: StreamTransportOptions {
                transport: "ws".to_owned(),
                ..Default::default()
            },
            multiplex: VlessMultiplex::Off,
            ..Default::default()
        };
        assert_eq!(ProxyTcpProfile::Configured.vmess_tcp_mux_concurrency(&dmit_like), Some(8));
        assert_eq!(ProxyTcpProfile::Configured.vmess_tcp_mux_concurrency(&bwg_like), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&dmit_like), Some(1));
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&bwg_like), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&bwg_ws_like), None);
        assert_eq!(ProxyTcpProfile::Configured.vmess_udp_path(&bwg_like, 443), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_path(&bwg_like, 443), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_path(&bwg_ws_like, 443), None);
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_path(&dmit_like, 443), Some(VmessUdpPath::CoolShared));
        assert_eq!(ProxyTcpProfile::LossTolerant.vmess_cool_idle_timeout(), Duration::from_secs(40));
    }
}
