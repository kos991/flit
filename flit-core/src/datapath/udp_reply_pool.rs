use super::{CREATES, HITS};
use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, LazyLock, Mutex, atomic::Ordering},
};

static POOL: LazyLock<Mutex<Pool>> = LazyLock::new(|| Mutex::new(Pool::new(256)));

struct Pool {
    sockets: HashMap<SocketAddr, (u64, Arc<UdpSocket>)>,
    clock: u64,
    limit: usize,
}

impl Pool {
    fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self {
            sockets: HashMap::new(),
            clock: 0,
            limit,
        }
    }

    fn reclaim(&mut self) -> bool {
        let Some((&key, _)) = self.sockets.iter().min_by_key(|(_, (tick, _))| tick) else {
            return false;
        };
        self.sockets.remove(&key);
        true
    }

    fn get(
        &mut self,
        source: SocketAddr,
        mut open: impl FnMut(SocketAddr) -> io::Result<UdpSocket>,
    ) -> io::Result<Arc<UdpSocket>> {
        self.clock = self.clock.wrapping_add(1);
        if let Some((tick, sock)) = self.sockets.get_mut(&source) {
            *tick = self.clock;
            HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(sock.clone());
        }
        if self.sockets.len() >= self.limit {
            self.reclaim();
        }
        let sock = match open(source) {
            Err(e)
                if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
                    && self.reclaim() =>
            {
                open(source)?
            }
            result => result?,
        };
        CREATES.fetch_add(1, Ordering::Relaxed);
        let sock = Arc::new(sock);
        self.sockets.insert(source, (self.clock, sock.clone()));
        Ok(sock)
    }
}

pub fn reply(data: &[u8], client: SocketAddr, source: SocketAddr) -> io::Result<usize> {
    let sock = POOL
        .lock()
        .unwrap()
        .get(source, crate::transparent::reply_socket)?;
    send_from(&sock, data, client, source)
}

// Specify the original IP explicitly, including on multihomed gateways.
// The bound transparent socket supplies the source port.
fn send_from(
    sock: &UdpSocket,
    data: &[u8],
    client: SocketAddr,
    source: SocketAddr,
) -> io::Result<usize> {
    use std::{
        mem::{size_of, zeroed},
        net::SocketAddr::V4,
        os::fd::AsRawFd,
    };
    let V4(source) = source else {
        return sock.send_to(data, client);
    };
    let addr = socket2::SockAddr::from(client);
    let mut control = [0usize; 8];
    let mut vec = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // Aligned ancillary storage holds one in_pktinfo, valid until sendmsg returns.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = addr.as_ptr().cast_mut().cast();
        msg.msg_namelen = addr.len();
        msg.msg_iov = &mut vec;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let size = size_of::<libc::in_pktinfo>() as u32;
        msg.msg_controllen = libc::CMSG_SPACE(size) as usize;
        assert!(msg.msg_controllen <= std::mem::size_of_val(&control));
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::IPPROTO_IP;
        (*hdr).cmsg_type = libc::IP_PKTINFO;
        (*hdr).cmsg_len = libc::CMSG_LEN(size) as usize;
        let pkt = libc::CMSG_DATA(hdr).cast::<libc::in_pktinfo>();
        (*pkt).ipi_spec_dst.s_addr = u32::from_ne_bytes(source.ip().octets());
        let n = libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

#[test]
fn reuse_evict_and_retry_on_fd_pressure() {
    let before = super::udp_snapshot();
    let mut pool = Pool::new(2);
    let [a, b, c] = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let open = |_| UdpSocket::bind("127.0.0.1:0");
    let first = pool.get(a, open).unwrap();
    pool.get(b, open).unwrap();
    assert!(Arc::ptr_eq(&first, &pool.get(a, open).unwrap()));
    pool.get(c, open).unwrap();
    assert!(!pool.sockets.contains_key(&b));
    let mut calls = 0;
    pool.get(b, |addr| {
        calls += 1;
        if calls == 1 {
            Err(io::Error::from_raw_os_error(libc::EMFILE))
        } else {
            open(addr)
        }
    })
    .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(pool.sockets.len(), 1);
    let after = super::udp_snapshot();
    assert_eq!(after.udp_reply_pool_hits - before.udp_reply_pool_hits, 1);
    assert_eq!(
        after.udp_reply_socket_creates - before.udp_reply_socket_creates,
        4
    );
}

#[test]
fn pktinfo_selects_reply_address() -> io::Result<()> {
    let tx = UdpSocket::bind("0.0.0.0:0")?;
    let rx = UdpSocket::bind("127.0.0.1:0")?;
    rx.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
    let src = SocketAddr::from(([127, 0, 0, 2], tx.local_addr()?.port()));
    send_from(&tx, b"ok", rx.local_addr()?, src)?;
    assert_eq!(rx.recv_from(&mut [0; 2])?, (2, src));
    Ok(())
}
