use socket2::SockAddr;
use std::{
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{io::Interest, net::UdpSocket};

pub const LIMIT: usize = 32;
pub const SLOT_BYTES: usize = 4096;
type Metadata = (usize, SocketAddr, SocketAddr);

static TOTAL_TRUNC_DROPS: AtomicU64 = AtomicU64::new(0);

pub fn total_trunc_drops() -> u64 {
    TOTAL_TRUNC_DROPS.load(Ordering::Relaxed)
}

pub struct ReceiveBatch {
    data: Vec<Vec<u8>>,
    meta: [Option<Metadata>; LIMIT],
    trunc_drops: AtomicU64,
}

impl ReceiveBatch {
    pub fn new() -> Self {
        Self {
            data: (0..LIMIT).map(|_| vec![0; SLOT_BYTES]).collect(),
            meta: [None; LIMIT],
            trunc_drops: AtomicU64::new(0),
        }
    }

    pub fn trunc_drops(&self) -> u64 {
        self.trunc_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn slot_bytes_total(&self) -> usize {
        self.data.iter().map(Vec::len).sum()
    }

    pub fn packet(&self, i: usize) -> Option<(&[u8], SocketAddr, SocketAddr)> {
        let (len, src, dst) = self.meta[i]?;
        Some((&self.data[i][..len], src, dst))
    }

    unsafe fn ingest_mmsg(
        &mut self,
        i: usize,
        m: &libc::mmsghdr,
        name: socket2::SockAddrStorage,
    ) -> io::Result<()> {
        let h = &m.msg_hdr;
        let msg_len = m.msg_len as usize;
        if (h.msg_flags & libc::MSG_TRUNC) != 0 || msg_len > SLOT_BYTES {
            self.trunc_drops.fetch_add(1, Ordering::Relaxed);
            TOTAL_TRUNC_DROPS.fetch_add(1, Ordering::Relaxed);
            self.meta[i] = None;
            return Ok(());
        }
        if let Some(src) = unsafe { SockAddr::new(name, h.msg_namelen) }.as_socket() {
            self.meta[i] = unsafe { crate::transparent::original_destination(h, src, msg_len)? };
        }
        Ok(())
    }

    pub fn receive(&mut self, fd: RawFd) -> io::Result<usize> {
        // Keep all pointer-bearing descriptors local to this synchronous syscall.
        // Each message owns disjoint aligned name, ancillary and payload storage.
        unsafe {
            let mut names: [socket2::SockAddrStorage; LIMIT] = zeroed();
            let mut controls = [[0usize; 32]; LIMIT];
            let mut vectors: [libc::iovec; LIMIT] = zeroed();
            let mut messages: [libc::mmsghdr; LIMIT] = zeroed();
            for (i, m) in messages.iter_mut().enumerate() {
                let h = &mut m.msg_hdr;
                vectors[i] = libc::iovec {
                    iov_base: self.data[i].as_mut_ptr().cast(),
                    iov_len: SLOT_BYTES,
                };
                h.msg_iov = &mut vectors[i];
                h.msg_iovlen = 1;
                h.msg_name = (&raw mut names[i]).cast();
                h.msg_namelen = size_of::<socket2::SockAddrStorage>() as _;
                h.msg_control = controls[i].as_mut_ptr().cast();
                h.msg_controllen = size_of::<[usize; 32]>();
            }
            let n = libc::recvmmsg(
                fd,
                messages.as_mut_ptr(),
                LIMIT as _,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            );
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            self.meta.fill(None);
            for (i, (m, name)) in messages.iter().zip(names).take(n as usize).enumerate() {
                self.ingest_mmsg(i, m, name)?;
            }
            Ok(n as usize)
        }
    }
}

fn send_some(fd: RawFd, packets: &[Vec<u8>], dst: SocketAddr) -> io::Result<usize> {
    let addr = SockAddr::from(dst);
    // sendmmsg only reads payloads and destination. The kernel writes msg_len.
    unsafe {
        let mut vectors: [libc::iovec; LIMIT] = zeroed();
        let mut messages: [libc::mmsghdr; LIMIT] = zeroed();
        let count = packets.len().min(LIMIT);
        for (i, p) in packets.iter().take(count).enumerate() {
            vectors[i] = libc::iovec {
                iov_base: p.as_ptr().cast_mut().cast(),
                iov_len: p.len(),
            };
            let h = &mut messages[i].msg_hdr;
            h.msg_iov = &mut vectors[i];
            h.msg_iovlen = 1;
            h.msg_name = addr.as_ptr().cast_mut().cast();
            h.msg_namelen = addr.len();
        }
        let n = libc::sendmmsg(fd, messages.as_mut_ptr(), count as _, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(n as usize)
    }
}

pub async fn send(sock: &UdpSocket, mut packets: &[Vec<u8>], dst: SocketAddr) -> io::Result<()> {
    while !packets.is_empty() {
        let n = match sock
            .async_io(Interest::WRITABLE, || {
                send_some(sock.as_raw_fd(), packets, dst)
            })
            .await
        {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        packets = &packets[n..];
    }
    Ok(())
}

#[tokio::test]
async fn loopback_preserves_datagrams_and_orig_dst() -> io::Result<()> {
    for host in ["127.0.0.1:0", "[::1]:0"] {
        let rx = std::net::UdpSocket::bind(host)?;
        let dst = rx.local_addr()?;
        let (level, opt) = if dst.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)
        };
        let enable = 1i32;
        assert_eq!(
            unsafe { libc::setsockopt(rx.as_raw_fd(), level, opt, (&raw const enable).cast(), 4) },
            0
        );
        let tx = UdpSocket::bind(host).await?;
        let packets = [vec![4, 5], vec![6; 2048]];
        send(&tx, &packets, dst).await?;
        let mut batch = ReceiveBatch::new();
        assert_eq!(batch.receive(rx.as_raw_fd())?, 2);
        for (i, p) in packets.iter().enumerate() {
            assert_eq!(batch.packet(i), Some((p.as_slice(), tx.local_addr()?, dst)));
        }
        assert_eq!(
            batch.receive(rx.as_raw_fd()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
fn hot_slab_dimensions_and_msg_trunc_drop() {
    assert_eq!(LIMIT, 32);
    assert_eq!(SLOT_BYTES, 4096);
    let mut batch = ReceiveBatch::new();
    assert_eq!(batch.slot_bytes_total(), 131_072);
    assert_eq!(batch.trunc_drops(), 0);

    let mut msg: libc::mmsghdr = unsafe { zeroed() };
    msg.msg_hdr.msg_flags = libc::MSG_TRUNC;
    msg.msg_len = 5000;
    let name: socket2::SockAddrStorage = unsafe { zeroed() };
    unsafe { batch.ingest_mmsg(0, &msg, name) }.unwrap();
    assert!(batch.packet(0).is_none());
    assert_eq!(batch.trunc_drops(), 1);
}

#[tokio::test]
async fn loopback_oversized_datagram_triggers_msg_trunc_drop() -> io::Result<()> {
    let rx = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let dst = rx.local_addr()?;
    let enable = 1i32;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                rx.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                (&raw const enable).cast(),
                4,
            )
        },
        0
    );
    let tx = UdpSocket::bind("127.0.0.1:0").await?;
    let packets = [vec![0xABu8; SLOT_BYTES + 256], vec![0xCDu8; 64]];
    send(&tx, &packets, dst).await?;
    let mut batch = ReceiveBatch::new();
    let count = batch.receive(rx.as_raw_fd())?;
    assert_eq!(count, 2);
    assert!(batch.packet(0).is_none());
    assert_eq!(batch.trunc_drops(), 1);
    assert_eq!(
        batch.packet(1),
        Some((packets[1].as_slice(), tx.local_addr()?, dst))
    );
    Ok(())
}
