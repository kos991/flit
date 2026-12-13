use socket2::SockAddr;
use std::{
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
};
use tokio::{io::Interest, net::UdpSocket};

pub const LIMIT: usize = 16;
type Metadata = (usize, SocketAddr, SocketAddr);

pub struct ReceiveBatch {
    data: Vec<Vec<u8>>,
    meta: [Option<Metadata>; LIMIT],
}

impl ReceiveBatch {
    pub fn new() -> Self {
        Self {
            data: (0..LIMIT).map(|_| vec![0; 65536]).collect(),
            meta: [None; LIMIT],
        }
    }

    pub fn packet(&self, i: usize) -> Option<(&[u8], SocketAddr, SocketAddr)> {
        let (len, src, dst) = self.meta[i]?;
        Some((&self.data[i][..len], src, dst))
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
                    iov_len: 65536,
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
                let h = &m.msg_hdr;
                if let Some(src) = SockAddr::new(name, h.msg_namelen).as_socket() {
                    self.meta[i] =
                        crate::transparent::original_destination(h, src, m.msg_len as usize)?;
                }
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
