use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{io::Interest, net::TcpStream};

pub struct Pipe {
    read_end: OwnedFd,
    write_end: OwnedFd,
}

impl Pipe {
    pub fn new() -> io::Result<Self> {
        let mut descriptors = [-1; 2];
        if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe {
            Self {
                read_end: OwnedFd::from_raw_fd(descriptors[0]),
                write_end: OwnedFd::from_raw_fd(descriptors[1]),
            }
        })
    }

    pub async fn forward(
        &self,
        source: &TcpStream,
        destination: &TcpStream,
        count: impl Fn(u64),
    ) -> io::Result<()> {
        loop {
            let mut pending = source
                .async_io(Interest::READABLE, || {
                    splice(source.as_raw_fd(), self.write_end.as_raw_fd(), 64 * 1024)
                })
                .await?;
            if pending == 0 {
                // All bytes already reached the peer's send queue in this direction.
                if unsafe { libc::shutdown(destination.as_raw_fd(), libc::SHUT_WR) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                return Ok(());
            }
            while pending != 0 {
                let sent = destination
                    .async_io(Interest::WRITABLE, || {
                        splice(self.read_end.as_raw_fd(), destination.as_raw_fd(), pending)
                    })
                    .await?;
                if sent == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                pending -= sent;
                count(sent as u64);
            }
        }
    }
}

fn splice(source: RawFd, destination: RawFd, count: usize) -> io::Result<usize> {
    loop {
        let moved = unsafe {
            libc::splice(
                source,
                std::ptr::null_mut(),
                destination,
                std::ptr::null_mut(),
                count,
                libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
            )
        };
        if moved >= 0 {
            return Ok(moved as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub fn netns_cookie(socket: &impl AsRawFd) -> io::Result<u64> {
    let mut cookie = 0u64;
    let mut size = std::mem::size_of_val(&cookie) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &mut size,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cookie)
}

pub fn tcp_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind(address, Type::STREAM, Protocol::TCP)?;
    socket.listen(1024)?;
    Ok(socket.into())
}

pub fn udp_listener(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = open(address, Type::DGRAM, Protocol::UDP)?;
    let (level, option) = if address.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVORIGDSTADDR)
    };
    let enabled: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn open(address: SocketAddr, socket_type: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), socket_type, Some(protocol))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_only_v6(true)?;
        socket.set_ip_transparent_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn bind(address: SocketAddr, socket_type: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = open(address, socket_type, protocol)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

pub fn udp_reply(data: &[u8], client: SocketAddr, source: SocketAddr) -> io::Result<usize> {
    let socket = bind(source, Type::DGRAM, Protocol::UDP)?;
    socket.send_to(data, &client.into())
}

pub fn recv_udp(
    fd: libc::c_int,
    payload: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut buffer = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut buffer;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control);
    let (len, client) = unsafe {
        SockAddr::try_init(|storage, size| {
            msg.msg_name = storage.cast();
            msg.msg_namelen = *size;
            let len = libc::recvmsg(fd, &mut msg, 0);
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            *size = msg.msg_namelen;
            Ok(len as usize)
        })?
    };
    if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Ok(None);
    }
    let Some(client) = client.as_socket() else {
        return Ok(None);
    };

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let header = &*cmsg;
            let (level, kind, size) = if client.is_ipv4() {
                (
                    libc::IPPROTO_IP,
                    libc::IP_ORIGDSTADDR,
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            } else {
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_ORIGDSTADDR,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                )
            };
            if header.cmsg_level == level
                && header.cmsg_type == kind
                && header.cmsg_len >= libc::CMSG_LEN(size as _) as usize
            {
                let (_, destination) = SockAddr::try_init(|storage, addr_len| {
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        storage.cast::<u8>(),
                        size,
                    );
                    *addr_len = size as _;
                    Ok(())
                })?;
                return Ok(destination
                    .as_socket()
                    .map(|destination| (len, client, destination)));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn splice_delivers_payload_before_forwarding_fin() -> io::Result<()> {
        async fn pair() -> io::Result<(TcpStream, TcpStream)> {
            let listener = tokio::net::TcpListener::bind("[::1]:0").await?;
            let (peer, (relay, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            Ok((peer, relay))
        }
        let (mut client, relay_in) = pair().await?;
        let (mut server, relay_out) = pair().await?;
        let pipe = Pipe::new()?;
        let payload = vec![0x5a; 256 * 1024];
        let send = async {
            client.write_all(&payload).await?;
            client.shutdown().await
        };
        let recv = async {
            let mut buffer = Vec::new();
            server.read_to_end(&mut buffer).await?;
            Ok(buffer)
        };
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(send, pipe.forward(&relay_in, &relay_out, |_| {}), recv)
        })
        .await??;
        assert_eq!(result.2, payload);
        Ok(())
    }
}
