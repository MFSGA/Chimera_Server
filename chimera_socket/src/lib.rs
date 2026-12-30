//! Socket creation and platform-specific socket operations shared by the server.
//!
//! Callers retain ownership of sockets, listener lifecycles, configuration
//! validation, and the interpretation of custom socket options.

use std::net::SocketAddr;

#[cfg(target_os = "linux")]
use std::{
    io,
    mem::{self, MaybeUninit},
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd},
    ptr,
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Creates a nonblocking TCP socket with an optional interface binding.
#[inline]
pub fn new_tcp_socket(
    bind_interface: Option<String>,
    is_ipv6: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    new_tcp_socket_with_mptcp(bind_interface, is_ipv6, false)
}

/// Creates an Xray-style TCP listener socket before binding.
#[inline]
pub fn new_xray_tcp_listener_socket(
    bind_interface: Option<String>,
    is_ipv6: bool,
    multipath: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    let socket = new_tcp_socket_with_mptcp(bind_interface, is_ipv6, multipath)?;
    // Like Tokio's Unix TcpListener and Go's listener, allow an immediate
    // restart after server-initiated close leaves accepted sockets in TIME_WAIT.
    // SO_REUSEADDR has different semantics on Windows.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    #[cfg(any(
        target_os = "android",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos"
    ))]
    socket2::SockRef::from(&socket).set_reuse_port(true)?;
    Ok(socket)
}

/// Creates a TCP or, where supported, MPTCP socket before binding.
#[inline]
pub fn new_tcp_socket_with_mptcp(
    bind_interface: Option<String>,
    is_ipv6: bool,
    multipath: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    let tcp_socket = if multipath {
        #[cfg(target_os = "linux")]
        {
            let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
            let socket = Socket::new(
                domain,
                Type::STREAM,
                Some(Protocol::from(libc::IPPROTO_MPTCP)),
            )?;
            socket.set_nonblocking(true)?;
            let fd = socket.into_raw_fd();
            // SAFETY: ownership of a valid nonblocking TCP-compatible socket is
            // transferred exactly once into Tokio's TcpSocket wrapper.
            unsafe { tokio::net::TcpSocket::from_raw_fd(fd) }
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "tcpMptcp is currently supported only on Linux",
            ));
        }
    } else if is_ipv6 {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };

    if let Some(_interface) = bind_interface {
        #[cfg(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux"
        ))]
        tcp_socket.bind_device(Some(_interface.as_bytes()))?;

        #[cfg(not(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux"
        )))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "binding a TCP socket to an interface is not supported on this platform",
        ));
    }

    Ok(tcp_socket)
}

/// Creates a nonblocking UDP socket with the requested binding options.
///
/// # Panics
///
/// A requested interface binding panics on targets without a supported
/// implementation. Callers must validate that option for the target first.
pub fn new_socket2_udp_socket(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    reuse_port: bool,
) -> std::io::Result<socket2::Socket> {
    new_socket2_udp_socket_with_buffer_size(
        is_ipv6,
        bind_interface,
        bind_address,
        reuse_port,
        None,
    )
}

/// Creates a nonblocking UDP socket with an optional buffer size.
///
/// # Panics
///
/// A requested interface binding panics on targets without a supported
/// implementation. Callers must validate that option for the target first.
pub fn new_socket2_udp_socket_with_buffer_size(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    reuse_port: bool,
    buffer_size: Option<usize>,
) -> std::io::Result<socket2::Socket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    socket.set_nonblocking(true)?;

    // Set socket buffer sizes if specified.
    // This helps prevent packet drops during bursts for high-throughput connections.
    if let Some(size) = buffer_size {
        // Ignore errors - kernel may cap the value
        let _ = socket.set_recv_buffer_size(size);
        let _ = socket.set_send_buffer_size(size);
    }

    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        socket.set_reuse_port(true)?;

        #[cfg(any(not(unix), target_os = "solaris", target_os = "illumos"))]
        {
            // Xray treats SO_REUSEPORT as a no-op on platforms without a
            // supported implementation (including Windows). A single UDP
            // listener does not require it, so keep the listener available
            // instead of panicking on these targets.
        }
    }

    if let Some(ref _interface) = bind_interface {
        #[cfg(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux"
        ))]
        socket.bind_device(Some(_interface.as_bytes()))?;

        // This should be handled during config validation.
        #[cfg(not(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux"
        )))]
        panic!("Could not bind to device, unsupported platform.")
    }

    if let Some(bind_address) = bind_address {
        socket.bind(&SockAddr::from(bind_address))?;
    }

    Ok(socket)
}

#[cfg(target_os = "linux")]
/// Enables Linux ancillary messages carrying a UDP original destination.
pub fn enable_udp_original_destination(
    socket: &Socket,
    is_ipv6: bool,
) -> io::Result<()> {
    let (level, option) = if is_ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let enabled: libc::c_int = 1;
    // SAFETY: the file descriptor belongs to `socket`; `enabled` is a valid
    // integer socket-option payload for the duration of this call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            ptr::from_ref(&enabled).cast(),
            mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Receives a UDP datagram and its source and Linux original destination.
pub async fn recv_udp_with_original_destination(
    socket: &tokio::net::UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            recv_udp_with_original_destination_once(socket.as_raw_fd(), buffer)
        })
        .await
}

// recvmsg control headers must be aligned for libc::cmsghdr on this target.
#[cfg(target_os = "linux")]
#[repr(C)]
struct AlignedControlBuffer {
    _alignment: [libc::cmsghdr; 0],
    bytes: [MaybeUninit<u8>; 128],
}

#[cfg(target_os = "linux")]
fn recv_udp_with_original_destination_once(
    fd: RawFd,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut source: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut control = AlignedControlBuffer {
        _alignment: [],
        bytes: [MaybeUninit::uninit(); 128],
    };
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_name = ptr::from_mut(&mut source).cast();
    message.msg_namelen =
        mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = ptr::from_mut(&mut iov);
    message.msg_iovlen = 1;
    message.msg_control = control.bytes.as_mut_ptr().cast();
    message.msg_controllen = control.bytes.len() as _;

    // SAFETY: all pointers in `message` refer to live writable storage above.
    let length = unsafe { libc::recvmsg(fd, &mut message, 0) };
    if length == -1 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP original-destination control message was truncated",
        ));
    }

    let source_addr = socket_addr_from_storage(&source, message.msg_namelen)?;
    let original_destination = original_destination_from_message(&message)?;
    Ok((length as usize, source_addr, original_destination))
}

#[cfg(target_os = "linux")]
fn socket_addr_from_storage(
    storage: &libc::sockaddr_storage,
    length: libc::socklen_t,
) -> io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if length as usize >= mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and length establish a valid sockaddr_in layout.
            let address =
                unsafe { &*(ptr::from_ref(storage).cast::<libc::sockaddr_in>()) };
            Ok(socket_addr_from_v4(address))
        }
        libc::AF_INET6
            if length as usize >= mem::size_of::<libc::sockaddr_in6>() =>
        {
            // SAFETY: family and length establish a valid sockaddr_in6 layout.
            let address =
                unsafe { &*(ptr::from_ref(storage).cast::<libc::sockaddr_in6>()) };
            Ok(socket_addr_from_v6(address))
        }
        family => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("UDP recvmsg returned unsupported address family {family}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn original_destination_from_message(
    message: &libc::msghdr,
) -> io::Result<SocketAddr> {
    // SAFETY: CMSG_LEN only performs alignment arithmetic for these fixed
    // payload sizes and does not dereference pointers.
    let (ipv4_control_len, ipv6_control_len) = unsafe {
        (
            libc::CMSG_LEN(mem::size_of::<libc::sockaddr_in>() as u32) as usize,
            libc::CMSG_LEN(mem::size_of::<libc::sockaddr_in6>() as u32) as usize,
        )
    };
    // SAFETY: `message` was populated by recvmsg and remains valid while its
    // control buffer is alive in the caller.
    let mut control = unsafe { libc::CMSG_FIRSTHDR(message) };
    while !control.is_null() {
        // SAFETY: CMSG_FIRSTHDR/CMSG_NXTHDR only return headers within message.
        let header = unsafe { &*control };
        if header.cmsg_level == libc::SOL_IP
            && header.cmsg_type == libc::IP_ORIGDSTADDR
            && (header.cmsg_len as usize) >= ipv4_control_len
        {
            // SAFETY: the length check guarantees a complete sockaddr_in.
            let address = unsafe {
                ptr::read_unaligned(
                    libc::CMSG_DATA(control).cast::<libc::sockaddr_in>(),
                )
            };
            return Ok(socket_addr_from_v4(&address));
        }
        if header.cmsg_level == libc::SOL_IPV6
            && header.cmsg_type == libc::IPV6_ORIGDSTADDR
            && (header.cmsg_len as usize) >= ipv6_control_len
        {
            // SAFETY: the length check guarantees a complete sockaddr_in6.
            let address = unsafe {
                ptr::read_unaligned(
                    libc::CMSG_DATA(control).cast::<libc::sockaddr_in6>(),
                )
            };
            return Ok(socket_addr_from_v6(&address));
        }
        // SAFETY: `control` came from this message and remains within it.
        control = unsafe { libc::CMSG_NXTHDR(message, control) };
    }

    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "UDP original destination is unavailable",
    ))
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Configures TCP keepalive on a borrowed socket file descriptor.
pub fn configure_tcp_keepalive(
    fd: std::os::fd::RawFd,
    idle_secs: i32,
    interval_secs: i32,
) -> std::io::Result<()> {
    let enabled = i32::from(idle_secs > 0 || interval_secs > 0);
    set_socket_option_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, enabled)?;
    if enabled == 0 {
        return Ok(());
    }
    if idle_secs > 0 {
        set_socket_option_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle_secs)?;
    }
    if interval_secs > 0 {
        set_socket_option_int(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            interval_secs,
        )?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Configures the Linux TCP user timeout on a borrowed socket descriptor.
pub fn configure_tcp_user_timeout(
    fd: std::os::fd::RawFd,
    timeout_ms: i32,
) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, timeout_ms)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Configures the TCP receive-window clamp on a borrowed socket descriptor.
pub fn configure_tcp_window_clamp(
    fd: std::os::fd::RawFd,
    value: i32,
) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, value)
}

#[cfg(target_os = "linux")]
/// Configures the Linux socket mark on a borrowed descriptor.
pub fn configure_socket_mark(
    fd: std::os::fd::RawFd,
    value: i32,
) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::SOL_SOCKET, libc::SO_MARK, value)
}

#[cfg(target_os = "linux")]
/// Enables Linux IP transparent mode on a borrowed socket descriptor.
pub fn configure_ip_transparent(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Configures TCP Fast Open on a borrowed socket descriptor.
pub fn configure_tcp_fast_open(
    fd: std::os::fd::RawFd,
    value: i32,
) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::SOL_TCP, libc::TCP_FASTOPEN, value)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Restricts a borrowed IPv6 socket to IPv6.
pub fn configure_ipv6_only(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Configures the TCP maximum segment size on a borrowed socket descriptor.
pub fn configure_tcp_max_seg(
    fd: std::os::fd::RawFd,
    value: i32,
) -> std::io::Result<()> {
    set_socket_option_int(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, value)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
/// Sets an integer socket option on a borrowed file descriptor.
///
/// The descriptor remains owned by the caller and must refer to the intended socket.
pub fn set_socket_option_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: `fd` is borrowed and `value` is a valid integer socket option
    // payload for the duration of this call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Selects Linux TCP congestion control on a borrowed socket descriptor.
pub fn set_tcp_congestion(fd: RawFd, congestion: &str) -> io::Result<()> {
    if congestion.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP congestion-control name contains NUL",
        ));
    }
    let value = congestion.as_bytes();
    // SAFETY: `value` remains alive for the duration of setsockopt and points
    // to exactly the byte string expected by TCP_CONGESTION.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const TCP_BRUTAL_PARAMS: libc::c_int = 23_301;

#[cfg(target_os = "linux")]
fn tcp_brutal_params_bytes(
    rate_bytes_per_sec: u64,
    cwnd_gain: u32,
    group_id: u64,
) -> [u8; 20] {
    let mut value = [0_u8; 20];
    value[0..8].copy_from_slice(&rate_bytes_per_sec.to_ne_bytes());
    value[8..12].copy_from_slice(&cwnd_gain.to_ne_bytes());
    value[12..20].copy_from_slice(&group_id.to_ne_bytes());
    value
}

#[cfg(target_os = "linux")]
/// Configures Linux TCP Brutal v2 parameters on a borrowed socket descriptor.
pub fn set_tcp_brutal_params(
    fd: RawFd,
    rate_bytes_per_sec: u64,
    cwnd_gain: u32,
    group_id: u64,
) -> io::Result<()> {
    let value = tcp_brutal_params_bytes(rate_bytes_per_sec, cwnd_gain, group_id);
    // TCP Brutal v2 uses a packed 20-byte native-endian ABI:
    // u64 rate, u32 cwnd_gain, u64 group_id.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Derives the TCP Brutal group from an inbound and peer address.
pub fn tcp_brutal_group_id(listener: SocketAddr, peer: SocketAddr) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    fn mix(mut hash: u64, bytes: &[u8]) -> u64 {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash
    }

    fn mix_ip(hash: u64, ip: std::net::IpAddr) -> u64 {
        match ip {
            std::net::IpAddr::V4(ip) => mix(mix(hash, &[4]), &ip.octets()),
            std::net::IpAddr::V6(ip) => mix(mix(hash, &[6]), &ip.octets()),
        }
    }

    let mut hash = mix(FNV_OFFSET, b"chimera-tcp-brutal-v2");
    hash = mix_ip(hash, listener.ip());
    hash = mix(hash, &listener.port().to_be_bytes());
    hash = mix_ip(hash, peer.ip());
    if hash == 0 { 1 } else { hash }
}

#[cfg(target_os = "linux")]
fn socket_addr_from_v4(address: &libc::sockaddr_in) -> SocketAddr {
    SocketAddr::new(
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).into(),
        u16::from_be(address.sin_port),
    )
}

#[cfg(target_os = "linux")]
fn socket_addr_from_v6(address: &libc::sockaddr_in6) -> SocketAddr {
    SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::from(address.sin6_addr.s6_addr),
        u16::from_be(address.sin6_port),
        address.sin6_flowinfo,
        address.sin6_scope_id,
    ))
}

#[cfg(test)]
mod portable_tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::{new_socket2_udp_socket, new_xray_tcp_listener_socket};

    #[tokio::test]
    async fn tcp_listener_and_udp_socket_bind_loopback() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let tcp = new_xray_tcp_listener_socket(None, false, false)
            .expect("create TCP listener socket");
        #[cfg(unix)]
        assert!(tcp.reuseaddr().expect("TCP address reuse"));
        tcp.bind(address).expect("bind TCP listener socket");
        let listener = tcp.listen(16).expect("listen on TCP socket");
        assert_ne!(listener.local_addr().expect("TCP local address").port(), 0);

        let udp = new_socket2_udp_socket(false, None, Some(address), true)
            .expect("bind UDP socket");
        assert_ne!(
            udp.local_addr()
                .expect("UDP local address")
                .as_socket()
                .expect("UDP IP socket address")
                .port(),
            0
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod original_destination_tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        time::Duration,
    };

    use tokio::{net::UdpSocket, time::timeout};

    use super::*;

    fn tokio_udp_socket(socket: Socket) -> UdpSocket {
        let socket: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(socket).expect("convert nonblocking UDP socket")
    }

    #[test]
    fn control_buffer_has_cmsg_alignment_and_expected_capacity() {
        let control = AlignedControlBuffer {
            _alignment: [],
            bytes: [MaybeUninit::uninit(); 128],
        };
        assert_eq!(control.bytes.len(), 128);
        assert_eq!(
            control
                .bytes
                .as_ptr()
                .align_offset(std::mem::align_of::<libc::cmsghdr>()),
            0
        );
    }

    #[test]
    fn brutal_group_is_shared_by_peer_ip_on_one_inbound() {
        let listener = SocketAddr::from((Ipv4Addr::LOCALHOST, 1234));
        let first = SocketAddr::from(([203, 0, 113, 7], 40000));
        let second = SocketAddr::from(([203, 0, 113, 7], 50000));
        let other_listener = SocketAddr::from((Ipv4Addr::LOCALHOST, 9443));

        assert_eq!(
            tcp_brutal_group_id(listener, first),
            tcp_brutal_group_id(listener, second)
        );
        assert_ne!(
            tcp_brutal_group_id(listener, first),
            tcp_brutal_group_id(other_listener, first)
        );
        assert_ne!(tcp_brutal_group_id(listener, first), 0);
    }

    #[test]
    fn brutal_v2_params_use_packed_native_endian_layout() {
        let value = tcp_brutal_params_bytes(18_750_000, 20, 0x0102_0304_0506_0708);
        assert_eq!(&value[0..8], &18_750_000_u64.to_ne_bytes());
        assert_eq!(&value[8..12], &20_u32.to_ne_bytes());
        assert_eq!(&value[12..20], &0x0102_0304_0506_0708_u64.to_ne_bytes());
    }

    #[tokio::test]
    async fn recvmsg_returns_source_and_original_destination() {
        let socket = new_socket2_udp_socket(
            false,
            None,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            false,
        )
        .expect("bind original-destination UDP socket");
        enable_udp_original_destination(&socket, false)
            .expect("enable IP_RECVORIGDSTADDR");
        let listener_addr = socket
            .local_addr()
            .expect("read UDP listener address")
            .as_socket()
            .expect("UDP listener must use IP address");
        let listener = tokio_udp_socket(socket);
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP client");
        let client_addr = client.local_addr().expect("read UDP client address");
        client
            .send_to(b"original-dst", listener_addr)
            .await
            .expect("send UDP test datagram");

        let mut buffer = [0u8; 64];
        let (length, source, original_destination) = timeout(
            Duration::from_secs(1),
            recv_udp_with_original_destination(&listener, &mut buffer),
        )
        .await
        .expect("original-destination receive timed out")
        .expect("receive UDP original destination");

        assert_eq!(&buffer[..length], b"original-dst");
        assert_eq!(source, client_addr);
        assert_eq!(original_destination, listener_addr);
    }

    #[tokio::test]
    async fn recvmsg_returns_ipv6_original_destination() {
        let socket = match new_socket2_udp_socket(
            true,
            None,
            Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))),
            false,
        ) {
            Ok(socket) => socket,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(error) => panic!("bind IPv6 original-destination socket: {error}"),
        };
        enable_udp_original_destination(&socket, true)
            .expect("enable IPV6_RECVORIGDSTADDR");
        let listener_addr = socket
            .local_addr()
            .expect("read IPv6 UDP listener address")
            .as_socket()
            .expect("IPv6 UDP listener must use IP address");
        let listener = tokio_udp_socket(socket);
        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .expect("bind IPv6 UDP client");
        let client_addr = client.local_addr().expect("read IPv6 UDP client address");
        client
            .send_to(b"ipv6-original-dst", listener_addr)
            .await
            .expect("send IPv6 UDP test datagram");

        let mut buffer = [0u8; 64];
        let (length, source, original_destination) = timeout(
            Duration::from_secs(1),
            recv_udp_with_original_destination(&listener, &mut buffer),
        )
        .await
        .expect("IPv6 original-destination receive timed out")
        .expect("receive IPv6 UDP original destination");

        assert_eq!(&buffer[..length], b"ipv6-original-dst");
        assert_eq!(source, client_addr);
        assert_eq!(original_destination, listener_addr);
    }

    #[tokio::test]
    async fn recvmsg_without_socket_option_reports_missing_original_destination() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP socket without original-destination option");
        let listener_addr =
            listener.local_addr().expect("read UDP listener address");
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP client");
        client
            .send_to(b"no-option", listener_addr)
            .await
            .expect("send UDP test datagram");

        let mut buffer = [0u8; 64];
        let error = timeout(
            Duration::from_secs(1),
            recv_udp_with_original_destination(&listener, &mut buffer),
        )
        .await
        .expect("missing-option receive timed out")
        .expect_err("missing original-destination option must fail");
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    }
}
