//! What talks to the system: interfaces, name lookups, the raw socket that
//! sends, the packet socket that reads replies, and dropping privileges.

use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub addrs: Vec<Ipv4Addr>,
    pub mtu: usize,
}

/// The interfaces that are up, with their IPv4 addresses.
pub fn interfaces() -> io::Result<Vec<Interface>> {
    let mut list: Vec<Interface> = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills head with a list we free below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: cur is a node of the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_flags & libc::IFF_UP as u32 == 0 {
            continue;
        }
        // SAFETY: ifa_name is a NUL terminated string while the list lives.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let addr = if !ifa.ifa_addr.is_null()
            // SAFETY: ifa_addr points to a sockaddr; the family says which.
            && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET
        {
            // SAFETY: an AF_INET address is a sockaddr_in.
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
        } else {
            None
        };
        match list.iter_mut().find(|i| i.name == name) {
            Some(i) => i.addrs.extend(addr),
            None => list.push(Interface {
                index: index_of(&name).unwrap_or(0),
                mtu: mtu_of(&name).unwrap_or(1500),
                name,
                addrs: addr.into_iter().collect(),
            }),
        }
    }
    // SAFETY: head came from getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    list.sort_by_key(|i| i.index);
    Ok(list)
}

fn index_of(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    // SAFETY: c is a valid C string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

fn mtu_of(name: &str) -> Option<usize> {
    #[repr(C)]
    struct IfreqMtu {
        name: [libc::c_char; libc::IFNAMSIZ],
        mtu: libc::c_int,
        pad: [u8; 20],
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let mut req = IfreqMtu {
        name: [0; libc::IFNAMSIZ],
        mtu: 0,
        pad: [0; 20],
    };
    for (d, s) in req
        .name
        .iter_mut()
        .zip(name.bytes().take(libc::IFNAMSIZ - 1))
    {
        *d = s as libc::c_char;
    }
    // SAFETY: SIOCGIFMTU reads the name and writes the MTU in req.
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU as _, &mut req) };
    (rc == 0 && req.mtu > 0).then_some(req.mtu as usize)
}

/// The interface to send from: the one named (exactly, else the only one
/// whose name contains `wanted`), or the one holding `src`.
pub fn pick_interface(
    list: &[Interface],
    wanted: Option<&str>,
    src: Ipv4Addr,
) -> Result<Interface> {
    if let Some(w) = wanted {
        if let Some(i) = list.iter().find(|i| i.name == w) {
            return Ok(i.clone());
        }
        let matches: Vec<&Interface> = list.iter().filter(|i| i.name.contains(w)).collect();
        return match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => bail!("interface {w} not found or not up"),
            _ => bail!(
                "interface name {w} matches {}, give the whole name",
                matches
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    }
    if let Some(i) = list.iter().find(|i| i.addrs.contains(&src)) {
        return Ok(i.clone());
    }
    if let Some(i) = list.iter().find(|i| i.name == "lo") {
        return Ok(i.clone());
    }
    bail!("no interface has the address {src}; give one with -I")
}

/// The source address the kernel would use to reach `dst`. Connecting a
/// UDP socket picks the route without sending anything.
pub fn route_source(dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.connect((dst, 9))?;
    match s.local_addr()? {
        SocketAddr::V4(a) => Ok(*a.ip()),
        SocketAddr::V6(_) => Err(io::Error::other("no IPv4 route")),
    }
}

/// An IPv4 address, or the first IPv4 address of a name.
pub fn resolve(host: &str) -> Option<Ipv4Addr> {
    if let Ok(a) = host.parse() {
        return Some(a);
    }
    (host, 0).to_socket_addrs().ok()?.find_map(|a| match a {
        SocketAddr::V4(a) => Some(*a.ip()),
        SocketAddr::V6(_) => None,
    })
}

/// The name of an address, if it has one.
pub fn reverse(ip: Ipv4Addr) -> Option<String> {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: sin and host are valid for the lengths given.
    let rc = unsafe {
        libc::getnameinfo(
            &sin as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo wrote a NUL terminated string.
    Some(
        unsafe { CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// An IPPROTO_RAW socket: the kernel sends the IP header we build
/// (IP_HDRINCL), filling in only the checksum, the total length, and the id
/// when it's zero.
pub struct RawSocket {
    fd: OwnedFd,
}

impl RawSocket {
    pub fn open(device: Option<&str>) -> io::Result<RawSocket> {
        // SAFETY: plain socket(2) call.
        let fd = check(unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) })?;
        // SAFETY: fd is a new socket we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if let Some(dev) = device {
            // SAFETY: dev's bytes are valid for its length.
            check(unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    dev.as_ptr() as *const libc::c_void,
                    dev.len() as libc::socklen_t,
                )
            })?;
        }
        Ok(RawSocket { fd })
    }

    pub fn send(&self, packet: &[u8], dst: Ipv4Addr) -> io::Result<()> {
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(dst).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: packet and sin are valid for the lengths given.
        let rc = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &sin as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// An AF_PACKET socket that reads the IPv4 packets arriving on one
/// interface (without the link header), so replies are seen even when the
/// kernel also handles them.
pub struct PacketSocket {
    fd: OwnedFd,
}

const ETH_P_IP: u16 = 0x0800;

impl PacketSocket {
    pub fn open(index: u32) -> io::Result<PacketSocket> {
        let proto = ETH_P_IP.to_be();
        // SAFETY: plain socket(2) call.
        let fd =
            check(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, i32::from(proto)) })?;
        // SAFETY: fd is a new socket we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: an all zero sockaddr_ll is valid.
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto;
        sll.sll_ifindex = index as i32;
        // SAFETY: sll is valid for its size.
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sll as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        })?;
        Ok(PacketSocket { fd })
    }

    /// The next packet that arrives (not one we sent) within `timeout`.
    pub fn recv(&self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; 65536];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32;
            // SAFETY: pfd is one valid pollfd.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(e);
            }
            if rc == 0 {
                return Ok(None);
            }
            // SAFETY: an all zero sockaddr_ll is valid.
            let mut from: libc::sockaddr_ll = unsafe { mem::zeroed() };
            let mut len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: buf and from are valid for the lengths given.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut from as *mut _ as *mut libc::sockaddr,
                    &mut len,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                return Err(e);
            }
            if from.sll_pkttype == libc::PACKET_OUTGOING {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                continue;
            }
            buf.truncate(n as usize);
            return Ok(Some(buf));
        }
    }
}

/// Gives up root and every capability once the sockets are open.
pub fn drop_privileges() -> Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const CAP_VERSION_3: u32 = 0x2008_0522;

    let fail = |what: &str| anyhow::anyhow!("dropping {what}: {}", io::Error::last_os_error());
    // SAFETY: plain id syscalls with no pointers.
    unsafe {
        let gid = libc::getgid();
        if libc::getegid() != gid && libc::setresgid(gid, gid, gid) != 0 {
            return Err(fail("group privileges"));
        }
        let uid = libc::getuid();
        if libc::geteuid() != uid && libc::setresuid(uid, uid, uid) != 0 {
            return Err(fail("user privileges"));
        }
    }
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: header and data are valid capset(2) arguments for version 3.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
    if rc != 0 {
        return Err(fail("capabilities"));
    }
    Ok(())
}

/// Random bytes from the kernel.
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    // SAFETY: b is valid for 8 bytes.
    let n = unsafe { libc::getrandom(b.as_mut_ptr() as *mut libc::c_void, 8, 0) };
    if n != 8 {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        return t.as_nanos() as u64 ^ u64::from(std::process::id());
    }
    u64::from_ne_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, index: u32, addrs: &[Ipv4Addr]) -> Interface {
        Interface {
            name: name.into(),
            index,
            addrs: addrs.to_vec(),
            mtu: 1500,
        }
    }

    #[test]
    fn picks_interfaces() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let list = [
            iface("lo", 1, &[Ipv4Addr::LOCALHOST]),
            iface("probe0", 2, &[a]),
            iface("probe1", 3, &[]),
            iface("eth0", 4, &[]),
        ];
        let any = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(pick_interface(&list, Some("probe0"), any).unwrap().index, 2);
        assert_eq!(pick_interface(&list, Some("eth"), any).unwrap().index, 4);
        let e = pick_interface(&list, Some("probe"), any)
            .unwrap_err()
            .to_string();
        assert!(e.contains("probe0, probe1"), "{e}");
        assert!(pick_interface(&list, Some("nosuch0"), any).is_err());
        assert_eq!(pick_interface(&list, None, a).unwrap().name, "probe0");
        assert_eq!(pick_interface(&list, None, any).unwrap().name, "lo");
        assert!(pick_interface(&list[1..], None, any).is_err());
    }

    #[test]
    fn system_lookups() {
        assert_eq!(resolve("192.0.2.7"), Some(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(resolve("localhost"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(resolve("nosuch.invalid"), None);
        let lo = interfaces().unwrap();
        assert!(lo.iter().any(|i| i.addrs.contains(&Ipv4Addr::LOCALHOST)));
        assert_eq!(
            route_source(Ipv4Addr::LOCALHOST).unwrap(),
            Ipv4Addr::LOCALHOST
        );
        assert_ne!(random_u64(), random_u64());
        assert!(mtu_of("nosuch-if").is_none());
        assert!(index_of("nosuch-if").is_none());
        let _ = reverse(Ipv4Addr::LOCALHOST);
    }
}
