//! Building and parsing IPv4, TCP, UDP and ICMP headers (RFC 791, 793, 768
//! and 792), and the Internet checksum (RFC 1071).

use std::net::Ipv4Addr;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;
/// The two bits above URG, which hping3 calls X and Y.
pub const XMAS: u8 = 0x40;
pub const YMAS: u8 = 0x80;

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_UNREACH: u8 = 3;
pub const ICMP_SOURCE_QUENCH: u8 = 4;
pub const ICMP_REDIRECT: u8 = 5;
pub const ICMP_ECHO: u8 = 8;
pub const ICMP_TIME_EXCEEDED: u8 = 11;
pub const ICMP_PARAM_PROB: u8 = 12;
pub const ICMP_TIMESTAMP: u8 = 13;
pub const ICMP_TIMESTAMP_REPLY: u8 = 14;
pub const ICMP_ADDRESS: u8 = 17;
pub const ICMP_ADDRESS_REPLY: u8 = 18;

pub const IP_HEADER_LEN: usize = 20;
pub const TCP_HEADER_LEN: usize = 20;
pub const UDP_HEADER_LEN: usize = 8;
pub const ICMP_HEADER_LEN: usize = 8;

/// Adds 16 bit big endian words to a running one's complement sum.
fn add_words(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The Internet checksum of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    fold(add_words(0, data))
}

/// The TCP or UDP checksum of `segment` (with its checksum field zero), with
/// the IPv4 pseudo header.
pub fn pseudo_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = add_words(0, &src.octets());
    sum = add_words(sum, &dst.octets());
    sum += u32::from(proto);
    sum += segment.len() as u32;
    fold(add_words(sum, segment))
}

/// The fields of an IPv4 header to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpFields {
    pub tos: u8,
    pub id: u16,
    pub ttl: u8,
    pub proto: u8,
    pub df: bool,
    pub mf: bool,
    /// Fragment offset in 8 byte units.
    pub frag_off: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// IP options, padded to a multiple of 4 bytes.
    pub options: Vec<u8>,
}

impl IpFields {
    pub fn header_len(&self) -> usize {
        IP_HEADER_LEN + self.options.len()
    }
}

/// An IPv4 packet with `payload`, its header checksum filled in.
pub fn build_ipv4(f: &IpFields, payload: &[u8]) -> Vec<u8> {
    let hlen = f.header_len();
    let total = hlen + payload.len();
    let mut p = Vec::with_capacity(total);
    p.push(0x40 | (hlen / 4) as u8);
    p.push(f.tos);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&f.id.to_be_bytes());
    let mut frag = f.frag_off & 0x1fff;
    if f.df {
        frag |= 0x4000;
    }
    if f.mf {
        frag |= 0x2000;
    }
    p.extend_from_slice(&frag.to_be_bytes());
    p.push(f.ttl);
    p.push(f.proto);
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&f.src.octets());
    p.extend_from_slice(&f.dst.octets());
    p.extend_from_slice(&f.options);
    let sum = checksum(&p[..hlen]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// Splits `payload` into IPv4 fragments carrying at most `size` bytes each
/// (rounded down to a multiple of 8, at least 8). Options go in every
/// fragment, as hping3 does.
pub fn fragment(f: &IpFields, payload: &[u8], size: usize) -> Vec<Vec<u8>> {
    let size = (size / 8).max(1) * 8;
    if payload.len() <= size {
        return vec![build_ipv4(f, payload)];
    }
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = payload.chunks(size).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let mut g = f.clone();
        g.frag_off = f.frag_off + (i * size / 8) as u16;
        g.mf = f.mf || i + 1 < chunks.len();
        out.push(build_ipv4(&g, chunk));
    }
    out
}

/// The record route option (RFC 791) with room for nine addresses, padded
/// with an end of options byte.
pub fn record_route_option() -> Vec<u8> {
    let mut o = vec![7, 39, 4];
    o.resize(39, 0);
    o.push(0);
    o
}

/// The fields of a TCP header to send.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpFields {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub win: u16,
    pub urp: u16,
    /// A data offset to put in the header in place of the real one (-O).
    pub data_off: Option<u8>,
    pub mss: Option<u16>,
    /// TSval and TSecr for the timestamp option.
    pub timestamp: Option<(u32, u32)>,
}

/// A TCP segment with `data`. With `bad_sum` the checksum is off by one.
pub fn build_tcp(
    f: &TcpFields,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    data: &[u8],
    bad_sum: bool,
) -> Vec<u8> {
    let mut opts = Vec::new();
    if let Some(mss) = f.mss {
        opts.extend_from_slice(&[2, 4]);
        opts.extend_from_slice(&mss.to_be_bytes());
    }
    if let Some((val, ecr)) = f.timestamp {
        opts.extend_from_slice(&[1, 1, 8, 10]);
        opts.extend_from_slice(&val.to_be_bytes());
        opts.extend_from_slice(&ecr.to_be_bytes());
    }
    let hlen = TCP_HEADER_LEN + opts.len();
    let off = f.data_off.unwrap_or((hlen / 4) as u8);
    let mut s = Vec::with_capacity(hlen + data.len());
    s.extend_from_slice(&f.sport.to_be_bytes());
    s.extend_from_slice(&f.dport.to_be_bytes());
    s.extend_from_slice(&f.seq.to_be_bytes());
    s.extend_from_slice(&f.ack.to_be_bytes());
    s.push(off << 4);
    s.push(f.flags);
    s.extend_from_slice(&f.win.to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(&f.urp.to_be_bytes());
    s.extend_from_slice(&opts);
    s.extend_from_slice(data);
    let mut sum = pseudo_checksum(src, dst, PROTO_TCP, &s);
    if bad_sum {
        sum = sum.wrapping_add(1);
    }
    s[16..18].copy_from_slice(&sum.to_be_bytes());
    s
}

/// A UDP datagram with `data`. With `bad_sum` the checksum is off by one.
pub fn build_udp(
    sport: u16,
    dport: u16,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    data: &[u8],
    bad_sum: bool,
) -> Vec<u8> {
    let len = (UDP_HEADER_LEN + data.len()) as u16;
    let mut s = Vec::with_capacity(len as usize);
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&len.to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(data);
    let mut sum = pseudo_checksum(src, dst, PROTO_UDP, &s);
    // Zero means "no checksum" in UDP, so a real zero is sent as all ones.
    if sum == 0 {
        sum = 0xffff;
    }
    if bad_sum {
        sum = sum.wrapping_add(1);
    }
    s[6..8].copy_from_slice(&sum.to_be_bytes());
    s
}

/// An ICMP message: type, code, the 4 bytes after the checksum (`rest`,
/// the id and sequence for echo) and `body`.
pub fn build_icmp(typ: u8, code: u8, rest: [u8; 4], body: &[u8], bad_sum: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(ICMP_HEADER_LEN + body.len());
    m.push(typ);
    m.push(code);
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&rest);
    m.extend_from_slice(body);
    let mut sum = checksum(&m);
    if bad_sum {
        sum = sum.wrapping_add(1);
    }
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    m
}

/// The id and sequence number as the 4 bytes after an ICMP checksum.
pub fn id_seq(id: u16, seq: u16) -> [u8; 4] {
    let [a, b] = id.to_be_bytes();
    let [c, d] = seq.to_be_bytes();
    [a, b, c, d]
}

/// A parsed IPv4 header and the bytes after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4<'a> {
    pub tos: u8,
    pub total_len: u16,
    pub id: u16,
    pub df: bool,
    pub mf: bool,
    pub frag_off: u16,
    pub ttl: u8,
    pub proto: u8,
    pub sum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub options: &'a [u8],
    /// The payload, cut to the total length when the frame is padded. A
    /// truncated packet (as quoted in ICMP errors) keeps what there is.
    pub payload: &'a [u8],
}

fn addr(b: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub fn parse_ipv4(b: &[u8]) -> Option<Ipv4<'_>> {
    if b.len() < IP_HEADER_LEN || b[0] >> 4 != 4 {
        return None;
    }
    let hlen = usize::from(b[0] & 0x0f) * 4;
    if hlen < IP_HEADER_LEN || b.len() < hlen {
        return None;
    }
    let total_len = be16(&b[2..]);
    let end = usize::from(total_len).clamp(hlen, b.len());
    let frag = be16(&b[6..]);
    Some(Ipv4 {
        tos: b[1],
        total_len,
        id: be16(&b[4..]),
        df: frag & 0x4000 != 0,
        mf: frag & 0x2000 != 0,
        frag_off: frag & 0x1fff,
        ttl: b[8],
        proto: b[9],
        sum: be16(&b[10..]),
        src: addr(&b[12..]),
        dst: addr(&b[16..]),
        options: &b[IP_HEADER_LEN..hlen],
        payload: &b[hlen..end],
    })
}

/// The addresses recorded in a record route option, if there is one.
pub fn record_route(options: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => return None,
            1 => i += 1,
            kind => {
                let len = usize::from(*options.get(i + 1)?);
                if len < 2 || i + len > options.len() {
                    return None;
                }
                if kind == 7 && len >= 3 {
                    let ptr = usize::from(options[i + 2]);
                    let used = ptr.saturating_sub(4).min(len - 3) / 4;
                    let data = &options[i + 3..i + len];
                    return Some((0..used).map(|n| addr(&data[n * 4..])).collect());
                }
                i += len;
            }
        }
    }
    None
}

/// A parsed TCP header. Only the first 8 bytes are needed (ports and
/// sequence number), as in a quoted packet; the rest is zero when missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tcp {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_off: u8,
    pub flags: u8,
    pub win: u16,
    pub sum: u16,
    pub urp: u16,
    /// TSval from the timestamp option.
    pub tsval: Option<u32>,
}

pub fn parse_tcp(b: &[u8]) -> Option<Tcp> {
    if b.len() < 8 {
        return None;
    }
    let mut t = Tcp {
        sport: be16(b),
        dport: be16(&b[2..]),
        seq: be32(&b[4..]),
        ..Tcp::default()
    };
    if b.len() >= TCP_HEADER_LEN {
        t.ack = be32(&b[8..]);
        t.data_off = b[12] >> 4;
        t.flags = b[13];
        t.win = be16(&b[14..]);
        t.sum = be16(&b[16..]);
        t.urp = be16(&b[18..]);
        let hlen = (usize::from(t.data_off) * 4).min(b.len());
        t.tsval = tcp_timestamp(b.get(TCP_HEADER_LEN..hlen).unwrap_or(&[]));
    }
    Some(t)
}

fn tcp_timestamp(opts: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => return None,
            1 => i += 1,
            kind => {
                let len = usize::from(*opts.get(i + 1)?);
                if len < 2 || i + len > opts.len() {
                    return None;
                }
                if kind == 8 && len == 10 {
                    return Some(be32(&opts[i + 2..]));
                }
                i += len;
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udp {
    pub sport: u16,
    pub dport: u16,
}

pub fn parse_udp(b: &[u8]) -> Option<Udp> {
    (b.len() >= 4).then(|| Udp {
        sport: be16(b),
        dport: be16(&b[2..]),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmp<'a> {
    pub typ: u8,
    pub code: u8,
    pub sum: u16,
    pub id: u16,
    pub seq: u16,
    /// What follows the first 8 bytes: the quoted packet for errors, the
    /// timestamps or the mask for those replies, else the echoed data.
    pub body: &'a [u8],
}

pub fn parse_icmp(b: &[u8]) -> Option<Icmp<'_>> {
    (b.len() >= ICMP_HEADER_LEN).then(|| Icmp {
        typ: b[0],
        code: b[1],
        sum: be16(&b[2..]),
        id: be16(&b[4..]),
        seq: be16(&b[6..]),
        body: &b[ICMP_HEADER_LEN..],
    })
}

/// Whether an ICMP type is an error that quotes the packet it is about.
pub fn is_icmp_error(typ: u8) -> bool {
    matches!(
        typ,
        ICMP_UNREACH | ICMP_SOURCE_QUENCH | ICMP_REDIRECT | ICMP_TIME_EXCEEDED | ICMP_PARAM_PROB
    )
}

/// The ICMP timestamps (originate, receive, transmit) after the header.
pub fn icmp_timestamps(body: &[u8]) -> Option<(u32, u32, u32)> {
    (body.len() >= 12).then(|| (be32(body), be32(&body[4..]), be32(&body[8..])))
}

/// TCP flags in hping3's order, as in "flags=SA" and "S set".
pub fn flags_str(flags: u8) -> String {
    [
        (RST, 'R'),
        (SYN, 'S'),
        (ACK, 'A'),
        (FIN, 'F'),
        (PSH, 'P'),
        (URG, 'U'),
        (XMAS, 'X'),
        (YMAS, 'Y'),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, c)| *c)
    .collect()
}

/// TCP flags as the 8 columns of the scan table, a dot for each bit unset.
pub fn scan_flags(flags: u8) -> String {
    [
        (FIN, 'F'),
        (SYN, 'S'),
        (RST, 'R'),
        (PSH, 'P'),
        (ACK, 'A'),
        (URG, 'U'),
        (XMAS, 'X'),
        (YMAS, 'Y'),
    ]
    .iter()
    .map(|(bit, c)| if flags & bit != 0 { *c } else { '.' })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    /// An ICMP echo reply as hping3 -j dumped it, with a signature and 'X'
    /// padding.
    const ECHO_REPLY: &str = "4500 0030 01dd 0000 4001 f4e4 c000 020a
        c000 0201 0000 1335 8f70 0000 5349 474e
        5858 5858 5858 5858 5858 5858 5858 5858";

    /// An ICMP port unreachable quoting a UDP probe from 192.0.2.1:1268.
    const PORT_UNREACH: &str = "45c0 0038 9ed6 0000 4001 5723 c000 020a
        c000 0201 0303 8122 0000 0000 4500 001c
        a3d3 0000 4011 52f2 c000 0201 c000 020a
        04f4 0035 0008 76a9";

    #[test]
    fn checksum_of_known_packets_is_zero() {
        for p in [ECHO_REPLY, PORT_UNREACH] {
            let b = hex(p);
            assert_eq!(checksum(&b[..20]), 0, "IP header");
            assert_eq!(checksum(&b[20..]), 0, "ICMP");
        }
        // The quoted UDP probe has a valid checksum too.
        let b = hex(PORT_UNREACH);
        let ip = parse_ipv4(&b).unwrap();
        let icmp = parse_icmp(ip.payload).unwrap();
        let inner = parse_ipv4(icmp.body).unwrap();
        assert_eq!(
            pseudo_checksum(inner.src, inner.dst, PROTO_UDP, inner.payload),
            0
        );
    }

    #[test]
    fn checksum_rfc1071_example() {
        // RFC 1071 section 3: the sum of these words is ddf2, so the
        // checksum is its complement.
        let b = hex("0001 f203 f4f5 f6f7");
        assert_eq!(checksum(&b), !0xddf2);
        // An odd length is padded with a zero byte.
        assert_eq!(checksum(&[0xab]), !0xab00);
        assert_eq!(checksum(&[]), 0xffff);
    }

    #[test]
    fn parses_an_echo_reply() {
        let b = hex(ECHO_REPLY);
        let ip = parse_ipv4(&b).unwrap();
        assert_eq!(ip.total_len, 48);
        assert_eq!(ip.id, 0x01dd);
        assert!(!ip.df && !ip.mf);
        assert_eq!((ip.ttl, ip.proto), (64, PROTO_ICMP));
        assert_eq!((ip.src, ip.dst), (B, A));
        let icmp = parse_icmp(ip.payload).unwrap();
        assert_eq!((icmp.typ, icmp.code, icmp.id, icmp.seq), (0, 0, 0x8f70, 0));
        assert_eq!(&icmp.body[..4], b"SIGN");
        assert_eq!(icmp.body.len(), 20);
    }

    #[test]
    fn rebuilds_the_echo_reply_byte_for_byte() {
        let mut body = b"SIGN".to_vec();
        body.resize(20, b'X');
        let icmp = build_icmp(ICMP_ECHO_REPLY, 0, id_seq(0x8f70, 0), &body, false);
        let f = IpFields {
            tos: 0,
            id: 0x01dd,
            ttl: 64,
            proto: PROTO_ICMP,
            df: false,
            mf: false,
            frag_off: 0,
            src: B,
            dst: A,
            options: vec![],
        };
        assert_eq!(build_ipv4(&f, &icmp), hex(ECHO_REPLY));
    }

    #[test]
    fn rebuilds_the_quoted_udp_probe() {
        let b = hex(PORT_UNREACH);
        let udp = build_udp(1268, 53, A, B, &[], false);
        assert_eq!(udp, b[48..56]);
        let ip = parse_ipv4(&b).unwrap();
        assert_eq!(ip.tos, 0xc0);
        let icmp = parse_icmp(ip.payload).unwrap();
        assert!(is_icmp_error(icmp.typ));
        assert_eq!((icmp.typ, icmp.code), (ICMP_UNREACH, 3));
        let inner = parse_ipv4(icmp.body).unwrap();
        assert_eq!(inner.proto, PROTO_UDP);
        let u = parse_udp(inner.payload).unwrap();
        assert_eq!((u.sport, u.dport), (1268, 53));
    }

    #[test]
    fn tcp_header_and_options() {
        let f = TcpFields {
            sport: 1234,
            dport: 80,
            seq: 0x01020304,
            ack: 5,
            flags: SYN,
            win: 64,
            mss: Some(1460),
            timestamp: Some((7, 0)),
            ..TcpFields::default()
        };
        let s = build_tcp(&f, A, B, b"hi", false);
        assert_eq!(s.len(), 20 + 4 + 12 + 2);
        assert_eq!(s[12] >> 4, 9);
        assert_eq!(&s[20..24], &[2, 4, 0x05, 0xb4]);
        assert_eq!(&s[24..28], &[1, 1, 8, 10]);
        assert_eq!(pseudo_checksum(A, B, PROTO_TCP, &s), 0);
        let t = parse_tcp(&s).unwrap();
        assert_eq!((t.sport, t.dport, t.seq, t.ack), (1234, 80, 0x01020304, 5));
        assert_eq!((t.flags, t.win, t.data_off), (SYN, 64, 9));
        assert_eq!(t.tsval, Some(7));

        let bad = build_tcp(&f, A, B, b"hi", true);
        assert_ne!(pseudo_checksum(A, B, PROTO_TCP, &bad), 0);
        let fake = build_tcp(
            &TcpFields {
                data_off: Some(7),
                ..f
            },
            A,
            B,
            &[],
            false,
        );
        assert_eq!(fake[12] >> 4, 7);
    }

    #[test]
    fn quoted_tcp_needs_only_8_bytes() {
        let t = parse_tcp(&[0, 80, 4, 210, 0, 0, 0, 9]).unwrap();
        assert_eq!((t.sport, t.dport, t.seq, t.flags), (80, 1234, 9, 0));
        assert!(parse_tcp(&[0; 7]).is_none());
        assert!(parse_udp(&[0; 3]).is_none());
        assert!(parse_icmp(&[0; 7]).is_none());
    }

    #[test]
    fn udp_and_icmp_checksums() {
        for len in [0, 1, 7, 100] {
            let d = vec![0x5a; len];
            let u = build_udp(1, 2, A, B, &d, false);
            assert_eq!(pseudo_checksum(A, B, PROTO_UDP, &u), 0);
            assert_ne!(
                pseudo_checksum(A, B, PROTO_UDP, &build_udp(1, 2, A, B, &d, true)),
                0
            );
            let i = build_icmp(ICMP_ECHO, 0, id_seq(1, 2), &d, false);
            assert_eq!(checksum(&i), 0);
            assert_ne!(
                checksum(&build_icmp(ICMP_ECHO, 0, id_seq(1, 2), &d, true)),
                0
            );
        }
    }

    fn fields() -> IpFields {
        IpFields {
            tos: 0x10,
            id: 7,
            ttl: 5,
            proto: PROTO_UDP,
            df: true,
            mf: false,
            frag_off: 0,
            src: A,
            dst: B,
            options: vec![],
        }
    }

    #[test]
    fn ip_header_fields() {
        let p = build_ipv4(&fields(), &[1, 2, 3]);
        assert_eq!(checksum(&p[..20]), 0);
        let ip = parse_ipv4(&p).unwrap();
        assert_eq!((ip.tos, ip.id, ip.ttl, ip.total_len), (0x10, 7, 5, 23));
        assert!(ip.df && !ip.mf);
        assert_eq!(ip.payload, &[1, 2, 3]);
        // Ethernet padding after the total length is cut off.
        let mut padded = p.clone();
        padded.extend_from_slice(&[0; 10]);
        assert_eq!(parse_ipv4(&padded).unwrap().payload, &[1, 2, 3]);
        assert!(parse_ipv4(&p[..19]).is_none());
        let mut v6 = p.clone();
        v6[0] = 0x65;
        assert!(parse_ipv4(&v6).is_none());
        let mut short_ihl = p;
        short_ihl[0] = 0x44;
        assert!(parse_ipv4(&short_ihl).is_none());
    }

    #[test]
    fn fragments() {
        let f = IpFields {
            df: false,
            ..fields()
        };
        let payload: Vec<u8> = (0..40).collect();
        let frags = fragment(&f, &payload, 16);
        assert_eq!(frags.len(), 3);
        let parsed: Vec<_> = frags.iter().map(|p| parse_ipv4(p).unwrap()).collect();
        assert_eq!(
            parsed
                .iter()
                .map(|p| (p.frag_off, p.mf, p.payload.len()))
                .collect::<Vec<_>>(),
            [(0, true, 16), (2, true, 16), (4, false, 8)]
        );
        let joined: Vec<u8> = parsed.iter().flat_map(|p| p.payload.to_vec()).collect();
        assert_eq!(joined, payload);
        assert!(parsed.iter().all(|p| p.id == 7));
        // Sizes are rounded down to 8 bytes, and a small payload isn't split.
        assert_eq!(fragment(&f, &payload, 20).len(), 3);
        assert_eq!(fragment(&f, &payload, 3).len(), 5);
        assert_eq!(fragment(&f, &payload, 40).len(), 1);
    }

    #[test]
    fn record_route_round_trip() {
        let o = record_route_option();
        assert_eq!(o.len(), 40);
        let f = IpFields {
            options: o.clone(),
            ..fields()
        };
        let p = build_ipv4(&f, &[]);
        assert_eq!(p[0], 0x4f);
        let ip = parse_ipv4(&p).unwrap();
        assert_eq!(ip.options.len(), 40);
        assert_eq!(record_route(ip.options), Some(vec![]));
        let mut filled = o;
        filled[2] = 12;
        filled[3..7].copy_from_slice(&[192, 0, 2, 254]);
        filled[7..11].copy_from_slice(&[192, 0, 2, 10]);
        assert_eq!(
            record_route(&filled),
            Some(vec![Ipv4Addr::new(192, 0, 2, 254), B])
        );
        // NOPs before it, other options and bad lengths.
        assert_eq!(
            record_route(&[1, 1, 7, 7, 8, 1, 2, 3, 4]),
            Some(vec![Ipv4Addr::new(1, 2, 3, 4)])
        );
        assert_eq!(record_route(&[0x44, 4, 5, 0, 0]), None);
        assert_eq!(record_route(&[7, 50, 4]), None);
        assert_eq!(record_route(&[7]), None);
        assert_eq!(record_route(&[0, 7, 3, 4]), None);
    }

    #[test]
    fn tcp_timestamp_option_parsing() {
        assert_eq!(
            tcp_timestamp(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0]),
            Some(9)
        );
        assert_eq!(
            tcp_timestamp(&[2, 4, 5, 180, 8, 10, 0, 0, 1, 0, 0, 0, 0, 0]),
            Some(256)
        );
        assert_eq!(tcp_timestamp(&[0, 8, 10]), None);
        assert_eq!(tcp_timestamp(&[2, 40]), None);
        assert_eq!(tcp_timestamp(&[2]), None);
    }

    #[test]
    fn icmp_timestamp_body() {
        let b = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
        assert_eq!(icmp_timestamps(&b), Some((1, 2, 3)));
        assert_eq!(icmp_timestamps(&b[..11]), None);
    }

    #[test]
    fn flag_strings() {
        assert_eq!(flags_str(SYN | ACK), "SA");
        assert_eq!(flags_str(RST | ACK), "RA");
        assert_eq!(flags_str(RST | SYN), "RS");
        assert_eq!(flags_str(SYN | FIN | URG), "SFU");
        assert_eq!(flags_str(0xff), "RSAFPUXY");
        assert_eq!(flags_str(0), "");
        assert_eq!(scan_flags(SYN | ACK), ".S..A...");
        assert_eq!(scan_flags(RST | ACK), "..R.A...");
        assert_eq!(scan_flags(0xff), "FSRPAUXY");
    }
}
