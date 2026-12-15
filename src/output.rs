//! hping3's output lines: the first line, replies, ICMP errors, dumps,
//! the scan table and the statistics.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::packet::{self, Ipv4};

/// The first line: "HPING host (iface addr): S set, 40 headers + 0 data bytes".
pub fn banner(
    host: &str,
    iface: &str,
    dst: Ipv4Addr,
    mode: &str,
    headers: usize,
    data: usize,
) -> String {
    format!("HPING {host} ({iface} {dst}): {mode}, {headers} headers + {data} data bytes")
}

/// What the first line says about the mode, for TCP the flags.
pub fn tcp_mode(flags: u8) -> String {
    if flags == 0 {
        "NO FLAGS are set".to_string()
    } else {
        format!("{} set", packet::flags_str(flags))
    }
}

/// The IP fields every reply line starts with, as hping3 shows them.
pub struct IpView {
    pub len: usize,
    pub src: Ipv4Addr,
    pub ttl: u8,
    pub df: bool,
    /// The id, already relative (-r) or swapped (-W).
    pub id: String,
    pub tos: u8,
    pub iplen: u16,
}

impl IpView {
    pub fn new(len: usize, ip: &Ipv4, id: String) -> IpView {
        IpView {
            len,
            src: ip.src,
            ttl: ip.ttl,
            df: ip.df,
            id,
            tos: ip.tos,
            iplen: ip.total_len,
        }
    }

    /// "len=44 ip=192.0.2.10 ttl=64 DF id=0", and with -V
    /// " tos=0 iplen=44" and a line break.
    pub fn head(&self, verbose: bool) -> String {
        let mut s = format!(
            "len={} ip={} ttl={} {}id={}",
            self.len,
            self.src,
            self.ttl,
            if self.df { "DF " } else { "" },
            self.id
        );
        if verbose {
            let _ = writeln!(s, " tos={:x} iplen={}", self.tos, self.iplen);
        } else {
            s.push(' ');
        }
        s
    }
}

pub fn rtt(ms: f64) -> String {
    format!("rtt={ms:.1} ms")
}

/// The id as shown with -r: the change since the last reply.
pub fn relative_id(id: u16, last: Option<u16>) -> String {
    match last {
        None => id.to_string(),
        Some(l) => {
            let d = id.wrapping_sub(l) as i16;
            if d < 0 {
                d.to_string()
            } else {
                format!("+{d}")
            }
        }
    }
}

/// What an ICMP error is called in hping3's lines.
pub fn icmp_error_name(typ: u8, code: u8) -> String {
    match (typ, code) {
        (packet::ICMP_TIME_EXCEEDED, 1) => "TTL 0 during reassembly".into(),
        (packet::ICMP_TIME_EXCEEDED, _) => "TTL 0 during transit".into(),
        (packet::ICMP_UNREACH, c) => {
            let name = match c {
                0 => "Network Unreachable",
                1 => "Host Unreachable",
                2 => "Protocol Unreachable",
                3 => "Port Unreachable",
                4 => "Fragmentation Needed/DF set",
                5 => "Source Route failed",
                13 => "Packet filtered",
                _ => return format!("ICMP Unreachable type={c}"),
            };
            format!("ICMP {name}")
        }
        (packet::ICMP_SOURCE_QUENCH, _) => "ICMP Source Quench".into(),
        (packet::ICMP_REDIRECT, _) => "ICMP Redirect".into(),
        (packet::ICMP_PARAM_PROB, _) => "ICMP Parameter problem".into(),
        (t, c) => format!("ICMP type={t} code={c}"),
    }
}

/// "ICMP Port Unreachable from ip=192.0.2.10 name=h10.test". `name` is
/// None with -n.
pub fn icmp_error_line(typ: u8, code: u8, from: Ipv4Addr, name: Option<&str>) -> String {
    let mut s = format!("{} from ip={from}", icmp_error_name(typ, code));
    if let Some(n) = name {
        let _ = write!(s, " name={n}");
    }
    s
}

/// The -j dump: two tabs, then 16 bytes a line in groups of two.
pub fn hex_dump(b: &[u8]) -> String {
    let mut s = String::from("\t\t");
    for (i, byte) in b.iter().enumerate() {
        let _ = write!(s, "{byte:02x}");
        if i % 2 == 1 {
            s.push(' ');
        }
        if i % 16 == 15 {
            s.push_str("\n\t\t");
        }
    }
    s.push_str("\n\n");
    s
}

/// The -J dump: two tabs, then 32 characters a line, dots for bytes that
/// aren't printable.
pub fn print_dump(b: &[u8]) -> String {
    let mut s = String::from("\t\t");
    for (i, byte) in b.iter().enumerate() {
        s.push(if byte.is_ascii_graphic() || *byte == b' ' {
            char::from(*byte)
        } else {
            '.'
        });
        if i % 32 == 31 {
            s.push_str("\n\t\t");
        }
    }
    s.push_str("\n\n");
    s
}

/// The "RR:" block for -G.
pub fn record_route(route: &[Ipv4Addr]) -> String {
    let mut s = String::from("RR: ");
    for a in route {
        let _ = writeln!(s, "\t{a}");
    }
    if route.is_empty() {
        s.push('\n');
    }
    s
}

/// The clock rate a TCP timestamp moved at, rounded to a usual value when
/// it's close to one.
pub fn guess_hz(ticks: f64, secs: f64) -> u64 {
    if secs <= 0.0 {
        return 0;
    }
    let hz = ticks / secs;
    for usual in [1.0, 2.0, 10.0, 100.0, 250.0, 300.0, 1000.0] {
        if (hz - usual).abs() <= usual * 0.1 {
            return usual as u64;
        }
    }
    hz.round().max(0.0) as u64
}

/// "42 days, 17 hours, 9 minutes, 51 seconds".
pub fn uptime(secs: u64) -> String {
    format!(
        "{} days, {} hours, {} minutes, {} seconds",
        secs / 86400,
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Stats {
    pub sent: u64,
    pub received: u64,
    pub rtts: Vec<f64>,
}

impl Stats {
    /// hping3's integer loss: 100 - received * 100 / sent.
    pub fn loss(&self) -> i64 {
        if self.sent == 0 {
            return 0;
        }
        100 - (self.received * 100 / self.sent) as i64
    }

    pub fn min_avg_max(&self) -> (f64, f64, f64) {
        if self.rtts.is_empty() {
            return (0.0, 0.0, 0.0);
        }
        let min = self.rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = self.rtts.iter().copied().fold(0.0, f64::max);
        let avg = self.rtts.iter().sum::<f64>() / self.rtts.len() as f64;
        (min, avg, max)
    }

    /// The statistics hping3 prints on stderr at the end.
    pub fn text(&self, host: &str) -> String {
        let (min, avg, max) = self.min_avg_max();
        format!(
            "\n--- {host} hping statistic ---\n\
             {} packets transmitted, {} packets received, {}% packet loss\n\
             round-trip min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms\n",
            self.sent,
            self.received,
            self.loss()
        )
    }
}

pub const SCAN_RULE: &str = "+----+-----------+---------+---+-----+-----+-----+";
pub const SCAN_HEAD: &str = "|port| serv name |  flags  |ttl| id  | win | len |";

/// One row of the scan table.
pub fn scan_row(
    port: u16,
    name: &str,
    flags: u8,
    ttl: u8,
    id: u16,
    win: u16,
    len: usize,
) -> String {
    format!(
        "{port:5} {name:<11.11}: {} {ttl:3} {id:5} {win:5} {len:5}",
        packet::scan_flags(flags)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{ACK, RST, SYN};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn banners() {
        let dst = Ipv4Addr::new(192, 0, 2, 10);
        assert_eq!(
            banner("192.0.2.10", "probe0", dst, &tcp_mode(SYN), 40, 0),
            "HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes"
        );
        assert_eq!(tcp_mode(0), "NO FLAGS are set");
        assert_eq!(tcp_mode(RST | SYN | ACK), "RSA set");
        assert_eq!(
            banner("h10.test", "probe0", dst, "udp mode set", 28, 3),
            "HPING h10.test (probe0 192.0.2.10): udp mode set, 28 headers + 3 data bytes"
        );
    }

    #[test]
    fn reply_heads() {
        let p = hex("4500 002c 0000 4000 4006 0000 c000 020a c000 0201");
        let ip = packet::parse_ipv4(&p).unwrap();
        let v = IpView::new(44, &ip, "0".into());
        assert_eq!(v.head(false), "len=44 ip=192.0.2.10 ttl=64 DF id=0 ");
        assert_eq!(
            v.head(true),
            "len=44 ip=192.0.2.10 ttl=64 DF id=0 tos=0 iplen=44\n"
        );
        assert_eq!(rtt(3.04), "rtt=3.0 ms");
        assert_eq!(rtt(11.96), "rtt=12.0 ms");
    }

    #[test]
    fn relative_ids() {
        assert_eq!(relative_id(510, None), "510");
        assert_eq!(relative_id(543, Some(510)), "+33");
        assert_eq!(relative_id(5, Some(65535)), "+6");
        assert_eq!(relative_id(500, Some(510)), "-10");
    }

    #[test]
    fn icmp_errors() {
        let a = Ipv4Addr::new(192, 0, 2, 10);
        assert_eq!(
            icmp_error_line(3, 3, a, None),
            "ICMP Port Unreachable from ip=192.0.2.10"
        );
        assert_eq!(
            icmp_error_line(3, 13, a, Some("h10.test")),
            "ICMP Packet filtered from ip=192.0.2.10 name=h10.test"
        );
        assert_eq!(
            icmp_error_line(11, 0, a, Some("UNKNOWN")),
            "TTL 0 during transit from ip=192.0.2.10 name=UNKNOWN"
        );
        assert_eq!(icmp_error_name(11, 1), "TTL 0 during reassembly");
        assert_eq!(icmp_error_name(3, 10), "ICMP Unreachable type=10");
        for (code, name) in [
            (0, "Network"),
            (1, "Host"),
            (2, "Protocol"),
            (4, "Fragmentation"),
            (5, "Source"),
        ] {
            assert!(icmp_error_name(3, code).starts_with(&format!("ICMP {name}")));
        }
        assert_eq!(icmp_error_name(4, 0), "ICMP Source Quench");
        assert_eq!(icmp_error_name(5, 1), "ICMP Redirect");
        assert_eq!(icmp_error_name(12, 0), "ICMP Parameter problem");
        assert_eq!(icmp_error_name(40, 2), "ICMP type=40 code=2");
    }

    #[test]
    fn dumps_like_hping3() {
        // The dumps of hping3 -j -J for a 48 byte echo reply.
        let p = hex("4500 0030 01dd 0000 4001 f4e4 c000 020a
             c000 0201 0000 1335 8f70 0000 5349 474e
             5858 5858 5858 5858 5858 5858 5858 5858");
        assert_eq!(
            hex_dump(&p),
            "\t\t4500 0030 01dd 0000 4001 f4e4 c000 020a \n\
             \t\tc000 0201 0000 1335 8f70 0000 5349 474e \n\
             \t\t5858 5858 5858 5858 5858 5858 5858 5858 \n\
             \t\t\n\n"
        );
        assert_eq!(
            print_dump(&p),
            "\t\tE..0....@..............5.p..SIGN\n\t\tXXXXXXXXXXXXXXXX\n\n"
        );
        // A 56 byte packet ends in the middle of a line.
        let q = vec![0xab; 56];
        assert!(hex_dump(&q).ends_with("abab abab abab abab \n\n"));
        assert_eq!(hex_dump(&[1, 2, 3]), "\t\t0102 03\n\n");
    }

    #[test]
    fn record_routes() {
        let a = Ipv4Addr::new(192, 0, 2, 10);
        assert_eq!(record_route(&[a, a]), "RR: \t192.0.2.10\n\t192.0.2.10\n");
        assert_eq!(record_route(&[]), "RR: \n");
    }

    #[test]
    fn clock_guesses() {
        assert_eq!(guess_hz(1000.0, 1.0), 1000);
        assert_eq!(guess_hz(1003.0, 1.002), 1000);
        assert_eq!(guess_hz(98.0, 1.0), 100);
        assert_eq!(guess_hz(500.0, 1.0), 500);
        assert_eq!(guess_hz(5.0, 0.0), 0);
        assert_eq!(
            uptime(3_690_591),
            "42 days, 17 hours, 9 minutes, 51 seconds"
        );
    }

    #[test]
    fn statistics() {
        let s = Stats {
            sent: 3,
            received: 2,
            rtts: vec![7.8, 1003.7],
        };
        assert_eq!(s.loss(), 34);
        assert_eq!(
            s.text("192.0.2.10"),
            "\n--- 192.0.2.10 hping statistic ---\n\
             3 packets transmitted, 2 packets received, 34% packet loss\n\
             round-trip min/avg/max = 7.8/505.8/1003.7 ms\n"
        );
        let none = Stats {
            sent: 1,
            ..Stats::default()
        };
        assert_eq!(none.loss(), 100);
        assert!(none.text("x").ends_with("= 0.0/0.0/0.0 ms\n"));
        assert_eq!(Stats::default().loss(), 0);
    }

    #[test]
    fn scan_rows() {
        assert_eq!(
            scan_row(80, "http", SYN | ACK, 64, 0, 64240, 44),
            "   80 http       : .S..A...  64     0 64240    44"
        );
        assert_eq!(
            scan_row(81, "", RST | ACK, 64, 0, 0, 40),
            "   81            : ..R.A...  64     0     0    40"
        );
        assert_eq!(
            scan_row(1, "averyveryverylongname", 0, 1, 2, 3, 4),
            "    1 averyveryve: ........   1     2     3     4"
        );
    }
}
