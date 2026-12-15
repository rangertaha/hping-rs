//! The command line, with hping3's option letters and long names.

use std::time::Duration;

use clap::{ArgAction, Parser};

const ABOUT: &str = "Send TCP, UDP, ICMP or raw IP packets with the headers you choose and \
show the replies, like hping3. For testing your own firewalls, path MTU and network paths.";

const AFTER: &str = "\
Only send packets to networks and hosts you own or are allowed to test.

hping-rs sends at most one packet every 10 ms (-i u10000) and stops after 5 packets \
unless -c says otherwise (30 in traceroute mode). --flood, --rand-source and \
--rand-dest are left out, and -a only takes an address of a local interface.

Raw sockets need CAP_NET_RAW: run as root, or give the binary the capability with \
`sudo setcap cap_net_raw+ep $(command -v hping-rs)`.

Exit status: 0 if any reply was received, 1 if none was or on errors. With \
--tcpexitcode, the TCP flags of the last reply.";

#[derive(Parser, Debug, Default)]
#[command(
    name = "hping-rs",
    about = ABOUT,
    after_help = AFTER,
    disable_version_flag = true,
    max_term_width = 100
)]
pub struct Cli {
    /// Host to send to: a name or an IPv4 address
    #[arg(value_name = "HOST")]
    pub host: Option<String>,

    /// Show the version and exit
    #[arg(short = 'v', long, help_heading = "General")]
    pub version: bool,

    /// Packets to send [default: 5, or 30 with --traceroute]
    #[arg(short, long, value_name = "N", help_heading = "General")]
    pub count: Option<u64>,

    /// Wait between packets: seconds, or uX for X microseconds. At least u10000 (10 ms) [default: 1]
    #[arg(short, long, value_name = "WAIT", value_parser = parse_interval, help_heading = "General")]
    pub interval: Option<Duration>,

    /// 10 packets a second (-i u100000)
    #[arg(long, help_heading = "General")]
    pub fast: bool,

    /// 100 packets a second (-i u10000), the most hping-rs sends
    #[arg(long, help_heading = "General")]
    pub faster: bool,

    /// Numeric output: don't look up names
    #[arg(short, long, help_heading = "General")]
    pub numeric: bool,

    /// Quiet: only the first line and the statistics
    #[arg(short, long, help_heading = "General")]
    pub quiet: bool,

    /// Interface to send from (a unique part of the name is enough)
    #[arg(short = 'I', long, value_name = "NAME", help_heading = "General")]
    pub interface: Option<String>,

    /// Verbose: more fields for each reply
    #[arg(short = 'V', long, help_heading = "General")]
    pub verbose: bool,

    /// Debug messages on stderr
    #[arg(short = 'D', long, help_heading = "General")]
    pub debug: bool,

    /// Beep for every matching reply
    #[arg(long, help_heading = "General")]
    pub beep: bool,

    /// Print the run as one JSON document at the end
    #[arg(long, help_heading = "General")]
    pub json: bool,

    /// Raw IP mode: an IP header with the data (-d, -e, -E) and -H as protocol
    #[arg(short = '0', long, help_heading = "Mode (default TCP)")]
    pub rawip: bool,

    /// ICMP mode, echo requests by default
    #[arg(short = '1', long, help_heading = "Mode (default TCP)")]
    pub icmp: bool,

    /// UDP mode
    #[arg(short = '2', long, help_heading = "Mode (default TCP)")]
    pub udp: bool,

    /// Scan mode: ports like 1-1024,8080,known,!22 (one per -i, 10 ms by default)
    #[arg(
        short = '8',
        long,
        value_name = "PORTS",
        help_heading = "Mode (default TCP)"
    )]
    pub scan: Option<String>,

    /// Traceroute mode: start at TTL 1 (or -t) and raise it for each ICMP time exceeded
    #[arg(short = 'T', long, help_heading = "Mode (default TCP)")]
    pub traceroute: bool,

    /// Exit after the first reply that isn't an ICMP time exceeded
    #[arg(long, help_heading = "Mode (default TCP)")]
    pub tr_stop: bool,

    /// Keep the TTL fixed in traceroute mode, to watch one hop
    #[arg(long, help_heading = "Mode (default TCP)")]
    pub tr_keep_ttl: bool,

    /// Don't show the round trip time of each hop
    #[arg(long, help_heading = "Mode (default TCP)")]
    pub tr_no_rtt: bool,

    /// Source address. Only addresses of a local interface are accepted
    #[arg(short = 'a', long, value_name = "ADDR", help_heading = "IP")]
    pub spoof: Option<String>,

    /// Time to live [default: 64]
    #[arg(short, long, value_name = "TTL", help_heading = "IP")]
    pub ttl: Option<u8>,

    /// IP id [default: random]
    #[arg(short = 'N', long, value_name = "ID", help_heading = "IP")]
    pub id: Option<u16>,

    /// Show IP ids of replies with the bytes swapped (old Windows)
    #[arg(short = 'W', long, help_heading = "IP")]
    pub winid: bool,

    /// Show the change of the IP id from the last reply instead of the id
    #[arg(short = 'r', long, help_heading = "IP")]
    pub rel: bool,

    /// Split packets into fragments of 16 bytes of data (or -m)
    #[arg(short = 'f', long, help_heading = "IP")]
    pub frag: bool,

    /// Set the more fragments flag
    #[arg(short = 'x', long, help_heading = "IP")]
    pub morefrag: bool,

    /// Set the don't fragment flag, for path MTU tests
    #[arg(short = 'y', long, help_heading = "IP")]
    pub dontfrag: bool,

    /// Fragment offset in bytes (a multiple of 8)
    #[arg(short = 'g', long, value_name = "BYTES", help_heading = "IP")]
    pub fragoff: Option<u16>,

    /// Fragment size: packets bigger than this are split (implies -f when needed)
    #[arg(short = 'm', long, value_name = "MTU", help_heading = "IP")]
    pub mtu: Option<u16>,

    /// Type of service, in hex [default: 0]
    #[arg(short = 'o', long, value_name = "HEX", value_parser = parse_hex_u8, help_heading = "IP")]
    pub tos: Option<u8>,

    /// Add the record route option and show the route of each reply
    #[arg(short = 'G', long, help_heading = "IP")]
    pub rroute: bool,

    /// IP protocol in raw IP mode [default: 0]
    #[arg(short = 'H', long, value_name = "PROTO", help_heading = "IP")]
    pub ipproto: Option<u8>,

    /// ICMP type [default: 8, echo request] (implies -1)
    #[arg(short = 'C', long, value_name = "TYPE", help_heading = "ICMP")]
    pub icmptype: Option<u8>,

    /// ICMP code [default: 0] (implies -1)
    #[arg(short = 'K', long, value_name = "CODE", help_heading = "ICMP")]
    pub icmpcode: Option<u8>,

    /// Send ICMP types hping-rs has no layout for, as a bare header and data
    #[arg(long, help_heading = "ICMP")]
    pub force_icmp: bool,

    /// Gateway address in ICMP redirects [default: 0.0.0.0]
    #[arg(long, value_name = "ADDR", help_heading = "ICMP")]
    pub icmp_gw: Option<std::net::Ipv4Addr>,

    /// ICMP timestamp requests (-1 -C 13)
    #[arg(long, help_heading = "ICMP")]
    pub icmp_ts: bool,

    /// ICMP address mask requests (-1 -C 17)
    #[arg(long, help_heading = "ICMP")]
    pub icmp_addr: bool,

    /// Base source port, raised by one for each packet [default: random]
    #[arg(short = 's', long, value_name = "PORT", help_heading = "TCP and UDP")]
    pub baseport: Option<u16>,

    /// Destination port: N, +N to raise it on each reply, ++N on each packet [default: 0]
    #[arg(short = 'p', long, value_name = "[+][+]PORT", value_parser = parse_destport, help_heading = "TCP and UDP")]
    pub destport: Option<DestPort>,

    /// Keep the source port the same for every packet
    #[arg(short, long, help_heading = "TCP and UDP")]
    pub keep: bool,

    /// TCP window [default: 64]
    #[arg(short, long, value_name = "SIZE", help_heading = "TCP and UDP")]
    pub win: Option<u16>,

    /// A fake TCP data offset, in 32 bit words
    #[arg(short = 'O', long, value_name = "WORDS", value_parser = clap::value_parser!(u8).range(0..16), help_heading = "TCP and UDP")]
    pub tcpoff: Option<u8>,

    /// Show only the TCP sequence numbers of replies and their changes
    #[arg(short = 'Q', long, help_heading = "TCP and UDP")]
    pub seqnum: bool,

    /// Send a wrong TCP, UDP or ICMP checksum (to test your own stack)
    #[arg(short = 'b', long, help_heading = "TCP and UDP")]
    pub badcksum: bool,

    /// TCP sequence number [default: random]
    #[arg(
        short = 'M',
        long,
        visible_alias = "tcpseq",
        value_name = "SEQ",
        help_heading = "TCP and UDP"
    )]
    pub setseq: Option<u32>,

    /// TCP acknowledgment number [default: 0]
    #[arg(
        short = 'L',
        long,
        visible_alias = "tcpack",
        value_name = "ACK",
        help_heading = "TCP and UDP"
    )]
    pub setack: Option<u32>,

    /// Set the FIN flag
    #[arg(short = 'F', long, help_heading = "TCP and UDP")]
    pub fin: bool,

    /// Set the SYN flag
    #[arg(short = 'S', long, help_heading = "TCP and UDP")]
    pub syn: bool,

    /// Set the RST flag
    #[arg(short = 'R', long, help_heading = "TCP and UDP")]
    pub rst: bool,

    /// Set the PUSH flag
    #[arg(short = 'P', long, help_heading = "TCP and UDP")]
    pub push: bool,

    /// Set the ACK flag
    #[arg(short = 'A', long, help_heading = "TCP and UDP")]
    pub ack: bool,

    /// Set the URG flag
    #[arg(short = 'U', long, help_heading = "TCP and UDP")]
    pub urg: bool,

    /// Set the X flag (0x40)
    #[arg(short = 'X', long, help_heading = "TCP and UDP")]
    pub xmas: bool,

    /// Set the Y flag (0x80)
    #[arg(short = 'Y', long, help_heading = "TCP and UDP")]
    pub ymas: bool,

    /// Exit with the TCP flags of the last reply as the status
    #[arg(long, help_heading = "TCP and UDP")]
    pub tcpexitcode: bool,

    /// Add the TCP MSS option with this value
    #[arg(long, value_name = "MSS", help_heading = "TCP and UDP")]
    pub tcp_mss: Option<u16>,

    /// Add the TCP timestamp option and guess the remote clock rate and uptime
    #[arg(long, help_heading = "TCP and UDP")]
    pub tcp_timestamp: bool,

    /// Data size in bytes [default: 0, or the signature's length]
    #[arg(short, long, value_name = "SIZE", help_heading = "Data")]
    pub data: Option<usize>,

    /// Fill the data from a file, starting again at its end
    #[arg(short = 'E', long, value_name = "FILE", help_heading = "Data")]
    pub file: Option<String>,

    /// Start the data with this signature
    #[arg(short = 'e', long, value_name = "TEXT", help_heading = "Data")]
    pub sign: Option<String>,

    /// Dump replies in hex
    #[arg(short = 'j', long, help_heading = "Data")]
    pub dump: bool,

    /// Dump the printable characters of replies
    #[arg(short = 'J', long, help_heading = "Data")]
    pub print: bool,

    // Options of hping3 that are left out on purpose. They're accepted so
    // the error says why, instead of "unexpected argument".
    #[arg(long, hide = true)]
    pub flood: bool,
    #[arg(long, hide = true)]
    pub rand_source: bool,
    #[arg(long, hide = true)]
    pub rand_dest: bool,
    #[arg(short = '9', long, hide = true, value_name = "SIGNATURE", num_args = 0..=1, default_missing_value = "")]
    pub listen: Option<String>,
    #[arg(short = 'B', long, hide = true)]
    pub safe: bool,
    #[arg(short = 'u', long, hide = true)]
    pub end: bool,
    #[arg(short = 'z', long, hide = true)]
    pub bind: bool,
    #[arg(short = 'Z', long, hide = true)]
    pub unbind: bool,
    #[arg(long, hide = true, action = ArgAction::Append, value_name = "HOSTS")]
    pub lsrr: Vec<String>,
    #[arg(long, hide = true, action = ArgAction::Append, value_name = "HOSTS")]
    pub ssrr: Vec<String>,

    /// Print the man page and exit
    #[arg(long, hide = true)]
    pub man: bool,

    /// Print shell completions (bash, zsh, fish, elvish, powershell) and exit
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

/// How the destination port changes during a run (-p).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortStep {
    #[default]
    Fixed,
    /// +N: raised by one for each reply.
    PerReply,
    /// ++N: raised by one for each packet sent.
    PerPacket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DestPort {
    pub port: u16,
    pub step: PortStep,
}

pub fn parse_destport(s: &str) -> Result<DestPort, String> {
    let (step, rest) = if let Some(r) = s.strip_prefix("++") {
        (PortStep::PerPacket, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (PortStep::PerReply, r)
    } else {
        (PortStep::Fixed, s)
    };
    let port = Some(rest)
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|r| r.parse::<u16>().ok())
        .ok_or(())
        .map_err(|_| format!("'{s}' isn't a port: give 0 to 65535, with + or ++ in front"))?;
    Ok(DestPort { port, step })
}

/// The shortest wait between packets hping-rs allows.
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);

/// `-i`: whole seconds, or uX for X microseconds, like hping3. Waits below
/// 10 ms are refused here so the error comes before anything is sent.
pub fn parse_interval(s: &str) -> Result<Duration, String> {
    let d = if let Some(us) = s.strip_prefix('u') {
        Duration::from_micros(
            us.parse::<u64>()
                .map_err(|_| format!("'{s}' isn't a wait: give seconds, or uX for microseconds"))?,
        )
    } else {
        let secs = s
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && *v < 1e9)
            .ok_or_else(|| format!("'{s}' isn't a wait: give seconds, or uX for microseconds"))?;
        Duration::from_secs_f64(secs)
    };
    if d < MIN_INTERVAL {
        return Err(format!(
            "{s} is shorter than u10000 (10 ms), the shortest wait hping-rs allows. \
             It's for testing firewalls and paths, not for flooding them"
        ));
    }
    Ok(d)
}

/// `-o`: hex, with or without 0x.
pub fn parse_hex_u8(s: &str) -> Result<u8, String> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u8::from_str_radix(digits, 16).map_err(|_| format!("'{s}' isn't a hex byte (00 to ff)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("hping-rs").chain(args.iter().copied()))
    }

    #[test]
    fn command_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn destport_forms() {
        assert_eq!(
            parse_destport("80"),
            Ok(DestPort {
                port: 80,
                step: PortStep::Fixed
            })
        );
        assert_eq!(
            parse_destport("+1024"),
            Ok(DestPort {
                port: 1024,
                step: PortStep::PerReply
            })
        );
        assert_eq!(
            parse_destport("++0"),
            Ok(DestPort {
                port: 0,
                step: PortStep::PerPacket
            })
        );
        for bad in ["", "+", "+++1", "65536", "http", "-1"] {
            assert!(parse_destport(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn intervals() {
        assert_eq!(parse_interval("1"), Ok(Duration::from_secs(1)));
        assert_eq!(parse_interval("0.5"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_interval("u10000"), Ok(Duration::from_millis(10)));
        assert_eq!(parse_interval("u250000"), Ok(Duration::from_millis(250)));
        let e = parse_interval("u9999").unwrap_err();
        assert!(e.contains("10 ms"), "{e}");
        for bad in [
            "0", "u1", "u0", "0.001", "x", "u", "-1", "nan", "inf", "1e20",
        ] {
            assert!(parse_interval(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tos_is_hex() {
        assert_eq!(parse_hex_u8("10"), Ok(0x10));
        assert_eq!(parse_hex_u8("0x1f"), Ok(0x1f));
        assert_eq!(parse_hex_u8("0XFF"), Ok(0xff));
        assert!(parse_hex_u8("100").is_err());
        assert!(parse_hex_u8("help").is_err());
    }

    #[test]
    fn hping3_style_arguments() {
        let c = parse(&["-S", "-p", "++79", "-c", "3", "-s", "5000", "192.0.2.10"]).unwrap();
        assert!(c.syn);
        assert_eq!(c.destport.unwrap().step, PortStep::PerPacket);
        assert_eq!((c.count, c.baseport), (Some(3), Some(5000)));
        assert_eq!(c.host.as_deref(), Some("192.0.2.10"));

        let c = parse(&["192.0.2.10", "-SA", "-i", "u10000", "-o", "10"]).unwrap();
        assert!(c.syn && c.ack);
        assert_eq!(c.interval, Some(Duration::from_millis(10)));
        assert_eq!(c.tos, Some(0x10));

        let c = parse(&["-2", "-8", "1-30,70-90", "-V", "-v", "h"]).unwrap();
        assert!(c.udp && c.verbose && c.version);
        assert_eq!(c.scan.as_deref(), Some("1-30,70-90"));

        let c = parse(&["-1", "--icmp-ts", "--tcpseq", "5", "--tcpack", "6", "x"]).unwrap();
        assert_eq!((c.setseq, c.setack), (Some(5), Some(6)));
        assert!(parse(&["-O", "16", "x"]).is_err());
        assert!(parse(&["-i", "u10", "x"]).is_err());
        // Refused options still parse, so the program can say why.
        let c = parse(&["x", "--flood", "--rand-source", "-9"]).unwrap();
        assert!(c.flood && c.rand_source);
        assert_eq!(c.listen.as_deref(), Some(""));
    }
}
