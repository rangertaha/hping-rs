//! The send and receive loop: builds each packet, keeps the pace, matches
//! replies and ICMP errors to the packets sent, and prints them.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::output::{self, IpView, Stats};
use crate::packet::{self, IpFields, Ipv4, TcpFields};
use crate::ports::PortState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Tcp,
    Udp,
    Icmp,
    RawIp,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Tcp => "tcp",
            Mode::Udp => "udp",
            Mode::Icmp => "icmp",
            Mode::RawIp => "rawip",
        }
    }

    /// The header bytes hping3 counts in its first line.
    pub fn header_len(self) -> usize {
        match self {
            Mode::Tcp => 40,
            Mode::Udp | Mode::Icmp => 28,
            Mode::RawIp => 20,
        }
    }
}

/// Everything about the packets to send, checked and with defaults filled.
#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub host: String,
    pub dst: Ipv4Addr,
    pub src: Ipv4Addr,
    pub mtu: usize,
    pub count: u64,
    pub interval: Duration,
    /// How long to wait for replies after the last packet.
    pub linger: Duration,
    pub ttl: u8,
    /// Fixed IP id, else a random start that goes up by one per packet.
    pub id: Option<u16>,
    pub tos: u8,
    pub df: bool,
    pub mf: bool,
    /// Fragment offset in bytes.
    pub frag_off: u16,
    /// Split packets into fragments carrying this many bytes (-f, -m).
    pub frag_size: Option<usize>,
    pub rroute: bool,
    pub ipproto: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub icmp_gw: Ipv4Addr,
    pub ports: PortState,
    pub flags: u8,
    pub win: u16,
    pub tcpoff: Option<u8>,
    pub seq: Option<u32>,
    pub ack: u32,
    pub mss: Option<u16>,
    pub timestamp: bool,
    pub badcksum: bool,
    pub data: Data,
    pub traceroute: bool,
    pub tr_stop: bool,
    pub tr_keep_ttl: bool,
    pub tr_no_rtt: bool,
}

/// How replies are shown.
#[derive(Debug, Clone, Default)]
pub struct Show {
    pub numeric: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub seqnum: bool,
    pub rel: bool,
    pub winid: bool,
    pub dump: bool,
    pub print: bool,
    pub beep: bool,
    pub json: bool,
    pub debug: bool,
}

/// The data of each packet: the signature, then the file (going round
/// again at its end), else 'X' bytes, as hping3 fills it.
#[derive(Debug, Clone, Default)]
pub struct Data {
    pub size: usize,
    pub sign: Vec<u8>,
    pub file: Vec<u8>,
    offset: usize,
}

impl Data {
    pub fn new(size: usize, sign: Vec<u8>, file: Vec<u8>) -> Data {
        Data {
            size,
            sign,
            file,
            offset: 0,
        }
    }

    pub fn next_chunk(&mut self) -> Vec<u8> {
        let mut d: Vec<u8> = self.sign.iter().copied().take(self.size).collect();
        while d.len() < self.size {
            if self.file.is_empty() {
                d.push(b'X');
            } else {
                d.push(self.file[self.offset]);
                self.offset = (self.offset + 1) % self.file.len();
            }
        }
        d
    }
}

/// Where packets go out and replies come in: the raw and packet sockets,
/// or a fake network in the tests.
pub trait Link {
    fn send(&mut self, packet: &[u8]) -> io::Result<()>;
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>>;
}

/// A small xorshift generator for ids, ports and sequence numbers.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Milliseconds since midnight UTC, the ICMP timestamp clock.
pub fn ms_since_midnight() -> u32 {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (t.as_millis() % 86_400_000) as u32
}

/// The IP packets (more than one when fragmented) carrying `payload`.
pub fn ip_packets(cfg: &Config, proto: u8, payload: &[u8], ttl: u8, id: u16) -> Vec<Vec<u8>> {
    let ip = IpFields {
        tos: cfg.tos,
        id,
        ttl,
        proto,
        df: cfg.df,
        mf: cfg.mf,
        frag_off: cfg.frag_off / 8,
        src: cfg.src,
        dst: cfg.dst,
        options: if cfg.rroute {
            packet::record_route_option()
        } else {
            Vec::new()
        },
    };
    if let Some(size) = cfg.frag_size {
        return packet::fragment(&ip, payload, size);
    }
    let room = cfg.mtu.saturating_sub(ip.header_len());
    if payload.len() > room && !cfg.df && room >= 8 {
        return packet::fragment(&ip, payload, room);
    }
    vec![packet::build_ipv4(&ip, payload)]
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    at: Instant,
    ttl: u8,
    dport: u16,
}

/// What a run ended with.
#[derive(Debug, Default)]
pub struct Outcome {
    pub stats: Stats,
    pub last_tcp_flags: Option<u8>,
    pub replies: Vec<Value>,
}

pub struct Pinger<'a, L: Link> {
    cfg: Config,
    show: Show,
    link: L,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    stop: &'a AtomicBool,
    names: Box<dyn FnMut(Ipv4Addr) -> Option<String> + 'a>,
    name_cache: HashMap<Ipv4Addr, String>,
    rng: Rng,
    base_id: u16,
    icmp_id: u16,
    ttl: u8,
    sent: HashMap<u16, Sent>,
    seen: HashSet<u16>,
    last_id: Option<u16>,
    last_seq: Option<u32>,
    first_ts: Option<(u32, Instant)>,
    started: Instant,
    done: bool,
    pub outcome: Outcome,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

impl<'a, L: Link> Pinger<'a, L> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: Config,
        show: Show,
        link: L,
        out: &'a mut dyn Write,
        err: &'a mut dyn Write,
        stop: &'a AtomicBool,
        names: Box<dyn FnMut(Ipv4Addr) -> Option<String> + 'a>,
        seed: u64,
    ) -> Self {
        let mut rng = Rng::new(seed);
        let base_id = rng.next_u64() as u16;
        let icmp_id = rng.next_u64() as u16;
        let ttl = cfg.ttl;
        Pinger {
            cfg,
            show,
            link,
            out,
            err,
            stop,
            names,
            name_cache: HashMap::new(),
            rng,
            base_id,
            icmp_id,
            ttl,
            sent: HashMap::new(),
            seen: HashSet::new(),
            last_id: None,
            last_seq: None,
            first_ts: None,
            started: Instant::now(),
            done: false,
            outcome: Outcome::default(),
        }
    }

    fn text(&self) -> bool {
        !self.show.json && !self.show.quiet
    }

    /// Sends `count` packets, one per interval (never faster: the next
    /// packet waits for the interval to pass after the last one actually
    /// went out), then waits `linger` for late replies.
    pub fn run(&mut self) -> io::Result<()> {
        let mut next = Instant::now();
        let mut last_send = None;
        let mut n = 0u64;
        while !self.done && !self.stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            if n < self.cfg.count && now >= next {
                self.send(n)?;
                n += 1;
                let t = Instant::now();
                last_send = Some(t);
                next = t + self.cfg.interval;
                continue;
            }
            let until = if n < self.cfg.count {
                next
            } else {
                // Every packet answered: no need to wait for more.
                if self.seen.len() as u64 >= self.cfg.count {
                    break;
                }
                let end = last_send.unwrap_or(now) + self.cfg.linger;
                if now >= end {
                    break;
                }
                end
            };
            if let Some(p) = self.link.recv(until.saturating_duration_since(now))? {
                self.handle(&p, Instant::now())?;
            }
        }
        Ok(())
    }

    fn proto(&self) -> u8 {
        match self.cfg.mode {
            Mode::Tcp => packet::PROTO_TCP,
            Mode::Udp => packet::PROTO_UDP,
            Mode::Icmp => packet::PROTO_ICMP,
            Mode::RawIp => self.cfg.ipproto,
        }
    }

    fn icmp_payload(&mut self, seq: u16, data: &[u8], sport: u16, dport: u16) -> Vec<u8> {
        let c = &self.cfg;
        let (typ, code, bad) = (c.icmp_type, c.icmp_code, c.badcksum);
        match typ {
            packet::ICMP_TIMESTAMP => {
                let mut body = ms_since_midnight().to_be_bytes().to_vec();
                body.extend_from_slice(&[0; 8]);
                body.extend_from_slice(data);
                packet::build_icmp(typ, code, packet::id_seq(self.icmp_id, seq), &body, bad)
            }
            packet::ICMP_ADDRESS => {
                let mut body = vec![0; 4];
                body.extend_from_slice(data);
                packet::build_icmp(typ, code, packet::id_seq(self.icmp_id, seq), &body, bad)
            }
            t if packet::is_icmp_error(t) => {
                // Errors quote a packet: a UDP header from us to the target.
                let udp = packet::build_udp(sport, dport, c.src, c.dst, &[], false);
                let inner = IpFields {
                    tos: 0,
                    id: self.rng.next_u64() as u16,
                    ttl: 64,
                    proto: packet::PROTO_UDP,
                    df: false,
                    mf: false,
                    frag_off: 0,
                    src: c.src,
                    dst: c.dst,
                    options: Vec::new(),
                };
                let mut body = packet::build_ipv4(&inner, &udp);
                body.extend_from_slice(data);
                let rest = if t == packet::ICMP_REDIRECT {
                    c.icmp_gw.octets()
                } else {
                    [0; 4]
                };
                packet::build_icmp(typ, code, rest, &body, bad)
            }
            _ => packet::build_icmp(typ, code, packet::id_seq(self.icmp_id, seq), data, bad),
        }
    }

    fn send(&mut self, n: u64) -> io::Result<()> {
        let seq = n as u16;
        let data = self.cfg.data.next_chunk();
        let sport = self.cfg.ports.sport(n);
        let dport = self.cfg.ports.dport;
        let c = &self.cfg;
        let payload = match c.mode {
            Mode::Tcp => {
                let f = TcpFields {
                    sport,
                    dport,
                    seq: c.seq.unwrap_or(self.rng.next_u64() as u32),
                    ack: c.ack,
                    flags: c.flags,
                    win: c.win,
                    urp: 0,
                    data_off: c.tcpoff,
                    mss: c.mss,
                    timestamp: c
                        .timestamp
                        .then(|| (self.started.elapsed().as_millis() as u32, 0)),
                };
                packet::build_tcp(&f, c.src, c.dst, &data, c.badcksum)
            }
            Mode::Udp => packet::build_udp(sport, dport, c.src, c.dst, &data, c.badcksum),
            Mode::Icmp => self.icmp_payload(seq, &data, sport, dport),
            Mode::RawIp => data,
        };
        let id = self
            .cfg
            .id
            .unwrap_or_else(|| self.base_id.wrapping_add(n as u16));
        let packets = ip_packets(&self.cfg, self.proto(), &payload, self.ttl, id);
        self.sent.insert(
            seq,
            Sent {
                at: Instant::now(),
                ttl: self.ttl,
                dport,
            },
        );
        let mut ok = true;
        for p in &packets {
            if let Err(e) = self.link.send(p) {
                if e.raw_os_error() == Some(libc::EPERM) || e.raw_os_error() == Some(libc::EACCES) {
                    return Err(e);
                }
                writeln!(self.err, "hping-rs: sendto: {e}")?;
                ok = false;
                break;
            }
        }
        if ok {
            self.outcome.stats.sent += 1;
        }
        if self.show.debug {
            writeln!(
                self.err,
                "DEBUG: seq={seq} ttl={} id={id} sport={sport} dport={dport} {} fragment(s), {} bytes",
                self.ttl,
                packets.len(),
                packets.iter().map(Vec::len).sum::<usize>()
            )?;
        }
        self.cfg.ports.sent();
        Ok(())
    }

    /// The packet number a reply belongs to, from the port it was sent to
    /// (our source port) and the port it came from (our destination port).
    fn match_ports(&self, our_sport: u16, their_port: u16) -> Option<u16> {
        if self.cfg.ports.keep {
            if our_sport != self.cfg.ports.base_sport {
                return None;
            }
            // With -k every packet has the same source port: take the most
            // recent one sent to that port.
            return self
                .sent
                .iter()
                .filter(|(_, s)| s.dport == their_port)
                .max_by_key(|(_, s)| s.at)
                .map(|(seq, _)| *seq);
        }
        let seq = self.cfg.ports.seq_of(our_sport);
        self.sent
            .get(&seq)
            .is_some_and(|s| s.dport == their_port)
            .then_some(seq)
    }

    fn id_text(&mut self, id: u16) -> String {
        let id = if self.show.winid { id.swap_bytes() } else { id };
        if self.show.rel {
            let s = output::relative_id(id, self.last_id);
            self.last_id = Some(id);
            s
        } else {
            id.to_string()
        }
    }

    fn name_of(&mut self, ip: Ipv4Addr) -> Option<String> {
        if self.show.numeric {
            return None;
        }
        if let Some(n) = self.name_cache.get(&ip) {
            return Some(n.clone());
        }
        let n = (self.names)(ip).unwrap_or_else(|| "UNKNOWN".to_string());
        self.name_cache.insert(ip, n.clone());
        Some(n)
    }

    fn handle(&mut self, p: &[u8], now: Instant) -> io::Result<()> {
        let Some(ip) = packet::parse_ipv4(p) else {
            return Ok(());
        };
        if ip.dst != self.cfg.src || ip.frag_off != 0 {
            return Ok(());
        }
        if ip.proto == packet::PROTO_ICMP
            && let Some(icmp) = packet::parse_icmp(ip.payload)
            && packet::is_icmp_error(icmp.typ)
        {
            return self.icmp_error(p, &ip, &icmp, now);
        }
        if ip.src != self.cfg.dst {
            return Ok(());
        }
        let before = self.outcome.stats.received;
        match self.cfg.mode {
            Mode::Tcp if ip.proto == packet::PROTO_TCP => self.tcp_reply(p, &ip, now)?,
            Mode::Udp if ip.proto == packet::PROTO_UDP => self.udp_reply(p, &ip, now)?,
            Mode::Icmp if ip.proto == packet::PROTO_ICMP => self.icmp_reply(p, &ip, now)?,
            Mode::RawIp if ip.proto == self.cfg.ipproto => self.raw_reply(p, &ip)?,
            _ => {}
        }
        if self.cfg.traceroute && self.cfg.tr_stop && self.outcome.stats.received > before {
            self.done = true;
        }
        Ok(())
    }

    /// Counts a reply to packet `seq`; returns its round trip time in ms
    /// and whether it's a duplicate.
    fn count(&mut self, seq: u16, now: Instant, keep_rtt: bool) -> (f64, bool) {
        let rtt = self
            .sent
            .get(&seq)
            .map_or(0.0, |s| ms(now.saturating_duration_since(s.at)));
        let dup = !self.seen.insert(seq);
        self.outcome.stats.received += 1;
        if keep_rtt {
            self.outcome.stats.rtts.push(rtt);
        }
        (rtt, dup)
    }

    fn extras(&mut self, p: &[u8], ip: &Ipv4) -> io::Result<()> {
        if self.cfg.rroute
            && let Some(route) = packet::record_route(ip.options)
        {
            write!(self.out, "{}", output::record_route(&route))?;
        }
        if self.show.dump {
            write!(self.out, "{}", output::hex_dump(p))?;
        }
        if self.show.print {
            write!(self.out, "{}", output::print_dump(p))?;
        }
        if self.show.beep {
            write!(self.out, "\x07")?;
        }
        Ok(())
    }

    fn base_json(&self, kind: &str, p: &[u8], ip: &Ipv4) -> Value {
        json!({
            "type": kind,
            "ip": ip.src.to_string(),
            "len": p.len(),
            "ttl": ip.ttl,
            "df": ip.df,
            "id": ip.id,
            "tos": ip.tos,
        })
    }

    fn push_json(&mut self, mut v: Value, extra: Value) {
        if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
            o.extend(e);
        }
        self.outcome.replies.push(v);
    }

    fn tcp_reply(&mut self, p: &[u8], ip: &Ipv4, now: Instant) -> io::Result<()> {
        let Some(t) = packet::parse_tcp(ip.payload) else {
            return Ok(());
        };
        let Some(seq) = self.match_ports(t.dport, t.sport) else {
            return Ok(());
        };
        let (rtt, dup) = self.count(seq, now, true);
        self.cfg.ports.replied();
        self.outcome.last_tcp_flags = Some(t.flags);
        let id = self.id_text(ip.id);
        if self.show.json {
            let base = self.base_json("tcp", p, ip);
            let mut extra = json!({
                "seq": seq,
                "sport": t.sport,
                "flags": packet::flags_str(t.flags),
                "win": t.win,
                "tcp_seq": t.seq,
                "tcp_ack": t.ack,
                "rtt_ms": round3(rtt),
                "dup": dup,
            });
            if let Some(ts) = t.tsval {
                extra["tcp_timestamp"] = json!(ts);
            }
            self.push_json(base, extra);
            return Ok(());
        }
        if !self.text() {
            return Ok(());
        }
        if self.show.seqnum {
            let diff = t.seq.wrapping_sub(self.last_seq.unwrap_or(0));
            self.last_seq = Some(t.seq);
            writeln!(self.out, "{:10} +{diff}", t.seq)?;
            return Ok(());
        }
        let v = self.show.verbose;
        let mut line = String::new();
        if dup {
            line.push_str("DUP! ");
        }
        line.push_str(&IpView::new(p.len(), ip, id).head(v));
        line.push_str(&format!(
            "sport={} flags={} seq={seq} win={} {}",
            t.sport,
            packet::flags_str(t.flags),
            t.win,
            output::rtt(rtt)
        ));
        if v {
            line.push_str(&format!(
                "\nseq={} ack={} sum={:x} urp={}\n",
                t.seq, t.ack, t.sum, t.urp
            ));
        }
        writeln!(self.out, "{line}")?;
        if self.cfg.timestamp
            && let Some(ts) = t.tsval
        {
            let mut s = format!("  TCP timestamp: tcpts={ts}\n");
            match self.first_ts {
                None => self.first_ts = Some((ts, now)),
                Some((ts0, t0)) => {
                    let hz = output::guess_hz(
                        f64::from(ts.wrapping_sub(ts0)),
                        now.duration_since(t0).as_secs_f64(),
                    );
                    if let Some(secs) = u64::from(ts).checked_div(hz) {
                        s.push_str(&format!(
                            "  HZ seems hz={hz}\n  System uptime seems: {}\n",
                            output::uptime(secs)
                        ));
                    }
                }
            }
            writeln!(self.out, "{s}")?;
        }
        self.extras(p, ip)
    }

    fn udp_reply(&mut self, p: &[u8], ip: &Ipv4, now: Instant) -> io::Result<()> {
        let Some(u) = packet::parse_udp(ip.payload) else {
            return Ok(());
        };
        let Some(seq) = self.match_ports(u.dport, u.sport) else {
            return Ok(());
        };
        let (rtt, dup) = self.count(seq, now, true);
        self.cfg.ports.replied();
        let id = self.id_text(ip.id);
        if self.show.json {
            let base = self.base_json("udp", p, ip);
            let extra = json!({"seq": seq, "sport": u.sport, "rtt_ms": round3(rtt), "dup": dup});
            self.push_json(base, extra);
            return Ok(());
        }
        if !self.text() {
            return Ok(());
        }
        let dup = if dup { "DUP! " } else { "" };
        let head = IpView::new(p.len(), ip, id).head(self.show.verbose);
        writeln!(self.out, "{dup}{head}seq={seq} {}", output::rtt(rtt))?;
        self.extras(p, ip)
    }

    fn icmp_reply(&mut self, p: &[u8], ip: &Ipv4, now: Instant) -> io::Result<()> {
        let Some(icmp) = packet::parse_icmp(ip.payload) else {
            return Ok(());
        };
        let reply = matches!(
            icmp.typ,
            packet::ICMP_ECHO_REPLY
                | packet::ICMP_TIMESTAMP_REPLY
                | 16
                | packet::ICMP_ADDRESS_REPLY
        );
        if !reply || icmp.id != self.icmp_id || !self.sent.contains_key(&icmp.seq) {
            return Ok(());
        }
        let seq = icmp.seq;
        let (rtt, dup) = self.count(seq, now, true);
        let id = self.id_text(ip.id);
        let stamps = (icmp.typ == packet::ICMP_TIMESTAMP_REPLY)
            .then(|| packet::icmp_timestamps(icmp.body))
            .flatten();
        let mask = (icmp.typ == packet::ICMP_ADDRESS_REPLY && icmp.body.len() >= 4)
            .then(|| Ipv4Addr::new(icmp.body[0], icmp.body[1], icmp.body[2], icmp.body[3]));
        if self.show.json {
            let base = self.base_json("icmp", p, ip);
            let mut extra = json!({
                "icmp_type": icmp.typ,
                "icmp_seq": seq,
                "rtt_ms": round3(rtt),
                "dup": dup,
            });
            if let Some((o, r, t)) = stamps {
                extra["originate"] = json!(o);
                extra["receive"] = json!(r);
                extra["transmit"] = json!(t);
            }
            if let Some(m) = mask {
                extra["mask"] = json!(m.to_string());
            }
            self.push_json(base, extra);
            return Ok(());
        }
        if !self.text() {
            return Ok(());
        }
        let dup = if dup { "DUP! " } else { "" };
        let head = IpView::new(p.len(), ip, id).head(self.show.verbose);
        writeln!(self.out, "{dup}{head}icmp_seq={seq} {}", output::rtt(rtt))?;
        if let Some((o, r, t)) = stamps {
            let tsrtt = ms_since_midnight().wrapping_sub(o);
            writeln!(
                self.out,
                "ICMP timestamp: Originate={o} Receive={r} Transmit={t}\n\
                 ICMP timestamp RTT tsrtt={tsrtt}\n"
            )?;
        }
        if let Some(m) = mask {
            writeln!(self.out, "ICMP address mask: icmpam={m}\n")?;
        }
        self.extras(p, ip)
    }

    fn raw_reply(&mut self, p: &[u8], ip: &Ipv4) -> io::Result<()> {
        self.outcome.stats.received += 1;
        let id = self.id_text(ip.id);
        if self.show.json {
            let base = self.base_json("rawip", p, ip);
            self.push_json(base, json!({"proto": ip.proto}));
            return Ok(());
        }
        if !self.text() {
            return Ok(());
        }
        let head = IpView::new(p.len(), ip, id).head(false);
        writeln!(self.out, "{}", head.trim_end())?;
        self.extras(p, ip)
    }

    fn icmp_error(
        &mut self,
        p: &[u8],
        ip: &Ipv4,
        icmp: &packet::Icmp,
        now: Instant,
    ) -> io::Result<()> {
        let Some(inner) = packet::parse_ipv4(icmp.body) else {
            return Ok(());
        };
        if inner.src != self.cfg.src || inner.dst != self.cfg.dst || inner.proto != self.proto() {
            return Ok(());
        }
        let (seq, sport) = match self.cfg.mode {
            Mode::Tcp | Mode::Udp => {
                let Some(u) = packet::parse_udp(inner.payload) else {
                    return Ok(());
                };
                let Some(seq) = self.match_ports(u.sport, u.dport) else {
                    return Ok(());
                };
                (Some(seq), u.sport)
            }
            Mode::Icmp => {
                let Some(q) = packet::parse_icmp(inner.payload) else {
                    return Ok(());
                };
                if q.id != self.icmp_id || !self.sent.contains_key(&q.seq) {
                    return Ok(());
                }
                (Some(q.seq), 0)
            }
            Mode::RawIp => (None, 0),
        };
        let sent = seq.and_then(|s| self.sent.get(&s).copied());
        let hop = self.cfg.traceroute && icmp.typ == packet::ICMP_TIME_EXCEEDED;
        let udp = self.cfg.mode == Mode::Udp;
        let keep_rtt = (hop && !self.cfg.tr_no_rtt) || udp;
        let (rtt, _) = match seq {
            Some(s) => self.count(s, now, keep_rtt),
            None => {
                self.outcome.stats.received += 1;
                (0.0, false)
            }
        };
        let hop_ttl = sent.map_or(self.ttl, |s| s.ttl);
        if hop && !self.cfg.tr_keep_ttl && hop_ttl >= self.ttl {
            self.ttl = hop_ttl.saturating_add(1);
        }
        if self.cfg.traceroute && self.cfg.tr_stop && !hop {
            self.done = true;
        }
        let name = self.name_of(ip.src);
        if self.show.json {
            let base = self.base_json("icmp-error", p, ip);
            let mut extra = json!({
                "icmp_type": icmp.typ,
                "icmp_code": icmp.code,
                "description": output::icmp_error_name(icmp.typ, icmp.code),
            });
            if let Some(s) = seq {
                extra["seq"] = json!(s);
            }
            if let Some(n) = &name {
                extra["name"] = json!(n);
            }
            if hop {
                extra["hop"] = json!(hop_ttl);
            }
            if keep_rtt {
                extra["rtt_ms"] = json!(round3(rtt));
            }
            self.push_json(base, extra);
            return Ok(());
        }
        if !self.text() {
            return Ok(());
        }
        let line = output::icmp_error_line(icmp.typ, icmp.code, ip.src, name.as_deref());
        if hop {
            writeln!(self.out, "hop={hop_ttl} {line}")?;
            if !self.cfg.tr_no_rtt {
                writeln!(self.out, "hop={hop_ttl} hoprtt={rtt:.1} ms")?;
            }
        } else {
            writeln!(self.out, "{line}")?;
            if udp {
                writeln!(self.out, "status=0 port={sport} seq={}", seq.unwrap_or(0))?;
            }
        }
        self.extras(p, ip)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::cli::{DestPort, PortStep};
    use crate::packet::{ACK, RST, SYN};
    use std::collections::VecDeque;

    pub const SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    pub const DST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    pub const HOP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

    pub fn config(mode: Mode) -> Config {
        Config {
            mode,
            host: "192.0.2.10".into(),
            dst: DST,
            src: SRC,
            mtu: 1500,
            count: 3,
            interval: Duration::from_millis(1),
            linger: Duration::from_millis(50),
            ttl: 64,
            id: None,
            tos: 0,
            df: false,
            mf: false,
            frag_off: 0,
            frag_size: None,
            rroute: false,
            ipproto: 0,
            icmp_type: packet::ICMP_ECHO,
            icmp_code: 0,
            icmp_gw: Ipv4Addr::UNSPECIFIED,
            ports: PortState::new(
                5000,
                false,
                DestPort {
                    port: 80,
                    step: PortStep::Fixed,
                },
            ),
            flags: SYN,
            win: 64,
            tcpoff: None,
            seq: None,
            ack: 0,
            mss: None,
            timestamp: false,
            badcksum: false,
            data: Data::default(),
            traceroute: false,
            tr_stop: false,
            tr_keep_ttl: false,
            tr_no_rtt: false,
        }
    }

    type Responder = Box<dyn FnMut(&Ipv4) -> Vec<Vec<u8>>>;

    /// A fake network: every packet sent is parsed and handed to a
    /// responder whose answers come back from recv.
    pub struct FakeLink {
        pub sent: Vec<Vec<u8>>,
        pub queue: VecDeque<Vec<u8>>,
        pub respond: Responder,
        pub fail_send: Option<i32>,
    }

    impl FakeLink {
        pub fn new(respond: Responder) -> FakeLink {
            FakeLink {
                sent: Vec::new(),
                queue: VecDeque::new(),
                respond,
                fail_send: None,
            }
        }
    }

    impl Link for FakeLink {
        fn send(&mut self, p: &[u8]) -> io::Result<()> {
            if let Some(e) = self.fail_send {
                return Err(io::Error::from_raw_os_error(e));
            }
            self.sent.push(p.to_vec());
            let ip = packet::parse_ipv4(p).unwrap();
            let answers = (self.respond)(&ip);
            self.queue.extend(answers);
            Ok(())
        }

        fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
            if let Some(p) = self.queue.pop_front() {
                return Ok(Some(p));
            }
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            Ok(None)
        }
    }

    pub fn ip(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        ttl: u8,
        df: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        packet::build_ipv4(
            &IpFields {
                tos: 0,
                id: 0,
                ttl,
                proto,
                df,
                mf: false,
                frag_off: 0,
                src,
                dst,
                options: Vec::new(),
            },
            payload,
        )
    }

    /// A host that answers SYNs to port 80 with SYN+ACK and anything else
    /// with RST+ACK, like Linux.
    pub fn tcp_host() -> Responder {
        Box::new(|p: &Ipv4| {
            let t = packet::parse_tcp(p.payload).unwrap();
            let flags = if t.dport == 80 { SYN | ACK } else { RST | ACK };
            let r = TcpFields {
                sport: t.dport,
                dport: t.sport,
                seq: 1000,
                ack: t.seq.wrapping_add(1),
                flags,
                win: if t.dport == 80 { 64240 } else { 0 },
                timestamp: t.tsval.map(|_| (5000, 0)),
                ..TcpFields::default()
            };
            vec![ip(
                p.dst,
                p.src,
                packet::PROTO_TCP,
                64,
                true,
                &packet::build_tcp(&r, p.dst, p.src, &[], false),
            )]
        })
    }

    /// An ICMP error from `from` quoting the packet `p`.
    pub fn icmp_error(from: Ipv4Addr, typ: u8, code: u8, p: &Ipv4, quoted: &[u8]) -> Vec<u8> {
        let mut body = quoted.to_vec();
        body.truncate(p.options.len() + 20 + 8);
        let m = packet::build_icmp(typ, code, [0; 4], &body, false);
        ip(from, p.src, packet::PROTO_ICMP, 64, false, &m)
    }

    pub struct Run {
        pub out: String,
        pub err: String,
        pub outcome: Outcome,
        pub sent: Vec<Vec<u8>>,
    }

    pub fn run_with(cfg: Config, show: Show, link: FakeLink) -> Run {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let stop = AtomicBool::new(false);
        let mut p = Pinger::new(
            cfg,
            show,
            link,
            &mut out,
            &mut err,
            &stop,
            Box::new(|a| (a == DST).then(|| "h10.test".to_string())),
            42,
        );
        p.run().unwrap();
        let outcome = std::mem::take(&mut p.outcome);
        let sent = std::mem::take(&mut p.link.sent);
        drop(p);
        Run {
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
            outcome,
            sent,
        }
    }

    /// Replaces rtt values, which change from run to run.
    pub fn mask(s: &str) -> String {
        s.split('\n')
            .map(|l| match l.find("rtt=") {
                Some(i) => {
                    let end = l[i..].find(" ms").map_or(l.len(), |e| i + e);
                    format!("{}rtt=T{}", &l[..i], &l[end..])
                }
                None => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn syn_to_open_and_closed_ports() {
        let mut cfg = config(Mode::Tcp);
        cfg.ports = PortState::new(
            5000,
            false,
            DestPort {
                port: 79,
                step: PortStep::PerPacket,
            },
        );
        let r = run_with(cfg, Show::default(), FakeLink::new(tcp_host()));
        assert_eq!(
            mask(&r.out),
            "len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=79 flags=RA seq=0 win=0 rtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=1 win=64240 rtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=81 flags=RA seq=2 win=0 rtt=T ms\n"
        );
        assert_eq!(r.outcome.stats.sent, 3);
        assert_eq!(r.outcome.stats.received, 3);
        assert_eq!(r.outcome.stats.rtts.len(), 3);
        assert_eq!(r.outcome.last_tcp_flags, Some(RST | ACK));
        // The packets went out with source ports 5000, 5001, 5002.
        let sports: Vec<u16> = r
            .sent
            .iter()
            .map(|p| {
                packet::parse_tcp(packet::parse_ipv4(p).unwrap().payload)
                    .unwrap()
                    .sport
            })
            .collect();
        assert_eq!(sports, [5000, 5001, 5002]);
        let first = packet::parse_ipv4(&r.sent[0]).unwrap();
        assert_eq!(
            (first.src, first.dst, first.ttl, first.proto),
            (SRC, DST, 64, 6)
        );
        assert_eq!(packet::pseudo_checksum(SRC, DST, 6, first.payload), 0);
    }

    #[test]
    fn verbose_quiet_seqnum_and_json() {
        let show = Show {
            verbose: true,
            ..Show::default()
        };
        let mut cfg = config(Mode::Tcp);
        cfg.count = 1;
        let r = run_with(cfg.clone(), show, FakeLink::new(tcp_host()));
        let lines: Vec<&str> = r.out.lines().collect();
        assert_eq!(
            lines[0],
            "len=40 ip=192.0.2.10 ttl=64 DF id=0 tos=0 iplen=40"
        );
        assert_eq!(mask(lines[1]), "sport=80 flags=SA seq=0 win=64240 rtt=T ms");
        assert!(lines[2].starts_with("seq=1000 ack="), "{}", lines[2]);
        assert!(r.out.ends_with(" urp=0\n\n"));

        let quiet = run_with(
            cfg.clone(),
            Show {
                quiet: true,
                ..Show::default()
            },
            FakeLink::new(tcp_host()),
        );
        assert_eq!(quiet.out, "");
        assert_eq!(quiet.outcome.stats.received, 1);

        cfg.count = 2;
        let q = run_with(
            cfg.clone(),
            Show {
                seqnum: true,
                ..Show::default()
            },
            FakeLink::new(tcp_host()),
        );
        assert_eq!(q.out, "      1000 +1000\n      1000 +0\n");

        let j = run_with(
            cfg,
            Show {
                json: true,
                ..Show::default()
            },
            FakeLink::new(tcp_host()),
        );
        assert_eq!(j.out, "");
        assert_eq!(j.outcome.replies.len(), 2);
        let v = &j.outcome.replies[1];
        assert_eq!(v["type"], "tcp");
        assert_eq!(v["flags"], "SA");
        assert_eq!(v["seq"], 1);
        assert_eq!(v["sport"], 80);
        assert_eq!(v["dup"], false);
    }

    #[test]
    fn no_reply_waits_then_stops() {
        let mut cfg = config(Mode::Tcp);
        cfg.count = 2;
        let start = Instant::now();
        let r = run_with(cfg, Show::default(), FakeLink::new(Box::new(|_| vec![])));
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(r.out, "");
        assert_eq!((r.outcome.stats.sent, r.outcome.stats.received), (2, 0));
        assert_eq!(r.outcome.stats.loss(), 100);
    }

    #[test]
    fn interval_is_never_shorter() {
        let mut cfg = config(Mode::Udp);
        cfg.count = 6;
        cfg.interval = Duration::from_millis(20);
        cfg.linger = Duration::ZERO;
        let start = Instant::now();
        let r = run_with(cfg, Show::default(), FakeLink::new(Box::new(|_| vec![])));
        assert_eq!(r.sent.len(), 6);
        assert!(
            start.elapsed() >= Duration::from_millis(100),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn stop_flag_ends_the_run() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let stop = AtomicBool::new(true);
        let mut p = Pinger::new(
            config(Mode::Tcp),
            Show::default(),
            FakeLink::new(tcp_host()),
            &mut out,
            &mut err,
            &stop,
            Box::new(|_| None),
            1,
        );
        p.run().unwrap();
        assert_eq!(p.outcome.stats.sent, 0);
    }

    #[test]
    fn udp_echo_and_port_unreachable() {
        let mut cfg = config(Mode::Udp);
        cfg.count = 2;
        cfg.data = Data::new(4, b"ab".to_vec(), Vec::new());
        cfg.ports = PortState::new(
            3000,
            false,
            DestPort {
                port: 7,
                step: PortStep::PerReply,
            },
        );
        // Port 7 echoes, anything else is unreachable.
        let respond: Responder = Box::new(|p: &Ipv4| {
            let u = packet::parse_udp(p.payload).unwrap();
            if u.dport == 7 {
                let data = &p.payload[8..];
                assert_eq!(data, b"abXX");
                let r = packet::build_udp(7, u.sport, p.dst, p.src, data, false);
                vec![ip(p.dst, p.src, packet::PROTO_UDP, 64, true, &r)]
            } else {
                let whole = packet::build_ipv4(
                    &IpFields {
                        tos: 0,
                        id: 1,
                        ttl: 64,
                        proto: p.proto,
                        df: false,
                        mf: false,
                        frag_off: 0,
                        src: p.src,
                        dst: p.dst,
                        options: vec![],
                    },
                    p.payload,
                );
                vec![icmp_error(p.dst, 3, 3, p, &whole)]
            }
        });
        let r = run_with(
            cfg,
            Show {
                numeric: true,
                ..Show::default()
            },
            FakeLink::new(respond),
        );
        assert_eq!(
            mask(&r.out),
            "len=32 ip=192.0.2.10 ttl=64 DF id=0 seq=0 rtt=T ms\n\
             ICMP Port Unreachable from ip=192.0.2.10\n\
             status=0 port=3001 seq=1\n"
        );
        assert_eq!(r.outcome.stats.rtts.len(), 2);
    }

    fn quote(p: &Ipv4) -> Vec<u8> {
        packet::build_ipv4(
            &IpFields {
                tos: 0,
                id: 1,
                ttl: p.ttl,
                proto: p.proto,
                df: p.df,
                mf: false,
                frag_off: 0,
                src: p.src,
                dst: p.dst,
                options: p.options.to_vec(),
            },
            p.payload,
        )
    }

    #[test]
    fn icmp_errors_for_tcp_with_names() {
        let respond: Responder = Box::new(|p: &Ipv4| vec![icmp_error(p.dst, 3, 13, p, &quote(p))]);
        let mut cfg = config(Mode::Tcp);
        cfg.count = 2;
        let r = run_with(cfg, Show::default(), FakeLink::new(respond));
        assert_eq!(
            r.out,
            "ICMP Packet filtered from ip=192.0.2.10 name=h10.test\n\
             ICMP Packet filtered from ip=192.0.2.10 name=h10.test\n"
        );
        // ICMP errors about TCP don't count toward the round trip times.
        assert!(r.outcome.stats.rtts.is_empty());
        assert_eq!(r.outcome.stats.received, 2);
    }

    #[test]
    fn errors_about_other_packets_are_ignored() {
        let respond: Responder = Box::new(|p: &Ipv4| {
            let mut other = quote(p);
            other[19] = 99; // a different destination
            let fixed = packet::checksum(&other[..20]);
            other[10..12].copy_from_slice(&[0, 0]);
            let _ = fixed;
            let wrong_port = {
                let mut q = quote(p);
                q[20] ^= 0xff;
                q
            };
            vec![
                icmp_error(p.dst, 3, 3, p, &other),
                icmp_error(p.dst, 3, 3, p, &wrong_port),
                icmp_error(p.dst, 3, 3, p, &[0x45]),
                // Not for us at all, and a fragment.
                ip(p.dst, Ipv4Addr::new(192, 0, 2, 99), 6, 64, false, &[0; 20]),
                vec![0x45, 0],
            ]
        });
        let mut cfg = config(Mode::Tcp);
        cfg.count = 1;
        cfg.linger = Duration::from_millis(20);
        let r = run_with(cfg, Show::default(), FakeLink::new(respond));
        assert_eq!(r.out, "");
        assert_eq!(r.outcome.stats.received, 0);
    }

    /// A chain of two routers in front of the target: TTL 1 and 2 expire.
    fn path() -> Responder {
        let hops = [HOP, Ipv4Addr::new(198, 51, 100, 2)];
        let mut host = tcp_host();
        Box::new(move |p: &Ipv4| match p.ttl {
            1 | 2 => vec![icmp_error(
                hops[usize::from(p.ttl) - 1],
                11,
                0,
                p,
                &quote(p),
            )],
            _ => {
                let mut r = host(p);
                r[0][8] = 62;
                let sum = packet::checksum(&{
                    let mut h = r[0][..20].to_vec();
                    h[10] = 0;
                    h[11] = 0;
                    h
                });
                r[0][10..12].copy_from_slice(&sum.to_be_bytes());
                r
            }
        })
    }

    #[test]
    fn traceroute() {
        let mut cfg = config(Mode::Tcp);
        cfg.count = 4;
        cfg.traceroute = true;
        cfg.ttl = 1;
        let r = run_with(
            cfg.clone(),
            Show {
                numeric: true,
                ..Show::default()
            },
            FakeLink::new(path()),
        );
        assert_eq!(
            mask(&r.out),
            "hop=1 TTL 0 during transit from ip=192.0.2.254\n\
             hop=1 hoprtt=T ms\n\
             hop=2 TTL 0 during transit from ip=198.51.100.2\n\
             hop=2 hoprtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=62 DF id=0 sport=80 flags=SA seq=2 win=64240 rtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=62 DF id=0 sport=80 flags=SA seq=3 win=64240 rtt=T ms\n"
        );
        assert!(r.out.contains("hop=2 hoprtt="));
        assert_eq!(r.outcome.stats.rtts.len(), 4);
        let ttls: Vec<u8> = r.sent.iter().map(|p| p[8]).collect();
        assert_eq!(ttls, [1, 2, 3, 3]);

        // --tr-stop ends at the first reply that isn't a hop, --tr-no-rtt
        // leaves the hop times out.
        let mut stop = cfg.clone();
        stop.tr_stop = true;
        stop.tr_no_rtt = true;
        stop.count = 10;
        let r = run_with(
            stop,
            Show {
                numeric: true,
                ..Show::default()
            },
            FakeLink::new(path()),
        );
        assert_eq!(r.sent.len(), 3);
        assert!(!r.out.contains("hoprtt"));
        assert_eq!(r.out.lines().count(), 3);
        assert_eq!(r.outcome.stats.rtts.len(), 1);

        // --tr-keep-ttl watches one hop.
        let mut keep = cfg;
        keep.tr_keep_ttl = true;
        keep.ttl = 2;
        keep.count = 3;
        let r = run_with(
            keep,
            Show {
                json: true,
                ..Show::default()
            },
            FakeLink::new(path()),
        );
        assert_eq!(r.outcome.replies.len(), 3);
        assert!(
            r.outcome
                .replies
                .iter()
                .all(|v| v["hop"] == 2 && v["type"] == "icmp-error")
        );
        assert!(r.sent.iter().all(|p| p[8] == 2));
    }

    #[test]
    fn time_exceeded_outside_traceroute_mode() {
        let mut cfg = config(Mode::Icmp);
        cfg.count = 1;
        cfg.ttl = 1;
        let r = run_with(
            cfg,
            Show {
                numeric: true,
                ..Show::default()
            },
            FakeLink::new(path()),
        );
        assert_eq!(r.out, "TTL 0 during transit from ip=192.0.2.254\n");
    }

    /// Answers echo, timestamp and address mask requests.
    fn icmp_host() -> Responder {
        Box::new(|p: &Ipv4| {
            let q = packet::parse_icmp(p.payload).unwrap();
            let rest = packet::id_seq(q.id, q.seq);
            let m = match q.typ {
                packet::ICMP_ECHO => packet::build_icmp(0, 0, rest, q.body, false),
                packet::ICMP_TIMESTAMP => {
                    let mut b = q.body[..4].to_vec();
                    b.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 9]);
                    packet::build_icmp(14, 0, rest, &b, false)
                }
                packet::ICMP_ADDRESS => packet::build_icmp(18, 0, rest, &[255, 255, 255, 0], false),
                _ => return vec![],
            };
            vec![ip(p.dst, p.src, packet::PROTO_ICMP, 64, false, &m)]
        })
    }

    #[test]
    fn icmp_echo_timestamp_and_mask() {
        let mut cfg = config(Mode::Icmp);
        cfg.count = 2;
        let show = Show {
            rel: true,
            ..Show::default()
        };
        let r = run_with(cfg.clone(), show, FakeLink::new(icmp_host()));
        assert_eq!(
            mask(&r.out),
            "len=28 ip=192.0.2.10 ttl=64 id=0 icmp_seq=0 rtt=T ms\n\
             len=28 ip=192.0.2.10 ttl=64 id=+0 icmp_seq=1 rtt=T ms\n"
        );

        cfg.icmp_type = packet::ICMP_TIMESTAMP;
        cfg.count = 1;
        let r = run_with(
            cfg.clone(),
            Show {
                verbose: true,
                ..Show::default()
            },
            FakeLink::new(icmp_host()),
        );
        let lines: Vec<&str> = r.out.lines().collect();
        assert_eq!(lines[0], "len=40 ip=192.0.2.10 ttl=64 id=0 tos=0 iplen=40");
        assert_eq!(mask(lines[1]), "icmp_seq=0 rtt=T ms");
        assert!(
            lines[2].starts_with("ICMP timestamp: Originate="),
            "{}",
            lines[2]
        );
        assert!(lines[2].ends_with(" Receive=9 Transmit=9"), "{}", lines[2]);
        assert!(lines[3].starts_with("ICMP timestamp RTT tsrtt="));
        assert_eq!(lines[4], "");
        let j = run_with(
            cfg.clone(),
            Show {
                json: true,
                ..Show::default()
            },
            FakeLink::new(icmp_host()),
        );
        assert_eq!(j.outcome.replies[0]["receive"], 9);

        cfg.icmp_type = packet::ICMP_ADDRESS;
        let r = run_with(cfg.clone(), Show::default(), FakeLink::new(icmp_host()));
        assert!(
            r.out
                .ends_with("ICMP address mask: icmpam=255.255.255.0\n\n"),
            "{}",
            r.out
        );
        let j = run_with(
            cfg,
            Show {
                json: true,
                ..Show::default()
            },
            FakeLink::new(icmp_host()),
        );
        assert_eq!(j.outcome.replies[0]["mask"], "255.255.255.0");
    }

    #[test]
    fn icmp_error_types_quote_a_udp_packet() {
        let mut cfg = config(Mode::Icmp);
        cfg.count = 1;
        cfg.icmp_type = packet::ICMP_REDIRECT;
        cfg.icmp_code = 1;
        cfg.icmp_gw = HOP;
        let r = run_with(
            cfg.clone(),
            Show::default(),
            FakeLink::new(Box::new(|_| vec![])),
        );
        let ip = packet::parse_ipv4(&r.sent[0]).unwrap();
        let m = packet::parse_icmp(ip.payload).unwrap();
        assert_eq!((m.typ, m.code), (5, 1));
        assert_eq!(&ip.payload[4..8], &HOP.octets());
        let inner = packet::parse_ipv4(m.body).unwrap();
        assert_eq!(
            (inner.src, inner.dst, inner.proto),
            (SRC, DST, packet::PROTO_UDP)
        );
        let u = packet::parse_udp(inner.payload).unwrap();
        assert_eq!((u.sport, u.dport), (5000, 80));

        // Types with no layout get the id and sequence and the data.
        cfg.icmp_type = 15;
        cfg.data = Data::new(2, vec![], vec![]);
        let r = run_with(cfg, Show::default(), FakeLink::new(Box::new(|_| vec![])));
        let ip = packet::parse_ipv4(&r.sent[0]).unwrap();
        assert_eq!(ip.payload.len(), 10);
        assert_eq!(&ip.payload[8..], b"XX");
    }

    #[test]
    fn echo_of_ours_and_wrong_ids_are_ignored() {
        let respond: Responder = Box::new(|p: &Ipv4| {
            let q = packet::parse_icmp(p.payload).unwrap();
            vec![
                // Our own request coming back (as on lo), wrong id, unknown seq.
                ip(p.dst, p.src, packet::PROTO_ICMP, 64, false, p.payload),
                ip(
                    p.dst,
                    p.src,
                    1,
                    64,
                    false,
                    &packet::build_icmp(0, 0, packet::id_seq(q.id ^ 1, q.seq), &[], false),
                ),
                ip(
                    p.dst,
                    p.src,
                    1,
                    64,
                    false,
                    &packet::build_icmp(0, 0, packet::id_seq(q.id, 999), &[], false),
                ),
                ip(p.dst, p.src, 1, 64, false, &[0, 0]),
            ]
        });
        let mut cfg = config(Mode::Icmp);
        cfg.count = 1;
        cfg.linger = Duration::from_millis(20);
        let r = run_with(cfg, Show::default(), FakeLink::new(respond));
        assert_eq!(r.outcome.stats.received, 0);
    }

    #[test]
    fn duplicates_relative_ids_and_dumps() {
        let respond: Responder = Box::new(|p: &Ipv4| {
            let q = packet::parse_icmp(p.payload).unwrap();
            let m = packet::build_icmp(0, 0, packet::id_seq(q.id, q.seq), q.body, false);
            let mut a = ip(p.dst, p.src, packet::PROTO_ICMP, 64, false, &m);
            a[4..6].copy_from_slice(&[1, 0]);
            let mut b = a.clone();
            b[4..6].copy_from_slice(&[0, 1]);
            vec![a, b]
        });
        let mut cfg = config(Mode::Icmp);
        cfg.count = 2;
        let show = Show {
            winid: true,
            rel: true,
            dump: true,
            print: true,
            beep: true,
            numeric: true,
            ..Show::default()
        };
        let r = run_with(cfg, show, FakeLink::new(respond));
        let text = mask(&r.out);
        assert!(
            text.starts_with(
                "len=28 ip=192.0.2.10 ttl=64 id=1 icmp_seq=0 rtt=T ms\n\t\t4500 001c 0100"
            ),
            "{text}"
        );
        assert!(
            text.contains("DUP! len=28 ip=192.0.2.10 ttl=64 id=+255 icmp_seq=0"),
            "{text}"
        );
        assert!(text.contains("\x07"));
        // The run ends once both packets are answered.
        assert_eq!(r.outcome.stats.received, 3);
    }

    #[test]
    fn keep_source_port_and_per_reply_ports() {
        let mut cfg = config(Mode::Tcp);
        cfg.ports = PortState::new(
            5000,
            true,
            DestPort {
                port: 80,
                step: PortStep::PerReply,
            },
        );
        let r = run_with(cfg, Show::default(), FakeLink::new(tcp_host()));
        assert_eq!(
            mask(&r.out),
            "len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=0 win=64240 rtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=81 flags=RA seq=1 win=0 rtt=T ms\n\
             len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=82 flags=RA seq=2 win=0 rtt=T ms\n"
        );
        assert!(r.sent.iter().all(|p| p[20..22] == 5000u16.to_be_bytes()));
    }

    #[test]
    fn tcp_options_timestamps_and_record_route() {
        let respond: Responder = {
            let mut host = tcp_host();
            Box::new(move |p: &Ipv4| {
                let mut r = host(p);
                // Put a record route option with two hops in the reply.
                let ipr = packet::parse_ipv4(&r[0]).unwrap();
                let mut opt = packet::record_route_option();
                opt[2] = 12;
                opt[3..7].copy_from_slice(&HOP.octets());
                opt[7..11].copy_from_slice(&DST.octets());
                let f = IpFields {
                    tos: 0,
                    id: 0,
                    ttl: 64,
                    proto: 6,
                    df: true,
                    mf: false,
                    frag_off: 0,
                    src: ipr.src,
                    dst: ipr.dst,
                    options: opt,
                };
                r[0] = packet::build_ipv4(&f, ipr.payload);
                r
            })
        };
        let mut cfg = config(Mode::Tcp);
        cfg.count = 2;
        cfg.timestamp = true;
        cfg.rroute = true;
        cfg.mss = Some(1000);
        cfg.tcpoff = Some(9);
        cfg.seq = Some(77);
        cfg.ack = 5;
        cfg.id = Some(1234);
        cfg.interval = Duration::from_millis(100);
        let r = run_with(cfg, Show::default(), FakeLink::new(respond));
        assert!(
            r.out.contains("  TCP timestamp: tcpts=5000\n\n"),
            "{}",
            r.out
        );
        assert!(
            r.out.contains("RR: \t192.0.2.254\n\t192.0.2.10\n"),
            "{}",
            r.out
        );
        let ip = packet::parse_ipv4(&r.sent[0]).unwrap();
        assert_eq!(ip.options.len(), 40);
        assert_eq!(ip.id, 1234);
        let t = packet::parse_tcp(ip.payload).unwrap();
        assert_eq!((t.seq, t.ack, t.data_off), (77, 5, 9));
        assert!(t.tsval.is_some());
    }

    #[test]
    fn fragments_and_mtu() {
        let mut cfg = config(Mode::Icmp);
        cfg.count = 1;
        cfg.linger = Duration::ZERO;
        cfg.data = Data::new(100, vec![], vec![]);
        cfg.frag_size = Some(16);
        let r = run_with(
            cfg.clone(),
            Show::default(),
            FakeLink::new(Box::new(|_| vec![])),
        );
        assert_eq!(r.sent.len(), 7);
        assert_eq!(r.outcome.stats.sent, 1);

        // Bigger than the interface MTU: split at the MTU unless DF is set.
        cfg.frag_size = None;
        cfg.mtu = 100;
        let r = run_with(
            cfg.clone(),
            Show::default(),
            FakeLink::new(Box::new(|_| vec![])),
        );
        assert_eq!(r.sent.len(), 2);
        assert!(r.sent.iter().all(|p| p.len() <= 100));
        cfg.df = true;
        cfg.frag_off = 16;
        let r = run_with(cfg, Show::default(), FakeLink::new(Box::new(|_| vec![])));
        assert_eq!(r.sent.len(), 1);
        let ip = packet::parse_ipv4(&r.sent[0]).unwrap();
        assert!(ip.df);
        assert_eq!(ip.frag_off, 2);
    }

    #[test]
    fn send_errors() {
        let mut cfg = config(Mode::Udp);
        cfg.count = 2;
        cfg.linger = Duration::ZERO;
        let mut link = FakeLink::new(Box::new(|_| vec![]));
        link.fail_send = Some(libc::EMSGSIZE);
        let show = Show {
            debug: true,
            ..Show::default()
        };
        let r = run_with(cfg.clone(), show, link);
        assert_eq!(r.outcome.stats.sent, 0);
        assert!(
            r.err.contains("hping-rs: sendto: Message too long"),
            "{}",
            r.err
        );
        assert!(r.err.contains("DEBUG: seq=1 ttl=64"), "{}", r.err);

        let mut link = FakeLink::new(Box::new(|_| vec![]));
        link.fail_send = Some(libc::EPERM);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let stop = AtomicBool::new(false);
        let mut p = Pinger::new(
            cfg,
            Show::default(),
            link,
            &mut out,
            &mut err,
            &stop,
            Box::new(|_| None),
            1,
        );
        assert!(p.run().is_err());
    }

    #[test]
    fn raw_ip_mode() {
        let respond: Responder = Box::new(|p: &Ipv4| {
            vec![
                ip(p.dst, p.src, 253, 64, false, b"hi"),
                icmp_error(p.dst, 3, 2, p, &quote(p)),
            ]
        });
        let mut cfg = config(Mode::RawIp);
        cfg.ipproto = 253;
        cfg.count = 2;
        cfg.data = Data::new(3, b"abc".to_vec(), vec![]);
        let r = run_with(
            cfg.clone(),
            Show {
                numeric: true,
                ..Show::default()
            },
            FakeLink::new(respond),
        );
        assert_eq!(
            r.out,
            "len=22 ip=192.0.2.10 ttl=64 id=0\nICMP Protocol Unreachable from ip=192.0.2.10\n"
                .repeat(2)
        );
        assert_eq!(&r.sent[0][20..], b"abc");
        assert_eq!(r.outcome.stats.received, 4);
        let j = run_with(
            cfg,
            Show {
                json: true,
                ..Show::default()
            },
            FakeLink::new(Box::new(|p: &Ipv4| {
                vec![ip(p.dst, p.src, 253, 64, false, b"")]
            })),
        );
        assert_eq!(j.outcome.replies[0]["proto"], 253);
    }

    #[test]
    fn data_fill() {
        let mut d = Data::new(6, b"SIG".to_vec(), b"ab".to_vec());
        assert_eq!(d.next_chunk(), b"SIGaba");
        assert_eq!(d.next_chunk(), b"SIGbab");
        let mut x = Data::new(3, b"SIGNATURE".to_vec(), vec![]);
        assert_eq!(x.next_chunk(), b"SIG");
        assert_eq!(Data::new(2, vec![], vec![]).next_chunk(), b"XX");
    }

    #[test]
    fn misc() {
        assert_eq!(Mode::Tcp.header_len(), 40);
        assert_eq!(Mode::RawIp.header_len(), 20);
        assert_eq!(Mode::Icmp.name(), "icmp");
        assert_eq!(Mode::Udp.name(), "udp");
        assert_eq!(Mode::RawIp.name(), "rawip");
        assert_eq!(Mode::Tcp.name(), "tcp");
        assert!(ms_since_midnight() < 86_400_000);
        let mut r = Rng::new(0);
        assert_ne!(r.next_u64(), r.next_u64());
    }
}
