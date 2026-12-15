//! Scan mode (-8): one TCP probe per port, at most one per interval, and a
//! table of the ports that answered.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::engine::{Config, Link, Rng, ip_packets};
use crate::output::{self, Stats};
use crate::packet::{self, ACK, SYN, TcpFields};
use crate::ports::Services;

/// What came back for one port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortResult {
    Tcp {
        flags: u8,
        ttl: u8,
        id: u16,
        win: u16,
        len: usize,
    },
    Icmp {
        typ: u8,
        code: u8,
        from: std::net::Ipv4Addr,
    },
}

impl PortResult {
    fn state(&self) -> &'static str {
        match self {
            PortResult::Tcp { flags, .. } if flags & (SYN | ACK) == SYN | ACK => "open",
            PortResult::Tcp { .. } => "closed",
            PortResult::Icmp { .. } => "filtered",
        }
    }
}

pub struct Scanner<'a, L: Link> {
    pub cfg: Config,
    pub ports: Vec<u16>,
    pub services: Services,
    pub verbose: bool,
    pub json: bool,
    pub link: L,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub stop: &'a AtomicBool,
    pub seed: u64,
    pub results: BTreeMap<u16, PortResult>,
    pub stats: Stats,
}

impl<L: Link> Scanner<'_, L> {
    pub fn header(&mut self, spec: &str) -> io::Result<()> {
        if self.json {
            return Ok(());
        }
        writeln!(
            self.err,
            "Scanning {} ({}), port {spec}\n\
             {} ports to scan, use -V to see all the replies\n{}\n{}\n{}",
            self.cfg.host,
            self.cfg.dst,
            self.ports.len(),
            output::SCAN_RULE,
            output::SCAN_HEAD,
            output::SCAN_RULE
        )
    }

    pub fn run(&mut self) -> io::Result<()> {
        let mut rng = Rng::new(self.seed);
        let base_id = rng.next_u64() as u16;
        // Our source port for each probe, to match the replies.
        let mut by_sport: HashMap<u16, u16> = HashMap::new();
        let mut next = Instant::now();
        let mut last = None;
        let mut i = 0usize;
        while !self.stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            if i < self.ports.len() && now >= next {
                let port = self.ports[i];
                let sport = self.cfg.ports.base_sport.wrapping_add(i as u16);
                by_sport.insert(sport, port);
                let data = self.cfg.data.next_chunk();
                let c = &self.cfg;
                let f = TcpFields {
                    sport,
                    dport: port,
                    seq: c.seq.unwrap_or(rng.next_u64() as u32),
                    ack: c.ack,
                    flags: c.flags,
                    win: c.win,
                    urp: 0,
                    data_off: c.tcpoff,
                    mss: c.mss,
                    timestamp: None,
                };
                let seg = packet::build_tcp(&f, c.src, c.dst, &data, c.badcksum);
                let id = c.id.unwrap_or(base_id.wrapping_add(i as u16));
                for p in ip_packets(c, packet::PROTO_TCP, &seg, c.ttl, id) {
                    self.link.send(&p)?;
                }
                self.stats.sent += 1;
                i += 1;
                let t = Instant::now();
                last = Some(t);
                next = t + self.cfg.interval;
                continue;
            }
            let until = if i < self.ports.len() {
                next
            } else {
                if self.results.len() == self.ports.len() {
                    break;
                }
                let end = last.unwrap_or(now) + self.cfg.linger;
                if now >= end {
                    break;
                }
                end
            };
            if let Some(p) = self.link.recv(until.saturating_duration_since(now))? {
                self.handle(&p, &by_sport)?;
            }
        }
        self.finish()
    }

    fn handle(&mut self, p: &[u8], by_sport: &HashMap<u16, u16>) -> io::Result<()> {
        let Some(ip) = packet::parse_ipv4(p) else {
            return Ok(());
        };
        if ip.dst != self.cfg.src || ip.frag_off != 0 {
            return Ok(());
        }
        if ip.proto == packet::PROTO_ICMP {
            let Some(icmp) = packet::parse_icmp(ip.payload) else {
                return Ok(());
            };
            if !packet::is_icmp_error(icmp.typ) {
                return Ok(());
            }
            let Some(inner) = packet::parse_ipv4(icmp.body) else {
                return Ok(());
            };
            let Some(t) = packet::parse_tcp(inner.payload) else {
                return Ok(());
            };
            if inner.dst != self.cfg.dst || inner.proto != packet::PROTO_TCP {
                return Ok(());
            }
            if let Some(&port) = by_sport.get(&t.sport)
                && port == t.dport
                && !self.results.contains_key(&port)
            {
                self.results.insert(
                    port,
                    PortResult::Icmp {
                        typ: icmp.typ,
                        code: icmp.code,
                        from: ip.src,
                    },
                );
            }
            return Ok(());
        }
        if ip.src != self.cfg.dst || ip.proto != packet::PROTO_TCP {
            return Ok(());
        }
        let Some(t) = packet::parse_tcp(ip.payload) else {
            return Ok(());
        };
        let Some(&port) = by_sport.get(&t.dport) else {
            return Ok(());
        };
        if port != t.sport || self.results.contains_key(&port) {
            return Ok(());
        }
        self.stats.received += 1;
        let r = PortResult::Tcp {
            flags: t.flags,
            ttl: ip.ttl,
            id: ip.id,
            win: t.win,
            len: p.len(),
        };
        let open = r.state() == "open";
        self.results.insert(port, r);
        if !self.json && (open || self.verbose) {
            writeln!(
                self.out,
                "{}",
                output::scan_row(
                    port,
                    self.services.name(port),
                    t.flags,
                    ip.ttl,
                    ip.id,
                    t.win,
                    p.len()
                )
            )?;
            self.out.flush()?;
        }
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        if self.json {
            return Ok(());
        }
        let silent: Vec<u16> = self
            .ports
            .iter()
            .copied()
            .filter(|p| !matches!(self.results.get(p), Some(PortResult::Tcp { .. })))
            .collect();
        if silent.is_empty() {
            writeln!(self.err, "All replies received. Done.")?;
        }
        let mut line = String::from("Not responding ports: ");
        for p in &silent {
            line.push_str(&format!("({p} {:.11}) ", self.services.name(*p)));
        }
        writeln!(self.err, "{line}")
    }

    pub fn json_ports(&self) -> Vec<Value> {
        self.ports
            .iter()
            .map(|p| {
                let mut v = json!({"port": p, "service": self.services.name(*p)});
                match self.results.get(p) {
                    Some(
                        r @ PortResult::Tcp {
                            flags,
                            ttl,
                            id,
                            win,
                            len,
                        },
                    ) => {
                        v["state"] = json!(r.state());
                        v["flags"] = json!(packet::flags_str(*flags));
                        v["ttl"] = json!(ttl);
                        v["id"] = json!(id);
                        v["win"] = json!(win);
                        v["len"] = json!(len);
                    }
                    Some(r @ PortResult::Icmp { typ, code, from }) => {
                        v["state"] = json!(r.state());
                        v["icmp_type"] = json!(typ);
                        v["icmp_code"] = json!(code);
                        v["description"] = json!(output::icmp_error_name(*typ, *code));
                        v["from"] = json!(from.to_string());
                    }
                    None => v["state"] = json!("no-reply"),
                }
                v
            })
            .collect()
    }
}

/// The default wait between scan probes when -i isn't given.
pub const SCAN_INTERVAL: Duration = Duration::from_millis(10);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Mode;
    use crate::engine::tests::{FakeLink, config, icmp_error, tcp_host};
    use crate::packet::Ipv4;

    fn scan(
        ports: &[u16],
        verbose: bool,
        json: bool,
    ) -> (String, String, Scanner<'static, FakeLink>) {
        // A host where 80 is open, 82 drops and 83 is rejected with ICMP.
        let mut host = tcp_host();
        let respond = Box::new(move |p: &Ipv4| {
            let t = packet::parse_tcp(p.payload).unwrap();
            match t.dport {
                82 => vec![],
                83 => {
                    let q = packet::build_ipv4(
                        &packet::IpFields {
                            tos: 0,
                            id: 0,
                            ttl: 64,
                            proto: 6,
                            df: false,
                            mf: false,
                            frag_off: 0,
                            src: p.src,
                            dst: p.dst,
                            options: vec![],
                        },
                        p.payload,
                    );
                    vec![icmp_error(p.dst, 3, 13, p, &q)]
                }
                _ => {
                    let mut r = host(p);
                    // A second, duplicate answer is ignored.
                    r.push(r[0].clone());
                    r
                }
            }
        });
        let out: &'static mut Vec<u8> = Box::leak(Box::default());
        let err: &'static mut Vec<u8> = Box::leak(Box::default());
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let mut cfg = config(Mode::Tcp);
        cfg.linger = Duration::from_millis(30);
        let out_ptr = out as *const Vec<u8>;
        let err_ptr = err as *const Vec<u8>;
        let mut s = Scanner {
            cfg,
            ports: ports.to_vec(),
            services: Services::parse("http 80/tcp\n", "tcp"),
            verbose,
            json,
            link: FakeLink::new(respond),
            out,
            err,
            stop,
            seed: 3,
            results: BTreeMap::new(),
            stats: Stats::default(),
        };
        s.header("79-83").unwrap();
        s.run().unwrap();
        // SAFETY: the buffers are leaked, so they outlive the scanner.
        let (o, e) = unsafe { (&*out_ptr, &*err_ptr) };
        (
            String::from_utf8(o.clone()).unwrap(),
            String::from_utf8(e.clone()).unwrap(),
            s,
        )
    }

    #[test]
    fn scans_ports() {
        let (out, err, s) = scan(&[79, 80, 81, 82, 83], false, false);
        assert_eq!(out, "   80 http       : .S..A...  64     0 64240    40\n");
        assert_eq!(
            err,
            "Scanning 192.0.2.10 (192.0.2.10), port 79-83\n\
             5 ports to scan, use -V to see all the replies\n\
             +----+-----------+---------+---+-----+-----+-----+\n\
             |port| serv name |  flags  |ttl| id  | win | len |\n\
             +----+-----------+---------+---+-----+-----+-----+\n\
             Not responding ports: (82 ) (83 ) \n"
        );
        assert_eq!(s.stats.sent, 5);
        assert_eq!(s.stats.received, 3);
        let j = s.json_ports();
        let states: Vec<&str> = j.iter().map(|v| v["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["closed", "open", "closed", "no-reply", "filtered"]);
        assert_eq!(j[4]["description"], "ICMP Packet filtered");
        assert_eq!(j[1]["flags"], "SA");
    }

    #[test]
    fn verbose_shows_every_reply_and_done() {
        let (out, err, _) = scan(&[79, 80], true, false);
        assert_eq!(
            out,
            "   79            : ..R.A...  64     0     0    40\n   80 http       : .S..A...  64     0 64240    40\n"
        );
        assert!(
            err.ends_with("All replies received. Done.\nNot responding ports: \n"),
            "{err}"
        );
    }

    #[test]
    fn json_prints_nothing() {
        let (out, err, s) = scan(&[80], false, true);
        assert_eq!((out.as_str(), err.as_str()), ("", ""));
        assert_eq!(s.json_ports()[0]["state"], "open");
    }
}
