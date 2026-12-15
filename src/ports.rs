//! Port lists for scan mode (`-8 1-1024,known,!22`), service names from
//! /etc/services, and how ports change from packet to packet.

use std::collections::BTreeMap;

use crate::cli::{DestPort, PortStep};

/// TCP service names by port, from a file in /etc/services format.
#[derive(Debug, Default, Clone)]
pub struct Services(BTreeMap<u16, String>);

impl Services {
    pub fn parse(text: &str, proto: &str) -> Services {
        let mut map = BTreeMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut words = line.split_whitespace();
            let (Some(name), Some(port_proto)) = (words.next(), words.next()) else {
                continue;
            };
            let Some((port, p)) = port_proto.split_once('/') else {
                continue;
            };
            if p != proto {
                continue;
            }
            if let Ok(port) = port.parse::<u16>() {
                map.entry(port).or_insert_with(|| name.to_string());
            }
        }
        Services(map)
    }

    /// /etc/services, or nothing if it can't be read.
    pub fn load(proto: &str) -> Services {
        std::fs::read_to_string("/etc/services")
            .map(|t| Services::parse(&t, proto))
            .unwrap_or_default()
    }

    pub fn name(&self, port: u16) -> &str {
        self.0.get(&port).map_or("", String::as_str)
    }

    pub fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.keys().copied()
    }
}

/// Parses a scan port list: comma separated ports, start-end ranges, `all`
/// (0-65535) and `known` (the ports in /etc/services). A group with `!` in
/// front is taken out. The result is sorted, without duplicates.
pub fn parse_scan(spec: &str, services: &Services) -> Result<Vec<u16>, String> {
    let mut on = vec![false; 65536];
    let mut any = false;
    for group in spec.split(',') {
        let group = group.trim();
        let (negate, g) = match group.strip_prefix('!') {
            Some(g) => (true, g),
            None => (false, group),
        };
        let ports: Vec<u16> = match g {
            "all" => (0..=65535).collect(),
            "known" => services.ports().collect(),
            _ => {
                let bad = || format!("'{group}' isn't a port, a start-end range, all or known");
                if let Some((a, b)) = g.split_once('-') {
                    let a: u16 = a.trim().parse().map_err(|_| bad())?;
                    let b: u16 = b.trim().parse().map_err(|_| bad())?;
                    if a > b {
                        return Err(format!("'{group}': the range starts after it ends"));
                    }
                    (a..=b).collect()
                } else {
                    vec![g.parse().map_err(|_| bad())?]
                }
            }
        };
        for p in ports {
            on[usize::from(p)] = !negate;
        }
        any |= !negate;
    }
    let list: Vec<u16> = (0..=65535u16).filter(|p| on[usize::from(*p)]).collect();
    if !any || list.is_empty() {
        return Err(format!("'{spec}' leaves no ports to scan"));
    }
    Ok(list)
}

/// Source and destination ports from packet to packet, as hping3 does: the
/// source port goes up by one per packet (unless kept), and the destination
/// port goes up per packet with ++ or per reply with +.
#[derive(Debug, Clone)]
pub struct PortState {
    pub base_sport: u16,
    pub keep: bool,
    pub dport: u16,
    pub step: PortStep,
}

impl PortState {
    pub fn new(base_sport: u16, keep: bool, dest: DestPort) -> PortState {
        PortState {
            base_sport,
            keep,
            dport: dest.port,
            step: dest.step,
        }
    }

    /// The source port of packet number `n` (from 0).
    pub fn sport(&self, n: u64) -> u16 {
        if self.keep {
            self.base_sport
        } else {
            self.base_sport.wrapping_add(n as u16)
        }
    }

    /// The sequence number hping3 shows for a reply sent to `dport`: how far
    /// it is from the base source port.
    pub fn seq_of(&self, reply_dport: u16) -> u16 {
        reply_dport.wrapping_sub(self.base_sport)
    }

    /// Call after each packet is sent.
    pub fn sent(&mut self) {
        if self.step == PortStep::PerPacket {
            self.dport = self.dport.wrapping_add(1);
        }
    }

    /// Call after each reply.
    pub fn replied(&mut self) {
        if self.step == PortStep::PerReply {
            self.dport = self.dport.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICES: &str = "\
# comment
tcpmux		1/tcp				# TCP port service multiplexer
echo		7/tcp
echo		7/udp
ssh		22/tcp				# SSH Remote Login Protocol
domain		53/tcp
domain		53/udp
http		80/tcp		www		# WorldWideWeb HTTP
http-alt	80/tcp
broken
bad		x/tcp
bad		99999/tcp
";

    #[test]
    fn services_by_protocol() {
        let s = Services::parse(SERVICES, "tcp");
        assert_eq!(s.name(80), "http");
        assert_eq!(s.name(22), "ssh");
        assert_eq!(s.name(81), "");
        assert_eq!(s.ports().collect::<Vec<_>>(), [1, 7, 22, 53, 80]);
        let u = Services::parse(SERVICES, "udp");
        assert_eq!(u.ports().collect::<Vec<_>>(), [7, 53]);
        // The real file, if there is one, parses.
        let _ = Services::load("tcp");
    }

    #[test]
    fn scan_lists() {
        let s = Services::parse(SERVICES, "tcp");
        assert_eq!(parse_scan("80", &s), Ok(vec![80]));
        assert_eq!(parse_scan("79-81,22", &s), Ok(vec![22, 79, 80, 81]));
        assert_eq!(parse_scan("1-30,!known", &s).unwrap().len(), 27);
        assert_eq!(parse_scan("known", &s), Ok(vec![1, 7, 22, 53, 80]));
        assert_eq!(parse_scan("known,!22,!53", &s), Ok(vec![1, 7, 80]));
        assert_eq!(parse_scan("all", &s).unwrap().len(), 65536);
        assert_eq!(parse_scan("80,80, 80", &s), Ok(vec![80]));
        assert!(parse_scan("!80", &s).is_err());
        assert!(parse_scan("80,!80", &s).is_err());
        assert!(
            parse_scan("90-80", &s)
                .unwrap_err()
                .contains("starts after")
        );
        for bad in ["", "http", "1-", "-5", "65536", "1-70000"] {
            assert!(parse_scan(bad, &s).is_err(), "{bad}");
        }
    }

    #[test]
    fn source_ports_go_up_per_packet() {
        let p = PortState::new(65534, false, DestPort::default());
        assert_eq!((p.sport(0), p.sport(1), p.sport(2)), (65534, 65535, 0));
        assert_eq!(p.seq_of(65535), 1);
        assert_eq!(p.seq_of(0), 2);
        let k = PortState::new(5000, true, DestPort::default());
        assert_eq!((k.sport(0), k.sport(9)), (5000, 5000));
        assert_eq!(k.seq_of(5000), 0);
    }

    #[test]
    fn destination_port_steps() {
        let mut fixed = PortState::new(
            1,
            false,
            DestPort {
                port: 80,
                step: PortStep::Fixed,
            },
        );
        fixed.sent();
        fixed.replied();
        assert_eq!(fixed.dport, 80);

        let mut per_packet = PortState::new(
            1,
            false,
            DestPort {
                port: 79,
                step: PortStep::PerPacket,
            },
        );
        per_packet.sent();
        per_packet.replied();
        per_packet.sent();
        assert_eq!(per_packet.dport, 81);

        let mut per_reply = PortState::new(
            1,
            false,
            DestPort {
                port: 65535,
                step: PortStep::PerReply,
            },
        );
        per_reply.sent();
        assert_eq!(per_reply.dport, 65535);
        per_reply.replied();
        assert_eq!(per_reply.dport, 0);
    }
}
