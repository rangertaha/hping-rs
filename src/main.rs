mod cli;
mod engine;
mod net;
mod output;
mod packet;
mod ports;
mod scan;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};
use serde_json::json;

use cli::Cli;
use engine::{Config, Data, Link, Mode, Pinger, Show};
use output::Stats;
use ports::{PortState, Services};

const NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Set by SIGINT: stop sending and print the statistics.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn catch_sigint() {
    // SAFETY: the handler only stores to an atomic. Without SA_RESTART,
    // poll(2) returns early so the loop sees the flag at once.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigint as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{NAME}: {e:#}");
            ExitCode::from(1)
        }
    }
}

/// Why each left out hping3 option isn't there.
fn refused(cli: &Cli) -> Option<&'static str> {
    if cli.flood {
        return Some(
            "--flood isn't supported. hping-rs sends at most one packet every 10 ms \
             (-i u10000, or --faster): it's for testing firewalls and paths you own, \
             not for load or denial of service tests",
        );
    }
    if cli.rand_source {
        return Some(
            "--rand-source isn't supported: hping-rs only sends from addresses of this machine",
        );
    }
    if cli.rand_dest {
        return Some("--rand-dest isn't supported: hping-rs sends to the one host you name");
    }
    if cli.listen.is_some() || cli.safe || cli.end {
        return Some(
            "listen mode and file transfer (-9, -B, -u) aren't supported: hping-rs is for \
             testing firewalls and network paths",
        );
    }
    if cli.bind || cli.unbind {
        return Some("-z and -Z (Ctrl+Z to change the TTL or port) aren't supported");
    }
    if !cli.lsrr.is_empty() || !cli.ssrr.is_empty() {
        return Some("--lsrr and --ssrr (source routing) aren't supported");
    }
    None
}

fn mode_of(cli: &Cli) -> Result<Mode> {
    let icmp = cli.icmp
        || cli.icmptype.is_some()
        || cli.icmpcode.is_some()
        || cli.icmp_ts
        || cli.icmp_addr;
    let picked = [cli.rawip, icmp, cli.udp].iter().filter(|m| **m).count();
    if picked > 1 {
        bail!("pick one mode: -0 (raw IP), -1 (ICMP) or -2 (UDP)");
    }
    let mode = if cli.rawip {
        Mode::RawIp
    } else if icmp {
        Mode::Icmp
    } else if cli.udp {
        Mode::Udp
    } else {
        Mode::Tcp
    };
    if cli.scan.is_some() && mode != Mode::Tcp {
        bail!("scan mode (-8) sends TCP only");
    }
    if cli.scan.is_some() && cli.traceroute {
        bail!("scan mode (-8) and traceroute mode (-T) can't be used together");
    }
    Ok(mode)
}

fn interval_of(cli: &Cli) -> Duration {
    if let Some(i) = cli.interval {
        i
    } else if cli.faster {
        cli::MIN_INTERVAL
    } else if cli.fast {
        Duration::from_millis(100)
    } else if cli.scan.is_some() {
        scan::SCAN_INTERVAL
    } else {
        Duration::from_secs(1)
    }
}

fn tcp_flags(cli: &Cli) -> u8 {
    [
        (cli.fin, packet::FIN),
        (cli.syn, packet::SYN),
        (cli.rst, packet::RST),
        (cli.push, packet::PSH),
        (cli.ack, packet::ACK),
        (cli.urg, packet::URG),
        (cli.xmas, packet::XMAS),
        (cli.ymas, packet::YMAS),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .fold(0, |f, (_, bit)| f | bit)
}

/// The largest data size that still fits in an IP packet with options.
const MAX_DATA: usize = 65535 - 20 - 40 - 40;

fn data_of(cli: &Cli) -> Result<Data> {
    let sign = cli.sign.clone().unwrap_or_default().into_bytes();
    let file = match &cli.file {
        Some(path) => std::fs::read(path).with_context(|| format!("can't read {path}"))?,
        None => Vec::new(),
    };
    let size = cli
        .data
        .unwrap_or(if cli.file.is_some() && cli.sign.is_none() {
            file.len().min(MAX_DATA)
        } else {
            sign.len()
        });
    if size > MAX_DATA {
        bail!("-d {size} is too big, the most is {MAX_DATA}");
    }
    if sign.len() > size {
        bail!(
            "the signature is {} bytes, longer than the data size (-d {size})",
            sign.len()
        );
    }
    Ok(Data::new(size, sign, file))
}

/// The source address: -a if it's an address of a local interface (other
/// hosts' addresses are refused), else the route's.
fn source_of(cli: &Cli, list: &[net::Interface], dst: Ipv4Addr) -> Result<Ipv4Addr> {
    if let Some(a) = &cli.spoof {
        let Some(addr) = net::resolve(a) else {
            bail!("Unable to resolve '{a}'");
        };
        if !list.iter().any(|i| i.addrs.contains(&addr)) {
            bail!(
                "-a {addr} isn't an address of this machine. hping-rs only sends from \
                 addresses of its own interfaces: spoofing other hosts isn't supported"
            );
        }
        return Ok(addr);
    }
    net::route_source(dst).with_context(|| format!("no route to {dst}"))
}

fn socket_error(e: io::Error, what: &str) -> anyhow::Error {
    if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
        anyhow::anyhow!(
            "can't open a {what}: {e}. It needs CAP_NET_RAW: run as root, or \
             sudo setcap cap_net_raw+ep $(command -v hping-rs)"
        )
    } else {
        anyhow::anyhow!("can't open a {what}: {e}")
    }
}

/// The raw socket that sends and the packet socket that reads replies.
struct SysLink {
    raw: net::RawSocket,
    pkt: net::PacketSocket,
    dst: Ipv4Addr,
}

impl Link for SysLink {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.raw.send(packet, self.dst)
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        self.pkt.recv(timeout)
    }
}

fn run(cli: &Cli) -> Result<ExitCode> {
    if cli.man {
        let mut page = Vec::new();
        clap_mangen::Man::new(Cli::command()).render(&mut page)?;
        io::stdout().write_all(&page)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(shell) = cli.completions {
        clap_complete::generate(shell, &mut Cli::command(), NAME, &mut io::stdout());
        return Ok(ExitCode::SUCCESS);
    }
    if cli.version {
        println!("{NAME} version {VERSION}");
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(why) = refused(cli) {
        bail!("{why}");
    }
    let Some(host) = cli.host.clone() else {
        bail!("missing host argument. Try `hping-rs --help' for more information.");
    };
    let mode = mode_of(cli)?;
    let count = cli.count.unwrap_or(if cli.traceroute { 30 } else { 5 });
    if count == 0 {
        bail!("-c must be at least 1");
    }
    if let Some(m) = cli.mtu
        && m < 8
    {
        bail!("-m {m} is too small, fragments carry at least 8 bytes");
    }
    if let Some(g) = cli.fragoff
        && g % 8 != 0
    {
        bail!("-g {g} isn't a multiple of 8");
    }
    let data = data_of(cli)?;
    let scan_ports = match &cli.scan {
        Some(spec) => {
            Some(ports::parse_scan(spec, &Services::load("tcp")).map_err(anyhow::Error::msg)?)
        }
        None => None,
    };

    let Some(dst) = net::resolve(&host) else {
        bail!("Unable to resolve '{host}'");
    };
    let list = net::interfaces().context("can't list interfaces")?;
    let mut src = source_of(cli, &list, dst)?;
    let iface = net::pick_interface(&list, cli.interface.as_deref(), src)?;
    if cli.spoof.is_none() && !iface.addrs.contains(&src) {
        match iface.addrs.first() {
            Some(a) => src = *a,
            None => bail!("interface {} has no IPv4 address", iface.name),
        }
    }

    let mut rng = engine::Rng::new(net::random_u64());
    let base_sport = cli
        .baseport
        .unwrap_or(1024 + (rng.next_u64() % 2000) as u16);
    let cfg = Config {
        mode,
        host: host.clone(),
        dst,
        src,
        mtu: iface.mtu,
        count,
        interval: interval_of(cli),
        linger: Duration::from_secs(1),
        ttl: cli.ttl.unwrap_or(if cli.traceroute { 1 } else { 64 }),
        id: cli.id,
        tos: cli.tos.unwrap_or(0),
        df: cli.dontfrag,
        mf: cli.morefrag,
        frag_off: cli.fragoff.unwrap_or(0),
        frag_size: cli.mtu.map(usize::from).or(cli.frag.then_some(16)),
        rroute: cli.rroute,
        ipproto: cli.ipproto.unwrap_or(0),
        icmp_type: cli.icmptype.unwrap_or(if cli.icmp_ts {
            packet::ICMP_TIMESTAMP
        } else if cli.icmp_addr {
            packet::ICMP_ADDRESS
        } else {
            packet::ICMP_ECHO
        }),
        icmp_code: cli.icmpcode.unwrap_or(0),
        icmp_gw: cli.icmp_gw.unwrap_or(Ipv4Addr::UNSPECIFIED),
        ports: PortState::new(base_sport, cli.keep, cli.destport.unwrap_or_default()),
        flags: tcp_flags(cli),
        win: cli.win.unwrap_or(64),
        tcpoff: cli.tcpoff,
        seq: cli.setseq,
        ack: cli.setack.unwrap_or(0),
        mss: cli.tcp_mss,
        timestamp: cli.tcp_timestamp,
        badcksum: cli.badcksum,
        data,
        traceroute: cli.traceroute,
        tr_stop: cli.tr_stop,
        tr_keep_ttl: cli.tr_keep_ttl,
        tr_no_rtt: cli.tr_no_rtt,
    };

    let raw = net::RawSocket::open(cli.interface.as_ref().map(|_| iface.name.as_str()))
        .map_err(|e| socket_error(e, "raw socket"))?;
    let pkt = net::PacketSocket::open(iface.index).map_err(|e| socket_error(e, "packet socket"))?;
    net::drop_privileges()?;
    catch_sigint();
    let link = SysLink { raw, pkt, dst };

    let text = !cli.json;
    let mut out = io::stdout();
    let mut err = io::stderr();
    if text && cli.verbose {
        writeln!(out, "using {}, addr: {src}, MTU: {}", iface.name, iface.mtu)?;
    }
    if cli.debug {
        writeln!(
            err,
            "DEBUG: {} mode, {src} -> {dst} on {} (index {}, MTU {}), every {:?}, {count} packets",
            mode.name(),
            iface.name,
            iface.index,
            iface.mtu,
            cfg.interval
        )?;
    }

    let mut doc = BTreeMap::new();
    let stats: Stats;
    let mut last_flags = None;
    if let (Some(ports), Some(spec)) = (scan_ports, &cli.scan) {
        let mut s = scan::Scanner {
            cfg: cfg.clone(),
            ports,
            services: Services::load("tcp"),
            verbose: cli.verbose,
            json: cli.json,
            link,
            out: &mut out,
            err: &mut err,
            stop: &STOP,
            seed: rng.next_u64(),
            results: BTreeMap::new(),
            stats: Stats::default(),
        };
        s.header(spec)?;
        s.run()?;
        doc.insert("ports", json!(s.json_ports()));
        stats = s.stats.clone();
    } else {
        if text {
            let what = match mode {
                Mode::Tcp => output::tcp_mode(cfg.flags),
                Mode::Udp => "udp mode set".into(),
                Mode::Icmp => "icmp mode set".into(),
                Mode::RawIp => "raw IP mode set".into(),
            };
            writeln!(
                out,
                "{}",
                output::banner(
                    &host,
                    &iface.name,
                    dst,
                    &what,
                    mode.header_len(),
                    cfg.data.size
                )
            )?;
        }
        let show = Show {
            numeric: cli.numeric,
            quiet: cli.quiet,
            verbose: cli.verbose,
            seqnum: cli.seqnum,
            rel: cli.rel,
            winid: cli.winid,
            dump: cli.dump,
            print: cli.print,
            beep: cli.beep,
            json: cli.json,
            debug: cli.debug,
        };
        let mut p = Pinger::new(
            cfg.clone(),
            show,
            link,
            &mut out,
            &mut err,
            &STOP,
            Box::new(net::reverse),
            rng.next_u64(),
        );
        p.run()?;
        doc.insert("replies", json!(p.outcome.replies));
        stats = p.outcome.stats.clone();
        last_flags = p.outcome.last_tcp_flags;
    }

    if cli.json {
        let (min, avg, max) = stats.min_avg_max();
        let r3 = |v: f64| (v * 1000.0).round() / 1000.0;
        let mut v = json!({
            "format": 1,
            "version": VERSION,
            "host": host,
            "address": dst.to_string(),
            "interface": iface.name,
            "source": src.to_string(),
            "mode": if cli.scan.is_some() { "scan" } else { mode.name() },
        });
        if mode == Mode::Tcp {
            v["flags"] = json!(packet::flags_str(cfg.flags));
        }
        for (k, val) in doc {
            v[k] = val;
        }
        v["statistics"] = json!({
            "transmitted": stats.sent,
            "received": stats.received,
            "loss_percent": stats.loss(),
            "rtt_min_ms": r3(min),
            "rtt_avg_ms": r3(avg),
            "rtt_max_ms": r3(max),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&v)?)?;
    } else if cli.scan.is_none() {
        write!(err, "{}", stats.text(&host))?;
    }
    out.flush()?;

    if cli.tcpexitcode {
        return Ok(ExitCode::from(last_flags.unwrap_or(1)));
    }
    Ok(if stats.received > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("hping-rs").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn refused_options() {
        for (args, word) in [
            (&["--flood", "x"][..], "--flood"),
            (&["--rand-source", "x"], "--rand-source"),
            (&["--rand-dest", "x"], "--rand-dest"),
            (&["x", "-9"], "listen"),
            (&["-B", "x"], "file transfer"),
            (&["-u", "x"], "file transfer"),
            (&["-z", "x"], "-z"),
            (&["--lsrr", "a", "x"], "source routing"),
        ] {
            let why = refused(&parse(args)).unwrap_or_else(|| panic!("{args:?}"));
            assert!(why.contains(word), "{why}");
        }
        assert!(refused(&parse(&["-S", "x"])).is_none());
    }

    #[test]
    fn modes() {
        assert_eq!(mode_of(&parse(&["x"])).unwrap(), Mode::Tcp);
        assert_eq!(mode_of(&parse(&["-2", "x"])).unwrap(), Mode::Udp);
        assert_eq!(mode_of(&parse(&["--icmp-ts", "x"])).unwrap(), Mode::Icmp);
        assert_eq!(mode_of(&parse(&["-C", "13", "x"])).unwrap(), Mode::Icmp);
        assert_eq!(mode_of(&parse(&["-0", "x"])).unwrap(), Mode::RawIp);
        assert!(mode_of(&parse(&["-1", "-2", "x"])).is_err());
        assert!(mode_of(&parse(&["-2", "-8", "80", "x"])).is_err());
        assert!(mode_of(&parse(&["-T", "-8", "80", "x"])).is_err());
    }

    #[test]
    fn intervals_and_flags() {
        assert_eq!(interval_of(&parse(&["x"])), Duration::from_secs(1));
        assert_eq!(
            interval_of(&parse(&["--fast", "x"])),
            Duration::from_millis(100)
        );
        assert_eq!(
            interval_of(&parse(&["--faster", "x"])),
            Duration::from_millis(10)
        );
        assert_eq!(
            interval_of(&parse(&["-8", "80", "x"])),
            Duration::from_millis(10)
        );
        assert_eq!(
            interval_of(&parse(&["--faster", "-i", "2", "x"])),
            Duration::from_secs(2)
        );
        assert_eq!(tcp_flags(&parse(&["-SA", "x"])), packet::SYN | packet::ACK);
        assert_eq!(tcp_flags(&parse(&["-FSRPAUXY", "x"])), 0xff);
        assert_eq!(tcp_flags(&parse(&["x"])), 0);
    }

    #[test]
    fn data_options() {
        assert_eq!(data_of(&parse(&["-e", "SIGN", "x"])).unwrap().size, 4);
        assert_eq!(
            data_of(&parse(&["-d", "20", "-e", "SIGN", "x"]))
                .unwrap()
                .size,
            20
        );
        assert!(data_of(&parse(&["-d", "2", "-e", "SIGN", "x"])).is_err());
        assert!(data_of(&parse(&["-d", "70000", "x"])).is_err());
        assert!(data_of(&parse(&["-E", "/nonexistent/file", "x"])).is_err());
        let d = data_of(&parse(&["-E", "Cargo.toml", "x"])).unwrap();
        assert!(d.size > 0 && d.size == d.file.len());
    }

    #[test]
    fn source_addresses() {
        let list = vec![net::Interface {
            name: "probe0".into(),
            index: 2,
            addrs: vec![Ipv4Addr::new(192, 0, 2, 1)],
            mtu: 1500,
        }];
        let dst = Ipv4Addr::new(192, 0, 2, 10);
        assert_eq!(
            source_of(&parse(&["-a", "192.0.2.1", "x"]), &list, dst).unwrap(),
            Ipv4Addr::new(192, 0, 2, 1)
        );
        let e = source_of(&parse(&["-a", "198.51.100.7", "x"]), &list, dst)
            .unwrap_err()
            .to_string();
        assert!(e.contains("spoofing other hosts isn't supported"), "{e}");
        assert!(source_of(&parse(&["-a", "nosuch.invalid", "x"]), &list, dst).is_err());
        let e = socket_error(io::Error::from_raw_os_error(libc::EPERM), "raw socket").to_string();
        assert!(e.contains("CAP_NET_RAW"), "{e}");
        let e = socket_error(io::Error::from_raw_os_error(libc::EINVAL), "raw socket").to_string();
        assert!(!e.contains("CAP_NET_RAW"), "{e}");
    }
}
