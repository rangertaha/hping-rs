//! Command line checks that stop before a packet could be sent, so they run
//! in the normal namespace. Everything that sends is in netns.rs.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_hping-rs");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn help_and_version() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let help = out(&o);
    for opt in [
        "--count",
        "--interval",
        "--fast",
        "--faster",
        "--numeric",
        "--quiet",
        "--interface",
        "--verbose",
        "--rawip",
        "--icmp",
        "--udp",
        "--scan",
        "--traceroute",
        "--tr-stop",
        "--tr-keep-ttl",
        "--tr-no-rtt",
        "--spoof",
        "--ttl",
        "--frag",
        "--morefrag",
        "--dontfrag",
        "--mtu",
        "--tos",
        "--rroute",
        "--icmp-ts",
        "--icmp-addr",
        "--baseport",
        "--destport",
        "--keep",
        "--badcksum",
        "--tcp-mss",
        "--tcp-timestamp",
        "--tcpexitcode",
        "--dump",
        "--json",
        "setcap cap_net_raw+ep",
        "networks and hosts you own or are allowed to test",
    ] {
        assert!(help.contains(opt), "{opt} missing from --help");
    }
    for hidden in ["--man", "--completions", "--listen", "--lsrr", "--safe"] {
        assert!(!help.contains(hidden), "{hidden} shown in --help");
    }
    assert_eq!(out(&run(&["-v"])), "hping-rs version 0.1.0\n");
    assert_eq!(out(&run(&["--version"])), "hping-rs version 0.1.0\n");
}

#[test]
fn man_page_and_completions() {
    let o = run(&["--man"]);
    assert_eq!(o.status.code(), Some(0));
    let man = out(&o);
    assert!(man.contains(".TH hping-rs 1"));
    assert!(man.contains("tr\\-keep\\-ttl"));
    for (shell, needle) in [
        ("bash", "_hping__rs()"),
        ("zsh", "#compdef hping-rs"),
        ("fish", "complete -c hping-rs"),
    ] {
        let o = run(&["--completions", shell]);
        assert_eq!(o.status.code(), Some(0), "{shell}");
        assert!(out(&o).contains(needle), "{shell}: {}", &out(&o)[..80]);
    }
}

#[test]
fn left_out_options_say_why() {
    for (args, says) in [
        (&["--flood", "127.0.0.1"][..], "--flood isn't supported"),
        (
            &["--rand-source", "127.0.0.1"],
            "--rand-source isn't supported",
        ),
        (&["--rand-dest", "127.0.0.1"], "--rand-dest isn't supported"),
        (&["-9", "SIGN", "127.0.0.1"], "listen mode"),
        (&["--safe", "127.0.0.1"], "file transfer"),
        (&["--lsrr", "192.0.2.1", "127.0.0.1"], "source routing"),
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(err(&o).starts_with("hping-rs: "), "{}", err(&o));
        assert!(err(&o).contains(says), "{args:?}: {}", err(&o));
        assert_eq!(out(&o), "");
    }
}

#[test]
fn rate_limits() {
    for i in ["u9999", "u1", "u0", "0", "0.001"] {
        let o = run(&["-i", i, "127.0.0.1"]);
        assert_eq!(o.status.code(), Some(1), "{i}");
        assert!(err(&o).contains("10 ms"), "{i}: {}", err(&o));
    }
}

#[test]
fn usage_errors() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("missing host argument"));
    for (args, says) in [
        (&["--bogus", "127.0.0.1"][..], "unexpected argument"),
        (&["-p", "+++1", "127.0.0.1"], "isn't a port"),
        (&["-1", "-2", "127.0.0.1"], "pick one mode"),
        (&["-2", "-8", "80", "127.0.0.1"], "TCP only"),
        (&["-8", "90-80", "127.0.0.1"], "starts after it ends"),
        (&["-c", "0", "127.0.0.1"], "at least 1"),
        (&["-m", "4", "127.0.0.1"], "too small"),
        (&["-g", "5", "127.0.0.1"], "multiple of 8"),
        (
            &["-d", "2", "-e", "SIGN", "127.0.0.1"],
            "longer than the data",
        ),
        (&["-E", "/nonexistent/file", "127.0.0.1"], "can't read"),
        (&["-o", "zz", "127.0.0.1"], "hex byte"),
        (
            &["-a", "198.51.100.7", "127.0.0.1"],
            "spoofing other hosts isn't supported",
        ),
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", err(&o));
        assert!(err(&o).contains(says), "{args:?}: {}", err(&o));
    }
}

#[test]
fn needs_cap_net_raw() {
    // SAFETY: geteuid has no arguments.
    if unsafe { libc_geteuid() } == 0 {
        // As root the socket would open; nothing to check here.
        return;
    }
    // Loopback only, and the socket can't open without the capability, so
    // nothing is sent.
    let o = run(&["-c", "1", "127.0.0.1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("CAP_NET_RAW"), "{}", err(&o));
    assert_eq!(out(&o), "");
}

unsafe extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}
