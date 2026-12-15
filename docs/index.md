# hping-rs

[![Build](https://github.com/rangertaha/hping-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/hping-rs/actions/workflows/release.yml) [![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/hping-rs/coverage.json)](https://rangertaha.github.io/hping-rs/) [![Release](https://img.shields.io/github/v/release/rangertaha/hping-rs)](https://github.com/rangertaha/hping-rs/releases/latest) [![crates.io](https://img.shields.io/crates/v/hping-rs.svg)](https://crates.io/crates/hping-rs) [![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/hping-rs/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/rangertaha/hping-rs/blob/main/LICENSE) [![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org) [![Dependencies](https://deps.rs/repo/github/rangertaha/hping-rs/status.svg)](https://deps.rs/repo/github/rangertaha/hping-rs) [![Downloads](https://img.shields.io/github/downloads/rangertaha/hping-rs/total)](https://github.com/rangertaha/hping-rs/releases) [![Stars](https://img.shields.io/github/stars/rangertaha/hping-rs)](https://github.com/rangertaha/hping-rs/stargazers)

A Rust rewrite of hping3 for Linux. Crafts TCP, UDP, ICMP and raw IP packets and shows the replies, for testing your own firewalls, path MTU and network paths.

* TCP probes with any flags, ports that go up per packet or per reply, window, sequence numbers, MSS and timestamp options
* UDP, ICMP (echo, timestamp, address mask and others) and raw IP modes
* Traceroute over TCP, UDP, ICMP or raw IP, and a port scan mode
* Path MTU tests with the don't fragment flag, and fragments of your own size
* Builds and parses the IPv4, TCP, UDP and ICMP headers itself, on raw sockets
* hping3's options and output format, and JSON output

Only send packets to networks and hosts you own or are allowed to test. hping-rs is for checking that your firewall rules, MTUs and routes do what you think. It sends at most one packet every 10 ms, and leaves out hping3's flood mode and source address spoofing.

![hping-rs -T -S -p 80 -c 4 --fast 203.0.113.10](images/usage.png)

Source, issues and releases: <https://github.com/rangertaha/hping-rs>
