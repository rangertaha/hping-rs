# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- TCP, UDP, ICMP and raw IP probes sent on an IPPROTO_RAW socket, with the
  IPv4, TCP, UDP and ICMP headers built by hping-rs itself, and replies read
  on an AF_PACKET socket
- hping3's TCP options: the flags (`-S -A -F -R -P -U -X -Y`), `-s` with the
  source port going up per packet or kept with `-k`, `-p` with `+` and `++`,
  `-w`, `-M`, `-L`, `-O`, `-Q`, `-b`, `--tcp-mss`, `--tcp-timestamp` (with
  the clock rate and uptime guess) and `--tcpexitcode`
- UDP mode (`-2`), ICMP mode (`-1`, `-C`, `-K`, `--icmp-ts`, `--icmp-addr`,
  `--icmp-gw`) and raw IP mode (`-0`, `-H`)
- IP options: `-t`, `-N`, `-r`, `-W`, `-f`, `-m`, `-x`, `-y`, `-g`, `-o`,
  `-G` (record route) and `-a` for a local address
- Traceroute mode (`-T`, `--tr-stop`, `--tr-keep-ttl`, `--tr-no-rtt`) over
  any protocol
- Scan mode (`-8`) with ports, ranges, `all`, `known` and `!` to leave
  groups out
- Data options: `-d`, `-e`, `-E`, and the `-j` and `-J` dumps
- hping3's output: the HPING line, reply lines with `-V` fields, ICMP error
  lines with names (`-n` to skip them), the scan table and the statistics
- JSON output with `--json`
- A floor of 10 ms between packets (`-i u10000`, `--faster`; `--fast` is 10
  a second) and a default count of 5 packets (30 in traceroute mode)
- Ctrl-C stops the run and prints the statistics
- Capabilities are dropped as soon as the sockets are open
- Man page and bash, zsh and fish completions
- Debian and RPM packages for x86_64 and aarch64 that set CAP_NET_RAW on
  install, with a static musl binary so they install on any glibc version
- Tests on a test network of namespaces with a firewall and two routers
  (`unshare -rnm`), and a script that compares the output with hping3 on
  the same network

### Left out on purpose

- `--flood`, `--rand-source`, `--rand-dest`, and `-a` with an address that
  isn't on a local interface
- Listen mode and file transfer (`-9`, `-B`, `-u`), `-z`/`-Z`, `--lsrr` and
  `--ssrr`

[Unreleased]: https://github.com/rangertaha/hping-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/hping-rs/releases/tag/v0.1.0
