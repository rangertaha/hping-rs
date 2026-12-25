# Development

```bash
make build        # release build
make test         # unit, CLI and test network tests
make check        # fmt, clippy and the tests, like CI
make netns        # the test network tests only
make compare      # comparison with hping3 on the test network, if it's installed
make cov          # line coverage with cargo-llvm-cov
make assets       # man page and completions in target/dist
make deb rpm      # packages
make docs         # this site, in target/book
```

## The test network

Nothing in the tests sends a packet on a real interface. The unit tests check the header builders and parsers against packets captured from hping3 (with their checksums), the option and port list parsing, how ports change from packet to packet, the output lines, and run the send loop against a fake network in memory. `tests/cli.rs` only runs the binary with arguments that stop before a packet could go out.

The tests in `tests/netns.rs` run inside a new user, network and mount namespace (`unshare -rnm`), where `tests/testnet.sh` builds this:

| Node | Addresses | Notes |
|---|---|---|
| probe0 | 192.0.2.1, 192.0.2.2 | the interface hping-rs sends from, on a bridge |
| h10 | 192.0.2.10 | TCP 80 open, 81 closed, UDP 7 echo, UDP 53 closed, firewall rules below; h10.test |
| r1 | 192.0.2.254, 198.51.100.1 | router; r1.test |
| r2 | 198.51.100.2, 203.0.113.1 | router, the r1-r2 link has an MTU of 1000 |
| h3 | 203.0.113.10 | TCP 80 open, three hops away |

The firewall on h10 uses nftables, or iptables if there's no nft:

| Port | Rule |
|---|---|
| tcp 82 | drop |
| tcp 83 | reject with ICMP admin prohibited |
| tcp 84 | reject with a TCP reset |
| tcp 85 | reject with ICMP host prohibited |
| tcp 86 | reject with ICMP net unreachable |
| udp 54 | drop |
| udp 55 | reject with ICMP admin prohibited |

Each node is a network namespace of its own (`unshare -n`), joined by veth pairs, and its kernel answers. The TCP listeners and the UDP echo service are small python3 scripts. The addresses are from the documentation ranges (RFC 5737), and there's no route anywhere else, so a packet can't leave even by mistake. The script refuses to run in a namespace that already has an interface up. The host's interfaces aren't visible inside, and no root is needed. The tests skip themselves when unprivileged user namespaces aren't allowed, and the firewall checks skip when neither nft nor iptables works in the namespace.

They check SYNs to open, closed, dropped and rejected ports, UDP port unreachable and echo, ICMP echo and timestamp, traceroute through both routers, DF against the small MTU and fragments, that 20 packets at `-i u10000` take at least 190 ms (and the same for `--faster`, `--fast` and scans), source address checks, JSON output and Ctrl-C.

To try it by hand:

```bash
make build
unshare -rnm sh tests/testnet.sh target/release/hping-rs -T -S -p 80 203.0.113.10
```

## Releases

Releases are built by GitHub Actions, started by hand on a `vX.Y.Z` tag with `gh workflow run release.yml --ref vX.Y.Z`. The tag has to match the version in Cargo.toml, and the release notes come from that version's section in CHANGELOG.md. The same run measures line coverage and publishes `coverage.json` with this site for the coverage badge.

See [CONTRIBUTING.md](https://github.com/rangertaha/hping-rs/blob/main/CONTRIBUTING.md) for the rest.
