# Contributing

Bug reports and pull requests are welcome. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Build and test

```bash
make build     # release build
make test      # unit, CLI and test network tests
make netns     # test network tests only
make compare   # side by side with hping3 on the test network, if it's installed
make lint      # clippy
make check     # fmt-check, clippy and tests, like CI
make cov       # line coverage, needs cargo-llvm-cov
```

The tests in `tests/netns.rs` and `scripts/compare.sh` run inside a
throwaway user, network and mount namespace (`unshare -rnm`).
`tests/testnet.sh` builds a small network there: the `probe0` interface to
send from, a host with open, closed and firewalled ports, and two routers in
front of a second host, each in its own network namespace joined by veth
pairs. It refuses to run in a namespace that already has interfaces up. The
tests need `unshare`, `nsenter`, `ip` and `python3` (for the listeners), use
`nft` or `iptables` for the firewall rules if either is there, and skip
themselves if your system doesn't allow unprivileged user namespaces. On
Ubuntu 24.04 and newer that takes:

```bash
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## Rules

* Run `cargo fmt` and `cargo clippy --all-targets -- -D warnings` before you push.
* Keep pull requests small and about one thing.
* Add tests for new behavior.
* Tests only send packets on the test network inside a network namespace,
  never on a real interface. Use addresses from the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
* Don't add flooding, random or spoofed source addresses, or anything else
  meant for attacking networks rather than testing your own.
* Clean room: don't copy or translate code from hping3, and don't read its
  source. Work from its man page and help, the RFCs and the Linux docs, and
  compare behavior by running both tools.

## Releases

1. Bump `version` in Cargo.toml and run `cargo build` to update Cargo.lock.
2. Move the `Unreleased` entries in CHANGELOG.md to a new version section.
3. Commit, then tag, push the tag and start the release:

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
gh workflow run release.yml --ref v0.2.0
```

The release workflow checks that the tag matches Cargo.toml, runs the tests
and the comparison with hping3, builds the .deb, .rpm and musl tarball for
x86_64 and aarch64, and publishes the GitHub Release with the CHANGELOG
section as notes and the docs site with the coverage badge.
