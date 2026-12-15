# Install

## Requirements

* Linux
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

hping-rs sends on a raw IP socket and reads replies on a packet socket, which need CAP_NET_RAW. Run it as root, or give the binary the capability once (the .deb and .rpm packages do this on install):

```bash
sudo setcap cap_net_raw+ep /usr/bin/hping-rs
```

It drops every capability as soon as the sockets are open.

## Packages and builds

From the [Releases](https://github.com/rangertaha/hping-rs/releases) page, install the .deb or .rpm for x86_64 or aarch64. Both hold a static binary, so they install on any distribution release, and both run `setcap cap_net_raw+ep /usr/bin/hping-rs` after install if `setcap` is available.

```bash
sudo apt install ./hping-rs_0.1.0-1_amd64.deb      # or _arm64.deb
sudo dnf install ./hping-rs-0.1.0-1.x86_64.rpm     # or .aarch64.rpm
```

The packages install the man page and bash, zsh and fish completions. There's also a static musl tarball for each architecture with the same files.

With cargo:

```bash
cargo install hping-rs --locked
sudo setcap cap_net_raw+ep ~/.cargo/bin/hping-rs
```

From source:

```bash
git clone https://github.com/rangertaha/hping-rs
cd hping-rs
make build          # target/release/hping-rs
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```
