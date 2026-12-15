## What changed and why

Fixes #

## How it was tested

## Checklist

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `make test` (the test network runs, not skipped)
- [ ] Tests only send packets on the test network inside a network namespace, to documentation addresses
- [ ] CHANGELOG.md updated if users will notice the change
