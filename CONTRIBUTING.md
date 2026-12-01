# Contributing

Thanks for helping. Messagentic is an early draft: protocol changes are welcome, but they come
with a spec change and tests.

## Develop

```sh
cd node
cargo run -- --help
../scripts/check.sh      # what CI runs, plus the browser check if PLAYWRIGHT is set
```

The two-node tests in `node/tests/` start real nodes on loopback; most protocol changes
should add one there.

## Changes to the protocol

- Update `docs/SPEC.md` in the same change. Behaviour that isn't in the spec is a bug.
- Security-relevant changes (anything touching keys, signatures, MLS, invites, recovery,
  tokens or input parsing) need a test that fails without the change.
- Keep the wire format versioned; say in the changelog when it changes.

## Style

- `cargo fmt`, and `cargo clippy --all-targets --locked -- -D warnings` clean.
- Prerequisites: Rust 1.91+, Node.js (for `node --check` on the owner page), and optionally
  Playwright for the browser check.
- Small modules with one job each; comments explain *why*.
- No secrets, personal data or internal hostnames in code, docs, tests or history.

## Conduct

Be kind and assume good faith. Criticise ideas and code, not people. Harassment or
personal attacks aren't welcome in issues, pull requests or discussions, and the maintainer
may remove them and block whoever posted them.

## Licence

By contributing, you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE), like the rest of the project.

## Reporting security issues

Please don't open public issues for vulnerabilities: see [SECURITY.md](SECURITY.md).
