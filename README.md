# httpwarden

A small Rust library that scores an HTTP request for signs of SQL injection, cross-site scripting, path traversal and command injection, and says whether to block it.

## Status

Early and incomplete, version 0.1.0. The crate is named `wardenfold` and is not on crates.io. It came from a saved work-in-progress snapshot of another worktree and has a small test set (about 26 unit tests in the source, plus two async integration tests). The tests were not run for this README, so treat them as not verified here. The optional `agent` feature depends on another private repository.

## What it does

You build a `Request` (method, path, query, headers and body) and call `Engine::inspect`. The engine matches the request against a set of hand-written rules in four categories: SQL injection, XSS, path traversal and command injection. Each matching rule adds its severity to a running score. The `Verdict` it returns holds the score and the list of rules that matched, and it says `blocked` once the score passes a threshold. You can change the threshold with `Engine::threshold` or supply your own rules with `Engine::with_rules`.

Scoring adds many weak signals together instead of blocking on the first match. The patterns are matched with a small built-in regular-expression engine (`regex_lite`), so the core library has no dependencies. The body is read as lossy UTF-8 text, so binary uploads are effectively not inspected.

With the `agent` feature, `WardenAgent` runs the engine as an out-of-process agent over a Unix socket protocol from the `relayfold-agents` crate.

## Quick start

```sh
cargo test
cargo test --features agent
```

Not verified here. The second command needs read access to the `relayfold-agents` git repository. See the doc comments in `src/lib.rs` for `Engine`, `Request` and `Verdict`.

## Scope and non-goals

- It is not a copy of the OWASP Core Rule Set. It has far fewer rules, one fixed sensitivity level, and no rule language.
- It covers the four categories above. It does not cover bots, rate limits, file uploads or protocol attacks.
- No detection rate or false-positive rate has been measured. Do not rely on it as your only defence.

## Licence

Apache-2.0. See `LICENSE`.

## Attribution

The four categories and the anomaly-score idea follow the public OWASP Core Rule Set. The rules are hand-written.

## Security contact

There is no `SECURITY.md`. Report vulnerabilities privately to the repository owners. Do not open a public issue.
