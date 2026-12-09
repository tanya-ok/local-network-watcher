# Agent instructions

Local Network Watcher is a local-first macOS network observatory: one Rust binary that collects connection data and serves a page on `127.0.0.1` only.
It lets you follow one connection from its process to the point where the Mac's view ends.

## Layout

- `src-rust/src/`: Rust source (`main.rs` is the binary entry point).
- `public/`: static UI served by the binary (plain JS, CSS, HTML).
- `site/`: public project website.
- `docs/`: documentation, diagrams and design notes.
- `Cargo.toml`, `Cargo.lock`: crate and locked dependencies.

## Commands

These are the checks CI runs (`.github/workflows/ci.yml`).

```fish
cargo fmt --check
cargo clippy --locked -- -D warnings
cargo build --locked
cargo test --locked
for file in public/*.js; node --check $file; end
```

## Safety rules

- Work on fixtures and tests only.
- Do not run the binary against the live network and do not capture traffic.
- Never commit real captured data: addresses, hostnames, device names or interface identifiers.
- Sample data in docs, tests and screenshots stays synthetic.

## Rules

- English only. Use plain hyphens, not em dashes or en dashes.
- Commits use `type(scope): Subject`, type one of `feat fix docs ci chore refactor test security perf` (`security`, never `sec`). Subject capitalized, no trailing period, about 50 to 72 characters. Never bypass hooks.
- Shell examples use fish syntax.

## Model routing

- Bulk mechanical work (reading many files, classification, summaries, first drafts) goes to a local model when one is available. Design decisions and the final review stay with the strongest available model and a human reviewer.
- Optional local helpers, not required for contributors: `ask-local` (one local model call over files or stdin), `quorum` (several local models answer one design question, a chair summarizes), `pair` (an independent second reader for a brief). They are personal scripts of the maintainer and are not part of this repository. Without them, do the work directly.
- Local model output is a draft: spot-check it against the source and never present it as verified.
