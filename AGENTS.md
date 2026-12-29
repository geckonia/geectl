# AGENTS.md — geectl

geectl is one operation surface over OBS and Git workflows for openSUSE packaging: a machine-first CLI for agents, Rust, lib + bin.

## Contributing

- Every change goes through a pull request from a branch, reviewed by a human. No direct pushes to main.
- Commits are atomic, one concern per commit. Never a revert commit on a PR — fold fixes into the introducing commit (`--fixup` + autosquash). Push lease-guarded.
- Commit subjects are Conventional: `type(scope): imperative lowercase subject`, ~72 cols. The COMMIT subject is what is checked, not just the PR title. Split so the type matches what the commit does (a test rename is `test:`, dead-code removal is `refactor:`) — never bundle two concerns under one mismatched title.

## Before pushing

- Run the adversarial review (OCR) over the exact final diff. Fix what it finds, then one verification re-OCR, then push.
- Comments state current fact or why, short: no process or pending-state narration in code. CI runs `geckonia/shared-ci-actions/narration-check` over the diff and the whole tree (comments and Markdown prose; lockfiles, snapshot files and the verbatim paths in `.narration-allowlist` are not scanned); narration belongs in the pull request body.
- Full local gate on the final tree: `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test --locked`. The capped-read tests also run under the downstream gzip configuration (`cargo test --locked --lib http --features ureq/gzip`): a downstream crate can enable ureq's `gzip` feature, and the capped read must prove identity there too. All green before pushing; CI on the pushed head is the arbiter.
- New behaviour gets a test. Tests live at the proper level; don't duplicate coverage geectl already has.

## Follow-ups

- Blocking findings stay on the PR. Anything else — a follow-up, a nit, a future improvement — gets filed as a GitHub issue so it is not lost. Check for duplicates first; link the existing issue instead of opening a new one.

## Merging

- Rebase-only. One approving review from a human with write access, all required checks green on the head, no standing CHANGES_REQUESTED, not a draft.
- A CHANGES_REQUESTED stands until a new review supersedes it. One human approval dismisses the other human's standing CHANGES_REQUESTED, once every blocker verifies fixed at the current head.

## Docs

- Docs describe the current state only: facts, no prose, no history, no dates, no who decided it. Samples use generic words. Gaps live in issues, not in the doc.
- `docs/` holds the design docs; `docs/cli.md` is the CLI reference.

## Dogfood

- OBS and Git operations go through geectl itself. A step geectl cannot do is a geectl issue, not a reason to use another tool.
