# AGENTS.md — geectl

geectl is one operation surface over OBS and Git workflows for openSUSE packaging: a machine-first CLI for agents, Rust, lib + bin.

## Contributing

- Every change goes through a pull request from a branch, reviewed by a human. No direct pushes to main.
- Commits are atomic, one concern per commit. Never a revert commit on a PR — fold fixes into the introducing commit (`--fixup` + autosquash). Push lease-guarded.
- Authorship: Tomáš Chvátal <tomas.chvatal@gmail.com>.

## Before pushing

- Run the adversarial review (OCR) over the exact final diff. Fix what it finds, then one verification re-OCR, then push.
- Full local gate on the final tree: `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test --locked`. All green before pushing; CI on the pushed head is the arbiter.
- New behaviour gets a test. Tests live at the proper level; don't duplicate coverage geectl already has.

## Merging

- Rebase-only. One approving review from a human with write access, all 15 required checks green on the head, no standing CHANGES_REQUESTED, not a draft.
- A CHANGES_REQUESTED stands until a new review supersedes it. One human approval dismisses the other human's standing CHANGES_REQUESTED.

## Docs

- Docs describe the current state only: facts, no prose, no history, no dates, no who decided it. Samples use generic words. Gaps live in issues, not in the doc.
- `docs/` holds the design docs; `docs/cli.md` is the CLI reference.

## Dogfood

- OBS and Git operations go through geectl itself. A step geectl cannot do is a geectl issue, not a reason to use another tool.
