# Gleo — Instructions for AI Coding Agents

These instructions apply to every AI coding assistant working in this repository.

## Product boundary

Gleo is a Solana market-intelligence and **paper-trading simulation** platform.

- Market-data integrations must be read-only.
- Orders, balances, positions, fills, fees, and performance metrics are virtual.
- Do not add wallet connections, private-key handling, signing, custody, swap submission, live trading, or real asset transfers.
- Do not weaken or bypass deterministic risk controls.
- LLM output is advisory only. Deterministic code owns calculations, accounting, validation, and state transitions.

If a task conflicts with this boundary, stop and explain the conflict instead of implementing it.

## Before changing code

1. Read the relevant architecture and agent specifications in `docs/`.
2. Read the linked GitHub issue and confirm its acceptance criteria.
3. Inspect the existing implementation and tests before proposing changes.
4. State the files/modules you intend to change and identify dependencies.
5. Keep the change within the issue's scope. Ask for clarification when acceptance criteria are ambiguous.

## Engineering rules

- Treat PostgreSQL as the authoritative persistent store; Redis is not a financial source of truth.
- Use `Decimal` and explicit rounding policies for financial quantities.
- Use UTC-aware timestamps.
- Make state-changing operations transactional, idempotent, and auditable.
- Validate untrusted external data and preserve provenance/freshness metadata.
- Fail closed when required risk inputs are missing, stale, or invalid.
- Enforce authentication and authorization on the server.
- Never commit credentials, tokens, private keys, or real personal data.
- Add or update tests for normal, boundary, and failure paths.
- Update API/schema documentation and migrations when the contract or data model changes.
- Prefer small, reviewable changes over broad rewrites.

## Collaboration and Git

- Do not commit directly to `main`.
- Work on a dedicated issue-linked branch using the repository naming conventions.
- Do not overwrite another contributor's work. Check branch and PR activity before editing shared files.
- Keep commits focused and use descriptive messages.
- Open a pull request with the issue reference, summary, test evidence, risks, and any follow-up work.
- Do not merge your own PR unless the repository owner explicitly authorizes it.
- Never claim a test, build, migration, or runtime check passed unless you actually ran it and can report the command and result.
- If a check cannot be run, say so explicitly.

## Agent roles

The project uses role-based collaboration. These are responsibilities, not a claim that any particular external AI session is connected.

- **Codex — lead implementation:** backend/platform implementation, integration coordination, and keeping the change aligned with the architecture.
- **Cursor — frontend specialist:** React/TypeScript UI, accessibility, responsive behavior, and frontend tests. Avoid backend or schema changes unless the task explicitly requires them.
- **Claude Code — independent reviewer:** inspect diffs for correctness, security, missing tests, architectural drift, and scope violations. Prefer review findings over silently rewriting another agent's work.
- **ChatGPT — planning and technical review:** requirements, architecture, task breakdown, acceptance criteria, and review support.

A person coordinating the work must explicitly assign each task and reconcile overlapping changes. GitHub issues, branches, commits, and PRs are the shared source of truth.

## Required completion report

Every agent handoff or PR must report:

1. What changed.
2. Files/modules changed.
3. Commands actually run and their outcomes.
4. Tests not run and why.
5. Known limitations, risks, and follow-up issues.
6. Confirmation that the simulation-only boundary remains intact.
