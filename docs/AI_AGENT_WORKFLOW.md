# Gleo — AI Agent Coordination Protocol

## 1. Purpose

This document defines how multiple AI coding assistants collaborate through GitHub without assuming that their private sessions or workspaces are connected.

**GitHub is the shared coordination layer.** Issues contain task contracts, branches contain isolated work, pull requests contain reviewable changes, and CI provides reproducible checks.

## 2. Roles and responsibilities

| Role | Primary responsibility | Must not |
|---|---|---|
| ChatGPT — planner/reviewer | Architecture, task decomposition, acceptance criteria, integration planning, technical review | Claim access to another agent's private session or fabricate execution evidence |
| Codex — lead implementer | Backend/platform implementation, integration, cross-cutting changes | Expand scope or bypass review |
| Cursor — frontend specialist | React/TypeScript UI, responsive behavior, accessibility, frontend tests | Independently change backend contracts without coordination |
| Claude Code — independent reviewer | Review PR diffs, security, correctness, tests, architecture, and scope | Approve changes without inspecting the actual diff |
| Human project owner | Priorities, task assignment, review decisions, approval, merge and release authorization | Delegate final product-boundary decisions to an AI agent |

These are project role assignments. They do not imply that the tools are currently connected to one another.

## 3. Task lifecycle

1. **Specify:** Create a GitHub issue with one owner, one outcome, scope boundaries, dependencies, and testable acceptance criteria.
2. **Assign:** Name the implementing tool/person in the issue. Name a reviewer separately. Avoid assigning the same change to multiple implementers.
3. **Plan:** The implementer posts a short plan listing files/modules, design decisions, risks, and tests before substantial changes.
4. **Branch:** Create one focused branch from the agreed base. Use `feat/`, `fix/`, `docs/`, `chore/`, or `test/` prefixes.
5. **Implement:** Make the smallest coherent change. Keep unrelated refactors out of the task.
6. **Verify:** Run the relevant formatters, linters, type checks, tests, migrations, and builds. Record exact commands and outcomes.
7. **Review:** Open a PR linked to the issue. A separate reviewer inspects the diff and CI evidence. Resolve findings in the same branch.
8. **Approve:** The project owner reviews the final PR and explicitly authorizes merge.
9. **Integrate:** Merge only after required checks pass and review is complete. Verify the integrated result in the agreed environment.
10. **Close out:** Update the issue with the merge/release reference and any deferred work.

## 4. Branch and file ownership

- `main` is the stable integration branch. No direct commits.
- Use one feature branch per issue or tightly coupled task.
- Keep concurrent work isolated. If two agents need the same file, agree on an owner or sequence the work.
- Frontend-only tasks should normally stay in `frontend/`; backend tasks in `backend/`; cross-cutting tasks must identify shared contracts before implementation.
- Do not force-push, overwrite, or rebase another contributor's work without coordination.
- Do not merge or change repository settings without explicit owner authorization.

## 5. Task contract

Every implementation issue should state:

- **Objective:** the observable outcome.
- **Implementer:** one named agent/tool or human.
- **Reviewer:** a different agent/person where practical.
- **In scope:** exact modules and behavior.
- **Out of scope:** adjacent work that must not be included.
- **Dependencies:** issues, API contracts, migrations, or decisions required first.
- **Acceptance criteria:** objective, verifiable conditions.
- **Verification:** commands/tests required and environment assumptions.
- **Risk notes:** security, data integrity, compatibility, and simulation-boundary implications.

## 6. Pull request contract

Every PR must include:

- Linked issue.
- Summary of behavior and design decisions.
- Files/modules changed.
- Tests and checks actually executed, with outcomes.
- Checks not executed and why.
- Database migration/API contract impact.
- Security and data-integrity considerations.
- Screenshots for material UI changes.
- Known limitations and follow-up issues.
- Confirmation that no live-trading, wallet-signing, custody, or transaction-submission capability was introduced.

## 7. Review checklist

The independent reviewer checks:

- Does the diff satisfy the issue without unrelated scope?
- Are data validation, error handling, and failure paths adequate?
- Are monetary calculations deterministic and based on decimal arithmetic?
- Are persistence changes transactional, idempotent, and auditable?
- Are authorization checks server-side?
- Are secrets and sensitive values excluded from code and logs?
- Are tests meaningful and reproducible?
- Are API docs and migrations updated where required?
- Does the change preserve read-only market data and virtual-only simulation?
- Are CI results tied to the PR's current head commit?

Findings should identify severity, file/location, impact, and a concrete correction. Distinguish blockers from suggestions.

## 8. Evidence and reporting rules

- A green frontend job does not imply the backend passed.
- A lint pass does not imply tests passed.
- A successful image build does not imply the application runs correctly.
- Pending or skipped checks must be reported as pending or skipped.
- Report the commit SHA tested so stale CI results are not mistaken for current evidence.
- Never claim deployment, integration, or runtime success without direct evidence.

## 9. Conflict resolution

If agents disagree about architecture or implementation, pause the conflicting change and record:
1. The competing options.
2. The trade-offs and risks.
3. The recommended option and rationale.
4. The decision required from the project owner.

The project owner makes product and scope decisions. Security and simulation-boundary violations are not negotiable.

## 10. Current operating model

Use the existing GitHub issues and pull requests as the coordination record. Do not assume direct agent-to-agent messaging, shared local filesystems, or connected external AI sessions. Transfer context through issue comments, commits, PR descriptions, and review comments.
