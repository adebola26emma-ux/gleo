# Gleo — Development Guide

## Workflow
1. Convert requirements into a scoped issue with acceptance criteria.
2. Create a focused feature branch from the agreed integration base.
3. Implement the smallest coherent change.
4. Add/update automated tests.
5. Run formatting, linting, type checks, and relevant tests.
6. Open a pull request with summary, test evidence, risks, and screenshots where relevant.
7. Obtain independent review and resolve requested changes.
8. Merge only after required checks and human approval.
9. Verify in development/staging.

Do not commit directly to `main`.

## Branch naming
- `feat/<short-description>`
- `fix/<short-description>`
- `docs/<short-description>`
- `chore/<short-description>`
- `test/<short-description>`

## Quality gates
**Python:** Ruff, Pytest, static type checking, dependency/security checks.  
**TypeScript:** ESLint, TypeScript checks, unit/component tests, production build.  
**Data:** migration upgrade/downgrade checks, constraints, transaction, and idempotency tests.  
**System:** Docker build, API contract, authentication/authorization, and simulation-boundary tests.

## Pull request checklist
- [ ] Scope matches the issue.
- [ ] No live trading, wallet signing, custody, or transaction submission capability.
- [ ] Tests cover normal and failure paths.
- [ ] No secrets or personal data committed.
- [ ] API/schema changes documented.
- [ ] Database migrations included where needed.
- [ ] Logs do not leak credentials.
- [ ] CI checks pass.
- [ ] Independent review completed.
