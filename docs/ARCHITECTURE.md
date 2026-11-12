# Gleo — System Architecture

## Purpose
Gleo is a multi-agent Solana market-intelligence and paper-trading simulation platform. Begin as a modular monolith with independently testable agent modules and worker processes; extract services only when operational evidence justifies it.

## Operating boundary
- Market-data ingestion is read-only.
- Orders are hypothetical records processed by the simulator.
- No wallet connection, private-key handling, transaction signing, custody, swap submission, or live execution.
- No agent may bypass deterministic risk constraints.
- Any future LLM output is advisory text only; it cannot calculate ledger values or authorize state transitions.

## Logical components
- **Frontend:** React + TypeScript terminal. REST for persisted views; WebSockets for live events. Label portfolio and order data as simulated.
- **API:** FastAPI endpoints for authentication, configuration, dashboard, markets, agents, portfolio, simulation, and audit records.
- **Agent runtime:** asyncio orchestrator coordinating six typed, observable, independently testable agents.
- **Market-data adapters:** read-only provider integrations that normalize data and preserve provider, observed-at, received-at, and quality metadata.
- **Simulation engine:** deterministic hypothetical order processing with documented fee, slippage, and fill assumptions.
- **Persistence:** PostgreSQL is authoritative. Redis is limited to ephemeral cache and event fan-out.

## Agent flow
```text
Read-only Providers
       |
       v
Market Data Adapters ---> PostgreSQL snapshots
       |
       v
     Scanner
       |
       v
  Risk Checker ---- reject / inconclusive ---> Audit Log
       |
    approved
       v
     Sizer
       |
       v
Simulation Engine ---> Virtual Orders / Fills
       |                       |
       v                       v
   Audit Log              Equity Monitor
                               |
                               v
                         Dashboard / API
```

## Six agents
1. **Scanner:** emits candidate events/opportunities from normalized observations.
2. **Risk Checker:** evaluates freshness, completeness, liquidity/concentration indicators, and policy constraints. Can reject or return inconclusive.
3. **Sizer:** calculates hypothetical exposure using deterministic Decimal arithmetic and portfolio limits.
4. **Executor:** processes only approved simulation instructions and records virtual orders/fills.
5. **Logger:** records immutable decision/event history with correlation IDs and source references.
6. **Equity Monitor:** derives virtual balances, P&L, drawdown, and equity snapshots from simulation records.

## Technology
React, TypeScript, Tailwind CSS; Python, FastAPI, asyncio; PostgreSQL; Redis; WebSockets; Docker; GitHub Actions.

## Correctness and reliability
- Decimal for financial quantities, with explicit rounding policies.
- Stable event IDs and idempotent processing.
- Transactional persistence for simulation state and audit events.
- Append-only ledger entries; correct mistakes with compensating entries.
- Fail closed when required risk inputs are missing, stale, or invalid.
- UTC timestamps; convert timezones only at presentation boundaries.
- Track data provenance and freshness.

## Security
Hash passwords with a maintained password-hashing library. Enforce authorization server-side. Validate and rate-limit authentication endpoints. Use least-privilege database, cache, and cloud credentials. Do not store wallet secrets or signing material.

## Environments
Keep local, staging, and production configurations separate. Staging uses non-production credentials and simulated data. Production deployment requires tests, security review, operational checks, and explicit approval.
