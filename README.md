# Gleo

A multi-agent Solana market-intelligence and paper-trading simulation platform.

## Status

**Stage:** Foundation / Sprint 1  
**Default branch:** `main`  
**Foundation branch:** `chore/initial-project-foundation`

## Product boundary

Gleo observes read-only market data and processes hypothetical scenarios in an isolated paper-trading simulator. It must not connect to wallets, sign or submit blockchain transactions, custody assets, or execute live trades. All balances, positions, orders, fills, fees, and performance metrics are virtual.

## Planned agent system

| Agent | Responsibility |
|---|---|
| Scanner | Observe market data and identify noteworthy events |
| Risk Checker | Evaluate data quality and risk indicators; reject or mark inconclusive when evidence is insufficient |
| Sizer | Calculate hypothetical exposure using deterministic portfolio constraints |
| Executor | Process virtual orders and simulated fills, including configurable fees and slippage |
| Logger | Maintain an auditable record of events and decisions |
| Equity Monitor | Track virtual balances, positions, P&L, drawdown, and equity history |

## Planned technology

- **Frontend:** React, TypeScript, Tailwind CSS
- **Backend:** Python, FastAPI, asyncio
- **Persistence:** PostgreSQL
- **Event distribution/cache:** Redis
- **Realtime updates:** WebSockets
- **Development and deployment:** Docker, GitHub Actions, cloud environments

## Repository layout

```text
frontend/          React application
backend/           FastAPI service and agent runtime
docs/              Architecture and engineering specifications
infrastructure/    Docker and deployment configuration
tests/             Cross-component and integration tests
```

## Engineering principles

1. Deterministic code owns financial arithmetic, simulation state, and risk gates.
2. Use decimal arithmetic for monetary values.
3. PostgreSQL is authoritative; Redis is not the source of truth.
4. Make state-changing operations idempotent and auditable.
5. Store timestamps in UTC and use explicit schemas and migrations.
6. Test failure paths, stale data, duplicate events, and partial processing.
7. Use feature branches and pull requests; do not commit directly to `main`.
8. Never commit secrets, credentials, or private keys.

## Development status

The repository is in its initial foundation stage. Runtime code, setup instructions, and deployment workflows will be added and verified incrementally.

## License

No open-source license has been selected. Until a license is added, all rights are reserved.
