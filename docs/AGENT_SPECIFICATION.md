# Gleo — Agent Specification

## Common result contract
Every agent returns a structured result containing:
- run ID and correlation ID
- agent name and version
- status: `success`, `rejected`, `inconclusive`, or `failed`
- input/source references
- structured output
- start/completion timestamps
- diagnostic metadata

Agents must not invent missing market data. Calculations and policy decisions must be deterministic.

## Scanner
**Purpose:** Identify noteworthy events from normalized, read-only market data.  
**Inputs:** Observations, asset metadata, freshness metadata, scanner configuration.  
**Outputs:** Candidate events with evidence references, timestamps, and quality metadata.  
**Limits:** No wallet access or transaction submission; no unsupported claims.

## Risk Checker
**Purpose:** Assess candidates against configured simulation policies.  
**Inputs:** Candidate event, observations, quality metadata, policy configuration.  
**Outputs:** `approved`, `rejected`, or `inconclusive`, with machine-readable reasons.  
**Limits:** Missing, stale, contradictory, or insufficient data cannot result in approval. Policies are deterministic and versioned.

## Sizer
**Purpose:** Calculate hypothetical exposure within virtual portfolio constraints.  
**Inputs:** Approved assessment, virtual portfolio state, sizing policy.  
**Outputs:** Decimal-valued hypothetical quantity/notional and applied-limit breakdown.  
**Limits:** No LLM arithmetic; enforce exposure constraints in code; no access to real funds.

## Executor
**Purpose:** Process simulation-only instructions.  
**Inputs:** Approved simulation instruction, simulated market inputs, fee/slippage model.  
**Outputs:** Virtual order and fill records with assumptions and status.  
**Limits:** Reject live execution modes and external transaction payloads. Must be idempotent and must never sign or broadcast transactions.

## Logger
**Purpose:** Preserve an audit history of decisions, events, configuration changes, and simulation transitions.  
**Inputs:** Structured events from all components.  
**Outputs:** Persisted audit records with correlation IDs and source references.  
**Limits:** Preserve history; corrections are new events or compensating entries.

## Equity Monitor
**Purpose:** Derive virtual portfolio state and performance history.  
**Inputs:** Virtual ledger entries, simulated fills, portfolio configuration.  
**Outputs:** Virtual balances, positions, realised/unrealised P&L, drawdown, and equity snapshots.  
**Limits:** Decimal arithmetic; documented valuation timestamps; all metrics labelled simulated.

## Orchestration
The orchestrator owns sequencing, retries, timeouts, cancellation, and run status. It must not permit simulation processing unless Risk Checker explicitly approves and Sizer returns a valid instruction. Rejected and inconclusive candidates terminate that run.
