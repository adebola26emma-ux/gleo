# Gleo security controls

## Authentication login throttling

Login abuse controls are layered. They are designed to bound password-hash work and slow distributed guessing without creating a permanent account lockout.

1. **Pre-body IP budget.** The HTTP middleware consumes an atomic Redis sliding-window slot for the resolved client network before FastAPI parses the login body or runs password verification. IPv4 is keyed by individual address; IPv6 is aggregated to its /64. Forwarded addresses are considered only behind explicitly trusted, validated proxy CIDRs.
2. **Pre-verification email/IP failure budget.** After parsing and normalizing the email, login atomically reserves a slot for the HMAC-digested pair `(casefolded email, normalized client network)` before querying the account or invoking Argon2. The default budget is five reservations per 15-minute window. Failed and unknown-account attempts retain their reservation until expiry. An exhausted pair returns 429 with the remaining window in `Retry-After`; no further Argon2 verification occurs for that pair.
3. **Successful login release.** A successful password verification atomically removes its provisional pair reservation. Successful authentication therefore does not consume the failed-attempt allowance.
4. **Cross-IP account pressure.** A separate atomic Redis counter is keyed by normalized email alone and is incremented for each login attempt, regardless of source IP. Once the default threshold of eight attempts in the window is crossed, the API applies an exponentially increasing delay (100 ms base, capped at 5 seconds). This applies across IPs, so distributing guesses across addresses still increases the same account's delay. The delay is bounded and is not a global email rejection/lockout; blocked pair attempts do not extend it. A successful login clears the pressure counter.
5. **Failure behavior.** Redis is required for every limiter operation. Redis errors fail closed with 503. Pair-budget exhaustion returns 429 and a positive `Retry-After`. Redis Lua scripts make each reservation, release, pressure increment and reset atomic.

### Threat-model limitation

Per-IP and email/IP pair budgets alone do not stop an attacker who can distribute guesses across many networks. The account-wide pressure counter is deliberately a delay rather than a hard account-wide rejection, avoiding an attacker-controlled indefinite lockout. It slows distributed attempts but is not equivalent to MFA, a proof-of-work challenge, or a strict globally serialized account rate limit. Before production exposure, add a user-verifiable challenge or MFA step for elevated account pressure and monitor abuse telemetry. Do not describe the current delay as preventing all distributed guessing.

## Secret and environment policy

Only the explicit `development` and `test` environments may use designated local/CI credentials. Every other environment name is production-like, including `production`, `staging`, `prod`, and `live`. Production-like settings reject repository example/CI secrets, require authenticated Redis, and validate the HMAC key for URL-safe random-secret shape, non-predictable character distribution, and at least 128 estimated entropy bits. These checks reject known defaults and obvious weak values; entropy estimation is a heuristic and cannot prove how a secret was generated. Generate deployment secrets with a cryptographically secure random generator (for example, `python -c 'import secrets; print(secrets.token_urlsafe(32))'`) and store them in a secret manager.

Trusted proxy configuration must use explicit restricted CIDRs. Unrestricted `0.0.0.0/0` and `::/0` ranges are rejected.

## Container network boundaries

PostgreSQL and Redis share an internal-only Compose network with the API. The web development container is attached only to the frontend/API network and cannot resolve or connect directly to the data stores. Host ports for local development bind to loopback. API readiness verifies the API's database and authenticated Redis connections.
