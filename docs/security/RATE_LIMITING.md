# Rate limiting and client identification

Status: implemented in M5. Verified by
`tests/integration/security/test_rate_limit_and_config.py` and the live run.

## Scope

The in-memory sliding-window limiter bounds *request volume* so that login
guessing, upload flooding and analysis spam fail cheaply and early. It is a
complement to, not a replacement for, the M4 bounded admission control
(`max_concurrent_analyses` / `max_queued_analyses`), which bounds expensive
*work*. A request can pass the limiter and still be refused by the queue.

## Shipped defaults

| Setting | Default | Applies to |
| --- | --- | --- |
| `MALGUARD_RATE_LIMIT_WINDOW_SECONDS` | 60 | window length |
| `MALGUARD_RATE_LIMIT_PER_MINUTE` | 600 | authenticated reads, `default` bucket |
| `MALGUARD_LOGIN_RATE_LIMIT_PER_MINUTE` | 5 | `POST /api/v1/auth/login`, `.../setup`, per source address |
| `MALGUARD_LOGIN_ACCOUNT_RATE_LIMIT_PER_15_MINUTES` | 20 | Login attempts per normalized username and source IP over 15 minutes |
| `MALGUARD_UPLOAD_RATE_LIMIT_PER_MINUTE` | 10 | upload and analyze |
| `MALGUARD_ANALYSIS_RATE_LIMIT_PER_MINUTE` | 10 | analysis submissions |
| `MALGUARD_REPORT_RATE_LIMIT_PER_MINUTE` | 30 | report generation/download |
| `MALGUARD_ADMIN_RATE_LIMIT_PER_MINUTE` | 10 | model activation, token mint/revoke |

Reads are generous so the dashboard's polling works; anything that costs CPU or
authenticates a human is tight. `/api/v1/health/live` uses the `none` bucket and
is never limited, so throttling can never make a health check fail.

A non-positive limit disables throttling for that bucket.

A login request must pass both its source-address limit and the
username/source-address limit. The second key is a SHA-256 digest of the
trimmed, case-folded username concatenated with the direct client address; raw
usernames are not stored in limiter keys. A successful login clears only that
same username/source-address window. This avoids letting an attacker who knows
a username exhaust the same account budget for unrelated addresses. Both
buckets remain in-memory and process-local, so multiple API processes or
replicas do not share one budget; configure a shared limiter backend before
multi-process or multi-replica exposure.

### Account-budget trade-off: per-address throttling

The username/source-address bucket is checked **before** password verification.
It adds resistance to repeated guesses from one address without allowing one
remote source to consume the same username's budget for every other address.
An attacker can still spend their own address's budget; the separate source-IP
bucket and an upstream edge limiter remain useful. The default budget is 20
attempts in a 15-minute sliding window. The limiter is process-local; a shared
backend is required for multiple API processes or replicas.

This is a brute-force mitigation, not a complete account-takeover or
account-availability solution. Keep the source-address limit and edge
protections enabled. Public multi-user deployments should consider an
additional step-up challenge or MFA and should review the trade-off before
lowering the account budget.

## Algorithm

`SlidingWindowLimiter` keeps a `deque` of monotonic timestamps per key and drops
entries older than the window. A true sliding window is used rather than a fixed
bucket so a caller cannot get double the allowance by straddling a minute
boundary.

Two details that matter:

- **A blocked attempt is not recorded.** A client that keeps hammering cannot
  push its own window forward indefinitely.
- **The oldest timestamp sets the retry hint**, so `Retry-After` reflects when
  capacity actually frees up.

Memory is bounded by `MAX_TRACKED_KEYS` (20 000), evicting least-recently-touched
keys, so a flood of spoofed source addresses cannot grow the process without
limit.

## Response contract

Every limited response carries:

```
X-RateLimit-Limit: 5
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1764172860
```

A `429` adds:

```
Retry-After: 60
```

and a body of `{"error": "rate_limited", "detail": ...}`. `Retry-After` was a
real gap found during M5: the limiter computed `retry_after` and the header was
never emitted, leaving clients to guess. It is now asserted by
`test_blocked_response_explains_when_to_retry`.

The limiter runs **before** the handler and before credential checking, so a
blocked login never reaches the password verifier — asserted by
`test_rate_limiting_happens_before_the_credential_check`.

## Identity keys

- authenticated request → the user id
- anonymous request → the source address

Per-user budgets mean one noisy client cannot exhaust everyone else's allowance,
and per-bucket budgets mean exhausting the login bucket does not throttle reads.

## Source address and proxies

`X-Forwarded-For` is **ignored by default**. `MALGUARD_TRUSTED_PROXIES` lists the
addresses allowed to set it (comma separated, empty by default).

When proxies are configured, the **rightmost untrusted hop** is taken, not the
leftmost. Leftmost is what a client can put there, so trusting it would let
anyone evade the limiter by sending a fresh `X-Forwarded-For` on every request.
`test_forwarded_header_is_ignored_without_configured_proxies` proves the header
is inert by default by exhausting the login budget while varying it.

Malformed values degrade to the direct peer address rather than raising.

## Known limitations

- **Per process.** With `uvicorn --workers N` each worker counts independently,
  so the effective ceiling is roughly `N x limit`. A single instance is assumed.
  A shared backend (Redis) would be the fix; it was deliberately not introduced,
  because one process with a bounded window is sufficient for the current
  deployment and adding a mandatory datastore is a larger operational change than
  the problem warrants. This trade-off is the reason the setting is documented
  here rather than hidden.
- **In-memory, so counters reset on restart.** Acceptable for abuse mitigation;
  it is not an accounting or billing mechanism.
- No global cap across processes, and no per-route custom cost.
