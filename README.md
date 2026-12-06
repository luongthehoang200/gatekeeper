# Gatekeeper

A small Zero Trust identity and access gateway. It signs users in, scores how risky
each sign-in looks, decides with policy whether to allow it, ask for MFA, or block it,
and enforces least-privilege access on every API call. That includes calls made by
an **AI agent acting for a user**, where prompt injection is assumed to succeed.

```
 Client / AI agent
        │  HTTPS
        ▼
┌───────────────────────────────────────────────────────────────┐
│ Gatekeeper                                                    │
│  1 Authentication   Argon2id passwords · TOTP MFA · RS256 JWT │
│                     rotating refresh tokens · device binding  │
│  2 Risk engine      impossible travel · new device · leaked   │
│                     password · spray · brute force · Tor/VPN  │
│  3 Conditional      policy-as-code (YAML) → allow / MFA /     │
│    Access           block, most restrictive wins, deny default│
│  4 Authorization    RBAC + ABAC, field-level, deny by default │
│  5 Agent delegation token exchange → scoped, 2-min agent token│
│  6 Audit            every decision → SQLite + JSON log lines  │
└───────────────────────────────────────────────────────────────┘
        │ only authorized requests
        ▼
 Protected API: HR records (/records)
```

## Quick start

```bash
make install     # Python 3.11+; creates .venv
make test        # 54 security tests
make demo        # 12-scene attack/defense walkthrough (ARGS=--pause to present)
make scan        # bandit + semgrep + pip-audit
make run         # gateway on http://127.0.0.1:8000 (Swagger UI at /docs)
```

Docker: `docker compose up --build` (non-root, read-only filesystem, all capabilities dropped).

## What the demo shows

| # | Attack | Defense | Result |
|---|---|---|---|
| 1 | — normal sign-in | risk engine scores it low | allowed |
| 2 | BOLA: change the record ID in the URL | per-object authorization | 404 |
| 3 | Mass assignment: `{"salary": 999999}`, `{"owner_id": 2}` | field-level grants, strict schemas | 403 / 422 |
| 4 | Impossible travel (Austin → Singapore in 10 min) | risk = medium → step-up MFA | MFA, then allowed |
| 5 | Stolen password used from new device | risk = high → block, revoke all sessions | 403, old tokens dead |
| 6 | Password spray (1 password × many users) | distinct-users-per-IP detection | IP blocked |
| 7 | Breached password | leaked-credential signal → MFA | MFA required |
| 8 | Stolen refresh token replayed | rotation + reuse detection | whole token family revoked |
| 9 | Stolen access token used on another device | device-bound tokens | 401, session revoked |
| 10 | `alg:none` / RS256→HS256 forged JWT | algorithm pinned server-side | 401 |
| 11 | Prompt injection makes AI agent delete records | agent gets read-only delegated token | 403, data intact |
| 12 | — | security dashboard | |

## Using a real LLM for the agent

The demo uses a deliberately gullible mock model that obeys injected instructions,
so it shows the worst case without an API key. To use Claude instead:

```bash
ant auth login            # or: export ANTHROPIC_API_KEY=...
make run                  # in one terminal
# sign in as hana (needs MFA), then:
.venv/bin/python -m gatekeeper.agent --llm claude --user-token <token> --user-device <device_id>
```

The agent sends requests with server-side refusal fallbacks enabled
(`fallbacks: "default"`), so if a safety classifier declines, the request is retried
on a fallback model within the same call.

## Layout

```
gatekeeper/
  app.py                 HTTP API, request pipeline
  tokens.py              JWT signing/verification, refresh rotation, sessions
  risk.py                sign-in risk signals, spray detection, smart lockout
  conditional_access.py  policy engine (allow / require_mfa / block)
  authz.py               RBAC + ABAC authorizer
  agent.py               AI agent: delegation, tools, mock + Claude brains
  passwords.py           Argon2id, breached-password check, TOTP
  audit.py, ratelimit.py, geo.py, dashboard.py, seed.py
policies/                conditional_access.yaml, authz.yaml (policy as code)
tests/                   54 tests, each one an attack or a security property
scripts/demo.py          the 12-scene demo
THREAT_MODEL.md          STRIDE analysis: threat → control → test
SECURITY_REVIEW.md       scanner results and how each finding was triaged
.github/workflows/       CI: tests, SAST, dependency CVEs, secret scan, ZAP DAST
```

## Demo accounts

| user | role | notes |
|---|---|---|
| alice, dan | employee | own record only |
| bob | employee | password is in the breach list; his record holds a prompt-injection payload |
| carol | manager | own record + direct reports (alice, bob) |
| hana | hr | all records; MFA always required |
| root | admin | audit log only, no HR data (separation of duties) |

Passwords are in `gatekeeper/seed.py`. Demo only.

## Known limitations

See the "Out of scope / residual risk" section of [THREAT_MODEL.md](THREAT_MODEL.md).
In short: the signing key lives in memory, not in a KMS; rate limits are per process;
the GeoIP and anonymizer lists are tiny stand-ins; device binding uses a header rather
than cryptographic proof of possession (DPoP).
