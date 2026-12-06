# Security review log

Results of the scanners in `make scan`, and how each finding was triaged.
Status: **open → fixed / accepted / false positive**.

## Scanner runs (2026-12-05)

| Tool | Scope | Result |
|---|---|---|
| bandit 1.9.4 | `gatekeeper/`, `scripts/` | 4 low findings: all false positives, annotated below → 0 |
| semgrep 1.188.0 (`p/python`, `p/owasp-top-ten`, `p/jwt`) | same | 2 findings: false positives, annotated below → 0 |
| pip-audit 2.10.1 | `requirements.txt` | no known vulnerabilities |
| pytest | 54 security tests | all pass |
| OWASP ZAP API scan | OpenAPI spec | runs in CI (`.github/workflows/security.yml`); not run locally |

## Findings

| ID | Source | Location | Finding | Triage | Status |
|---|---|---|---|---|---|
| F-1 | bandit B105 | `app.py` (3 places) | "Hardcoded password: 'Bearer'" | It's the OAuth token *type* name, not a secret. Annotated `# nosec B105` with a reason. | False positive |
| F-2 | bandit B106 | `scripts/demo.py` | "Hardcoded password: 'Summer2026!'" | The demo simulates a password-spray attack. Annotated. | False positive |
| F-3 | semgrep insecure-hash-sha1 | `passwords.py` | SHA-1 is not collision-resistant | Used only as a lookup key in the Have I Been Pwned format, not for integrity or signatures. Changed to `usedforsecurity=False` to document the intent. | False positive |
| F-4 | manual review | `app.py` `/auth/mfa`, `/auth/refresh` | A disabled account could finish a pending MFA or refresh a token | Added `disabled` checks; refresh also revokes the session. Test: `test_disabled_account_cannot_refresh_or_finish_mfa`. | Fixed |
| F-5 | manual review | `app.py` | Request body is validated before authentication, so an unauthenticated caller can learn the schema from 422 errors | The schema is public (OpenAPI) anyway. Accepted for now. | Accepted |
| F-6 | manual review | `ratelimit.py` | Keys never expire, so memory can grow under a flood of unique IPs | Move to Redis with TTLs before running multiple replicas. | Accepted (documented) |
| F-7 | manual review | `risk.py` | First tuning gave 60 points (leaked password + first device) = high, which blocked a legitimate first sign-in | Raised HIGH to 70 so one strong + one weak signal means step-up, not block. Covered by `test_leaked_password_forces_mfa`. | Fixed |

## Code review checklist used

- [x] Every endpoint except login, MFA, refresh, JWKS and health requires a token
- [x] Every object access is checked against the caller (no BOLA)
- [x] No user-controlled SQL; no `eval`, `pickle`, or unsafe YAML (`yaml.safe_load` only)
- [x] Secrets never logged; errors never leak stack traces
- [x] Constant-time comparisons for codes and device hashes (`hmac.compare_digest`)
- [x] Token algorithm pinned; `aud`, `iss`, `exp`, `typ` checked
- [x] Unknown request fields rejected
- [x] Container runs as non-root with a read-only filesystem and no capabilities

## CI run 1 (GitHub Actions)

| ID | Source | Location | Finding | Triage | Status |
|---|---|---|---|---|---|
| F-8 | gitleaks (generic-api-key) | `tests/test_authentication.py:104` | String looks like a credential | `"a-wrong-guess-123"` is a fake password the test uses to prove passwords never reach the logs. Marked `gitleaks:allow` inline and fingerprinted in `.gitleaksignore` with a reason, so the scanner stays on for real leaks. | False positive |
| F-9 | GitHub Actions | `.github/workflows/security.yml` | Actions running on deprecated Node.js 20 | Bumped `actions/checkout` to v5 and `actions/setup-python` to v6. The gitleaks and ZAP actions still warn until their maintainers update. | Fixed |
