# Threat model

Method: STRIDE over a data-flow diagram. Each threat names the control that
addresses it and the test that proves the control works.

## Data flow and trust boundaries

```mermaid
flowchart LR
    U[User browser / device] -- "TB1: internet" --> GW
    AG[AI agent runtime] -- "TB1: internet" --> GW
    LLM[(LLM provider)] -. "TB2: model output is untrusted" .-> AG
    subgraph GW[Gatekeeper]
      AUTH[AuthN + MFA] --> RISK[Risk engine] --> CA[Conditional Access]
      PIPE[Token check → session → device → rate limit → authz]
    end
    GW -- "TB3" --> DB[(SQLite: users, sessions, records, audit)]
    GW --> LOG[[Audit log / SIEM]]
```

- **TB1, client to gateway:** everything from the client is untrusted, including the IP header, the device ID and the request body.
- **TB2, model to agent:** the model's tool calls are untrusted. Anything an employee typed into a record can steer the model.
- **TB3, gateway to data:** only the gateway talks to the database, and only with parameterized queries.

## Assets

Credentials (passwords, TOTP secrets), the token signing key, sessions and tokens,
HR records (salary is the most sensitive field), and the integrity of the audit log.

## STRIDE

| # | STRIDE | Threat | Control | Test |
|---|---|---|---|---|
| S1 | Spoofing | Password guessing on one account | Rate limit per IP; smart lockout for unfamiliar IPs; brute-force risk signal | `test_login_rate_limit`, `test_smart_lockout_spares_familiar_ip`, `test_brute_force_raises_risk` |
| S2 | Spoofing | Password spray across many accounts | Count distinct usernames failing per IP; block the IP | `test_password_spray_blocks_source_ip` |
| S3 | Spoofing | Credential stuffing with breached passwords | Breached-password check forces MFA | `test_leaked_password_forces_mfa` |
| S4 | Spoofing | Valid password used by attacker elsewhere | Impossible travel, new device and new location signals; high risk → block + revoke | `test_impossible_travel_plus_new_device_blocks_and_revokes_sessions` |
| S5 | Spoofing | Forged JWT (`alg:none`, key confusion, foreign key) | RS256 pinned server-side; iss/aud/typ checked | `test_alg_none_rejected`, `test_rs256_to_hs256_key_confusion_rejected`, `test_token_signed_by_other_key_rejected` |
| S6 | Spoofing | MFA code replay / MFA brute force | Code single-use per time step; 5 tries per MFA session; MFA token single-use and device-bound | `test_totp_code_cannot_be_replayed`, `test_wrong_mfa_code_rejected_and_attempts_limited`, `test_mfa_token_is_single_use` |
| S7 | Spoofing | Stolen access token replayed | Token bound to device; mismatch → session revoked | `test_stolen_access_token_from_other_device_is_rejected_and_session_revoked` |
| S8 | Spoofing | Stolen refresh token | Single-use rotation; reuse revokes the whole family | `test_refresh_token_reuse_revokes_whole_family` |
| T1 | Tampering | Editing JWT claims (scope, sub) | Signature verification | `test_tampered_payload_rejected` |
| T2 | Tampering | Mass assignment (`owner_id`, `role`, `salary`) | `extra="forbid"` schemas + field-level grants | `test_mass_assignment_of_hidden_fields_rejected`, `test_employee_can_edit_own_notes_but_not_salary` |
| T3 | Tampering | SQL injection | Parameterized queries; column names come from a fixed model | bandit/semgrep in CI |
| R1 | Repudiation | "I didn't do that" / "the AI did it" | Every decision audited; agent actions recorded as `user via agent` | `test_denials_are_audited`, `test_prompt_injection_cannot_escalate` |
| I1 | Info disclosure | BOLA: reading other users' records | Per-object authorization; 404 hides whether the record exists | `test_bola_employee_cannot_read_peer_record`, `test_list_only_returns_authorized_records` |
| I2 | Info disclosure | Username enumeration | Same response for wrong password and unknown user; dummy hash equalizes timing | `test_wrong_password_and_unknown_user_look_identical` |
| I3 | Info disclosure | Secrets in logs | Only identifiers are logged | `test_passwords_never_written_to_audit_or_signins` |
| I4 | Info disclosure | Password database leaked | Argon2id hashes; refresh tokens stored as SHA-256 | `test_passwords_stored_as_argon2id` |
| I5 | Info disclosure | Admin reads HR data | Separation of duties: admin role has no `records:*` grants | `test_admin_cannot_read_hr_data_separation_of_duties` |
| D1 | Denial of service | Locking users out on purpose | Smart lockout: familiar IPs keep working | `test_smart_lockout_spares_familiar_ip` |
| D2 | Denial of service | Request flooding | Per-IP login limit, per-identity API limit | `test_login_rate_limit` |
| E1 | Elevation | Calling functions above your role | Deny-by-default grants per action | `test_function_level_admin_endpoints_denied_to_users`, `test_employee_cannot_delete` |
| E2 | Elevation | **Prompt injection makes the agent act beyond the user's request** | Agent token = requested ∩ user ∩ agent allow-list; 2-minute TTL; dies with user session | `test_prompt_injection_cannot_escalate`, `test_agent_gets_least_privilege_scope`, `test_agent_token_dies_with_user_session` |
| E3 | Elevation | Agent mints itself more tokens | Agent tokens can't call token exchange | `test_agent_cannot_mint_tokens` |
| E4 | Elevation | Agent reaches beyond what the user could | Scope intersection plus the same per-object checks | `test_agent_never_exceeds_user` |

## Design decisions worth defending

- **Most-restrictive-wins policy evaluation.** Adding a policy can only tighten access, never loosen it by accident.
- **A device becomes known only after a complete sign-in.** Otherwise an attacker who knows the password could make their own device trusted just by attempting to sign in.
- **404 rather than 403 for objects you can't read.** It stops attackers from learning which IDs exist.
- **Revoking a JWT before it expires.** JWTs are stateless, so every request also checks that the session is still active (one indexed lookup). This trades a little latency for the ability to cut off access instantly, the same idea as Continuous Access Evaluation.
- **Never let the model enforce permissions.** The system prompt asks the model to ignore injected instructions, but that is defense in depth, not the control. The real control is the token the gateway checks.

## Out of scope / residual risk

| Risk | Why it remains | What production would do |
|---|---|---|
| Signing key in process memory | Demo simplicity | KMS/HSM, key rotation, multiple keys published via JWKS `kid` |
| Device binding is a header | A thief who steals the header gets both | DPoP (RFC 9449) or mTLS: the client proves it holds a private key |
| Rate limits per process | Single instance | Shared store (Redis) |
| Rate-limiter memory grows with unique keys | No eviction of idle keys | TTL eviction, or the shared store above |
| `X-Forwarded-For` spoofing | Only trusted when `GK_TRUST_PROXY=1` | Trust only the known proxy hops |
| Smart lockout reveals that an account exists | Lockout applies only to real users | Accept it, or lock nonexistent usernames too |
| Tiny GeoIP / anonymizer lists | Demo data | Commercial GeoIP + threat-intel feeds |
| Rule-based risk scoring | Explainable, but static | Rules + ML anomaly models on sign-in telemetry |
| TOTP can be phished in real time | TOTP is not phishing-resistant | Passkeys / FIDO2 (origin-bound) |
| Request body validated before auth | FastAPI parses the body before dependencies run | Auth middleware ahead of routing |
| Audit log is in the same DB the app writes | Can be altered by anyone with DB access | Ship to an append-only SIEM / WORM storage |
