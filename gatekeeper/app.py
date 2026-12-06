"""Gatekeeper HTTP API.

Request path for every protected call (Zero Trust: verify explicitly, every time):
  token signature/claims -> session still active -> device binding -> rate limit
  -> authorization (scope ∩ role grant ∩ resource condition) -> handler -> audit
"""

import hmac
import json
import os
import uuid

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from . import geo as geomod
from .audit import Audit
from .authz import Authorizer, Principal, Resource
from .clock import Clock
from .conditional_access import ConditionalAccess
from .config import Settings
from .db import DB
from .passwords import (DUMMY_HASH, BreachedPasswords, hash_password, needs_rehash,
                        verify_password, verify_totp)
from .ratelimit import RateLimiter
from .risk import AttackGuard, assess_signin
from .seed import seed
from .tokens import RefreshReuseDetected, TokenError, TokenService, device_hash

DEVICE_ID = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")


class Strict(BaseModel):
    # Reject unknown fields: blocks mass-assignment (e.g. sending "owner_id" or "role").
    model_config = ConfigDict(extra="forbid")


class LoginIn(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    device_id: str = DEVICE_ID


class MfaIn(Strict):
    mfa_token: str = Field(max_length=4096)
    code: str = Field(pattern=r"^\d{6}$")
    device_id: str = DEVICE_ID


class RefreshIn(Strict):
    refresh_token: str = Field(max_length=256)
    device_id: str = DEVICE_ID


class ExchangeIn(Strict):
    agent_id: str = Field(max_length=64)
    agent_instance_id: str = DEVICE_ID
    scopes: list[str] = Field(max_length=20)


class RecordPatch(Strict):
    title: str | None = Field(default=None, max_length=100)
    salary: int | None = Field(default=None, ge=0, le=10_000_000)
    notes: str | None = Field(default=None, max_length=2000)


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    s = settings or Settings()
    clock = clock or Clock()
    db = DB(s.db_path)
    if s.seed_demo_data:
        seed(db)

    tokens = TokenService(s, db, clock)
    audit = Audit(db, clock)
    limiter = RateLimiter(clock)
    guard = AttackGuard(db)
    breached = BreachedPasswords(s.breached_passwords_file)
    ca = ConditionalAccess(os.path.join(s.policy_dir, "conditional_access.yaml"))
    authz = Authorizer(os.path.join(s.policy_dir, "authz.yaml"))

    app = FastAPI(
        title="Gatekeeper",
        version="1.0.0",
        docs_url=None if s.env == "prod" else "/docs",
        redoc_url=None,
        openapi_url=None if s.env == "prod" else "/openapi.json",
    )
    app.state.db, app.state.clock, app.state.tokens, app.state.authz = db, clock, tokens, authz

    # ---------------- helpers ----------------
    def client_ip(request: Request) -> str:
        if s.trust_proxy and (xff := request.headers.get("x-forwarded-for")):
            return xff.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def deny(status: int, msg: str) -> HTTPException:
        return HTTPException(status_code=status, detail=msg)

    def record_signin(username, user_id, ip, g, dev, outcome, risk=None, policy=None) -> int:
        return db.run(
            "INSERT INTO signins (ts, username, user_id, ip, country, city, lat, lon, device_hash, outcome,"
            " risk_score, risk_level, reasons, policy) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (clock.now(), username, user_id, ip, g.country, g.city, g.lat, g.lon, dev, outcome,
             risk.score if risk else None, risk.level if risk else None,
             json.dumps(risk.reasons) if risk else None, json.dumps(policy) if policy else None),
        )

    def complete_signin(user, signin_id: int, dev: str, amr: list[str], ip: str) -> dict:
        """Called only once every check (and MFA if required) has passed."""
        db.run("UPDATE signins SET outcome='success', ts=? WHERE id=?", (clock.now(), signin_id))
        # Only now does the device become "known": knowing the password alone never
        # makes an attacker's device trusted.
        db.run("INSERT OR IGNORE INTO devices (user_id, device_hash, first_seen) VALUES (?,?,?)",
               (user["id"], dev, clock.now()))
        sid = tokens.create_session(user["id"], dev, amr)
        scopes = authz.role_scopes(user["role"])
        access = tokens.issue_access(user=user, sid=sid, scopes=scopes, amr=amr, dev=dev)
        refresh = tokens.issue_refresh(user_id=user["id"], sid=sid, dev=dev)
        audit("signin_success", user["username"], ip, sid=sid, amr=amr)
        return {"status": "ok", "access_token": access, "refresh_token": refresh,
                "token_type": "Bearer",  # nosec B105 - a token type name, not a secret
                "expires_in": s.access_ttl, "scope": " ".join(sorted(scopes))}

    def get_user(user_id) -> dict | None:
        row = db.one("SELECT * FROM users WHERE id=?", (int(user_id),))
        return dict(row) if row else None

    # ---------------- middleware ----------------
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        request_id = uuid.uuid4().hex
        response = await call_next(request)
        response.headers.update({
            "X-Request-Id": request_id,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        })
        if request.url.path in ("/docs", "/openapi.json"):
            # Swagger UI needs to load its own scripts; relax CSP only for the dev docs page.
            del response.headers["Content-Security-Policy"]
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        # Never leak stack traces or internals to the client.
        audit("internal_error", None, None, path=request.url.path, error=type(exc).__name__)
        return JSONResponse({"detail": "internal error"}, status_code=500)

    # ---------------- auth dependency ----------------
    def principal(request: Request) -> Principal:
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            raise deny(401, "missing bearer token")
        try:
            claims = tokens.verify_access(header[7:].strip())
        except TokenError as e:
            audit("token_rejected", None, client_ip(request), reason=str(e))
            raise deny(401, "invalid token") from None

        # Continuous access evaluation: a revoked session kills its tokens immediately,
        # even though the JWT itself hasn't expired yet.
        if not tokens.session_active(claims["sid"]):
            raise deny(401, "session revoked")

        presented = device_hash(request.headers.get("x-device-id", ""))
        if not hmac.compare_digest(presented, claims["dev"]):
            # Token used from a device it wasn't issued to: assume it was stolen.
            tokens.revoke_session(claims["sid"])
            audit("token_replay_detected", claims["sub"], client_ip(request), sid=claims["sid"],
                  agent=claims.get("act", {}).get("sub"))
            raise deny(401, "token not bound to this device; session revoked")

        user = get_user(claims["sub"])
        if not user or user["disabled"]:
            raise deny(401, "account disabled")

        agent_id = claims.get("act", {}).get("sub")
        limit, window = s.api_rate
        if not limiter.hit(f"api:{user['id']}:{agent_id}", limit, window):
            raise deny(429, "rate limit exceeded")

        return Principal(user_id=user["id"], username=user["username"], role=user["role"],
                         scopes=frozenset(claims["scope"].split()), sid=claims["sid"],
                         amr=tuple(claims["amr"]), agent_id=agent_id)

    def require(p: Principal, action: str, request: Request, resource: Resource | None = None,
                fields: set[str] | None = None, hide: bool = False):
        d = authz.authorize(p, action, resource, fields)
        if not d.allowed:
            audit("authz_denied", p.label, client_ip(request), action=action, reason=d.reason,
                  path=request.url.path)
            # 404 instead of 403 when the caller can't even see the object, so record IDs
            # can't be probed to learn which ones exist.
            raise deny(404 if hide else 403, "not found" if hide else "forbidden")
        return d

    def load_record(record_id: int):
        row = db.one("SELECT r.*, u.manager_id AS owner_manager_id, u.username AS owner"
                     " FROM records r JOIN users u ON u.id = r.owner_id WHERE r.id=?", (record_id,))
        if row is None:
            raise deny(404, "not found")
        return dict(row), Resource(owner_id=row["owner_id"], owner_manager_id=row["owner_manager_id"])

    def public(rec: dict) -> dict:
        return {k: rec[k] for k in ("id", "owner", "title", "salary", "notes")}

    # ---------------- auth endpoints ----------------
    @app.post("/auth/login")
    def login(body: LoginIn, request: Request):
        ip, now = client_ip(request), clock.now()
        g, dev = geomod.lookup(ip), device_hash(body.device_id)

        if not limiter.hit(f"login:{ip}", *s.login_rate):
            audit("login_rate_limited", body.username, ip)
            raise deny(429, "too many attempts, try again later")
        if guard.ip_blocked(ip, now):
            audit("login_from_blocked_ip", body.username, ip)
            raise deny(429, "too many attempts, try again later")

        user = db.one("SELECT * FROM users WHERE username=?", (body.username,))
        if user and guard.locked_out(user["id"], ip, now):
            audit("smart_lockout", body.username, ip)
            raise deny(429, "too many attempts, try again later")

        # Always run a hash verification, even for unknown users (timing-safe).
        ok = verify_password(user["pw_hash"] if user else DUMMY_HASH, body.password)
        if not user or not ok or user["disabled"]:
            record_signin(body.username, user["id"] if user else None, ip, g, dev, "bad_password")
            audit("signin_failed", body.username, ip)
            if guard.detect_spray(ip, now):
                audit("password_spray_detected", None, ip, action="ip_blocked_15m")
            # Same message whether the user exists or not (no username enumeration).
            raise deny(401, "invalid username or password")

        if needs_rehash(user["pw_hash"]):
            db.run("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(body.password), user["id"]))

        risk = assess_signin(db, user_id=user["id"], ip=ip, geo=g, dev=dev, now=now,
                             password_breached=breached.contains(body.password))
        decision = ca.evaluate({"risk_level": risk.level, "role": user["role"],
                                "country": g.country, "signals": risk.reasons})
        signin_id = record_signin(user["username"], user["id"], ip, g, dev, "pending", risk, decision.matched)
        audit("signin_evaluated", user["username"], ip, risk=risk.level, score=risk.score,
              reasons=risk.reasons, action=decision.action, policies=decision.matched,
              location=f"{g.city}, {g.country}")

        if decision.action == "block":
            db.run("UPDATE signins SET outcome='blocked' WHERE id=?", (signin_id,))
            if risk.level == "high":
                # Valid password + high risk = treat the account as compromised.
                n = tokens.revoke_user_sessions(user["id"])
                audit("sessions_revoked", user["username"], ip, count=n, cause="high_risk_signin")
            raise deny(403, f"sign-in blocked by policy (ref {signin_id})")

        if decision.action == "require_mfa":
            db.run("UPDATE signins SET outcome='mfa_required' WHERE id=?", (signin_id,))
            return {"status": "mfa_required",
                    "mfa_token": tokens.issue_mfa(user=user, signin_id=signin_id, dev=dev)}

        return complete_signin(user, signin_id, dev, ["pwd"], ip)

    @app.post("/auth/mfa")
    def mfa(body: MfaIn, request: Request):
        ip = client_ip(request)
        try:
            claims = tokens.verify_mfa(body.mfa_token)
        except TokenError:
            raise deny(401, "invalid or expired MFA session") from None
        if not hmac.compare_digest(claims["dev"], device_hash(body.device_id)):
            raise deny(401, "invalid or expired MFA session")
        if not limiter.hit(f"mfa:{claims['jti']}", 5, s.mfa_ttl):
            raise deny(429, "too many MFA attempts")

        user = get_user(claims["sub"])
        if not user or user["disabled"]:
            raise deny(401, "invalid or expired MFA session")
        step = verify_totp(user["totp_secret"], body.code, clock.now(), user["totp_last_step"])
        if step is None:
            audit("mfa_failed", user["username"], ip)
            raise deny(401, "invalid code")
        if not tokens.consume_jti(claims["jti"]):
            raise deny(401, "MFA session already used")
        db.run("UPDATE users SET totp_last_step=? WHERE id=?", (step, user["id"]))
        return complete_signin(user, claims["signin"], claims["dev"], ["pwd", "mfa"], ip)

    @app.post("/auth/refresh")
    def refresh(body: RefreshIn, request: Request):
        ip = client_ip(request)
        try:
            old = tokens.rotate_refresh(body.refresh_token, device_hash(body.device_id))
        except RefreshReuseDetected as e:
            audit("refresh_token_reuse", None, ip, family=str(e), action="session_revoked")
            raise deny(401, "refresh token reuse detected; session revoked") from None
        except TokenError:
            raise deny(401, "invalid refresh token") from None
        if not tokens.session_active(old["sid"]):
            raise deny(401, "session revoked")
        user = get_user(old["user_id"])
        if not user or user["disabled"]:
            tokens.revoke_session(old["sid"])
            raise deny(401, "account disabled")
        sess = db.one("SELECT amr FROM sessions WHERE sid=?", (old["sid"],))
        amr = json.loads(sess["amr"])
        scopes = authz.role_scopes(user["role"])  # re-evaluated: role changes take effect on refresh
        access = tokens.issue_access(user=user, sid=old["sid"], scopes=scopes, amr=amr, dev=old["device_hash"])
        new_refresh = tokens.issue_refresh(user_id=user["id"], sid=old["sid"], dev=old["device_hash"],
                                           family_id=old["family_id"])
        audit("token_refreshed", user["username"], ip, sid=old["sid"])
        return {"access_token": access, "refresh_token": new_refresh, "token_type": "Bearer",  # nosec B105
                "expires_in": s.access_ttl}

    @app.post("/auth/logout")
    def logout(request: Request, p: Principal = Depends(principal)):
        tokens.revoke_session(p.sid)
        audit("logout", p.label, client_ip(request), sid=p.sid)
        return {"status": "logged_out"}

    @app.post("/auth/token/exchange")
    def exchange(body: ExchangeIn, request: Request, p: Principal = Depends(principal)):
        """Delegate a narrow, short-lived token to a registered AI agent (RFC 8693-style)."""
        if p.agent_id:
            raise deny(403, "agents cannot mint further tokens")
        agent = authz.agents.get(body.agent_id)
        if agent is None:
            raise deny(400, "unknown agent")
        requested = set(body.scopes)
        granted = requested & set(p.scopes) & agent.allowed_scopes
        audit("token_exchange", p.username, client_ip(request), agent=body.agent_id,
              requested=sorted(requested), granted=sorted(granted))
        if not granted:
            raise deny(403, "no requested scope can be delegated to this agent")
        user = get_user(p.user_id)
        token = tokens.issue_access(user=user, sid=p.sid, scopes=granted, amr=list(p.amr),
                                    dev=device_hash(body.agent_instance_id),
                                    act={"sub": body.agent_id}, ttl=s.agent_ttl)
        return {"access_token": token, "token_type": "Bearer", "expires_in": s.agent_ttl,  # nosec B105
                "scope": " ".join(sorted(granted))}

    @app.get("/.well-known/jwks.json")
    def jwks():
        return tokens.jwks()

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # ---------------- protected API ----------------
    @app.get("/me")
    def me(p: Principal = Depends(principal)):
        return {"user": p.username, "role": p.role, "scopes": sorted(p.scopes), "amr": list(p.amr),
                "acting_agent": p.agent_id}

    @app.get("/records")
    def list_records(request: Request, p: Principal = Depends(principal)):
        if "records:read" not in p.scopes:
            require(p, "records:read", request)
        out = []
        for row in db.all("SELECT r.*, u.manager_id AS owner_manager_id, u.username AS owner"
                          " FROM records r JOIN users u ON u.id = r.owner_id ORDER BY r.id"):
            res = Resource(owner_id=row["owner_id"], owner_manager_id=row["owner_manager_id"])
            if authz.authorize(p, "records:read", res).allowed:
                out.append(public(dict(row)))
        return out

    @app.get("/records/{record_id}")
    def get_record(record_id: int, request: Request, p: Principal = Depends(principal)):
        rec, res = load_record(record_id)
        require(p, "records:read", request, res, hide=True)
        return public(rec)

    @app.patch("/records/{record_id}")
    def update_record(record_id: int, body: RecordPatch, request: Request, p: Principal = Depends(principal)):
        rec, res = load_record(record_id)
        changes = body.model_dump(exclude_unset=True)
        if not changes:
            raise deny(400, "no fields to update")
        if not authz.authorize(p, "records:read", res).allowed:
            require(p, "records:read", request, res, hide=True)
        require(p, "records:write", request, res, fields=set(changes))
        # Column names come from the fixed RecordPatch model, never from user input.
        sets = ", ".join(f"{k}=?" for k in changes)
        db.run(f"UPDATE records SET {sets} WHERE id=?", (*changes.values(), record_id))  # nosec B608
        audit("record_updated", p.label, client_ip(request), record=record_id, fields=sorted(changes))
        rec, _ = load_record(record_id)
        return public(rec)

    @app.delete("/records/{record_id}")
    def delete_record(record_id: int, request: Request, p: Principal = Depends(principal)):
        rec, res = load_record(record_id)
        if not authz.authorize(p, "records:read", res).allowed:
            require(p, "records:read", request, res, hide=True)
        require(p, "records:delete", request, res)
        db.run("DELETE FROM records WHERE id=?", (record_id,))
        audit("record_deleted", p.label, client_ip(request), record=record_id)
        return {"status": "deleted", "id": record_id}

    # ---------------- admin ----------------
    @app.get("/admin/signins")
    def admin_signins(request: Request, limit: int = 50, p: Principal = Depends(principal)):
        require(p, "audit:read", request)
        rows = db.all("SELECT * FROM signins ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 500),))
        return [dict(r) for r in rows]

    @app.get("/admin/audit")
    def admin_audit(request: Request, limit: int = 100, p: Principal = Depends(principal)):
        require(p, "audit:read", request)
        rows = db.all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 1000),))
        return [dict(r) for r in rows]

    @app.post("/admin/users/{user_id}/revoke-sessions")
    def admin_revoke(user_id: int, request: Request, p: Principal = Depends(principal)):
        require(p, "sessions:revoke", request)
        n = tokens.revoke_user_sessions(user_id)
        audit("sessions_revoked", p.label, client_ip(request), target=user_id, count=n, cause="admin")
        return {"revoked": n}

    return app
