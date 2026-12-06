"""Token service: signed JWT access tokens + opaque, rotating refresh tokens.

Design choices (each one maps to an attack in tests/test_jwt_attacks.py):
- RS256 (asymmetric): only the gateway can sign; services verify with the public key.
- The accepted algorithm is pinned server-side, never taken from the token header
  (defeats `alg: none` and RS256->HS256 key-confusion attacks).
- iss / aud / exp / typ are all checked, so an MFA token or a token minted for
  another service can't be used as an access token.
- Access tokens are bound to a device (`dev` claim) so a stolen token fails elsewhere.
- Refresh tokens are random, stored only as SHA-256 hashes, single-use, and grouped
  in families: reusing an old one revokes the whole family (theft detection).
"""

import hashlib
import json
import secrets
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .clock import Clock
from .config import Settings
from .db import DB

ALGORITHM = "RS256"


class TokenError(Exception):
    pass


class RefreshReuseDetected(TokenError):
    pass


def device_hash(device_id: str) -> str:
    return hashlib.sha256(f"device:{device_id}".encode()).hexdigest()[:32]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class TokenService:
    def __init__(self, settings: Settings, db: DB, clock: Clock):
        self.s, self.db, self.clock = settings, db, clock
        # Generated per process: restarting the gateway invalidates all access tokens.
        # Production: keep the key in a KMS/HSM and rotate it, publishing old+new via JWKS.
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_pem = self._private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.kid = _sha256(self.public_pem.decode())[:16]

    # ---------- JWT ----------
    def _sign(self, claims: dict, ttl: int) -> str:
        now = int(self.clock.now())
        payload = {
            "iss": self.s.issuer,
            "aud": self.s.audience,
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
            "jti": uuid.uuid4().hex,
            **claims,
        }
        return jwt.encode(payload, self._private_key, algorithm=ALGORITHM, headers={"kid": self.kid})

    def _verify(self, token: str, expected_typ: str) -> dict:
        try:
            claims = jwt.decode(
                token,
                self.public_pem,
                algorithms=[ALGORITHM],  # pinned: never trust the header's "alg"
                audience=self.s.audience,
                issuer=self.s.issuer,
                # Time checks are done below against our own clock.
                options={
                    "require": ["exp", "iat", "nbf", "sub", "jti", "typ"],
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.PyJWTError as e:
            raise TokenError(f"invalid token: {type(e).__name__}") from None
        now = self.clock.now()
        if claims["exp"] <= now:
            raise TokenError("token expired")
        if claims["nbf"] > now + 5:
            raise TokenError("token not yet valid")
        if claims["typ"] != expected_typ:
            raise TokenError("wrong token type")
        return claims

    def issue_access(self, *, user, sid: str, scopes: set[str], amr: list[str],
                     dev: str, act: dict | None = None, ttl: int | None = None) -> str:
        claims = {
            "typ": "access",
            "sub": str(user["id"]),
            "sid": sid,
            "scope": " ".join(sorted(scopes)),
            "amr": amr,
            "dev": dev,
        }
        if act:
            claims["act"] = act  # RFC 8693 "actor": who is acting on the user's behalf
        return self._sign(claims, ttl or self.s.access_ttl)

    def verify_access(self, token: str) -> dict:
        return self._verify(token, "access")

    def issue_mfa(self, *, user, signin_id: int, dev: str) -> str:
        return self._sign({"typ": "mfa", "sub": str(user["id"]), "signin": signin_id, "dev": dev},
                          self.s.mfa_ttl)

    def verify_mfa(self, token: str) -> dict:
        return self._verify(token, "mfa")

    def consume_jti(self, jti: str) -> bool:
        """Mark a one-time token as used. Returns False if it was already used."""
        if self.db.one("SELECT 1 FROM consumed_jti WHERE jti=?", (jti,)):
            return False
        self.db.run("INSERT INTO consumed_jti (jti, ts) VALUES (?, ?)", (jti, self.clock.now()))
        return True

    def jwks(self) -> dict:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self._private_key.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": ALGORITHM})
        return {"keys": [jwk]}

    # ---------- Refresh tokens ----------
    def issue_refresh(self, *, user_id: int, sid: str, dev: str, family_id: str | None = None) -> str:
        raw = secrets.token_urlsafe(32)
        self.db.run(
            "INSERT INTO refresh_tokens (token_hash, family_id, sid, user_id, device_hash, expires_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (_sha256(raw), family_id or uuid.uuid4().hex, sid, user_id, dev,
             self.clock.now() + self.s.refresh_ttl),
        )
        return raw

    def rotate_refresh(self, raw: str, dev: str):
        """Single-use rotation. Returns the old row; caller issues the new pair."""
        row = self.db.one("SELECT * FROM refresh_tokens WHERE token_hash=?", (_sha256(raw),))
        if row is None:
            raise TokenError("unknown refresh token")
        if row["used"] or row["revoked"]:
            # A refresh token is only ever presented twice if someone copied it.
            # We can't tell which copy is the attacker's, so kill the whole family.
            self.revoke_session(row["sid"])
            raise RefreshReuseDetected(row["family_id"])
        if row["device_hash"] != dev:
            self.revoke_session(row["sid"])
            raise RefreshReuseDetected(row["family_id"])
        if row["expires_at"] <= self.clock.now():
            raise TokenError("refresh token expired")
        self.db.run("UPDATE refresh_tokens SET used=1 WHERE token_hash=?", (row["token_hash"],))
        return row

    # ---------- Sessions ----------
    def create_session(self, user_id: int, dev: str, amr: list[str]) -> str:
        sid = uuid.uuid4().hex
        self.db.run("INSERT INTO sessions (sid, user_id, device_hash, created_at, amr) VALUES (?,?,?,?,?)",
                    (sid, user_id, dev, self.clock.now(), json.dumps(amr)))
        return sid

    def session_active(self, sid: str) -> bool:
        row = self.db.one("SELECT revoked FROM sessions WHERE sid=?", (sid,))
        return row is not None and not row["revoked"]

    def revoke_session(self, sid: str) -> None:
        self.db.run("UPDATE sessions SET revoked=1 WHERE sid=?", (sid,))
        self.db.run("UPDATE refresh_tokens SET revoked=1 WHERE sid=?", (sid,))

    def revoke_user_sessions(self, user_id: int) -> int:
        rows = self.db.all("SELECT sid FROM sessions WHERE user_id=? AND revoked=0", (user_id,))
        for r in rows:
            self.revoke_session(r["sid"])
        return len(rows)
