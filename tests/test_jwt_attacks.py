"""Token forgery and tampering attacks."""

import base64
import hashlib
import hmac
import json

import jwt


def b64(d) -> str:
    raw = json.dumps(d, separators=(",", ":")).encode() if isinstance(d, dict) else d
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def call(h, token, device):
    return h.client.get("/me", headers={"Authorization": f"Bearer {token}", "X-Device-Id": device})


def test_alg_none_rejected(h):
    tok = h.login("alice")
    c = claims_of(tok["access_token"])
    c["scope"] = "audit:read records:read records:write records:delete"
    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(c)}."
    assert call(h, forged, tok["device"]).status_code == 401


def test_rs256_to_hs256_key_confusion_rejected(h):
    """Classic attack: sign with HMAC using the server's *public* key as the secret."""
    tok = h.login("alice")
    c = claims_of(tok["access_token"])
    c["sub"] = "5"  # try to become hana
    public_pem = h.app.state.tokens.public_pem
    header_payload = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64(c)}"
    sig = hmac.new(public_pem, header_payload.encode(), hashlib.sha256).digest()
    forged = f"{header_payload}.{b64(sig)}"
    assert call(h, forged, tok["device"]).status_code == 401


def test_tampered_payload_rejected(h):
    tok = h.login("alice")
    head, _, sig = tok["access_token"].split(".")
    c = claims_of(tok["access_token"])
    c["scope"] += " audit:read"
    assert call(h, f"{head}.{b64(c)}.{sig}", tok["device"]).status_code == 401


def test_token_signed_by_other_key_rejected(h):
    from cryptography.hazmat.primitives.asymmetric import rsa
    tok = h.login("alice")
    c = claims_of(tok["access_token"])
    evil = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert call(h, jwt.encode(c, evil, algorithm="RS256"), tok["device"]).status_code == 401


def test_mfa_token_cannot_be_used_as_access_token(h):
    mfa = h.raw_login("hana").json()["mfa_token"]
    assert call(h, mfa, "hana-laptop-01").status_code == 401


def test_wrong_audience_rejected(h):
    tok = h.login("alice")
    svc = h.app.state.tokens
    c = claims_of(tok["access_token"])
    c["aud"] = "some-other-service"
    forged = jwt.encode(c, svc._private_key, algorithm="RS256")
    assert call(h, forged, tok["device"]).status_code == 401


def test_jwks_exposes_only_public_key(h):
    keys = h.client.get("/.well-known/jwks.json").json()["keys"]
    assert keys[0]["kty"] == "RSA" and "d" not in keys[0] and "p" not in keys[0]


def test_security_headers_present(h):
    r = h.client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
