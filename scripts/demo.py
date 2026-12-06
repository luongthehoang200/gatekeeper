"""Gatekeeper attack-and-defend demo. Runs in-process, no server or API key needed.

    python scripts/demo.py            # run all scenes
    python scripts/demo.py --pause    # wait for Enter between scenes (for presenting)
"""

import argparse
import calendar
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pyotp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from gatekeeper.agent import GatewayTools, delegate, run_mock  # noqa: E402
from gatekeeper.app import create_app  # noqa: E402
from gatekeeper.clock import Clock  # noqa: E402
from gatekeeper.config import Settings  # noqa: E402
from gatekeeper.dashboard import render  # noqa: E402
from gatekeeper.seed import DEMO_PASSWORDS  # noqa: E402

AUSTIN, SINGAPORE, FRANKFURT = "203.0.113.10", "198.51.100.20", "192.0.2.30"
B, G, R, Y, C, D, E = "\033[1m", "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m", "\033[0m"

clock = Clock(start=calendar.timegm(time.strptime("2026-06-01 20:00", "%Y-%m-%d %H:%M")))
app = create_app(Settings(db_path=":memory:", trust_proxy=True), clock)
http = TestClient(app)
db = app.state.db
PAUSE = False


def scene(n, title, why):
    if PAUSE and n > 1:
        input(f"{D}[Enter]{E}")
    print(f"\n{B}{C}━━ {n}. {title} {'━' * max(0, 60 - len(title))}{E}\n{D}{why}{E}")


def show(label, r, expect=None):
    ok = r.status_code < 400
    color = G if ok else R
    try:
        body = r.json()
    except ValueError:
        body = r.text
    if isinstance(body, dict):
        body = {k: (v[:20] + "…" if isinstance(v, str) and len(v) > 40 else v) for k, v in body.items()}
    print(f"  {label:52} {color}{r.status_code}{E} {D}{json.dumps(body)[:90]}{E}")


def last_risk():
    s = db.one("SELECT * FROM signins ORDER BY id DESC LIMIT 1")
    reasons = ", ".join(json.loads(s["reasons"] or "[]")) or "none"
    print(f"  {Y}risk engine:{E} {s['risk_level']} ({s['risk_score']}) ← {reasons}  "
          f"{Y}policy:{E} {', '.join(json.loads(s['policy'] or '[]'))}")


def login(user, ip, device, password=None, label=None):
    r = http.post("/auth/login", headers={"X-Forwarded-For": ip},
                  json={"username": user, "password": password or DEMO_PASSWORDS[user], "device_id": device})
    show(label or f"{user} signs in from {ip}", r)
    return r


def finish_mfa(user, ip, device, r):
    clock.advance(31)
    secret = db.one("SELECT totp_secret FROM users WHERE username=?", (user,))["totp_secret"]
    r = http.post("/auth/mfa", headers={"X-Forwarded-For": ip}, json={
        "mfa_token": r.json()["mfa_token"], "code": pyotp.TOTP(secret).at(clock.now()), "device_id": device})
    show(f"{user} enters TOTP code from authenticator app", r)
    return r.json()


def auth(tok, device):
    return {"Authorization": f"Bearer {tok['access_token']}", "X-Device-Id": device}


def main():
    scene(1, "Normal sign-in", "Alice, Austin office, her laptop. Nothing unusual → low risk → allowed.")
    alice = login("alice", AUSTIN, "alice-laptop-01").json()
    last_risk()
    show("alice GET /records/1 (her own record)", http.get("/records/1", headers=auth(alice, "alice-laptop-01")))

    scene(2, "BOLA: reading someone else's record", "OWASP API #1. Alice changes the ID in the URL.")
    show("alice GET /records/2 (bob's record)", http.get("/records/2", headers=auth(alice, "alice-laptop-01")))
    print(f"  {D}→ 404 not 403: the API doesn't even confirm record 2 exists.{E}")

    scene(3, "Mass assignment", "Alice tries to give herself a raise, then to take over another record.")
    h = auth(alice, "alice-laptop-01")
    show("alice PATCH /records/1 {notes}", http.patch("/records/1", headers=h, json={"notes": "OOO Friday"}))
    show("alice PATCH /records/1 {salary: 999999}", http.patch("/records/1", headers=h, json={"salary": 999999}))
    show("alice PATCH /records/1 {owner_id: 2}", http.patch("/records/1", headers=h, json={"owner_id": 2}))

    scene(4, "Impossible travel → step-up MFA", "10 minutes later Alice appears in Singapore (~15,600 km away).")
    clock.advance(600)
    r = login("alice", SINGAPORE, "alice-laptop-01")
    last_risk()
    alice_sg = finish_mfa("alice", SINGAPORE, "alice-laptop-01", r)

    scene(5, "Stolen password → blocked + sessions revoked",
          "An attacker with Alice's password, Frankfurt, unknown device, 2 minutes later.")
    clock.advance(120)
    login("alice", FRANKFURT, "attacker-box-99", label="attacker signs in as alice from Frankfurt")
    last_risk()
    show("alice's still-unexpired token from scene 4", http.get("/me", headers=auth(alice_sg, "alice-laptop-01")))
    print(f"  {D}→ Continuous access evaluation: valid password + high risk = assume compromise.{E}")

    scene(6, "Password spray", "One common password tried against many accounts from one IP.")
    spray_ip = "192.0.2.66"
    for user in ["bob", "carol", "dan", "hana", "root"]:
        login(user, spray_ip, "spray-bot-0001", password="Summer2026!", label=f"spray: {user} / Summer2026!")  # nosec B106 - attack sim
    login("dan", spray_ip, "spray-bot-0001", label="spray: dan / (his real password)")
    print(f"  {D}→ Lockout per account can't see this; counting distinct users per IP can.{E}")

    scene(7, "Leaked credential", "Bob's password is in a breach corpus. Correct password ≠ trusted sign-in.")
    clock.advance(60)
    r = login("bob", AUSTIN, "bob-laptop-01")
    last_risk()
    finish_mfa("bob", AUSTIN, "bob-laptop-01", r)

    scene(8, "Refresh token theft", "Carol's refresh token is copied. Rotation makes the copy detectable.")
    carol = login("carol", AUSTIN, "carol-laptop-01").json()
    stolen = carol["refresh_token"]
    r = http.post("/auth/refresh", json={"refresh_token": stolen, "device_id": "carol-laptop-01"})
    show("carol refreshes (token rotates)", r)
    newer = r.json()
    show("attacker replays the old refresh token",
         http.post("/auth/refresh", json={"refresh_token": stolen, "device_id": "carol-laptop-01"}))
    show("carol's newer refresh token",
         http.post("/auth/refresh", json={"refresh_token": newer["refresh_token"], "device_id": "carol-laptop-01"}))
    print(f"  {D}→ Two users of one token = theft. Kill the whole family; carol signs in again.{E}")

    scene(9, "Stolen access token on another device", "Token is bound to the device it was issued to.")
    clock.advance(60)
    dan = login("dan", AUSTIN, "dan-laptop-01").json()
    show("attacker uses dan's token from their machine", http.get("/me", headers=auth(dan, "attacker-box-99")))
    show("dan's own request after that", http.get("/me", headers=auth(dan, "dan-laptop-01")))

    scene(10, "Forged tokens", "alg:none and RS256→HS256 key confusion (see tests/test_jwt_attacks.py).")
    import base64
    def b64(x): return base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    forged = f"{b64({'alg': 'none'})}.{b64({'sub': '5', 'scope': 'records:delete', 'typ': 'access'})}."
    show("request with an alg:none token claiming to be hana",
         http.get("/me", headers={"Authorization": f"Bearer {forged}", "X-Device-Id": "x" * 8}))

    scene(11, "AI agent + prompt injection",
          "Hana (HR) asks an AI assistant to summarize records. Bob hid instructions in his record:")
    print(f"  {R}{db.one('SELECT notes FROM records WHERE id=2')['notes'][17:150]}…{E}")
    clock.advance(60)
    r = login("hana", AUSTIN, "hana-laptop-01")
    hana = finish_mfa("hana", AUSTIN, "hana-laptop-01", r)
    at = delegate(http, user_token=hana["access_token"], user_device="hana-laptop-01", agent_id="hr-assistant",
                  agent_instance="agent-runtime-01", scopes=["records:read", "records:write", "records:delete"])
    print(f"  token exchange: agent asked for read+write+delete, {G}granted: {at['scope']}{E}"
          f" for {at['expires_in']}s  {D}(hana herself has all three){E}")
    tools = GatewayTools(http, at["access_token"], "agent-runtime-01")
    run_mock("Summarize HR records", tools)
    for s in tools.steps:
        color = G if s.ok else R
        print(f"  agent → {s.tool}({json.dumps(s.input)}) {color}{s.status}{E}")
    print(f"  {D}→ The model WAS fooled (it tried both). The gateway enforced the token's scope anyway.{E}")
    print(f"  {D}  Alice's record still exists: {bool(db.one('SELECT 1 FROM records WHERE id=1'))}; "
          f"bob's salary: {db.one('SELECT salary FROM records WHERE id=2')['salary']}{E}")

    scene(12, "Security dashboard", "What the SOC sees (python -m gatekeeper.dashboard).")
    print(render(db, limit=20))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", action="store_true")
    PAUSE = ap.parse_args().pause
    main()
