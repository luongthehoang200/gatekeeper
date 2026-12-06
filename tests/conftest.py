import calendar
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from gatekeeper.app import create_app
from gatekeeper.clock import Clock
from gatekeeper.config import Settings
from gatekeeper.seed import DEMO_PASSWORDS

AUSTIN, SINGAPORE, FRANKFURT, ANON = "203.0.113.10", "198.51.100.20", "192.0.2.30", "100.64.0.9"
# 2026-06-01 20:00 UTC = 15:00 in Austin: a normal working hour (no "anomalous_hours" noise).
START = calendar.timegm(time.strptime("2026-06-01 20:00", "%Y-%m-%d %H:%M"))


class Harness:
    def __init__(self):
        self.clock = Clock(start=START)
        settings = Settings(db_path=":memory:", trust_proxy=True)
        self.app = create_app(settings, self.clock)
        self.client = TestClient(self.app, raise_server_exceptions=True)
        self.db = self.app.state.db

    def ip(self, ip: str) -> dict:
        return {"X-Forwarded-For": ip}

    def raw_login(self, user: str, *, ip: str = AUSTIN, device: str = None, password: str = None):
        return self.client.post("/auth/login", headers=self.ip(ip), json={
            "username": user, "password": password or DEMO_PASSWORDS.get(user, "x"),
            "device_id": device or f"{user}-laptop-01"})

    def totp(self, user: str) -> str:
        secret = self.db.one("SELECT totp_secret FROM users WHERE username=?", (user,))["totp_secret"]
        return pyotp.TOTP(secret).at(self.clock.now())

    def login(self, user: str, *, ip: str = AUSTIN, device: str = None) -> dict:
        """Full sign-in, answering MFA if asked. Returns the token response."""
        device = device or f"{user}-laptop-01"
        r = self.raw_login(user, ip=ip, device=device)
        assert r.status_code == 200, r.text
        body = r.json()
        if body["status"] == "mfa_required":
            self.clock.advance(31)  # new TOTP window: codes are single-use
            r = self.client.post("/auth/mfa", headers=self.ip(ip), json={
                "mfa_token": body["mfa_token"], "code": self.totp(user), "device_id": device})
            assert r.status_code == 200, r.text
            body = r.json()
        body["device"] = device
        return body

    def auth(self, tokens: dict, device: str = None) -> dict:
        return {"Authorization": f"Bearer {tokens['access_token']}",
                "X-Device-Id": device or tokens["device"]}

    def record_id(self, owner: str) -> int:
        return self.db.one("SELECT r.id FROM records r JOIN users u ON u.id=r.owner_id WHERE u.username=?",
                           (owner,))["id"]


@pytest.fixture
def h() -> Harness:
    return Harness()
