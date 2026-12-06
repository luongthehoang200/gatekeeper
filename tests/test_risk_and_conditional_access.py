"""Risk detection + Conditional Access decisions."""

import json

from conftest import ANON, AUSTIN, FRANKFURT, SINGAPORE

from gatekeeper.conditional_access import ConditionalAccess
from gatekeeper.config import Settings


def last_signin(h):
    r = h.db.one("SELECT * FROM signins ORDER BY id DESC LIMIT 1")
    return r["risk_level"], json.loads(r["reasons"] or "[]"), r["outcome"]


def test_impossible_travel_same_device_requires_mfa(h):
    h.login("alice", ip=AUSTIN)
    h.clock.advance(10 * 60)  # Austin -> Singapore in 10 minutes
    r = h.raw_login("alice", ip=SINGAPORE)
    assert r.json()["status"] == "mfa_required"
    level, reasons, _ = last_signin(h)
    assert level == "medium" and "impossible_travel" in reasons


def test_impossible_travel_plus_new_device_blocks_and_revokes_sessions(h):
    tok = h.login("alice", ip=AUSTIN)
    h.clock.advance(5 * 60)
    r = h.raw_login("alice", ip=FRANKFURT, device="attacker-box-99")
    assert r.status_code == 403
    level, reasons, outcome = last_signin(h)
    assert level == "high" and outcome == "blocked"
    assert {"impossible_travel", "new_device", "unfamiliar_location"} <= set(reasons)
    # Password is known to an attacker: Alice's existing session is killed right away.
    assert h.client.get("/me", headers=h.auth(tok)).status_code == 401


def test_travel_with_enough_time_is_not_impossible(h):
    h.login("alice", ip=AUSTIN)
    h.clock.advance(24 * 3600)
    h.raw_login("alice", ip=SINGAPORE)
    _, reasons, _ = last_signin(h)
    assert "impossible_travel" not in reasons and "unfamiliar_location" in reasons


def test_leaked_password_forces_mfa(h):
    r = h.raw_login("bob")
    assert r.json()["status"] == "mfa_required"
    assert "leaked_credential" in last_signin(h)[1]


def test_anonymizer_ip_blocked(h):
    h.login("alice", ip=AUSTIN)
    h.clock.advance(3600)
    assert h.raw_login("alice", ip=ANON).status_code == 403
    assert "anonymous_ip" in last_signin(h)[1]


def test_device_only_trusted_after_mfa_completes(h):
    """Knowing the password must not be enough to make a device 'known'."""
    h.login("alice", ip=AUSTIN)
    h.clock.advance(3600)
    h.raw_login("alice", ip=AUSTIN, device="new-phone-01")  # medium? no: low (new device only)
    assert h.db.one("SELECT COUNT(*) n FROM devices")["n"] == 2  # allowed -> trusted
    h.clock.advance(3600)
    r = h.raw_login("bob", device="bob-tablet-01")  # leaked pw -> MFA pending, not completed
    assert r.json()["status"] == "mfa_required"
    assert not h.db.one("SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id WHERE u.username='bob'")


def test_password_spray_blocks_source_ip(h):
    for user in ["alice", "bob", "carol", "dan", "hana", "root"]:
        h.raw_login(user, ip=FRANKFURT, password="Summer2026!")
    assert h.db.one("SELECT 1 FROM ip_blocks WHERE ip=?", (FRANKFURT,))
    # Even the right password from that IP is now refused
    assert h.raw_login("dan", ip=FRANKFURT).status_code == 429
    # ...but other IPs are unaffected
    assert h.raw_login("dan", ip=AUSTIN).status_code == 200


def test_brute_force_raises_risk(h):
    h.login("dan", ip=AUSTIN)
    for _ in range(5):
        h.clock.advance(7)
        h.raw_login("dan", ip=AUSTIN, password="guess")
    h.clock.advance(60)
    r = h.raw_login("dan", ip=AUSTIN)
    assert "brute_force_target" in last_signin(h)[1]
    assert r.json()["status"] == "mfa_required"


def test_smart_lockout_spares_familiar_ip(h):
    h.login("dan", ip=AUSTIN)
    for i in range(10):
        h.clock.advance(7)  # stay under the per-IP login rate limit
        h.raw_login("dan", ip=f"192.0.2.{100 + i}", password="guess")
    assert h.raw_login("dan", ip="192.0.2.200").status_code == 429  # unfamiliar: locked
    assert h.raw_login("dan", ip=AUSTIN).status_code == 200  # familiar: still works


def test_ca_most_restrictive_wins_and_default_deny():
    ca = ConditionalAccess(Settings().policy_dir + "/conditional_access.yaml")
    assert ca.evaluate({"risk_level": "low", "role": "employee", "signals": []}).action == "allow"
    assert ca.evaluate({"risk_level": "low", "role": "hr", "signals": []}).action == "require_mfa"
    assert ca.evaluate({"risk_level": "high", "role": "hr", "signals": []}).action == "block"
    assert ca.evaluate({"risk_level": "unknown", "role": "x", "signals": []}).action == "block"
