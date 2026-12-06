"""Authentication: passwords, MFA, refresh rotation, sessions. (OWASP API2: Broken Authentication)"""

from conftest import AUSTIN, FRANKFURT


def test_normal_signin_low_risk_is_allowed(h):
    tok = h.login("alice")
    assert tok["status"] == "ok" and tok["access_token"]
    me = h.client.get("/me", headers=h.auth(tok)).json()
    assert me["user"] == "alice" and me["amr"] == ["pwd"]


def test_wrong_password_and_unknown_user_look_identical(h):
    a = h.raw_login("alice", password="wrong")
    b = h.raw_login("nobody-here", password="wrong")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()  # no username enumeration


def test_privileged_role_always_needs_mfa(h):
    r = h.raw_login("hana")
    assert r.json()["status"] == "mfa_required"
    tok = h.login("hana")
    assert h.client.get("/me", headers=h.auth(tok)).json()["amr"] == ["pwd", "mfa"]


def test_wrong_mfa_code_rejected_and_attempts_limited(h):
    mfa_token = h.raw_login("hana").json()["mfa_token"]
    codes = [h.client.post("/auth/mfa", json={"mfa_token": mfa_token, "code": "000000",
                                              "device_id": "hana-laptop-01"}).status_code
             for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


def test_totp_code_cannot_be_replayed(h):
    h.login("hana")
    used_code = h.totp("hana")  # same 30s window as the code just used
    mfa_token = h.raw_login("hana").json()["mfa_token"]
    r = h.client.post("/auth/mfa", json={"mfa_token": mfa_token, "code": used_code,
                                         "device_id": "hana-laptop-01"})
    assert r.status_code == 401


def test_mfa_token_is_single_use(h):
    r = h.raw_login("hana").json()
    h.clock.advance(31)
    body = {"mfa_token": r["mfa_token"], "code": h.totp("hana"), "device_id": "hana-laptop-01"}
    assert h.client.post("/auth/mfa", json=body).status_code == 200
    h.clock.advance(31)
    body["code"] = h.totp("hana")
    assert h.client.post("/auth/mfa", json=body).status_code == 401


def test_mfa_token_bound_to_device(h):
    r = h.raw_login("hana").json()
    h.clock.advance(31)
    body = {"mfa_token": r["mfa_token"], "code": h.totp("hana"), "device_id": "attacker-box-99"}
    assert h.client.post("/auth/mfa", json=body).status_code == 401


def test_refresh_rotation_issues_new_tokens(h):
    tok = h.login("alice")
    r = h.client.post("/auth/refresh", json={"refresh_token": tok["refresh_token"], "device_id": tok["device"]})
    assert r.status_code == 200
    assert r.json()["refresh_token"] != tok["refresh_token"]


def test_refresh_token_reuse_revokes_whole_family(h):
    tok = h.login("alice")
    old = tok["refresh_token"]
    new = h.client.post("/auth/refresh", json={"refresh_token": old, "device_id": tok["device"]}).json()
    # Attacker replays the stolen old token
    r = h.client.post("/auth/refresh", json={"refresh_token": old, "device_id": tok["device"]})
    assert r.status_code == 401 and "reuse" in r.json()["detail"]
    # ...and the legitimate user's newer token is dead too, as is the access token
    r = h.client.post("/auth/refresh", json={"refresh_token": new["refresh_token"], "device_id": tok["device"]})
    assert r.status_code == 401
    assert h.client.get("/me", headers=h.auth(new, tok["device"])).status_code == 401


def test_logout_kills_access_token_immediately(h):
    tok = h.login("alice")
    assert h.client.post("/auth/logout", headers=h.auth(tok)).status_code == 200
    assert h.client.get("/me", headers=h.auth(tok)).status_code == 401


def test_access_token_expires(h):
    tok = h.login("alice")
    h.clock.advance(301)
    assert h.client.get("/me", headers=h.auth(tok)).status_code == 401


def test_stolen_access_token_from_other_device_is_rejected_and_session_revoked(h):
    tok = h.login("alice")
    stolen = h.client.get("/me", headers=h.auth(tok, device="attacker-box-99"))
    assert stolen.status_code == 401
    # Assume breach: the real session is revoked too, forcing a fresh sign-in.
    assert h.client.get("/me", headers=h.auth(tok)).status_code == 401
    assert h.db.one("SELECT 1 FROM audit WHERE event='token_replay_detected'")


def test_passwords_never_written_to_audit_or_signins(h):
    h.login("alice")
    h.raw_login("bob", password="a-wrong-guess-123")  # gitleaks:allow - fake password for a logging test
    dump = " ".join(str(dict(r)) for r in h.db.all("SELECT * FROM audit"))
    dump += " ".join(str(dict(r)) for r in h.db.all("SELECT * FROM signins"))
    assert "alice-Blue-Falcon-42" not in dump and "a-wrong-guess-123" not in dump


def test_passwords_stored_as_argon2id(h):
    for r in h.db.all("SELECT pw_hash FROM users"):
        assert r["pw_hash"].startswith("$argon2id$")


def test_login_rate_limit(h):
    codes = [h.raw_login("alice", password="wrong", ip=FRANKFURT).status_code for _ in range(12)]
    assert 429 in codes


def test_unknown_fields_rejected(h):
    r = h.client.post("/auth/login", headers=h.ip(AUSTIN), json={
        "username": "alice", "password": "x", "device_id": "alice-laptop-01", "role": "admin"})
    assert r.status_code == 422


def test_disabled_account_cannot_refresh_or_finish_mfa(h):
    tok = h.login("alice")
    mfa_token = h.raw_login("hana").json()["mfa_token"]
    h.db.run("UPDATE users SET disabled=1 WHERE username IN ('alice', 'hana')")
    r = h.client.post("/auth/refresh", json={"refresh_token": tok["refresh_token"], "device_id": tok["device"]})
    assert r.status_code == 401
    h.clock.advance(31)
    r = h.client.post("/auth/mfa", json={"mfa_token": mfa_token, "code": h.totp("hana"), "device_id": "hana-laptop-01"})
    assert r.status_code == 401
