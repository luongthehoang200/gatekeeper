"""Authorization. OWASP API1 (BOLA), API3 (property-level / mass assignment), API5 (function-level)."""


def test_employee_reads_own_record(h):
    tok = h.login("alice")
    assert h.client.get(f"/records/{h.record_id('alice')}", headers=h.auth(tok)).status_code == 200


def test_bola_employee_cannot_read_peer_record(h):
    tok = h.login("alice")
    r = h.client.get(f"/records/{h.record_id('bob')}", headers=h.auth(tok))
    # 404, not 403: don't confirm the record exists
    assert r.status_code == 404
    assert h.client.get("/records/99999", headers=h.auth(tok)).status_code == 404


def test_list_only_returns_authorized_records(h):
    alice = h.login("alice")
    assert [r["owner"] for r in h.client.get("/records", headers=h.auth(alice)).json()] == ["alice"]
    carol = h.login("carol")
    owners = {r["owner"] for r in h.client.get("/records", headers=h.auth(carol)).json()}
    assert owners == {"alice", "bob", "carol"}  # self + direct reports (ABAC)


def test_manager_cannot_read_other_teams(h):
    carol = h.login("carol")
    assert h.client.get(f"/records/{h.record_id('dan')}", headers=h.auth(carol)).status_code == 404


def test_employee_can_edit_own_notes_but_not_salary(h):
    tok = h.login("alice")
    rid = h.record_id("alice")
    assert h.client.patch(f"/records/{rid}", headers=h.auth(tok), json={"notes": "hi"}).status_code == 200
    assert h.client.patch(f"/records/{rid}", headers=h.auth(tok), json={"salary": 999999}).status_code == 403


def test_mass_assignment_of_hidden_fields_rejected(h):
    tok = h.login("alice")
    rid = h.record_id("alice")
    r = h.client.patch(f"/records/{rid}", headers=h.auth(tok), json={"notes": "x", "owner_id": 2})
    assert r.status_code == 422


def test_employee_cannot_delete(h):
    tok = h.login("alice")
    assert h.client.delete(f"/records/{h.record_id('alice')}", headers=h.auth(tok)).status_code == 403


def test_admin_cannot_read_hr_data_separation_of_duties(h):
    root = h.login("root")
    assert h.client.get("/records", headers=h.auth(root)).status_code == 403
    assert h.client.get("/admin/audit", headers=h.auth(root)).status_code == 200


def test_function_level_admin_endpoints_denied_to_users(h):
    tok = h.login("hana")
    assert h.client.get("/admin/audit", headers=h.auth(tok)).status_code == 403
    assert h.client.post("/admin/users/1/revoke-sessions", headers=h.auth(tok)).status_code == 403


def test_hr_can_update_salary_and_delete(h):
    tok = h.login("hana")
    rid = h.record_id("dan")
    assert h.client.patch(f"/records/{rid}", headers=h.auth(tok), json={"salary": 120000}).status_code == 200
    assert h.client.delete(f"/records/{rid}", headers=h.auth(tok)).status_code == 200


def test_denials_are_audited(h):
    tok = h.login("alice")
    h.client.get(f"/records/{h.record_id('bob')}", headers=h.auth(tok))
    row = h.db.one("SELECT * FROM audit WHERE event='authz_denied'")
    assert row and row["actor"] == "alice"
