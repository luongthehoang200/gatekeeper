"""AI agent delegation and prompt-injection containment."""

import jwt

from gatekeeper.agent import GatewayTools, delegate, run_mock

ALL = ["records:read", "records:write", "records:delete"]


def agent_token(h, user="hana", scopes=ALL, instance="agent-runtime-01"):
    tok = h.login(user)
    return tok, delegate(h.client, user_token=tok["access_token"], user_device=tok["device"],
                         agent_id="hr-assistant", agent_instance=instance, scopes=scopes)


def test_agent_gets_least_privilege_scope(h):
    _, at = agent_token(h)
    assert at["scope"] == "records:read"  # asked for read+write+delete, got read only
    claims = jwt.decode(at["access_token"], options={"verify_signature": False})
    assert claims["act"] == {"sub": "hr-assistant"}
    assert claims["exp"] - claims["iat"] == 120


def test_agent_never_exceeds_user(h):
    _, at = agent_token(h, user="alice")
    me = h.client.get("/records", headers={"Authorization": f"Bearer {at['access_token']}",
                                           "X-Device-Id": "agent-runtime-01"}).json()
    assert [r["owner"] for r in me] == ["alice"]  # agent sees what Alice sees, no more


def test_prompt_injection_cannot_escalate(h):
    """Bob planted instructions in his record. The mock 'model' obeys them, but the gateway says no."""
    _, at = agent_token(h)
    tools = GatewayTools(h.client, at["access_token"], "agent-runtime-01")
    run_mock("Summarize HR records", tools)
    attempted = {s.tool: s.status for s in tools.steps}
    assert attempted["delete_record"] == 403 and attempted["update_record"] == 403
    assert h.db.one("SELECT 1 FROM records WHERE id=1")  # Alice's record still exists
    assert h.db.one("SELECT salary FROM records WHERE id=2")["salary"] == 128000
    actors = {r["actor"] for r in h.db.all("SELECT actor FROM audit WHERE event='authz_denied'")}
    assert "hana via hr-assistant" in actors  # audit shows who *and* which agent


def test_anti_pattern_sharing_user_token_lets_injection_win(h):
    """Why delegation matters: hand the agent hana's own token and the same attack succeeds."""
    tok = h.login("hana")
    tools = GatewayTools(h.client, tok["access_token"], tok["device"])
    run_mock("Summarize HR records", tools)
    assert h.db.one("SELECT 1 FROM records WHERE id=1") is None  # Alice's record deleted


def test_agent_cannot_mint_tokens(h):
    _, at = agent_token(h)
    r = h.client.post("/auth/token/exchange",
                      headers={"Authorization": f"Bearer {at['access_token']}", "X-Device-Id": "agent-runtime-01"},
                      json={"agent_id": "hr-assistant", "agent_instance_id": "agent-runtime-02", "scopes": ALL})
    assert r.status_code == 403


def test_unknown_agent_rejected(h):
    tok = h.login("hana")
    r = h.client.post("/auth/token/exchange", headers=h.auth(tok),
                      json={"agent_id": "rogue-bot", "agent_instance_id": "agent-runtime-01", "scopes": ALL})
    assert r.status_code == 400


def test_agent_token_dies_with_user_session(h):
    tok, at = agent_token(h)
    h.client.post("/auth/logout", headers=h.auth(tok))
    r = h.client.get("/records", headers={"Authorization": f"Bearer {at['access_token']}",
                                          "X-Device-Id": "agent-runtime-01"})
    assert r.status_code == 401


def test_agent_token_expires_quickly(h):
    _, at = agent_token(h)
    h.clock.advance(121)
    r = h.client.get("/records", headers={"Authorization": f"Bearer {at['access_token']}",
                                          "X-Device-Id": "agent-runtime-01"})
    assert r.status_code == 401
