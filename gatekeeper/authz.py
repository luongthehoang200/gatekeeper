"""Authorization: RBAC + ABAC, least privilege, deny by default."""

from dataclasses import dataclass, field

import yaml


@dataclass(frozen=True)
class Principal:
    user_id: int
    username: str
    role: str
    scopes: frozenset[str]
    sid: str
    amr: tuple[str, ...]
    agent_id: str | None = None  # set when an AI agent acts on the user's behalf

    @property
    def label(self) -> str:
        return f"{self.username} via {self.agent_id}" if self.agent_id else self.username


@dataclass
class Decision:
    allowed: bool
    reason: str


@dataclass
class Resource:
    owner_id: int
    owner_manager_id: int | None


@dataclass
class Agent:
    agent_id: str
    allowed_scopes: set[str] = field(default_factory=set)


_CONDITIONS = {
    "any": lambda p, r: True,
    "self": lambda p, r: r is not None and r.owner_id == p.user_id,
    "direct_report": lambda p, r: r is not None and r.owner_manager_id == p.user_id,
}


class Authorizer:
    def __init__(self, path: str):
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        raw_roles = cfg["roles"]
        self.grants = {name: self._resolve(name, raw_roles, set()) for name in raw_roles}
        self.agents = {
            aid: Agent(aid, set(a.get("allowed_scopes", []))) for aid, a in cfg.get("agents", {}).items()
        }
        for grants in self.grants.values():
            for g in grants:
                if g["where"] not in _CONDITIONS:
                    raise ValueError(f"unknown condition {g['where']}")

    def _resolve(self, name: str, roles: dict, seen: set) -> list[dict]:
        if name in seen:
            raise ValueError(f"role inheritance cycle at {name}")
        seen = seen | {name}
        role = roles[name]
        out = list(role.get("grants", []))
        for parent in role.get("inherits", []):
            out += self._resolve(parent, roles, seen)
        return out

    def role_scopes(self, role: str) -> set[str]:
        """Every action a role could ever perform: the ceiling for its tokens."""
        return {g["action"] for g in self.grants.get(role, [])}

    def authorize(self, p: Principal, action: str, resource: Resource | None = None,
                  fields: set[str] | None = None) -> Decision:
        if action not in p.scopes:
            return Decision(False, f"token lacks scope {action}")
        for g in self.grants.get(p.role, []):
            if g["action"] != action:
                continue
            if not _CONDITIONS[g["where"]](p, resource):
                continue
            if fields and not fields <= set(g.get("fields", [])):
                continue
            if g.get("require_mfa") and "mfa" not in p.amr:
                return Decision(False, f"{action} requires MFA")
            return Decision(True, f"grant {p.role}:{action}:{g['where']}")
        return Decision(False, f"no grant for {p.role} to {action}")
