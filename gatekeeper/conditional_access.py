"""Conditional Access: turns (who, risk, context) into allow / require_mfa / block.

Policies live in YAML (policy-as-code: reviewed in PRs, versioned, tested).
Every matching policy is evaluated and the *most restrictive* action wins, so adding
a policy can only tighten access, never loosen it by accident. If nothing matches,
the default is block (deny by default).
"""

from dataclasses import dataclass

import yaml

RANK = {"allow": 0, "require_mfa": 1, "block": 2}


@dataclass
class CADecision:
    action: str
    matched: list[str]


class ConditionalAccess:
    def __init__(self, path: str):
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f)  # safe_load: never construct arbitrary Python objects
        self.default = cfg.get("default_action", "block")
        self.policies = cfg["policies"]
        for p in self.policies:
            if p["action"] not in RANK:
                raise ValueError(f"policy {p['name']}: unknown action {p['action']}")

    @staticmethod
    def _matches(when: dict, subject: dict) -> bool:
        for key, allowed in when.items():
            value = subject.get(key)
            if isinstance(value, list):  # e.g. signals: match if any overlap
                if not set(value) & set(allowed):
                    return False
            elif value not in allowed:
                return False
        return True

    def evaluate(self, subject: dict) -> CADecision:
        matched = [p for p in self.policies if self._matches(p.get("when", {}), subject)]
        if not matched:
            return CADecision(self.default, ["<default>"])
        action = max((p["action"] for p in matched), key=RANK.__getitem__)
        return CADecision(action, [p["name"] for p in matched])
