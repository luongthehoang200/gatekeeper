"""Terminal dashboard: risky sign-ins, blocked requests, and what triggered them.

Usage: python -m gatekeeper.dashboard [path/to/gatekeeper.db]
"""

import json
import sys
from collections import Counter
from datetime import datetime, timezone

from .config import Settings
from .db import DB

RED, YEL, GRN, DIM, BOLD, END = "\033[31m", "\033[33m", "\033[32m", "\033[2m", "\033[1m", "\033[0m"
COLOR = {"high": RED, "medium": YEL, "low": GRN, "blocked": RED, "mfa_required": YEL, "success": GRN,
         "bad_password": DIM}


def _t(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


def render(db: DB, limit: int = 15) -> str:
    out = [f"{BOLD}== Recent sign-ins =={END}",
           f"{'time':8}  {'user':7} {'from':18} {'risk':10} {'outcome':13} reasons"]
    for r in db.all("SELECT * FROM signins ORDER BY id DESC LIMIT ?", (limit,)):
        risk = f"{r['risk_level'] or '-'}({r['risk_score']})" if r["risk_level"] else "-"
        c1, c2 = COLOR.get(r["risk_level"], ""), COLOR.get(r["outcome"], "")
        reasons = ", ".join(json.loads(r["reasons"])) if r["reasons"] else ""
        out.append(f"{_t(r['ts']):8}  {r['username'][:7]:7} {(r['city'] or '?') + ' ' + r['ip']:18.18} "
                   f"{c1}{risk:10}{END} {c2}{r['outcome']:13}{END} {reasons}")

    counts = Counter(r["event"] for r in db.all("SELECT event FROM audit"))
    out.append(f"\n{BOLD}== Security events =={END}")
    for event in ("password_spray_detected", "sessions_revoked", "refresh_token_reuse",
                  "token_replay_detected", "authz_denied", "token_rejected", "mfa_failed",
                  "token_exchange", "signin_success"):
        if counts.get(event):
            out.append(f"  {event:26} {counts[event]}")

    denied = db.all("SELECT actor, detail FROM audit WHERE event='authz_denied' ORDER BY id DESC LIMIT 8")
    if denied:
        out.append(f"\n{BOLD}== Recent authorization denials =={END}")
        for d in denied:
            det = json.loads(d["detail"])
            out.append(f"  {d['actor']:24} {det['action']:16} {det['reason']}")

    blocks = db.all("SELECT * FROM ip_blocks")
    if blocks:
        out.append(f"\n{BOLD}== Blocked IPs =={END}")
        out += [f"  {b['ip']:16} {b['reason']}" for b in blocks]
    return "\n".join(out)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else Settings().db_path
    print(render(DB(path)))
