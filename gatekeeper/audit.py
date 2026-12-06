"""Audit log: one structured event per security decision.

Written to SQLite (for the dashboard) and to stdout as JSON lines (for a SIEM to
ingest). Never log secrets: callers pass only identifiers and decisions.
"""

import json
import logging

from .clock import Clock
from .db import DB

log = logging.getLogger("gatekeeper.audit")


class Audit:
    def __init__(self, db: DB, clock: Clock):
        self.db, self.clock = db, clock

    def __call__(self, event: str, actor: str | None = None, ip: str | None = None, **detail) -> None:
        ts = self.clock.now()
        body = json.dumps(detail, default=str, sort_keys=True)
        self.db.run("INSERT INTO audit (ts, event, actor, ip, detail) VALUES (?,?,?,?,?)",
                    (ts, event, actor, ip, body))
        log.info(json.dumps({"ts": ts, "event": event, "actor": actor, "ip": ip, **detail}, default=str))
