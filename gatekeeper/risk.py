"""Sign-in risk engine.

Rule-based on purpose: every point of risk has a named reason, so an analyst (or an
interviewer) can see exactly why a sign-in was challenged. Production systems blend
rules like these with ML models trained on sign-in telemetry.
"""

from dataclasses import dataclass, field

from . import geo as geomod
from .db import DB

WEIGHTS = {
    "leaked_credential": 40,      # password appears in a breach corpus
    "impossible_travel": 40,      # faster than a plane since last good sign-in
    "anonymous_ip": 25,           # Tor / anonymizing VPN
    "brute_force_target": 30,     # many recent failed attempts on this account
    "new_device": 20,             # device never completed a sign-in for this user
    "unfamiliar_location": 15,    # country never seen for this user
    "anomalous_hours": 10,        # 00:00-05:00 local time at the sign-in location
}
MEDIUM_THRESHOLD = 25
HIGH_THRESHOLD = 70  # one strong signal + one weak one = step-up, not block
MAX_SPEED_KMH = 900   # roughly a commercial jet
MIN_DISTANCE_KM = 500  # ignore GeoIP noise between nearby cities
BRUTE_FORCE_WINDOW = 15 * 60
BRUTE_FORCE_COUNT = 5


@dataclass
class RiskResult:
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)


def level_for(score: int) -> str:
    if score >= HIGH_THRESHOLD:
        return "high"
    if score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"


def assess_signin(db: DB, *, user_id: int, ip: str, geo: geomod.Geo, dev: str,
                  now: float, password_breached: bool) -> RiskResult:
    reasons: list[str] = []

    if password_breached:
        reasons.append("leaked_credential")

    successes = db.all(
        "SELECT ts, country, lat, lon FROM signins WHERE user_id=? AND outcome='success' ORDER BY ts DESC",
        (user_id,),
    )

    last = next((s for s in successes if s["lat"] is not None), None)
    if last and geo.lat is not None:
        km = geomod.distance_km(last["lat"], last["lon"], geo.lat, geo.lon)
        hours = max((now - last["ts"]) / 3600, 1 / 3600)
        if km > MIN_DISTANCE_KM and km / hours > MAX_SPEED_KMH:
            reasons.append("impossible_travel")

    if successes and geo.country not in {s["country"] for s in successes}:
        reasons.append("unfamiliar_location")

    if not db.one("SELECT 1 FROM devices WHERE user_id=? AND device_hash=?", (user_id, dev)):
        reasons.append("new_device")

    if geomod.is_anonymizer(ip):
        reasons.append("anonymous_ip")

    failures = db.one(
        "SELECT COUNT(*) AS n FROM signins WHERE user_id=? AND outcome='bad_password' AND ts>?",
        (user_id, now - BRUTE_FORCE_WINDOW),
    )["n"]
    if failures >= BRUTE_FORCE_COUNT:
        reasons.append("brute_force_target")

    if geo.lon is not None:
        local_hour = ((now / 3600) + geo.lon / 15) % 24  # approximate solar time
        if local_hour < 5:
            reasons.append("anomalous_hours")

    score = min(100, sum(WEIGHTS[r] for r in reasons))
    return RiskResult(score=score, level=level_for(score), reasons=reasons)


class AttackGuard:
    """Pre-authentication defenses that don't depend on one user's history."""

    SPRAY_WINDOW = 10 * 60
    SPRAY_DISTINCT_USERS = 5
    BLOCK_SECONDS = 15 * 60
    LOCKOUT_FAILURES = 10

    def __init__(self, db: DB):
        self.db = db

    def ip_blocked(self, ip: str, now: float) -> bool:
        row = self.db.one("SELECT until FROM ip_blocks WHERE ip=?", (ip,))
        return row is not None and row["until"] > now

    def detect_spray(self, ip: str, now: float) -> bool:
        """Password spray = one password tried against many accounts from one source.

        Per-account lockout can't see it (each account only gets 1-2 tries), so we
        count *distinct usernames* failing from the same IP instead.
        """
        n = self.db.one(
            "SELECT COUNT(DISTINCT username) AS n FROM signins WHERE ip=? AND outcome='bad_password' AND ts>?",
            (ip, now - self.SPRAY_WINDOW),
        )["n"]
        if n >= self.SPRAY_DISTINCT_USERS:
            self.db.run("INSERT OR REPLACE INTO ip_blocks (ip, until, reason) VALUES (?, ?, 'password_spray')",
                        (ip, now + self.BLOCK_SECONDS))
            return True
        return False

    def locked_out(self, user_id: int, ip: str, now: float) -> bool:
        """Smart lockout: lock out unfamiliar IPs only.

        A plain lockout lets an attacker lock any user out on purpose (a DoS).
        Sources the user has signed in from successfully before keep working.
        """
        failures = self.db.one(
            "SELECT COUNT(*) AS n FROM signins WHERE user_id=? AND outcome='bad_password' AND ts>?",
            (user_id, now - BRUTE_FORCE_WINDOW),
        )["n"]
        if failures < self.LOCKOUT_FAILURES:
            return False
        familiar = self.db.one("SELECT 1 FROM signins WHERE user_id=? AND ip=? AND outcome='success'",
                               (user_id, ip))
        return familiar is None
