"""Runtime settings. Everything security-relevant is explicit and has a safe default."""

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    db_path: str = os.getenv("GK_DB", str(ROOT / "gatekeeper.db"))
    env: str = os.getenv("GK_ENV", "dev")  # "prod" disables /docs
    issuer: str = "gatekeeper"
    audience: str = "gatekeeper-api"

    # Token lifetimes (seconds). Short access tokens limit the blast radius of a leak.
    access_ttl: int = 300
    refresh_ttl: int = 7 * 24 * 3600
    mfa_ttl: int = 300
    agent_ttl: int = 120

    # Only trust X-Forwarded-For when running behind a proxy you control.
    # If this were on without a proxy, any client could spoof its IP (and its location).
    trust_proxy: bool = os.getenv("GK_TRUST_PROXY", "0") == "1"

    # Rate limits: (requests, window seconds)
    login_rate: tuple[int, int] = (10, 60)
    api_rate: tuple[int, int] = (120, 60)

    policy_dir: str = str(ROOT / "policies")
    breached_passwords_file: str = str(ROOT / "data" / "breached_passwords.txt")
    seed_demo_data: bool = True
