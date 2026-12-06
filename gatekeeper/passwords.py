"""Password hashing and TOTP (MFA) verification."""

import hashlib
import hmac

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_ph = PasswordHasher()  # Argon2id: memory-hard, the current OWASP recommendation

# Verified against when the username doesn't exist, so a failed login takes the same
# time for real and fake users (prevents user enumeration through response timing).
DUMMY_HASH = _ph.hash("dummy-password-for-timing-equalization")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(pw_hash: str, password: str) -> bool:
    try:
        return _ph.verify(pw_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(pw_hash: str) -> bool:
    return _ph.check_needs_rehash(pw_hash)


class BreachedPasswords:
    """Stand-in for a breached-password check.

    Production would query Have I Been Pwned with k-anonymity (send only the first 5
    hex chars of the SHA-1), so the password itself never leaves the server.
    """

    def __init__(self, path: str):
        with open(path, encoding="utf-8") as f:
            self._hashes = {
                # HIBP indexes by SHA-1; this is a lookup key, not a security control.
                hashlib.sha1(line.strip().encode(), usedforsecurity=False).hexdigest()  # nosec B324 # nosemgrep
                for line in f
                if line.strip() and not line.startswith("#")
            }

    def contains(self, password: str) -> bool:
        return hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest() in self._hashes  # nosec B324 # nosemgrep


def verify_totp(secret: str, code: str, now: float, last_step: int) -> int | None:
    """Return the accepted 30s time step, or None.

    Accepts one step of clock drift either way, and rejects any step <= last_step
    so a code can't be replayed (e.g. by a shoulder-surfer or a phishing proxy).
    """
    totp = pyotp.TOTP(secret)
    current = int(now // 30)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None
