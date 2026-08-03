"""Ders 47's password hashing - PBKDF2-HMAC-SHA256, stdlib only (no new bcrypt/passlib
dependency: `hashlib.pbkdf2_hmac` is a NIST-approved KDF already vetted for exactly this
job and ships with every Python install). Never store or compare a raw password.
"""

from __future__ import annotations

import hashlib
import hmac
import os

ALGORITHM_LABEL = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 260_000


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Returns `pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>` - the iteration count
    and salt travel with the hash so a future increase in `DEFAULT_ITERATIONS` doesn't
    invalidate already-stored hashes."""
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM_LABEL}${iterations}${salt.hex()}${derived.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time comparison (hmac.compare_digest) - never a plain `==` on secret
    material."""
    try:
        algorithm, iterations_str, salt_hex, hash_hex = encoded.split("$")
        if algorithm != ALGORITHM_LABEL:
            return False
        iterations = int(iterations_str)
        salt = bytes.fromhex(salt_hex)
    except (ValueError, AttributeError):
        return False

    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived.hex(), hash_hex)
