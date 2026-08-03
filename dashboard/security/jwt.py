"""Ders 47 item 4 - JWT Bearer tokens (PyJWT, HS256).

A thin wrapper, not a reimplementation - PyJWT already handles base64url encoding,
signature verification, and `exp` expiry checking correctly; this module only adds
CyberRecon's own claim shape (`sub`/`role`) and config-driven secret/algorithm/expiry.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt as pyjwt

from dashboard.config import DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES, DEFAULT_JWT_ALGORITHM, jwt_secret_key


class TokenError(Exception):
    """Raised for any invalid/expired/malformed token - callers turn this into a 401,
    never a 500."""


def create_access_token(config: Dict[str, Any], username: str, role: str) -> str:
    jwt_config = config.get("security", {}).get("jwt", {})
    algorithm = jwt_config.get("algorithm", DEFAULT_JWT_ALGORITHM)
    expire_minutes = jwt_config.get("access_token_expire_minutes", DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES)
    now = datetime.now(timezone.utc)

    claims = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=expire_minutes),
    }
    return pyjwt.encode(claims, jwt_secret_key(config), algorithm=algorithm)


def decode_access_token(config: Dict[str, Any], token: str) -> Dict[str, Any]:
    jwt_config = config.get("security", {}).get("jwt", {})
    algorithm = jwt_config.get("algorithm", DEFAULT_JWT_ALGORITHM)
    try:
        return pyjwt.decode(token, jwt_secret_key(config), algorithms=[algorithm])
    except pyjwt.PyJWTError as error:
        raise TokenError(str(error)) from error
