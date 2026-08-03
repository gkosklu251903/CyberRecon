"""Ders 47 item 4 - the FastAPI auth dependency every management endpoint requires.

    Authorization: Bearer <jwt>        (item 4's JWT/Bearer path)
    X-API-Key: <key>                    (item 4's optional API Key path)

By default every route besides /health, /auth/login, and the OpenAPI docs requires one
of the two above, resolving to a `User` with a role (item 4's ADMIN/ANALYST/VIEWER).
`require_role(minimum)` is the per-route gate on top of that.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from dashboard.config import load_api_config
from dashboard.security.jwt import TokenError, decode_access_token
from dashboard.security.roles import ROLE_VIEWER, has_at_least
from dashboard.security.users import User

_bearer_scheme = HTTPBearer(auto_error=False)

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated.",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> User:
    config = load_api_config()

    if credentials is not None:
        try:
            claims = decode_access_token(config, credentials.credentials)
        except TokenError as error:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid or expired token: {error}"
            ) from error
        return User(username=claims.get("sub", ""), role=claims.get("role", ROLE_VIEWER))

    api_key_config = config.get("security", {}).get("api_keys", {})
    if x_api_key and api_key_config.get("enabled", False):
        for entry in api_key_config.get("keys", []):
            if entry.get("key") == x_api_key:
                return User(username=f"api-key:{x_api_key[:6]}", role=entry.get("role", ROLE_VIEWER))

    raise _UNAUTHORIZED


def require_role(minimum: str):
    """Item 4's role gate - `Depends(require_role(ROLE_ANALYST))` etc."""

    def _dependency(user: User = Depends(get_current_user)) -> User:
        if not has_at_least(user.role, minimum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role {minimum} or higher."
            )
        return user

    return _dependency
