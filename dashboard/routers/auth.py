"""Ders 47 item 4 - Authentication. POST /auth/login issues a JWT Bearer token; every
other router's protected routes verify it via dashboard/dependencies.get_current_user.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from dashboard.config import load_api_config
from dashboard.dependencies import get_current_user
from dashboard.schemas.auth import LoginRequest, TokenResponse, UserInfo
from dashboard.schemas.common import StandardResponse
from dashboard.security.jwt import create_access_token
from dashboard.security.users import User, authenticate

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=StandardResponse)
async def login(payload: LoginRequest) -> StandardResponse:
    config = load_api_config()
    user = authenticate(config, payload.username, payload.password)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    token = create_access_token(config, user.username, user.role)
    token_response = TokenResponse(access_token=token, role=user.role)
    return StandardResponse.ok(data=token_response.model_dump(), message="Login successful.")


@router.get("/me", response_model=StandardResponse)
async def me(user: User = Depends(get_current_user)) -> StandardResponse:
    return StandardResponse.ok(data=UserInfo(username=user.username, role=user.role).model_dump())
