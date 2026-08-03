"""Ders 47 item 5 - Health Endpoint. Public, no auth - a load balancer/orchestrator
health check must never need a token."""

from __future__ import annotations

from fastapi import APIRouter

API_VERSION = "1.0.0"

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": API_VERSION}
