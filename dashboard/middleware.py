"""Ders 47 item 14 - Middleware.

    Request -> Middleware -> Router -> Response

Stamps every request/response pair with a request id (also used by
dashboard/exceptions.py's error envelope, item 15), times it, and logs
method/path/status/duration - all in one pass so a slow or failing request is visible in
the log without needing to instrument every router individually.
"""

from __future__ import annotations

import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.types import ASGIApp

from core.logger import info as log_info

REQUEST_ID_HEADER = "X-Request-ID"


class RequestContextMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, logging_enabled: bool = True) -> None:
        super().__init__(app)
        self.logging_enabled = logging_enabled

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get(REQUEST_ID_HEADER) or uuid.uuid4().hex
        request.state.request_id = request_id

        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000

        response.headers[REQUEST_ID_HEADER] = request_id
        response.headers["X-Response-Time-Ms"] = f"{duration_ms:.1f}"

        if self.logging_enabled:
            log_info(
                f"{request.method} {request.url.path} -> {response.status_code} "
                f"({duration_ms:.1f}ms) [{request_id}]"
            )
        return response
