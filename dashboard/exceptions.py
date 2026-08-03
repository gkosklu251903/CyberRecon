"""Ders 47 item 15 - the standard error format.

    {"error": "ValidationError", "message": "Invalid target", "request_id": "..."}

Every failure - a raised HTTPException, a Pydantic validation error, or an unhandled
exception - comes back through exactly one of these three handlers, so a client only
ever has to parse one error shape regardless of what went wrong.
"""

from __future__ import annotations

from fastapi import FastAPI, status
from fastapi.exceptions import RequestValidationError
from fastapi.requests import Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.logger import error as log_error
from dashboard.schemas.common import ErrorResponse


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    payload = ErrorResponse(
        error=exc.__class__.__name__, message=str(exc.detail), request_id=_request_id(request)
    )
    return JSONResponse(status_code=exc.status_code, content=payload.model_dump())


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    payload = ErrorResponse(
        error="ValidationError", message=str(exc.errors()), request_id=_request_id(request)
    )
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content=payload.model_dump())


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    log_error(f"Unhandled API exception on {request.method} {request.url.path}: {exc}")
    payload = ErrorResponse(error=exc.__class__.__name__, message=str(exc), request_id=_request_id(request))
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload.model_dump())


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
