"""Ders 47 item 18's standard API Response envelope, and item 15's error shape.

    {"status": "success", "message": "Workflow started", "data": {}, "metadata": {}}
    {"error": "ValidationError", "message": "Invalid target", "request_id": "..."}

Every router builds its success payloads through `StandardResponse` and never
constructs the error shape itself - dashboard/exceptions.py's handlers are the only
place `ErrorResponse` gets built, so every failure (validation, auth, not-found,
unhandled) comes back in exactly the same shape.
"""

from __future__ import annotations

from typing import Any, Dict, Generic, Optional, TypeVar

from pydantic import BaseModel, Field

DataT = TypeVar("DataT")


class StandardResponse(BaseModel, Generic[DataT]):
    status: str = "success"
    message: str = ""
    data: Optional[DataT] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def ok(
        cls, data: Any = None, message: str = "", metadata: Optional[Dict[str, Any]] = None
    ) -> "StandardResponse":
        return cls(status="success", message=message, data=data, metadata=metadata or {})


class ErrorResponse(BaseModel):
    error: str
    message: str
    request_id: Optional[str] = None
