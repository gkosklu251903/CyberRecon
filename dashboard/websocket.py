from __future__ import annotations

import asyncio
from typing import Dict, Set

from fastapi import WebSocket

from dashboard import store

POLL_INTERVAL_SECONDS = 0.5
TERMINAL_STAGES = {"done", "failed", "cancelled"}


class ConnectionManager:
    """Tracks WebSocket clients per scan_id and polls dashboard.store's in-memory
    progress dict to push updates - simpler and more robust than trying to hand off
    from the scan's worker thread directly into the asyncio event loop.
    """

    def __init__(self) -> None:
        self._connections: Dict[str, Set[WebSocket]] = {}

    async def connect(self, scan_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.setdefault(scan_id, set()).add(websocket)

    def disconnect(self, scan_id: str, websocket: WebSocket) -> None:
        clients = self._connections.get(scan_id)
        if clients is not None:
            clients.discard(websocket)
            if not clients:
                self._connections.pop(scan_id, None)

    async def stream_progress(self, scan_id: str, websocket: WebSocket) -> None:
        """Sends progress updates until the scan reaches a terminal state, then closes."""
        last_payload = None
        while True:
            payload = store.get_progress(scan_id)
            if payload != last_payload:
                await websocket.send_json(payload)
                last_payload = payload
            if payload.get("stage") in TERMINAL_STAGES:
                break
            await asyncio.sleep(POLL_INTERVAL_SECONDS)


manager = ConnectionManager()
