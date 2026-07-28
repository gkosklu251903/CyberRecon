from __future__ import annotations

from models.scan_context import ScanContext
from scanners.http_client import HTTPClient
from scanners.parser import HTMLParser


def build_context(target: str, client: HTTPClient) -> ScanContext:
    """Fetch the target once and build the shared ScanContext every analyzer step reads from."""
    response, elapsed = client.get(target)
    parser = HTMLParser(response.text)
    return ScanContext(
        target=target,
        http=response,
        parser=parser,
        raw_headers=dict(response.headers),
        elapsed=elapsed,
    )
