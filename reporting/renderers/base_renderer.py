from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Union

from reporting.report_model import Report


class BaseRenderer(ABC):
    """Ders 37 item 23's renderer interface - JSONRenderer/HTMLRenderer/PDFRenderer all
    implement `render()`, and adding a future MarkdownRenderer/CSVRenderer/SARIFRenderer
    (item 22) means writing one new subclass, never touching the existing three
    (Open/Closed Principle, item 23)."""

    extension: str = ""

    @abstractmethod
    def render(self, report: Report) -> Union[str, bytes]:
        """Produce this format's payload - a `str` for text formats (JSON/HTML), `bytes`
        for binary ones (PDF)."""

    def save(self, report: Report, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.render(report)
        if isinstance(payload, bytes):
            with output_path.open("wb") as handle:
                handle.write(payload)
        else:
            with output_path.open("w", encoding="utf-8") as handle:
                handle.write(payload)
        return output_path
