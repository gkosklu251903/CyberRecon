from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable, List

TARGET_COLUMN_NAMES = ("target", "host", "url")


def load_targets(raw_args: Iterable[str]) -> List[str]:
    """Resolve CLI positional args into a flat, deduped list of target strings.

    Each arg is either a literal target (hostname/URL) or a path to a .txt/.csv
    file containing one target per line/row.
    """
    targets: List[str] = []
    for arg in raw_args:
        path = Path(arg)
        if path.is_file() and path.suffix.lower() in {".txt", ".csv"}:
            targets.extend(_load_from_file(path))
        else:
            stripped = arg.strip()
            if stripped:
                targets.append(stripped)
    return _dedupe(targets)


def _load_from_file(path: Path) -> List[str]:
    if path.suffix.lower() == ".csv":
        return _load_csv(path)
    return _load_txt(path)


def _load_txt(path: Path) -> List[str]:
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entries.append(stripped)
    return entries


def _load_csv(path: Path) -> List[str]:
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    if not rows:
        return []

    header = [cell.strip().lower() for cell in rows[0]]
    col_index = 0
    data_rows = rows
    for name in TARGET_COLUMN_NAMES:
        if name in header:
            col_index = header.index(name)
            data_rows = rows[1:]
            break

    entries = []
    for row in data_rows:
        if len(row) > col_index:
            value = row[col_index].strip()
            if value and not value.startswith("#"):
                entries.append(value)
    return entries


def _dedupe(items: Iterable[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result
