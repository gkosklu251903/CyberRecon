"""Item 12's Service layer - the only part of database/ anything outside this package
should import. `dashboard/services/*.py` and `database/seed.py` call functions here
(`database.services.scan_service.create_scan(...)`, etc.); nothing outside `database/`
imports `database.repositories` or constructs a `database.session.session_scope()`
itself. Keeping that boundary means a transaction never spans code this package doesn't
own, and every table's read/write shape has exactly one place it's defined.
"""

from __future__ import annotations
