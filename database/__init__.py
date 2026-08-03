"""Ders 49 - Database & Persistence Layer.

    CyberRecon -> SQLAlchemy ORM -> PostgreSQL (prod) / SQLite (dev, test) -> Alembic

The rest of the codebase (dashboard/, core/) reaches this package through
`database.services`, never `database.repositories` or `database.models` directly - see
database/services/__init__.py's module docstring for why.
"""

from __future__ import annotations
