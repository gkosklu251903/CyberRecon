"""Ders 47 item 4 - the ADMIN/ANALYST/VIEWER role vocabulary.

No pre-existing user/role concept exists anywhere else in CyberRecon (confirmed before
writing this) - these three roles are new, ranked so a dependency can express "at least
ANALYST" without listing every higher role explicitly.
"""

from __future__ import annotations

ROLE_ADMIN = "ADMIN"
ROLE_ANALYST = "ANALYST"
ROLE_VIEWER = "VIEWER"

ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER)

# Lower rank = more privileged, so `ROLE_RANK[role] <= ROLE_RANK[minimum]` reads as
# "at least as privileged as `minimum`".
ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}


def has_at_least(role: str, minimum: str) -> bool:
    return ROLE_RANK.get(role, len(ROLES)) <= ROLE_RANK.get(minimum, len(ROLES))
