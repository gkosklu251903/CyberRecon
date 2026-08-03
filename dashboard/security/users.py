"""Ders 47's user store - config/api.yaml's `security.users` list (item 4's roles),
loaded fresh on every authentication attempt so an admin editing the YAML doesn't
require an API restart. No database: the same "small, static, YAML-defined" scale this
lesson's seed data needs, consistent with how config/plugins.yaml's per-plugin entries
already work.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from dashboard.security.passwords import verify_password
from dashboard.security.roles import ROLE_VIEWER


@dataclass
class User(object):
    username: str
    role: str

    def to_dict(self) -> Dict[str, Any]:
        return {"username": self.username, "role": self.role}


def load_users(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return config.get("security", {}).get("users", [])


def authenticate(config: Dict[str, Any], username: str, password: str) -> Optional[User]:
    """Item 4's login check - returns None on any failure (unknown user, wrong
    password, malformed entry) without distinguishing which, so a login response never
    leaks whether a username exists."""
    for entry in load_users(config):
        if entry.get("username") != username:
            continue
        password_hash = entry.get("password_hash", "")
        if verify_password(password, password_hash):
            return User(username=username, role=entry.get("role", ROLE_VIEWER))
        return None
    return None


def find_user(config: Dict[str, Any], username: str) -> Optional[User]:
    for entry in load_users(config):
        if entry.get("username") == username:
            return User(username=username, role=entry.get("role", ROLE_VIEWER))
    return None
