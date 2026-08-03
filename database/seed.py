"""Item 14's seed step: Admin kullanıcı / Varsayılan workflow / Varsayılan plugin
ayarları. Every function here is create-or-update (via each repository's own
`upsert`/get-then-create), so running this twice never duplicates a row - safe to call
from `python -m database.seed`, a fresh-install setup script, or a test fixture alike.
"""

from __future__ import annotations

from typing import Any, Dict

from dashboard.config import load_api_config
from database.models.workflow import STATUS_NOT_STARTED
from database.repositories.user import UserRepository
from database.repositories.workflow import WorkflowRepository
from database.services import plugin_service
from database.session import init_db, session_scope
from plugins.manager import PluginManager

DEFAULT_WORKFLOW_ID = "default"


def seed_admin_user() -> Dict[str, Any]:
    """Mirrors config/api.yaml's `security.users` admin entry into the `users` table.
    dashboard/security/users.py stays the actual JWT-login source (see database/models/
    user.py's module docstring) - this only makes that same account queryable and
    restart-surviving, the two are expected to always agree, never diverge."""
    api_config = load_api_config()
    for entry in api_config.get("security", {}).get("users", []):
        if entry.get("role") != "ADMIN":
            continue
        with session_scope() as session:
            user = UserRepository(session).upsert(
                entry["username"], role=entry["role"], password_hash=entry.get("password_hash", "")
            )
            return {"username": user.username, "role": user.role}
    return {}


def seed_default_workflow() -> Dict[str, Any]:
    """`id="default"` - an empty NOT_STARTED template row with no target (see
    database/models/workflow.py's module docstring), so the dashboard's Workflow page
    has something real to render before any workflow has ever actually been run."""
    with session_scope() as session:
        repo = WorkflowRepository(session)
        workflow = repo.get_by_id(DEFAULT_WORKFLOW_ID)
        if workflow is None:
            workflow = repo.create(
                id=DEFAULT_WORKFLOW_ID, target=None, status=STATUS_NOT_STARTED, progress=0.0
            )
        return {"id": workflow.id, "status": workflow.status}


def seed_plugin_settings() -> int:
    """One row per plugin config/plugins.yaml + plugins/ currently define, `enabled`
    taken from that same YAML via a fresh PluginManager - the table's initial state
    exactly mirrors what the API already reports, so seeding never changes behavior
    until someone actually calls enable/disable through it."""
    manager = PluginManager()
    manager.load_plugins()
    discovered = manager.list_plugins()
    plugin_service.sync_catalog(discovered)
    return len(discovered)


def run_seed() -> Dict[str, Any]:
    init_db()
    return {
        "admin_user": seed_admin_user(),
        "default_workflow": seed_default_workflow(),
        "plugins_seeded": seed_plugin_settings(),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_seed(), indent=2))
