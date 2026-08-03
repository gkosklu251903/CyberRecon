from dashboard.security.passwords import verify_password
from database.repositories.plugin import PluginRepository
from database.repositories.user import UserRepository
from database.repositories.workflow import WorkflowRepository
from database.seed import run_seed


def test_run_seed_creates_admin_default_workflow_and_plugins(db_session):
    result = run_seed()

    assert result["admin_user"]["username"] == "admin"
    assert result["admin_user"]["role"] == "ADMIN"
    assert result["default_workflow"] == {"id": "default", "status": "NOT_STARTED"}
    assert result["plugins_seeded"] > 0

    admin = UserRepository(db_session).get_by_username("admin")
    assert admin is not None
    # The seeded hash is config/api.yaml's real admin hash, so it verifies the same
    # "changeme" seed password dashboard/security/users.py's JWT login already accepts.
    assert verify_password("changeme", admin.password_hash)

    workflow = WorkflowRepository(db_session).get_by_id("default")
    assert workflow is not None
    assert workflow.target is None

    assert len(PluginRepository(db_session).list()) == result["plugins_seeded"]


def test_run_seed_is_idempotent(db_session):
    run_seed()
    run_seed()

    assert len(UserRepository(db_session).list()) == 1
    assert len(WorkflowRepository(db_session).list()) == 1
    plugin_count = len(PluginRepository(db_session).list())
    run_seed()
    assert len(PluginRepository(db_session).list()) == plugin_count
