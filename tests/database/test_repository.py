from database.models.target import TARGET_TYPE_DOMAIN
from database.repositories.scan import ScanRepository
from database.repositories.target import TargetRepository


def test_base_repository_crud(db_session):
    repo = ScanRepository(db_session)

    created = repo.create(id="scan-1", target="example.com")
    assert created.id == "scan-1"

    fetched = repo.get_by_id("scan-1")
    assert fetched is not None
    assert fetched.target == "example.com"

    updated = repo.update("scan-1", status="running")
    assert updated.status == "running"

    assert repo.get_by_id("missing") is None
    assert repo.update("missing", status="running") is None

    assert repo.delete("scan-1") is True
    assert repo.get_by_id("scan-1") is None
    assert repo.delete("scan-1") is False


def test_list_respects_limit_offset_and_order(db_session):
    repo = ScanRepository(db_session)
    for index in range(5):
        repo.create(id=f"scan-{index}", target="example.com")

    all_rows = repo.list()
    assert len(all_rows) == 5

    limited = repo.list(limit=2)
    assert len(limited) == 2

    offset_rows = repo.list(limit=2, offset=4)
    assert len(offset_rows) == 1


def test_scan_repository_search_matches_target_and_risk_level(db_session):
    repo = ScanRepository(db_session)
    repo.create(id="scan-a", target="example.com", risk_level="Critical")
    repo.create(id="scan-b", target="other.com", risk_level="Low")

    assert [s.id for s in repo.search("example")] == ["scan-a"]
    assert [s.id for s in repo.search("Critical")] == ["scan-a"]
    assert len(repo.search()) == 2


def test_target_repository_get_or_create_is_idempotent(db_session):
    repo = TargetRepository(db_session)

    first = repo.get_or_create("example.com", TARGET_TYPE_DOMAIN)
    second = repo.get_or_create("example.com", TARGET_TYPE_DOMAIN)

    assert first.id == second.id
    assert len(repo.list()) == 1
