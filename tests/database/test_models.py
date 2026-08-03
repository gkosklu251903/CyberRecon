from database.models.evidence import Evidence
from database.models.report import Report
from database.models.scan import STATUS_QUEUED, Scan
from database.models.target import TARGET_TYPE_DOMAIN, Target
from database.models.workflow import STATUS_NOT_STARTED, Workflow


def test_scan_defaults(db_session):
    scan = Scan(id="scan-1", target="example.com")
    db_session.add(scan)
    db_session.commit()

    fetched = db_session.get(Scan, "scan-1")
    assert fetched.status == STATUS_QUEUED
    assert fetched.created_at is not None
    assert fetched.risk_level is None


def test_target_relationship_to_scans(db_session):
    target = Target(host="example.com", type=TARGET_TYPE_DOMAIN)
    db_session.add(target)
    db_session.flush()

    scan = Scan(id="scan-2", target="example.com", target_id=target.id)
    db_session.add(scan)
    db_session.commit()

    db_session.refresh(target)
    assert len(target.scans) == 1
    assert target.scans[0].id == "scan-2"


def test_scan_reports_and_evidence_cascade_on_delete(db_session):
    scan = Scan(id="scan-3", target="example.com")
    db_session.add(scan)
    db_session.flush()

    db_session.add(Report(scan_id=scan.id, format="json", path="/tmp/r.json"))
    db_session.add(Evidence(scan_id=scan.id, type="RECON", confidence=1.0, details={}))
    db_session.commit()

    db_session.delete(scan)
    db_session.commit()

    assert db_session.query(Report).count() == 0
    assert db_session.query(Evidence).count() == 0


def test_workflow_defaults(db_session):
    workflow = Workflow(id="wf-1", target="example.com")
    db_session.add(workflow)
    db_session.flush()  # column defaults apply at flush time, not construction

    assert workflow.status == STATUS_NOT_STARTED
    assert workflow.progress == 0.0
