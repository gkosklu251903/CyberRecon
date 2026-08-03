from database.services import evidence_service, plugin_service, report_service, scan_service, workflow_service


def test_scan_service_lifecycle():
    created = scan_service.create_scan("scan-1", "https://example.com")
    assert created["status"] == "queued"
    assert created["target_id"] is not None

    completed = scan_service.mark_completed(
        "scan-1",
        risk_level="Critical",
        total_risk_score=90,
        summary={"findings": []},
        report_json_path="/tmp/r.json",
        report_html_path="/tmp/r.html",
        report_pdf_path="/tmp/r.pdf",
    )
    assert completed["status"] == "completed"
    assert completed["risk_level"] == "Critical"
    assert completed["duration_seconds"] >= 0

    fetched = scan_service.get_scan("scan-1")
    assert fetched["total_risk_score"] == 90

    assert scan_service.list_scans() == [fetched]

    stats = scan_service.stats()
    assert stats["targets_scanned"] == 1
    assert stats["severity_counts"]["Critical"] == 1
    assert stats["active_count"] == 0

    assert scan_service.delete_scan("scan-1") is True
    assert scan_service.get_scan("scan-1") is None


def test_scan_service_mark_failed_and_cancelled():
    scan_service.create_scan("scan-2", "example.com")
    failed = scan_service.mark_failed("scan-2", "boom")
    assert failed["status"] == "failed"
    assert failed["error"] == "boom"

    scan_service.create_scan("scan-3", "example.com")
    assert scan_service.mark_cancelled("scan-3") is True
    assert scan_service.get_scan("scan-3")["status"] == "cancelled"
    # Already terminal - cancelling again is a no-op, not an error.
    assert scan_service.mark_cancelled("scan-3") is False


def test_report_service_records_one_row_per_format():
    scan_service.create_scan("scan-4", "example.com")

    report_service.record_report("scan-4", "json", "/tmp/r.json")
    report_service.record_report("scan-4", "html", "/tmp/r.html")
    # Re-recording the same (scan, format) upserts rather than duplicating.
    report_service.record_report("scan-4", "json", "/tmp/r-v2.json")

    reports = report_service.list_reports_for_scan("scan-4")
    assert {r["format"] for r in reports} == {"json", "html"}
    assert next(r for r in reports if r["format"] == "json")["path"] == "/tmp/r-v2.json"


def test_evidence_service_records_and_filters():
    scan_service.create_scan("scan-5", "example.com")
    items = [
        {
            "id": "E-001",
            "type": "RECON",
            "source": "ATTACK_SURFACE_ENGINE",
            "location": "example.com",
            "description": "discovered",
            "confidence": 1.0,
            "metadata": {},
        },
        {
            "id": "E-002",
            "type": "SECRET",
            "source": "SECRET_ENGINE",
            "location": "/config.js",
            "description": "API key found",
            "confidence": 0.8,
            "metadata": {"severity": "High"},
        },
    ]

    assert evidence_service.record_evidence("scan-5", items) == 2

    all_rows = evidence_service.list_evidence(scan_id="scan-5")
    assert len(all_rows) == 2

    secrets = evidence_service.list_evidence(type_="SECRET")
    assert len(secrets) == 1
    assert secrets[0]["severity"] == "High"
    assert secrets[0]["source_id"] == "E-002"
    assert secrets[0]["id"] != "E-002"  # real DB id, not the per-scan EvidenceManager id
    assert secrets[0]["target"] == "example.com"


def test_plugin_service_sync_and_override():
    plugin_service.sync_catalog([{"name": "dns", "version": "1.0.0", "category": "dns", "enabled": True}])
    assert plugin_service.get_enabled_overrides() == {"dns": True}

    plugin_service.set_enabled("dns", False)
    assert plugin_service.get_enabled_overrides() == {"dns": False}

    # Re-syncing (as if the process restarted and PluginManager re-read the YAML)
    # must not clobber the persisted override.
    plugin_service.sync_catalog([{"name": "dns", "version": "1.0.1", "category": "dns", "enabled": True}])
    assert plugin_service.get_enabled_overrides() == {"dns": False}

    assert plugin_service.set_enabled("unknown", True) is None


def test_workflow_service_upsert_and_history():
    workflow_service.upsert_from_state(
        "wf-1", "example.com", "RUNNING", 40.0, started_at="2026-01-01T00:00:00+00:00"
    )
    workflow_service.upsert_from_state(
        "wf-1",
        "example.com",
        "COMPLETED",
        100.0,
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:05:00+00:00",
    )

    workflow = workflow_service.get_workflow("wf-1")
    assert workflow["status"] == "COMPLETED"
    assert workflow["progress"] == 100.0
    assert workflow["finished_at"] is not None

    # upsert, not insert - re-running the same id never creates a second row.
    assert len(workflow_service.list_workflows()) == 1
