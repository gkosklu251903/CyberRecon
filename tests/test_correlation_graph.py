import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.correlation.correlation_graph import CorrelationGraphBuilder
from models.asset_relationship import AssetRelationship
from models.correlation_result import CorrelationResult
from models.finding_lifecycle import STATUS_PERSISTENT, FindingLifecycle


def _result():
    correlation = AssetRelationship(
        type="SAME_ASSET",
        label="same asset",
        confidence=1.0,
        weight=1.0,
        finding_titles=["Missing CSP", "Missing HSTS"],
    )
    return CorrelationResult(
        asset="example.com",
        findings=[
            {"title": "Missing CSP", "category": "Header", "severity": "Low"},
            {"title": "Missing HSTS", "category": "Header", "severity": "Medium"},
        ],
        correlations=[correlation],
        correlation_score=30,
        priority="LOW",
        historical_summary={"new": 2, "active": 0, "persistent": 0},
    )


def test_build_creates_asset_finding_and_correlation_nodes():
    builder = CorrelationGraphBuilder()
    graph = builder.build([_result()])

    node_ids = {node["id"] for node in graph["nodes"]}
    assert "asset:example.com" in node_ids
    assert "finding:Missing CSP" in node_ids
    assert "finding:Missing HSTS" in node_ids
    assert "correlation:example.com:SAME_ASSET" in node_ids


def test_build_links_asset_to_findings_and_correlation():
    builder = CorrelationGraphBuilder()
    graph = builder.build([_result()])

    relationships = {(edge["source"], edge["relationship"], edge["target"]) for edge in graph["edges"]}
    assert ("asset:example.com", "has_finding", "finding:Missing CSP") in relationships
    assert ("asset:example.com", "correlated_by", "correlation:example.com:SAME_ASSET") in relationships
    assert ("finding:Missing CSP", "participates_in", "correlation:example.com:SAME_ASSET") in relationships


def test_build_with_no_results_is_empty():
    builder = CorrelationGraphBuilder()
    graph = builder.build([])

    assert graph == {"nodes": [], "edges": []}


def test_timeline_reads_directly_off_lifecycle_fields():
    builder = CorrelationGraphBuilder()
    lifecycle = FindingLifecycle(
        fingerprint="Header::Missing CSP",
        target="example.com",
        title="Missing CSP",
        category="Header",
        severity="Low",
        first_seen="t0",
        last_seen="t2",
        status=STATUS_PERSISTENT,
        occurrences=3,
        scan_ids=["s0", "s1", "s2"],
    )

    timeline = builder.timeline([lifecycle])

    assert timeline == [
        {
            "title": "Missing CSP",
            "category": "Header",
            "status": STATUS_PERSISTENT,
            "first_seen": "t0",
            "last_seen": "t2",
            "scan_ids": ["s0", "s1", "s2"],
        }
    ]
