import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.evidence_chain import EvidenceChain
from models.evidence import PORT, RECON, SECRET, SERVICE, VULNERABILITY, Evidence


def _evidence(id_, evidence_type, asset, timestamp="2026-01-01T00:00:00Z"):
    return Evidence(
        id=id_,
        type=evidence_type,
        source="TEST",
        location="loc",
        description=f"{evidence_type} evidence",
        confidence=1.0,
        related_asset=asset,
        timestamp=timestamp,
    )


def test_chain_links_evidence_in_type_rank_order():
    """Item 3's worked example: Port -> Service -> ... links lower-rank evidence to the
    next-higher-rank evidence on the same asset."""
    chain = EvidenceChain()
    evidence = [
        _evidence("E-002", SERVICE, "example.com"),
        _evidence("E-001", PORT, "example.com"),
        _evidence("E-003", SECRET, "example.com"),
    ]

    links = chain.build(evidence)

    assert [(link.source, link.target) for link in links] == [("E-001", "E-002"), ("E-002", "E-003")]


def test_evidence_on_different_assets_are_not_linked():
    chain = EvidenceChain()
    evidence = [_evidence("E-001", PORT, "a.example.com"), _evidence("E-002", PORT, "b.example.com")]

    links = chain.build(evidence)

    assert links == []


def test_single_evidence_item_produces_no_links():
    chain = EvidenceChain()

    links = chain.build([_evidence("E-001", RECON, "example.com")])

    assert links == []


def test_ties_in_rank_fall_back_to_timestamp_order():
    chain = EvidenceChain()
    evidence = [
        _evidence("E-002", VULNERABILITY, "example.com", timestamp="2026-01-01T00:00:02Z"),
        _evidence("E-001", VULNERABILITY, "example.com", timestamp="2026-01-01T00:00:01Z"),
    ]

    links = chain.build(evidence)

    assert links[0].source == "E-001"
    assert links[0].target == "E-002"


def test_graph_returns_nodes_and_edges():
    chain = EvidenceChain()
    evidence = [_evidence("E-001", PORT, "example.com"), _evidence("E-002", SERVICE, "example.com")]

    graph = chain.graph(evidence)

    assert len(graph["nodes"]) == 2
    assert len(graph["edges"]) == 1
    assert graph["edges"][0]["relationship"] == "leads_to"
