import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.evidence_manager import EvidenceManager
from models.attack_surface import DOMAIN, IP, PORT, AttackSurface, SurfaceAsset
from models.evidence import PORT as EVIDENCE_PORT
from models.evidence import RECON, SECRET, VULNERABILITY

CONFIG = {"evidence": {"fingerprinting": True, "deduplication": True, "fingerprint_algorithm": "sha256"}}


def _surface(target="example.com"):
    domain = SurfaceAsset(id="domain:example.com", type=DOMAIN, value=target, exposure=100, criticality=50)
    ip = SurfaceAsset(id="ip:1.2.3.4", type=IP, value="1.2.3.4", parent="domain:example.com")
    port = SurfaceAsset(id="port:443", type=PORT, value="443", parent="ip:1.2.3.4")
    return AttackSurface(target=target, assets=[domain, ip, port])


def test_build_always_includes_a_recon_evidence_for_the_target():
    manager = EvidenceManager(CONFIG)
    evidence = manager.build("example.com")

    assert any(item.type == RECON and item.location == "example.com" for item in evidence)


def test_build_maps_port_asset_to_port_evidence():
    manager = EvidenceManager(CONFIG)
    evidence = manager.build("example.com", attack_surface=_surface())

    assert any(item.type == EVIDENCE_PORT for item in evidence)


def test_sub_asset_evidence_rolls_up_to_the_domain():
    """Item 16 - a PORT evidence item under an IP under a DOMAIN still reports the
    DOMAIN's value as its related_asset."""
    manager = EvidenceManager(CONFIG)
    evidence = manager.build("example.com", attack_surface=_surface())

    port_evidence = next(item for item in evidence if item.type == EVIDENCE_PORT)
    assert port_evidence.related_asset == "example.com"


def test_secret_intelligence_produces_secret_evidence():
    manager = EvidenceManager(CONFIG)
    evidence = manager.build(
        "example.com",
        secret_intelligence={"secrets": [{"type": "API_KEY", "location": "HTML:5", "confidence": 0.8}]},
    )

    assert any(item.type == SECRET and item.location == "HTML:5" for item in evidence)


def test_vulnerability_matches_produce_vulnerability_evidence():
    manager = EvidenceManager(CONFIG)
    evidence = manager.build(
        "example.com",
        vulnerability_matches=[
            {"asset": "example.com", "technology": "Nginx", "cve_id": "CVE-2021-23017", "confidence": 0.9}
        ],
    )

    assert any(item.type == VULNERABILITY for item in evidence)


def test_ids_are_sequential_and_zero_padded():
    manager = EvidenceManager(CONFIG)
    evidence = manager.build("example.com", attack_surface=_surface())

    assert [item.id for item in evidence] == [f"E-{i:03d}" for i in range(1, len(evidence) + 1)]


def test_deduplication_collapses_identical_evidence():
    """Item 22/23 - the same secret reported twice at the same location fingerprints
    identically and becomes one evidence item."""
    manager = EvidenceManager(CONFIG)
    duplicate_secrets = {
        "secrets": [
            {"type": "API_KEY", "location": "HTML:5", "confidence": 0.8},
            {"type": "API_KEY", "location": "HTML:5", "confidence": 0.8},
        ]
    }

    evidence = manager.build("example.com", secret_intelligence=duplicate_secrets)

    secret_items = [item for item in evidence if item.type == SECRET]
    assert len(secret_items) == 1


def test_combine_merges_two_evidence_lists_without_duplicating():
    manager = EvidenceManager(CONFIG)
    first = manager.build("example.com", attack_surface=_surface())
    second = manager.build("example.com", attack_surface=_surface())

    combined = manager.combine(first, second)

    assert len(combined) == len(first)


def test_deduplication_disabled_keeps_every_occurrence():
    config = {"evidence": {"fingerprinting": True, "deduplication": False}}
    manager = EvidenceManager(config)
    duplicate_secrets = {
        "secrets": [
            {"type": "API_KEY", "location": "HTML:5", "confidence": 0.8},
            {"type": "API_KEY", "location": "HTML:5", "confidence": 0.8},
        ]
    }

    evidence = manager.build("example.com", secret_intelligence=duplicate_secrets)

    assert len([item for item in evidence if item.type == SECRET]) == 2
