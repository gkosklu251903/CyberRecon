import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.secret_engine import SecretIntelligenceEngine
from models.attack_surface import WEB_APP, AttackSurface, SurfaceAsset

CONFIG = {
    "enabled": True,
    "detection": {
        "entropy": True,
        "context_analysis": True,
        "entropy_threshold": 0.55,
        "context_keywords": ["authorization", "bearer", "api_key", "password", ".env"],
        "max_js_files": 15,
    },
    "masking": {
        "enabled": True,
        "visible_prefix": 4,
        "visible_suffix": 4,
        "full_redact_types": ["PRIVATE_KEY", "SSH_KEY"],
    },
    "fingerprint": {"algorithm": "sha256"},
    "confidence": {
        "minimum": 0.30,
        "pattern_strength": {"specific": 0.85, "structural": 0.70, "generic": 0.35},
        "context_boost": 0.15,
        "entropy_boost": 0.15,
        "source_boost": {"environment_file": 0.10, "config": 0.08, "header": 0.05},
        "confidence_bands": [
            {"min": 0.75, "label": "HIGH"},
            {"min": 0.45, "label": "MEDIUM"},
            {"min": 0.0, "label": "LOW"},
        ],
    },
    "severity_by_type": {
        "API_KEY": "CRITICAL",
        "PASSWORD": "HIGH",
        "GENERIC_SECRET": "LOW",
    },
    "severity_downgrade_on_low_confidence": True,
    "risk_weights": {"severity": 35, "confidence": 25, "exposure": 20, "criticality": 20},
    "risk_bands": [
        {"min": 80, "priority": "CRITICAL"},
        {"min": 60, "priority": "HIGH"},
        {"min": 35, "priority": "MEDIUM"},
        {"min": 0, "priority": "LOW"},
    ],
}


def test_detect_returns_masked_secrets_never_raw_values():
    engine = SecretIntelligenceEngine(config=CONFIG)

    result = engine.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    assert len(result["secrets"]) == 1
    secret = result["secrets"][0]
    assert secret["status"] == "POTENTIAL"
    assert "sk-example-secret-123456789" not in secret["masked_value"]
    assert secret["masked_value"] == "sk-e...6789"


def test_detect_deduplicates_the_same_secret_across_sources():
    """Item 5's worked example: the same API key in two files becomes one candidate."""
    engine = SecretIntelligenceEngine(config=CONFIG)
    evidence = {
        "html": 'API_KEY="sk-example-secret-123456789"',
        "javascript": {"config.js": 'API_KEY="sk-example-secret-123456789"'},
    }

    result = engine.detect(evidence)

    assert result["summary"]["total_candidates"] == 1
    assert result["duplicate_count"] == 1


def test_low_confidence_matches_are_filtered_below_minimum():
    config = {**CONFIG, "confidence": {**CONFIG["confidence"], "minimum": 0.99}}
    engine = SecretIntelligenceEngine(config=config)

    result = engine.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    assert result["secrets"] == []


def test_credential_pair_is_reported_separately_from_secrets():
    engine = SecretIntelligenceEngine(config=CONFIG)

    result = engine.detect({"html": "username=admin\npassword=SuperSecretPass1\n"})

    assert len(result["credentials"]) == 1
    assert result["credentials"][0]["username"] == "admin"
    assert "SuperSecretPass1" not in result["credentials"][0]["secret_value"]


def test_correlate_risk_uses_web_app_exposure_and_criticality():
    """Item 18/19's worked example: the same secret scores higher risk on a more exposed/
    critical asset."""
    engine = SecretIntelligenceEngine(config=CONFIG)
    result = engine.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    high_value_asset = AttackSurface(
        target="admin.example.com",
        assets=[
            SurfaceAsset(
                id="WEB_APP:admin", type=WEB_APP, value="admin.example.com", exposure=95, criticality=90
            )
        ],
    )
    low_value_asset = AttackSurface(
        target="dev.example.com",
        assets=[
            SurfaceAsset(id="WEB_APP:dev", type=WEB_APP, value="dev.example.com", exposure=30, criticality=20)
        ],
    )

    high_result = engine.correlate_risk(result, high_value_asset)
    low_result = engine.correlate_risk(result, low_value_asset)

    assert high_result["secrets"][0]["risk_score"] > low_result["secrets"][0]["risk_score"]


def test_correlate_risk_without_attack_surface_uses_safe_default():
    engine = SecretIntelligenceEngine(config=CONFIG)
    result = engine.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    correlated = engine.correlate_risk(result, None)

    assert correlated["secrets"][0]["risk_score"] > 0


def test_disabled_engine_detects_nothing():
    engine = SecretIntelligenceEngine(config={**CONFIG, "enabled": False})

    result = engine.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    assert result["secrets"] == []
    assert result["summary"]["total_candidates"] == 0
