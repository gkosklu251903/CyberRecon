import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.flag_detector import FlagDetector

CONFIG = {
    "flags": {
        "enabled": True,
        "patterns": [r"FLAG\{[^}]{1,200}\}", r"CTF\{[^}]{1,200}\}", r"HTB\{[^}]{1,200}\}"],
        "loose_pattern": r"(?i)\bflag\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-{}]{4,200})[\"']?",
        "detection": {"max_js_files": 15},
    }
}


def test_detects_bracketed_flag_pattern_in_html():
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"html": "Congrats! FLAG{secret_example_123} was here."})

    assert len(candidates) == 1
    assert candidates[0].value == "FLAG{secret_example_123}"
    assert candidates[0].pattern_name == "bracketed"


def test_detects_ctf_and_htb_style_patterns():
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"html": "CTF{abc} then HTB{def}"})

    assert {c.value for c in candidates} == {"CTF{abc}", "HTB{def}"}


def test_detects_loose_assignment_with_lower_confidence_tier():
    """Item 9's worked example: a loose `flag=value` assignment (no braces) is still
    detected, just tagged differently from a bracketed match."""
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"html": "flag=some_loose_value_here"})

    assert len(candidates) == 1
    assert candidates[0].pattern_name == "loose"


def test_bracketed_match_is_not_also_counted_as_loose():
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"html": "flag=FLAG{secret_example_123}"})

    assert len(candidates) == 1
    assert candidates[0].pattern_name == "bracketed"


def test_javascript_source_is_scanned_with_its_location():
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"javascript": {"app.js": "// FLAG{js_flag_here}"}})

    assert len(candidates) == 1
    assert candidates[0].source == "javascript"
    assert candidates[0].location == "app.js:1"


def test_no_flag_shaped_text_produces_no_candidates():
    detector = FlagDetector(CONFIG)

    candidates = detector.detect({"html": "Nothing interesting here."})

    assert candidates == []


def test_disabled_detector_returns_nothing():
    detector = FlagDetector({"flags": {"enabled": False}})

    candidates = detector.detect({"html": "FLAG{should_not_be_found}"})

    assert candidates == []
