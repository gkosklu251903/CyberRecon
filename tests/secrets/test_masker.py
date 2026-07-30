import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.secret_masker import REDACTED, SecretMasker
from models.secret import API_KEY, PRIVATE_KEY, SSH_KEY

CONFIG = {
    "masking": {
        "enabled": True,
        "visible_prefix": 4,
        "visible_suffix": 4,
        "full_redact_types": [PRIVATE_KEY, SSH_KEY],
    }
}


def test_mask_shows_only_configured_prefix_and_suffix():
    masker = SecretMasker(CONFIG)

    masked = masker.mask("sk-example-secret-123456789", API_KEY)

    assert masked == "sk-e...6789"
    assert "example-secret" not in masked


def test_short_values_are_fully_redacted():
    masker = SecretMasker(CONFIG)

    masked = masker.mask("abc123", API_KEY)

    assert masked == REDACTED


def test_full_redact_types_never_show_any_part_of_the_value():
    masker = SecretMasker(CONFIG)

    masked = masker.mask("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC" + "x" * 50, SSH_KEY)

    assert masked == REDACTED


def test_private_key_keeps_pem_markers_but_redacts_the_body():
    """Item 22's example: BEGIN/END markers survive, the key body does not."""
    masker = SecretMasker(CONFIG)
    raw_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"

    masked = masker.mask(raw_key, PRIVATE_KEY)

    assert masked.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert masked.endswith("-----END RSA PRIVATE KEY-----")
    assert "MIIEpAIBAAKCAQEA" not in masked


def test_disabled_masking_always_returns_redacted_placeholder():
    masker = SecretMasker({"masking": {"enabled": False}})

    assert masker.mask("sk-example-secret-123456789", API_KEY) == REDACTED
