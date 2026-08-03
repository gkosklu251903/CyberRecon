from __future__ import annotations

import hashlib
import socket
import ssl
from typing import Any, Callable, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

from core.threat_intel.base_provider import ThreatIntelProvider

CERTIFICATE_CONFIDENCE = 0.95
DEFAULT_PORT = 443

Connector = Callable[[str, int], Optional[bytes]]


class CertificateProvider(ThreatIntelProvider):
    """Extracts passive certificate intelligence over a real TLS handshake - most
    importantly the SAN list, which can reveal hostnames never seen anywhere else in the
    scan (Ders 27 items 4/9). `connector` is injectable so tests never open a socket."""

    name = "certificate_tls"

    def __init__(
        self, connector: Optional[Connector] = None, port: int = DEFAULT_PORT, timeout: float = 5.0
    ) -> None:
        self.connector = connector or self._default_connector
        self.port = port
        self.timeout = timeout

    def lookup(self, indicator: str) -> Dict[str, Any]:
        if not indicator:
            return {"confidence": 0.0}

        try:
            cert_der = self.connector(indicator, self.port)
        except Exception as exc:  # noqa: BLE001 - one unreachable host must not break the scan
            return {"errors": str(exc), "confidence": 0.0}

        if not cert_der:
            return {"confidence": 0.0}

        try:
            certificate = x509.load_der_x509_certificate(cert_der, default_backend())
        except Exception as exc:  # noqa: BLE001 - malformed cert bytes shouldn't break the scan
            return {"errors": str(exc), "confidence": 0.0}

        return {
            "common_name": self._common_name(certificate.subject),
            "issuer": self._format_name(certificate.issuer),
            "san": self._extract_san(certificate),
            "valid_from": certificate.not_valid_before_utc.isoformat(),
            "valid_until": certificate.not_valid_after_utc.isoformat(),
            "fingerprint_sha256": hashlib.sha256(cert_der).hexdigest(),
            "confidence": CERTIFICATE_CONFIDENCE,
        }

    def _default_connector(self, domain: str, port: int) -> Optional[bytes]:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=self.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                return ssock.getpeercert(binary_form=True)

    def _common_name(self, subject: x509.Name) -> Optional[str]:
        attributes = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(attributes[0].value) if attributes else None

    def _format_name(self, name: x509.Name) -> str:
        parts = []
        for attribute in name:
            oid_name = getattr(attribute.oid, "_name", None) or attribute.oid.dotted_string
            parts.append(f"{oid_name}={attribute.value}")
        return ", ".join(parts)

    def _extract_san(self, certificate: x509.Certificate) -> List[str]:
        try:
            extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        except x509.ExtensionNotFound:
            return []
        return list(extension.value.get_values_for_type(x509.DNSName))
