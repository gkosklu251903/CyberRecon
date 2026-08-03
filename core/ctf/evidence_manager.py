from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.secrets.secret_fingerprint import compute as compute_fingerprint
from models import attack_surface as surface_types
from models.attack_surface import AttackSurface, SurfaceAsset
from models.evidence import (
    CREDENTIAL,
    ENDPOINT,
    FLAG,
    PORT,
    PRIVILEGE_ESCALATION,
    RECON,
    SECRET,
    SERVICE,
    SOURCE_ATTACK_SURFACE_ENGINE,
    SOURCE_FLAG_DETECTOR,
    SOURCE_PRIVILEGE_ENGINE,
    SOURCE_SECRET_ENGINE,
    SOURCE_VULNERABILITY_ENGINE,
    TECHNOLOGY,
    VULNERABILITY,
    Evidence,
)

CTF_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "ctf.yaml"

# Ders 38 asset type -> Ders 41 evidence type. WEB_APP is deliberately absent - it's a
# synthetic mirror of the DOMAIN asset (core/attack_surface/asset_manager.py always
# creates exactly one per domain), and reporting it too would double the RECON evidence
# for the same host.
ASSET_TYPE_TO_EVIDENCE_TYPE = {
    surface_types.DOMAIN: RECON,
    surface_types.SUBDOMAIN: RECON,
    surface_types.IP: RECON,
    surface_types.PORT: PORT,
    surface_types.SERVICE: SERVICE,
    surface_types.TECHNOLOGY: TECHNOLOGY,
    surface_types.API: ENDPOINT,
    surface_types.ENDPOINT: ENDPOINT,
}


def load_ctf_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/ctf.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults - same resilience
    philosophy as core/secrets/secret_masker.load_secrets_config."""
    resolved_path = path or CTF_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceManager:
    """Ders 41 items 1/14/15/16: reshapes what Ders 38 (assets)/39 (CVE matches)/40
    (secrets) and this ders' own flag detector already found into one normalized Evidence
    timeline - no new scanning, only a unifying reshape (the same philosophy every
    Intelligence-layer engine in this codebase already follows)."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_ctf_config()
        evidence_config = self.config.get("evidence", {})
        self.fingerprinting_enabled: bool = evidence_config.get("fingerprinting", True)
        self.deduplication_enabled: bool = evidence_config.get("deduplication", True)
        self.fingerprint_algorithm: str = evidence_config.get("fingerprint_algorithm", "sha256")

    def build(
        self,
        target: str,
        attack_surface: Optional[AttackSurface] = None,
        secret_intelligence: Optional[Dict[str, Any]] = None,
        vulnerability_matches: Optional[List[Dict[str, Any]]] = None,
        flag_candidates: Optional[List[Dict[str, Any]]] = None,
        privilege_indicators: Optional[List[Dict[str, Any]]] = None,
        now: Optional[str] = None,
    ) -> List[Evidence]:
        timestamp = now or utc_now_iso()
        raw: List[Evidence] = []

        raw.append(
            Evidence(
                id="",
                type=RECON,
                source=SOURCE_ATTACK_SURFACE_ENGINE,
                location=target,
                description=f"Target {target} discovered and reachable",
                confidence=1.0,
                related_asset=target,
                timestamp=timestamp,
            )
        )

        if attack_surface is not None:
            raw.extend(self._from_attack_surface(target, attack_surface, timestamp))
        raw.extend(self._from_secret_intelligence(target, secret_intelligence or {}, timestamp))
        raw.extend(self._from_vulnerability_matches(target, vulnerability_matches or [], timestamp))
        raw.extend(self._from_flag_candidates(target, flag_candidates or [], timestamp))
        raw.extend(self._from_privilege_indicators(target, privilege_indicators or [], timestamp))

        for item in raw:
            if self.fingerprinting_enabled:
                item.fingerprint = self._fingerprint(item)

        deduped = self._deduplicate(raw) if self.deduplication_enabled else raw
        return self._assign_ids(deduped)

    def combine(self, *evidence_lists: List[Evidence]) -> List[Evidence]:
        """Item 25's resume flow: merges a session's already-recorded evidence
        (including any manual evidence, item 19) with a fresh scan's newly built evidence
        without losing anything the fresh scan didn't happen to re-detect - a secret that
        isn't re-found on a flaky rescan didn't stop having been found. Earlier lists win
        ties (their fingerprint/notes/tags are treated as canonical) since they were
        recorded first."""
        combined: List[Evidence] = [item for evidence_list in evidence_lists for item in evidence_list]
        deduped = self._deduplicate(combined) if self.deduplication_enabled else combined
        return self._assign_ids(deduped)

    def _from_attack_surface(
        self, target: str, attack_surface: AttackSurface, timestamp: str
    ) -> List[Evidence]:
        assets_by_id = {asset.id: asset for asset in attack_surface.assets}
        evidence: List[Evidence] = []

        for asset in attack_surface.assets:
            evidence_type = ASSET_TYPE_TO_EVIDENCE_TYPE.get(asset.type)
            if evidence_type is None:
                continue
            if evidence_type == RECON and asset.value == target:
                continue  # already covered by the top-level RECON evidence above

            evidence.append(
                Evidence(
                    id="",
                    type=evidence_type,
                    source=SOURCE_ATTACK_SURFACE_ENGINE,
                    location=asset.id,
                    description=f"{asset.type} discovered: {asset.value}",
                    confidence=1.0,
                    related_asset=self._root_asset_value(asset, assets_by_id, target),
                    timestamp=timestamp,
                    metadata={"asset_type": asset.type, "value": asset.value},
                )
            )

        return evidence

    def _root_asset_value(
        self, asset: SurfaceAsset, assets_by_id: Dict[str, SurfaceAsset], target: str
    ) -> str:
        """Item 16 - every evidence item rolls up to the DOMAIN/SUBDOMAIN asset that owns
        it (walking the same `.parent` chain Ders 38 built), not the sub-asset's own
        value, so a dashboard can group "api.example.com" evidence together regardless of
        whether it came from a PORT, SERVICE, or TECHNOLOGY asset underneath it."""
        current = asset
        seen = set()
        while current.parent and current.parent not in seen:
            seen.add(current.parent)
            parent = assets_by_id.get(current.parent)
            if parent is None:
                break
            current = parent
            if current.type in (surface_types.DOMAIN, surface_types.SUBDOMAIN):
                return current.value
        return current.value if current.type in (surface_types.DOMAIN, surface_types.SUBDOMAIN) else target

    def _from_secret_intelligence(
        self, target: str, secret_intelligence: Dict[str, Any], timestamp: str
    ) -> List[Evidence]:
        evidence: List[Evidence] = []

        for secret in secret_intelligence.get("secrets", []):
            evidence.append(
                Evidence(
                    id="",
                    type=SECRET,
                    source=SOURCE_SECRET_ENGINE,
                    location=secret.get("location", "unknown"),
                    description=f"Potential {secret.get('type', 'secret')} detected",
                    confidence=secret.get("confidence", 0.0),
                    related_asset=target,
                    timestamp=timestamp,
                    metadata={"severity": secret.get("severity"), "fingerprint": secret.get("fingerprint")},
                )
            )

        for credential in secret_intelligence.get("credentials", []):
            evidence.append(
                Evidence(
                    id="",
                    type=CREDENTIAL,
                    source=SOURCE_SECRET_ENGINE,
                    location=credential.get("location") or "unknown",
                    description=f"Credential pair found for username '{credential.get('username')}'",
                    confidence=credential.get("confidence", 0.0),
                    related_asset=target,
                    timestamp=timestamp,
                )
            )

        return evidence

    def _from_vulnerability_matches(
        self, target: str, vulnerability_matches: List[Dict[str, Any]], timestamp: str
    ) -> List[Evidence]:
        return [
            Evidence(
                id="",
                type=VULNERABILITY,
                source=SOURCE_VULNERABILITY_ENGINE,
                location=match.get("technology", "unknown"),
                description=f"Potential {match.get('cve_id', 'CVE')} match on {match.get('technology')}",
                confidence=match.get("confidence", 0.0),
                related_asset=match.get("asset", target),
                timestamp=timestamp,
                metadata={
                    "cve_id": match.get("cve_id"),
                    "cvss": match.get("cvss"),
                    "severity": match.get("severity"),
                },
            )
            for match in vulnerability_matches
        ]

    def _from_flag_candidates(
        self, target: str, flag_candidates: List[Dict[str, Any]], timestamp: str
    ) -> List[Evidence]:
        return [
            Evidence(
                id="",
                type=FLAG,
                source=SOURCE_FLAG_DETECTOR,
                location=flag.get("location", "unknown"),
                description="Potential flag pattern detected",
                confidence=flag.get("confidence", 0.0),
                related_asset=flag.get("asset") or target,
                timestamp=timestamp,
                metadata={"pattern": flag.get("pattern")},
            )
            for flag in flag_candidates
        ]

    def _from_privilege_indicators(
        self, target: str, privilege_indicators: List[Dict[str, Any]], timestamp: str
    ) -> List[Evidence]:
        """Ders 42 item 21's Evidence Chain integration - one PRIVILEGE_ESCALATION
        Evidence item per PrivilegeIndicator. The indicator's own `evidence` list (item
        4's "Current user: X" / "Member of group: Y" facts) is carried into `metadata`
        rather than becoming separate USER/GROUP/PERMISSION Evidence nodes - Ders 41's
        Evidence type vocabulary is closed to 12 types and doesn't include those, so this
        is how "why is this risky" (item 21) is answered without changing it."""
        return [
            Evidence(
                id="",
                type=PRIVILEGE_ESCALATION,
                source=indicator.get("source") or SOURCE_PRIVILEGE_ENGINE,
                location=indicator.get("id", "unknown"),
                description=indicator.get("title", "Potential privilege escalation indicator"),
                confidence=indicator.get("confidence", 0.0),
                related_asset=indicator.get("target") or target,
                timestamp=timestamp,
                metadata={
                    "category": indicator.get("category"),
                    "severity": indicator.get("severity"),
                    "evidence_trail": indicator.get("evidence", []),
                    "mitre_techniques": indicator.get("mitre_techniques", []),
                },
            )
            for indicator in privilege_indicators
        ]

    def _fingerprint(self, evidence: Evidence) -> str:
        """Item 23 - Asset + Type + Location(+description as the stand-in for "value",
        since raw secret/flag values are never carried this far up the pipeline)."""
        key = f"{evidence.related_asset}|{evidence.type}|{evidence.location}|{evidence.description}"
        return compute_fingerprint(key, self.fingerprint_algorithm)

    def _deduplicate(self, evidence: List[Evidence]) -> List[Evidence]:
        """Item 22/23 - the same finding reported by two modules (e.g. HTTP Detector and
        a plugin both reporting "nginx") shares one fingerprint and becomes one canonical
        Evidence item; later duplicates only add their source to `also_reported_by`."""
        seen: Dict[str, Evidence] = {}
        ordered: List[Evidence] = []
        for item in evidence:
            key = item.fingerprint or f"{item.related_asset}|{item.type}|{item.location}"
            existing = seen.get(key)
            if existing is None:
                seen[key] = item
                ordered.append(item)
                continue
            also_reported_by = existing.metadata.setdefault("also_reported_by", [])
            if item.source not in also_reported_by:
                also_reported_by.append(item.source)
        return ordered

    def _assign_ids(self, evidence: List[Evidence]) -> List[Evidence]:
        for index, item in enumerate(evidence, start=1):
            item.id = f"E-{index:03d}"
        return evidence
