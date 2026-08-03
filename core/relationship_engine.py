from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.mitre_mapper import MitreMapper
from core.owasp_mapper import OwaspMapper
from models.graph_edge import GraphEdge
from models.graph_node import GraphNode, make_node_id
from models.scan_context import ScanContext
from models.security_graph import SecurityGraph

# Maps a Finding/Recommendation's `category` (already assigned by decision_engine/engine.py
# and core/decision_engine.py's RULE_ID_PREFIX_CATEGORY) to the node type it should attach
# to. A category with no dedicated node type - or one where the scan didn't produce that
# node (e.g. "CMS" but no CMS was detected) - falls back to the Domain node.
CATEGORY_TO_NODE_TYPE = {
    "Header": "domain",
    "Service": "service",
    "Content": "domain",
    "WebAnalysis": "domain",
    "SecretDiscovery": "domain",
    "API": "api",
    "TechFingerprint": "technology",
    "AuthSession": "authentication",
    "CMS": "cms",
    "Network": "domain",
    "RuleEngine": "domain",
}


class RelationshipEngine:
    """Builds a SecurityGraph out of everything a scan already produced - the raw
    per-module reports in ScanContext.reports plus the decision_engine report from
    Ders 22-25 (priority_findings/recommendations, each already carrying OWASP/MITRE ids).
    No new signal extraction: every node/edge here traces back to a real field already
    computed elsewhere in the pipeline."""

    def __init__(
        self, mitre_mapper: Optional[MitreMapper] = None, owasp_mapper: Optional[OwaspMapper] = None
    ) -> None:
        self.mitre_mapper = mitre_mapper or MitreMapper()
        self.owasp_mapper = owasp_mapper or OwaspMapper()

    def build(
        self, target: str, context: ScanContext, decision_engine_report: Dict[str, Any]
    ) -> SecurityGraph:
        graph = SecurityGraph()
        reports = context.reports

        domain_id = self._add_domain(graph, target)
        ip_ids = self._add_ips(graph, domain_id, reports.get("network", {}))
        self._add_ports_and_services(graph, ip_ids, reports.get("ports", {}))
        self._add_technologies(
            graph, domain_id, reports.get("technology", {}), reports.get("tech_fingerprint", {})
        )
        self._add_api_endpoints(graph, domain_id, reports.get("api_discovery", {}))
        self._add_authentication(graph, domain_id, reports.get("auth_session", {}))
        self._add_threat_intelligence(graph, domain_id, ip_ids, reports.get("threat_intel", {}))
        self._annotate_with_passive_recon(graph, reports.get("passive_recon", {}))
        self._add_findings(graph, domain_id, decision_engine_report.get("priority_findings", []))
        self._add_recommendations(graph, domain_id, decision_engine_report.get("recommendations", []))

        return graph

    def _add_domain(self, graph: SecurityGraph, target: str) -> str:
        node_id = make_node_id("domain", target)
        graph.add_node(GraphNode(id=node_id, type="domain", name=target))
        return node_id

    def _add_ips(self, graph: SecurityGraph, domain_id: str, network_report: Dict[str, Any]) -> List[str]:
        ip_ids: List[str] = []
        for ip in network_report.get("ip_addresses", []):
            node_id = make_node_id("ip", ip)
            graph.add_node(GraphNode(id=node_id, type="ip", name=ip))
            graph.add_edge(GraphEdge(source=domain_id, relationship="resolves_to", target=node_id))
            ip_ids.append(node_id)
        return ip_ids

    def _add_ports_and_services(
        self, graph: SecurityGraph, ip_ids: List[str], port_report: Dict[str, Any]
    ) -> None:
        if not ip_ids:
            return
        primary_ip_id = ip_ids[0]

        for entry in port_report.get("ports", []):
            if entry.get("status") != "OPEN":
                continue
            port_number = entry.get("port")
            port_node_id = make_node_id("port", str(port_number))
            graph.add_node(
                GraphNode(id=port_node_id, type="port", name=str(port_number), attributes={"status": "OPEN"})
            )
            graph.add_edge(GraphEdge(source=primary_ip_id, relationship="exposes", target=port_node_id))

            service_name = (entry.get("service_info") or {}).get("service")
            if service_name:
                service_node_id = make_node_id("service", service_name)
                graph.add_node(GraphNode(id=service_node_id, type="service", name=service_name))
                graph.add_edge(GraphEdge(source=port_node_id, relationship="runs", target=service_node_id))

    def _add_technologies(
        self,
        graph: SecurityGraph,
        domain_id: str,
        technology_report: Dict[str, Any],
        tech_fingerprint_report: Dict[str, Any],
    ) -> None:
        for tech in technology_report.get("technologies", []):
            name = tech.get("name")
            if not name:
                continue
            node_id = make_node_id("technology", name)
            graph.add_node(GraphNode(id=node_id, type="technology", name=name, attributes=tech))
            graph.add_edge(GraphEdge(source=domain_id, relationship="uses", target=node_id))

        cms = tech_fingerprint_report.get("cms", {}) or {}
        detected_cms = cms.get("detected")
        if detected_cms:
            node_id = make_node_id("cms", detected_cms)
            graph.add_node(GraphNode(id=node_id, type="cms", name=detected_cms, attributes=cms))
            graph.add_edge(GraphEdge(source=domain_id, relationship="uses", target=node_id))

        frameworks = tech_fingerprint_report.get("frameworks", {}) or {}
        for side in ("backend", "frontend"):
            framework = (frameworks.get(side) or {}).get("name") or (frameworks.get(side) or {}).get(
                "detected"
            )
            if framework:
                node_id = make_node_id("framework", framework)
                graph.add_node(
                    GraphNode(id=node_id, type="framework", name=framework, attributes={"side": side})
                )
                graph.add_edge(GraphEdge(source=domain_id, relationship="uses", target=node_id))

    def _add_api_endpoints(self, graph: SecurityGraph, domain_id: str, api_report: Dict[str, Any]) -> None:
        endpoints = api_report.get("discovery", {}).get("endpoints", [])
        if not endpoints:
            return

        api_node_id = make_node_id("api", "REST API")
        graph.add_node(GraphNode(id=api_node_id, type="api", name="REST API"))
        graph.add_edge(GraphEdge(source=domain_id, relationship="exposes", target=api_node_id))

        for endpoint in endpoints:
            path = endpoint.get("path")
            if not path:
                continue
            node_id = make_node_id("endpoint", path)
            graph.add_node(GraphNode(id=node_id, type="endpoint", name=path, attributes=endpoint))
            graph.add_edge(GraphEdge(source=api_node_id, relationship="has", target=node_id))

    def _add_authentication(
        self, graph: SecurityGraph, domain_id: str, auth_session_report: Dict[str, Any]
    ) -> None:
        discovery = auth_session_report.get("discovery", {})
        if not discovery.get("login_found"):
            return
        node_id = make_node_id("authentication", "Login")
        graph.add_node(GraphNode(id=node_id, type="authentication", name="Login", attributes=discovery))
        graph.add_edge(GraphEdge(source=domain_id, relationship="has", target=node_id))

    def _add_threat_intelligence(
        self, graph: SecurityGraph, domain_id: str, ip_ids: List[str], threat_intel_report: Dict[str, Any]
    ) -> None:
        """Extends the graph with Ders 27's passive intelligence: IP -> ASN -> Organization,
        IP -> reverse DNS PTR hostname, Domain -> Certificate -> SAN hostnames, and
        Domain -> CDN. Every node here traces back to a field the threat_intel report
        already computed - no new signal extraction happens in the graph layer."""
        ip_node_by_address = {ip_id.split(":", 1)[1]: ip_id for ip_id in ip_ids}

        for ip_entry in threat_intel_report.get("ip", []):
            ip_id = ip_node_by_address.get(ip_entry.get("address"))
            if ip_id is None:
                continue

            asn = ip_entry.get("asn")
            if asn:
                asn_node_id = make_node_id("asn", asn)
                if not graph.has_node(asn_node_id):
                    graph.add_node(
                        GraphNode(
                            id=asn_node_id,
                            type="asn",
                            name=asn,
                            attributes={
                                "country": ip_entry.get("country"),
                                "network": ip_entry.get("network"),
                            },
                        )
                    )
                graph.add_edge(GraphEdge(source=ip_id, relationship="announced_by", target=asn_node_id))

                organization = ip_entry.get("organization")
                if organization:
                    org_node_id = make_node_id("organization", organization)
                    if not graph.has_node(org_node_id):
                        graph.add_node(GraphNode(id=org_node_id, type="organization", name=organization))
                    graph.add_edge(
                        GraphEdge(source=asn_node_id, relationship="operated_by", target=org_node_id)
                    )

            reverse_dns = ip_entry.get("reverse_dns")
            if reverse_dns:
                ptr_node_id = make_node_id("subdomain", reverse_dns)
                if not graph.has_node(ptr_node_id):
                    graph.add_node(
                        GraphNode(
                            id=ptr_node_id,
                            type="subdomain",
                            name=reverse_dns,
                            attributes={"source": "reverse_dns"},
                        )
                    )
                graph.add_edge(GraphEdge(source=ip_id, relationship="resolves_to_ptr", target=ptr_node_id))

        certificate = threat_intel_report.get("certificate") or {}
        fingerprint = certificate.get("fingerprint_sha256")
        if fingerprint:
            cert_node_id = make_node_id("certificate", fingerprint)
            if not graph.has_node(cert_node_id):
                graph.add_node(
                    GraphNode(
                        id=cert_node_id,
                        type="certificate",
                        name=certificate.get("common_name") or fingerprint,
                        attributes=certificate,
                    )
                )
            graph.add_edge(GraphEdge(source=domain_id, relationship="secured_by", target=cert_node_id))

            for hostname in certificate.get("san", []):
                hostname_node_id = make_node_id("subdomain", hostname)
                if not graph.has_node(hostname_node_id):
                    graph.add_node(
                        GraphNode(
                            id=hostname_node_id,
                            type="subdomain",
                            name=hostname,
                            attributes={"source": "certificate_san"},
                        )
                    )
                graph.add_edge(GraphEdge(source=cert_node_id, relationship="san", target=hostname_node_id))

        cdn = threat_intel_report.get("cdn") or {}
        if cdn.get("detected"):
            for provider in cdn.get("providers", []):
                cdn_node_id = make_node_id("cdn", provider)
                if not graph.has_node(cdn_node_id):
                    graph.add_node(
                        GraphNode(
                            id=cdn_node_id,
                            type="cdn",
                            name=provider,
                            attributes={"confidence": cdn.get("confidence")},
                        )
                    )
                graph.add_edge(GraphEdge(source=domain_id, relationship="fronted_by", target=cdn_node_id))

        domain_intel = threat_intel_report.get("domain") or {}
        for subdomain in domain_intel.get("passive_subdomains", []):
            hostname = subdomain.get("hostname")
            if not hostname:
                continue
            node_id = make_node_id("subdomain", hostname)
            if not graph.has_node(node_id):
                graph.add_node(GraphNode(id=node_id, type="subdomain", name=hostname, attributes=subdomain))
            graph.add_edge(GraphEdge(source=domain_id, relationship="has_subdomain", target=node_id))

    def _annotate_with_passive_recon(
        self, graph: SecurityGraph, passive_recon_report: Dict[str, Any]
    ) -> None:
        """Stamps each already-existing node with the scope/confidence/status verdict
        Ders 28's Passive Recon pipeline computed for it (Ders 28 item 10) - creates no
        new nodes/edges, since Ders 27's threat_intel step already built them. Lets a
        graph query filter down to "in-scope, high-confidence" assets only."""
        assets = passive_recon_report.get("assets", {})

        for asset in assets.get("domains", []):
            domain_nodes = graph.nodes_by_type("domain")
            if domain_nodes:
                # The Domain node's id is keyed by the raw scan target (e.g. a full URL),
                # not the normalized hostname passive_recon uses as its asset value - so
                # unlike every other asset type below, this can't be looked up by id.
                self._merge_passive_recon_attributes(graph, domain_nodes[0], asset)

        for group, node_type in (
            ("subdomains", "subdomain"),
            ("ips", "ip"),
            ("asns", "asn"),
            ("certificates", "certificate"),
            ("organizations", "organization"),
        ):
            for asset in assets.get(group, []):
                node_id = make_node_id(node_type, asset.get("value", ""))
                existing = graph.get_node(node_id)
                if existing is not None:
                    self._merge_passive_recon_attributes(graph, existing, asset)

    def _merge_passive_recon_attributes(
        self, graph: SecurityGraph, node: GraphNode, asset: Dict[str, Any]
    ) -> None:
        merged_attributes = dict(node.attributes)
        merged_attributes.update(
            {
                "scope": asset.get("scope"),
                "confidence": asset.get("confidence"),
                "confidence_label": asset.get("confidence_label"),
                "status": asset.get("status"),
                "sources": asset.get("sources", []),
            }
        )
        graph.add_node(GraphNode(id=node.id, type=node.type, name=node.name, attributes=merged_attributes))

    def _parent_for_category(self, graph: SecurityGraph, domain_id: str, category: Optional[str]) -> str:
        node_type = CATEGORY_TO_NODE_TYPE.get(category or "", "domain")
        if node_type == "domain":
            return domain_id
        candidates = graph.nodes_by_type(node_type)
        return candidates[0].id if candidates else domain_id

    def _add_findings(
        self, graph: SecurityGraph, domain_id: str, priority_findings: List[Dict[str, Any]]
    ) -> None:
        for finding in priority_findings:
            title = finding.get("title")
            if not title:
                continue
            node_id = make_node_id("finding", title)
            graph.add_node(GraphNode(id=node_id, type="finding", name=title, attributes=finding))

            parent_id = self._parent_for_category(graph, domain_id, finding.get("category"))
            graph.add_edge(GraphEdge(source=parent_id, relationship="has_finding", target=node_id))

            for owasp_entry in finding.get("owasp_top10", []):
                owasp_node_id = self._add_owasp_node(graph, owasp_entry)
                if owasp_node_id:
                    graph.add_edge(GraphEdge(source=node_id, relationship="maps_to", target=owasp_node_id))

            for technique_id in finding.get("mitre_techniques", []):
                mitre_node_id = self._add_mitre_node(graph, technique_id)
                if mitre_node_id:
                    graph.add_edge(GraphEdge(source=node_id, relationship="maps_to", target=mitre_node_id))

    def _add_recommendations(
        self, graph: SecurityGraph, domain_id: str, recommendations: List[Dict[str, Any]]
    ) -> None:
        for recommendation in recommendations:
            title = recommendation.get("title")
            if not title:
                continue
            node_id = make_node_id("recommendation", title)
            graph.add_node(
                GraphNode(id=node_id, type="recommendation", name=title, attributes=recommendation)
            )

            parent_id = self._parent_for_category(graph, domain_id, recommendation.get("category"))
            graph.add_edge(GraphEdge(source=parent_id, relationship="recommends_for", target=node_id))

            for category_id in recommendation.get("owasp", []):
                owasp_node_id = self._add_owasp_node(graph, category_id)
                if owasp_node_id:
                    graph.add_edge(GraphEdge(source=node_id, relationship="maps_to", target=owasp_node_id))

            for technique_id in recommendation.get("mitre", []):
                mitre_node_id = self._add_mitre_node(graph, technique_id)
                if mitre_node_id:
                    graph.add_edge(GraphEdge(source=node_id, relationship="maps_to", target=mitre_node_id))

    def _add_owasp_node(self, graph: SecurityGraph, owasp_value: str) -> Optional[str]:
        category_id = owasp_value.split(":", 1)[0].strip()
        category = self.owasp_mapper.get(category_id)
        name = category.name if category else owasp_value
        node_id = make_node_id("owasp_category", category_id)
        if not graph.has_node(node_id):
            graph.add_node(GraphNode(id=node_id, type="owasp_category", name=f"{category_id}: {name}"))
        return node_id

    def _add_mitre_node(self, graph: SecurityGraph, technique_id: str) -> Optional[str]:
        technique = self.mitre_mapper.get(technique_id)
        name = technique.name if technique else technique_id
        node_id = make_node_id("mitre_technique", technique_id)
        if not graph.has_node(node_id):
            graph.add_node(GraphNode(id=node_id, type="mitre_technique", name=f"{technique_id}: {name}"))
        return node_id
