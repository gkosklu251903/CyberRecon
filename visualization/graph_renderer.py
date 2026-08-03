from __future__ import annotations

from typing import Any, Dict, List, Tuple
from xml.sax.saxutils import escape

from models.graph_node import NODE_TYPES
from models.security_graph import SecurityGraph

NODE_TYPE_COLORS = {
    "domain": "#0f4c81",
    "subdomain": "#0f4c81",
    "ip": "#2c7fb8",
    "port": "#41b6c4",
    "service": "#41b6c4",
    "technology": "#7fcdbb",
    "cms": "#7fcdbb",
    "framework": "#7fcdbb",
    "api": "#fdae61",
    "endpoint": "#fdae61",
    "authentication": "#f46d43",
    "secret": "#d73027",
    "finding": "#d73027",
    "mitre_technique": "#984ea3",
    "owasp_category": "#984ea3",
    "recommendation": "#4daf4a",
}

ROW_HEIGHT = 90
NODE_WIDTH = 150
NODE_HEIGHT = 40
NODE_GAP = 20
PADDING = 30
MAX_LABEL_LENGTH = 20


class GraphRenderer:
    """Turns a SecurityGraph into dashboard-ready output (Ders 26 item 9): a plain JSON
    node/edge list, and a dependency-free layered SVG diagram (no numpy/matplotlib - one
    row per node type, in NODE_TYPES order, nodes spread evenly along the row)."""

    def to_json(self, graph: SecurityGraph) -> Dict[str, Any]:
        return graph.to_dict()

    def render_svg(self, graph: SecurityGraph) -> str:
        nodes_by_type: Dict[str, list] = {}
        for node in graph.all_nodes():
            nodes_by_type.setdefault(node.type, []).append(node)

        used_types = [node_type for node_type in NODE_TYPES if node_type in nodes_by_type]
        if not used_types:
            return '<svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"></svg>'

        positions: Dict[str, Tuple[float, float]] = {}
        max_row_width = 0.0
        for row_index, node_type in enumerate(used_types):
            row_nodes = nodes_by_type[node_type]
            row_width = len(row_nodes) * (NODE_WIDTH + NODE_GAP)
            max_row_width = max(max_row_width, row_width)
            y = PADDING + row_index * ROW_HEIGHT
            for col_index, node in enumerate(row_nodes):
                x = PADDING + col_index * (NODE_WIDTH + NODE_GAP)
                positions[node.id] = (x, y)

        width = max_row_width + PADDING * 2
        height = PADDING * 2 + len(used_types) * ROW_HEIGHT

        parts: List[str] = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="100%" height="{height}" font-family="sans-serif" font-size="11">'
        ]

        for edge in graph.all_edges():
            if edge.source not in positions or edge.target not in positions:
                continue
            x1, y1 = positions[edge.source]
            x2, y2 = positions[edge.target]
            parts.append(
                f'<line x1="{x1 + NODE_WIDTH / 2:.1f}" y1="{y1 + NODE_HEIGHT:.1f}" '
                f'x2="{x2 + NODE_WIDTH / 2:.1f}" y2="{y2:.1f}" stroke="#999" stroke-width="1" opacity="0.6" />'
            )

        for node in graph.all_nodes():
            if node.id not in positions:
                continue
            x, y = positions[node.id]
            color = NODE_TYPE_COLORS.get(node.type, "#888888")
            label = (
                node.name if len(node.name) <= MAX_LABEL_LENGTH else node.name[: MAX_LABEL_LENGTH - 1] + "…"
            )
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{NODE_WIDTH}" height="{NODE_HEIGHT}" '
                f'rx="6" fill="{color}" opacity="0.9"><title>{escape(node.type)}: {escape(node.name)}</title></rect>'
            )
            parts.append(
                f'<text x="{x + NODE_WIDTH / 2:.1f}" y="{y + NODE_HEIGHT / 2 + 4:.1f}" '
                f'text-anchor="middle" fill="white">{escape(label)}</text>'
            )

        parts.append("</svg>")
        return "".join(parts)
