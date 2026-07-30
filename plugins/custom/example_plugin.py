from __future__ import annotations

from typing import Any, Dict

from plugins.base import CustomPlugin


class ExampleReconPlugin(CustomPlugin):
    """Ders 35 item 18 - a minimal custom plugin proving the plugin API actually works:
    discovery, validation, execution, and (via the one Info-severity finding it emits)
    the Plugin -> Finding -> Correlation Engine -> Risk Engine -> Security Posture chain
    (item 17). Not an attack technique - just a reference implementation for anyone
    writing their own plugin."""

    name = "example_recon"
    version = "1.0.0"
    description = "Reference plugin demonstrating the CyberRecon plugin API end-to-end."
    author = "CyberRecon"

    def run(self, context: Any) -> Dict[str, Any]:
        target = getattr(context, "target", "unknown target")
        return {
            "data": {"message": f"Plugin executed successfully against {target}"},
            "findings": [
                {
                    "title": "Example Plugin Finding",
                    "category": "Plugin",
                    "severity": "Info",
                    "description": "Demonstrates that a plugin-emitted finding reaches the "
                    "same Correlation/Risk/Posture pipeline a built-in analyzer's finding does.",
                    "confidence": 100,
                }
            ],
        }
