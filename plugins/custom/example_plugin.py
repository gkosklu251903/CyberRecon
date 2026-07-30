from __future__ import annotations

from typing import Any

from sdk.finding import Finding, Severity
from sdk.plugin import BasePlugin
from sdk.result import PluginResult


class ExampleReconPlugin(BasePlugin):
    """Ders 36 item 16 - a minimal custom plugin proving the Plugin SDK actually works:
    discover -> validate -> initialize -> run -> cleanup, and (via the one Info-severity
    finding it emits) the Finding -> Correlation Engine -> Risk Engine -> Security
    Posture chain (item 14). Not an attack technique - just a reference implementation
    for anyone writing their own plugin. See plugins/custom/manifest.yaml for its
    declarative manifest (item 20)."""

    name = "example_recon"
    version = "1.0.0"
    description = "Reference plugin demonstrating the CyberRecon Plugin SDK end-to-end."
    author = "CyberRecon"

    def initialize(self, context: Any) -> None:
        context.logger.info(f"initializing for target {context.target}")

    def run(self, context: Any) -> PluginResult:
        context.logger.info("target validated")
        finding = Finding(
            title="Example Plugin Finding",
            severity=Severity.INFO,
            description="Demonstrates that a plugin-emitted finding reaches the same "
            "Correlation/Risk/Posture pipeline a built-in analyzer's finding does.",
            confidence=1.0,
            category="Plugin",
            evidence=["ExampleReconPlugin.run() executed successfully"],
            remediation="No action needed - this finding only demonstrates the plugin API.",
        )
        context.logger.info("completed")
        return PluginResult(
            status="completed",
            findings=[finding],
            data={"message": f"Plugin executed successfully against {context.target}"},
        )

    def cleanup(self) -> None:
        pass
