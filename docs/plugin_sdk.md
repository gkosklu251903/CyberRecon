# Plugin SDK

CyberRecon plugins extend a scan or workflow run with custom analysis. The developer-
facing surface is the `sdk/` package; the engine that discovers, validates, and runs a
plugin is `plugins/` (you generally don't need to touch `plugins/` directly when
*writing* a plugin).

## Quickstart

The simplest possible plugin subclasses `plugins.base.Plugin` directly and only
implements `run()` — this is `plugins/examples/sample_plugin.py` in full:

```python
from plugins.base import Plugin


class ServerHeaderAnalyzerPlugin(Plugin):
    name = "Server Header Analyzer"
    version = "1.0"

    def run(self, context):
        server = (context.headers or {}).get("server") or (context.headers or {}).get("Server")
        if not server:
            return "No server header found"
        return f"Apache Analyzer: detected server header '{server}'"
```

This is the legacy/minimal style: `run()` may return a plain string, purely
informational. The recommended style for a new plugin instead subclasses the SDK's
`BasePlugin` and returns a structured `PluginResult` with typed `Finding`s, so the
plugin's output flows into the same Correlation → Risk → Posture pipeline a built-in
analyzer's finding does. A trimmed version of the reference implementation,
`plugins/custom/example_plugin.py`:

```python
from sdk.finding import Finding, Severity
from sdk.plugin import BasePlugin
from sdk.result import PluginResult


class ExampleReconPlugin(BasePlugin):
    name = "example_recon"
    version = "1.0.0"
    description = "Reference plugin demonstrating the CyberRecon Plugin SDK end-to-end."
    author = "CyberRecon"

    def initialize(self, context):
        context.logger.info(f"initializing for target {context.target}")

    def run(self, context):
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
        return PluginResult(
            status="completed",
            findings=[finding],
            data={"message": f"Plugin executed successfully against {context.target}"},
        )

    def cleanup(self) -> None:
        pass
```

Both styles work: `plugins.manager.PluginManager` detects a `PluginResult`/`Finding`
structurally (via `.to_dict()`), a raw dict with `findings`/`data` keys, or a bare
string, so it never needs to import from `sdk/`.

## Lifecycle

A plugin instance moves through `initialize()` → `run()` → `cleanup()`
(`sdk/plugin.py`'s `BasePlugin`, inherited from `plugins/base.py`'s `Plugin`):

- **`initialize(context)`** — called once before `run()`. Override to validate
  config or set up state. Raising here marks the plugin `FAILED` and `run()` is never
  called.
- **`run(context)`** — abstract; your plugin's actual logic. Runs on a worker thread
  under a timeout (see below).
- **`cleanup()`** — called once after `run()`, whether it succeeded or raised.
  Override to release resources; a `cleanup()` failure is logged but never overturns
  an otherwise-successful `run()` result.
- **`metadata()`** — returns the plugin's self-description
  (`name`/`version`/`description`/`author`/`category`/`permissions`, plus
  `sdk_version` for an SDK-based plugin).

Optional lifecycle hooks (all no-op by default, override any you need) also exist:
`on_before_scan`, `on_after_scan`, `on_before_analyzer`, `on_after_analyzer`,
`on_before_report`, `on_after_report`, `on_workflow_started`, `on_workflow_finished`,
`on_decision_created`, `on_report_created`.

## The SDK modules

| Module | Purpose |
|---|---|
| `sdk/plugin.py` | `BasePlugin` — the class you subclass. Adds `sdk_version` and folds it into `metadata()`; otherwise delegates to `plugins.base.Plugin`. |
| `sdk/context.py` | Re-exports `plugins.context.PluginContext` — what your plugin receives as `context` in every lifecycle method: `target`, `config` (this plugin's own `config/plugins.yaml` sub-section), `scan_id`, `shared_results` (every analyzer report the scan has already collected), `logger`, plus legacy `http`/`headers`/`ports`/`findings` fields, and (inside a workflow run) read-only `evidence`/`decisions`. |
| `sdk/result.py` | `PluginResult` — what `run()` should return: `status`, `findings` (a list of `Finding` or plain dicts), `data`, `errors`, `metadata`. |
| `sdk/finding.py` | `Finding` and the `Severity` enum (`Info`/`Low`/`Medium`/`High`/`Critical`) — the standardized shape every plugin finding must use so it scores consistently downstream. Validates `severity`/`confidence` in `__post_init__`, raising `PluginValidationError` on a bad value. Deliberately has no field for a raw secret value — `evidence` should describe *what* was found, never paste the sensitive data itself. |
| `sdk/exceptions.py` | `PluginError` (base), `PluginConfigurationError`, `PluginExecutionError`, `PluginValidationError` — named exceptions a plugin can raise; a plain `Exception` is still caught by the engine's generic error isolation regardless. |
| `sdk/config.py` | `PluginConfig` — a thin wrapper around `context.config` with `get()`, `get_bool()`, `get_int()`, and `require()` (raises `PluginConfigurationError` if a required key is missing). |

## Manifest format

A plugin may ship an optional `manifest.yaml` next to its source file — e.g.
`plugins/custom/manifest.yaml` alongside `plugins/custom/example_plugin.py`:

```yaml
name: example_recon
version: 1.0.0
description: Example CyberRecon plugin demonstrating the Plugin SDK
author: CyberRecon
sdk_version: "1.0"

permissions:
  network: false
  filesystem: false
  subprocess: false
```

`plugins/manifest.py`'s `load_manifest_for(plugin_cls)` loads this file (if present) by
resolving the plugin class's own source path and looking for a `manifest.yaml` beside
it. The manifest is **not authoritative** — the plugin class's own attributes remain the
source of truth. It's only cross-checked (non-fatally, logged as a warning) against the
class's `name`/`version` during validation, to catch drift between the two. Of the two
built-in plugin locations checked, only `plugins/custom/` currently ships a
`manifest.yaml`; the four `plugins/builtin/` plugins (`dns_plugin.py`, `headers_plugin.py`,
`http_plugin.py`, `technology_plugin.py`) do not.

## Discovery and loading

`plugins/loader.py`'s `PluginLoader.discover()` walks every `*.py` file under the plugin
directory (default: `plugins/`), skipping internal engine modules
(`base.py`, `loader.py`, `manager.py`, `registry.py`, `config.py`, `context.py`,
`lifecycle.py`, `plugin_result.py`, `plugin_logger.py`, `manifest.py`, any file/module
starting with `_`), imports each remaining module, and collects every concrete subclass
of `plugins.base.Plugin` it defines.

`plugins/manager.py`'s `PluginManager.load_plugins()` then runs each discovered plugin
through: discover → validate (metadata shape, callable `run()`, permissions dict,
SDK-major-version compatibility, manifest cross-check) → register (added to the
registry and `self.plugins`, even if disabled — so `plugins list`/`info` can still
report a disabled plugin's status) → enabled/disabled resolution from
`config/plugins.yaml`.

## Enable/disable lifecycle

A plugin's `enabled` flag can be toggled two ways:

- **Per-run only**: CLI `scan`'s `--plugin <name>` / `--disable-plugin <name>` flags
  filter which plugins run for that invocation without touching any persisted state.
- **Persistent**: `PluginManager.enable_plugin(name)` / `disable_plugin(name)` (called
  by the CLI's `plugins enable`/`disable` commands and the REST `/plugins/enable`/
  `/plugins/disable` endpoints).

Enable/disable state now persists across process restarts via the database layer:
`database/models/plugin.py`'s `plugins` table stores each plugin's `name`, `version`,
`category`, and `enabled` flag. `database/services/plugin_service.py` exposes
`sync_catalog()` (keeps the table's catalog in step with whatever a fresh
`PluginManager` discovers, without touching an already-persisted `enabled` override),
`get_enabled_overrides()`, and `set_enabled()`. `dashboard/services/plugin_service.py`
is what actually wires this in: every `list_plugins()`/`get_plugin()`/`enable_plugin()`/
`disable_plugin()` call first builds a fresh in-memory `PluginManager` (which alone would
only re-read `config/plugins.yaml`'s static `enabled` flags), then layers the database's
persisted overrides on top via `_apply_persisted_overrides()`. This closes the gap the
module's own docstring describes: a bare `PluginManager` only ever tracks enable/disable
in-process, so without this layer an API-triggered toggle would only affect plugin runs
made through that exact manager instance, not any future one (including the very next
request).

Note this persistence path is wired through the **REST API only**
(`dashboard/services/plugin_service.py`) — the CLI's `plugins enable`/`plugins disable`
commands (`core/cli.py`) call `PluginManager.enable_plugin()`/`disable_plugin()`
directly, without going through `database/services/plugin_service.py`, so a CLI-issued
enable/disable does not persist across process runs.

## CLI commands (`core/cli.py`)

```bash
python cyberrecon.py plugins list                    # every discovered plugin, version, category, enabled state
python cyberrecon.py plugins info <name>              # full metadata for one plugin
python cyberrecon.py plugins enable <name>
python cyberrecon.py plugins disable <name>
python cyberrecon.py plugins validate <name>          # runs the pre-registration validation pipeline
python cyberrecon.py plugins run <name> --target <target>   # run one plugin standalone (empty shared_results/headers/ports)
```

## REST equivalents (`dashboard/routers/plugins.py`)

```
GET  /plugins                 # list, VIEWER+
GET  /plugins/{name}           # get one, VIEWER+
POST /plugins/enable?name=     # ANALYST+, persists
POST /plugins/disable?name=    # ANALYST+, persists
```

See `docs/api.md` for full request/response details.
