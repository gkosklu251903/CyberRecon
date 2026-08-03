# Workflow Engine

`core/workflow/` orchestrates every recon/analysis engine into a single checkpointed,
resumable pipeline: `python cyberrecon.py workflow run <target>` runs Recon → Asset
Discovery → Technology Detection → Web Enumeration → Secret Intelligence →
Vulnerability Correlation → Privilege Intelligence → Decision Engine → Report
Generation. It only ever runs safe, read-only analysis steps — never exploitation,
privilege escalation, or anything that changes state on the target.

## Components

| Module | Responsibility |
|---|---|
| `workflow_manager.py` (`WorkflowManager`) | The single entry point the CLI/API call: loads `config/workflow.yaml`, runs pre-flight validation, builds a fresh run or restores one from a checkpoint, persists a checkpoint after every step transition, and owns the cross-process cancel signal. |
| `workflow_engine.py` (`WorkflowEngine`) | The run loop: repeatedly asks the scheduler which steps are ready, runs each ready "wavefront" (in parallel via a thread pool when more than one step is ready), retries transient failures, enforces a per-step timeout, and emits an event for every transition. |
| `workflow_executor.py` (`WorkflowExecutor`) | Executes one step's actual work (calling into the relevant `core/*` engine) and returns a `StepResult`. |
| `workflow_scheduler.py` (`WorkflowScheduler`) | Owns the ordered step list and dependency graph; answers "which `NOT_STARTED` steps are ready right now?" — steps whose dependencies are all satisfied (and who don't depend on each other) come back together, enabling parallel execution. |
| `workflow_state.py` (`WorkflowState`, `StepState`) | Per-step and overall run state/status tracking, plus (de)serialization to/from a checkpoint dict. |
| `workflow_validator.py` (`WorkflowValidator`) | Pre-flight checks: Python version, config files present, output directory writable, required third-party dependencies importable. |
| `workflow_events.py` / `workflow_logger.py` | The event bus a run emits `WorkflowEvent`s on, and the logger that subscribes to it. |
| `workflow_context.py` | Carries the target, configuration, and accumulated metadata (e.g. the scan result) between steps. |

## Starting, resuming, and cancelling a run

- **Start**: `WorkflowManager.run(target, configuration)` builds a new `WorkflowState`
  (one `StepState` per configured step, all `NOT_STARTED`) and a `WorkflowContext`, then
  hands them to a `WorkflowEngine`.
- **Resume**: `WorkflowManager.run(target, configuration, resume=True)` loads the last
  checkpoint for `target`. Any step still `RUNNING` when the checkpoint was written (an
  interrupted process) is reset to `NOT_STARTED` so it's retried; every other step's
  recorded status is kept. If Recon had already completed, its scan result is reused
  from the checkpoint rather than re-scanning the target.
- **Cancel**: `WorkflowManager.request_cancel(target)` writes a small sentinel file
  (`<target>.cancel`) next to the checkpoint and, if the engine is running in the same
  process, calls `WorkflowEngine.cancel()` directly. The run loop polls this sentinel
  between steps (`cancel_check`), so a `workflow cancel` invoked from a separate
  terminal/process can still stop an in-flight run. On cancellation every incomplete
  step is marked `CANCELLED` and the checkpoint is saved, so `workflow resume` can pick
  up where it left off.

## Step states

Each step independently carries one of six statuses
(`core/workflow/workflow_state.py`):

`NOT_STARTED` → `RUNNING` → `COMPLETED` / `FAILED` / `SKIPPED` / `CANCELLED`

A step becomes "ready" once every dependency it `requires` has reached a *satisfiable*
status — `COMPLETED` or `SKIPPED` (a skipped step does not block its dependents).
`FAILED` or `CANCELLED` dependencies permanently block a step, which is then marked
`SKIPPED` with a "required dependency failed" reason rather than left pending forever.

## Checkpointing and resume

If `checkpoint: true` (the default), `WorkflowManager.save_checkpoint()` writes
`data/workflow/checkpoints/<slugified-target>.json` after every step transition. This
file is the live source of truth for a running workflow's state; `database/models/
workflow.py`'s `workflows` table is a separate, longer-lived history record that
survives a checkpoint file being cleaned up.

A trimmed real example (`data/workflow/checkpoints/https_example.com.json`, large
per-step `scan_result` payload omitted):

```json
{
  "workflow_id": "WF-20260803133034",
  "target": "https://example.com",
  "job_target_host": "example.com",
  "job_target_url": "https://example.com",
  "configuration": {
    "ports": "",
    "port_range": "",
    "report_formats": ["json"],
    "offline": true
  },
  "state": {
    "workflow_id": "WF-20260803133034",
    "target": "https://example.com",
    "status": "COMPLETED",
    "steps": {
      "recon": {
        "id": "recon",
        "name": "Recon",
        "status": "COMPLETED",
        "attempts": 2,
        "warnings": ["Reused checkpointed scan result - no re-scan performed (resume)."],
        "duration_seconds": 127.98
      },
      "asset_discovery": {
        "id": "asset_discovery",
        "name": "Asset Discovery",
        "status": "COMPLETED",
        "attempts": 1,
        "duration_seconds": 0.03
      }
    }
  },
  "scan_result": { "target": "...", "url": "...", "status": 200, "...": "..." },
  "updated_at": "2026-08-03T13:32:43.27Z"
}
```

## Retry behavior

Retries only apply to steps whose own definition marks them `retryable: true` (the
default for every step except `privilege_intelligence`) — i.e. safe, idempotent,
read-only analyses, never anything state-changing. On failure, the engine retries up to
`retry.attempts` times with a `retry.delay_seconds` pause between attempts, emitting a
`step.retrying` event each time.

## Parallel execution

When more than one step is "ready" at once and `parallel_execution: true`, the engine
runs that entire wavefront inside a `ThreadPoolExecutor` sized to
`min(len(ready_steps), max_workers)`. For example, once `asset_discovery` completes,
`technology_detection`, `web_enumeration`, `secret_intelligence`, and
`vulnerability_correlation` (which all only require `asset_discovery`) can run
concurrently.

## `config/workflow.yaml` options

```yaml
workflow:
  enabled: true
  parallel_execution: true     # run independent steps concurrently
  max_workers: 4                # thread pool size for a parallel wavefront
  checkpoint: true               # persist state after every step transition
  logging: true

  retry:
    enabled: true
    attempts: 3
    delay_seconds: 2

  timeout:
    enabled: true
    default_seconds: 300        # fallback for any step with no specific entry below
    steps:
      recon: 120
      asset_discovery: 60
      technology: 30
      web: 300
      secrets: 60
      vulnerability: 120
      privilege: 60
      decision: 30
      report: 30

  validation:
    min_python: [3, 9]
    config_files: [config/workflow.yaml, config/scan.yaml, ...]
    dependencies: [yaml, typer, rich, jinja2, reportlab]

  report:
    auto_generate: true
    formats: [json]

  # steps: [...]   # optional - replaces the built-in step/dependency list wholesale
```

A missing file or key degrades to the Python defaults in `core/workflow/*.py` rather
than raising, matching every other CyberRecon config loader's convention.

## Running and monitoring a workflow

### CLI (`core/cli.py`)

```bash
python cyberrecon.py workflow run <target> [--ports ...] [--report-formats json,html,pdf] [--format table|json]
python cyberrecon.py workflow status [<target>]     # defaults to the most recently run target
python cyberrecon.py workflow resume [<target>]
python cyberrecon.py workflow cancel [<target>]
```

`workflow run`/`resume`/`status` print a terminal dashboard (per-step status icons and
progress bar) and a summary (duration, steps completed/failed, warnings); `--format json`
additionally prints a JSON summary.

### REST (`dashboard/routers/workflow.py`)

```
POST /workflow/run      { "target": "...", "ports": "", "report_formats": "json", ... }   # ANALYST+
GET  /workflow/status?target=...                                                            # VIEWER+
POST /workflow/resume    { "target": "..." }                                                # ANALYST+
POST /workflow/cancel    { "target": "..." }                                                 # ANALYST+
```

See `docs/api.md` for the full request/response shapes and auth requirements.
