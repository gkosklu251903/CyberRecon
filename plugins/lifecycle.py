from __future__ import annotations

# Ders 35 item 9: every plugin instance moves through these states in order, tracked on
# `Plugin.status` by PluginManager - DISCOVERED as soon as PluginLoader finds the class,
# then either FAILED (validation) or forward to COMPLETED/FAILED (execution). Kept as
# plain string constants rather than an enum.Enum to match this codebase's existing
# fixed-vocabulary convention (see models/finding_lifecycle.py's STATUS_* constants).
DISCOVERED = "DISCOVERED"
VALIDATED = "VALIDATED"
REGISTERED = "REGISTERED"
ENABLED = "ENABLED"
DISABLED = "DISABLED"
RUNNING = "RUNNING"
COMPLETED = "COMPLETED"
FAILED = "FAILED"

ALL_STATUSES = (DISCOVERED, VALIDATED, REGISTERED, ENABLED, DISABLED, RUNNING, COMPLETED, FAILED)
