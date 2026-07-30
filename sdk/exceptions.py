from __future__ import annotations


class PluginError(Exception):
    """Base class for every CyberRecon Plugin SDK exception (Ders 36 item 12). A plain
    Exception from a plugin is still caught by PluginManager.run_plugins()'s generic
    error isolation just the same - these exist so a plugin author (and CyberRecon's own
    logs) can say *what kind* of failure happened, not to change how it's isolated."""


class PluginConfigurationError(PluginError):
    """Raised when a plugin's own config/plugins.yaml settings are missing or invalid -
    see sdk.config.PluginConfig.require()/get_int()."""


class PluginExecutionError(PluginError):
    """Raised when a plugin's run() fails for a reason worth naming, rather than letting
    an unrelated exception type (KeyError, ValueError, ...) leak through."""


class PluginValidationError(PluginError):
    """Raised when a Finding or plugin fails validation - either the SDK's own
    (sdk.finding.Finding.__post_init__) or PluginManager's pre-registration checks
    (Ders 36 item 18)."""
