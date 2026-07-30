from __future__ import annotations

# Ders 36 item 19: the Plugin SDK's own version, independent of CyberRecon's release
# version - lets a future SDK v2 change the developer-facing API while
# PluginManager (plugins/manager.py) still knows whether an older plugin's declared
# `sdk_version` is compatible with the build it's running on.
SDK_VERSION = "1.0"
