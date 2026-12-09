"""Antivirus backends the scanner wizard can install.

  clamav      ClamAV from the Ubuntu archive (the default)
  icap        any antivirus engine with an ICAP service
  http        a REST scanning API
  plugin      a vendor SDK, called from a Python plugin in engines/
  trendmicro  Trend Vision One File Security (the plugin, preset; template)

setup_scanner.py asks which one to use; base.py describes what a backend
provides. A new backend is a module in this folder, added to BACKENDS below.
"""

from .base import AVBackend, BackendNotImplemented
from .clamav import ClamAVBackend
from .http_api import HTTPBackend
from .icap import ICAPBackend
from .plugin import PluginBackend
from .trendmicro import TrendVisionOneBackend

DEFAULT = "clamav"
BACKENDS = {b.key: b for b in (ClamAVBackend(), ICAPBackend(), HTTPBackend(), PluginBackend(),
                               TrendVisionOneBackend())}

__all__ = ["AVBackend", "BackendNotImplemented", "BACKENDS", "DEFAULT", "get"]


def get(key):
    """The backend for an answer; the default (ClamAV) for an unknown or empty one."""
    return BACKENDS.get(key or DEFAULT, BACKENDS[DEFAULT])
