"""Trend Vision One File Security as a scanning plugin (TEMPLATE, NOT TESTED).

Calls the Trend Vision One File Security Python SDK (package
visionone-filesecurity, module amaas.grpc). The file is sent to Trend's cloud
scanning service over TLS; the verdict comes back as JSON. Written from the
SDK's published documentation: test it with your Vision One account before any
use, and check the SDK version you install (its API changed between releases).

Prerequisites
  - A Trend Vision One API key with the "Run file scan via SDK" permission,
    and the region it belongs to (for example us-east-1, eu-central-1).
  - Python 3.11 or later for current SDK releases (Ubuntu 24.04 has 3.12).
  - Outbound HTTPS from the scanners to the Vision One region.

Install, on each scanner (the SDK goes into its own virtual environment):
    sudo python3 -m venv /opt/fpolicy-av/venv
    sudo /opt/fpolicy-av/venv/bin/pip install visionone-filesecurity
    sudo install -m 0640 -o root -g fpolicy-av /dev/null /etc/fpolicy-av/engine.secret
    sudoedit /etc/fpolicy-av/engine.secret          # paste the API key, one line

scanner.conf:
    [engine]
    type = plugin
    [plugin]
    module = /opt/fpolicy-av/engines/trendmicro_visionone.py
    sys_path = /opt/fpolicy-av/venv/lib/python3.12/site-packages
    region = us-east-1
    api_key_file = /etc/fpolicy-av/engine.secret
    pml = no                    # yes: also Predictive Machine Learning detection
    tags = fpolicy-av           # comma-separated, at most 8
    sdk_timeout_s = 300         # the SDK's own scan timeout

Then check it:  sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check
"""

import json
import os

NAME = "trendmicro-visionone"

_state = {"handle": None, "grpc": None, "tags": ["fpolicy-av"], "pml": False,
          "region": "", "scanner_version": None}


def _read_key(path):
    with open(path, encoding="utf-8") as f:
        key = f.read().strip()
    if not key:
        raise ValueError(f"{path} is empty: put the Vision One API key in it")
    return key


def setup(options):
    """Open the SDK channel once, when the server starts."""
    try:
        import amaas.grpc as tm_grpc
    except ImportError as e:
        raise ImportError("visionone-filesecurity is not installed for this Python: install it "
                          "in /opt/fpolicy-av/venv and set [plugin] sys_path to its "
                          f"site-packages ({e})")
    region = options.get("region", "").strip()
    if not region:
        raise ValueError("[plugin] region is empty (the Vision One region of the API key)")
    key = _read_key(options.get("api_key_file", "/etc/fpolicy-av/engine.secret").strip())
    os.environ.setdefault("TM_AM_SCAN_TIMEOUT_SECS", options.get("sdk_timeout_s", "300").strip())
    _state.update(
        grpc=tm_grpc, region=region,
        tags=[t.strip()[:63] for t in options.get("tags", "fpolicy-av").split(",") if t.strip()][:8],
        pml=options.get("pml", "no").strip().lower() in ("1", "yes", "true"),
        handle=tm_grpc.init_by_region(region=region, api_key=key))


def scan(path, timeout):
    """(infected, malware names or None). scanResult is the number of malware found."""
    tm_grpc = _state["grpc"]
    reply = tm_grpc.scan_file(_state["handle"], file_name=path, tags=_state["tags"],
                              pml=_state["pml"])
    result = json.loads(reply)
    if result.get("scannerVersion"):
        _state["scanner_version"] = result["scannerVersion"]
    found = int(result.get("scanResult", 0) or 0)
    if found <= 0:
        return False, None
    names = [m.get("malwareName", "") for m in result.get("foundMalwares", []) if m.get("malwareName")]
    return True, ", ".join(names) or "malware found"


def version():
    """The scanner version Vision One reports with each result (None until the first scan)."""
    return _state["scanner_version"]


def check():
    if _state["handle"] is None:
        raise RuntimeError("SDK channel not open")
    return f"Vision One File Security SDK channel open (region {_state['region']})"
