"""Example scanning plugin: detects the EICAR test string only.

It shows the plugin interface and lets you test the plugin path end to end
without a vendor SDK. Do not use it to protect real data.

scanner.conf:
    [engine]
    type = plugin
    [plugin]
    module = /opt/fpolicy-av/engines/example_eicar.py
    max_read_mb = 100          # any other key is passed to setup(options)

Interface (only scan() is required):
    NAME                          label shown in the decision log ("via plugin:<NAME>")
    setup(options)                called once with the other [plugin] keys (strings)
    scan(path, timeout)           -> (infected, signature or None); raise on errors
    version()                     -> text that changes with the signatures (cache key)
    check()                       -> short text for --check; raise if not usable
"""

NAME = "example-eicar"
EICAR = bytes.fromhex(  # hex, so this file is not itself flagged
    "58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d"
    "5354414e444152442d414e544956495255532d544553542d46494c452124482b482a")
_max_read = 100 * 1024 * 1024


def setup(options):
    global _max_read
    _max_read = int(options.get("max_read_mb", "100")) * 1024 * 1024


def scan(path, timeout):
    with open(path, "rb") as f:
        data = f.read(_max_read)
    if EICAR in data:
        return True, "Example.EICAR-Test-File"
    return False, None


def version():
    return "example-1"


def check():
    return "EICAR-only example plugin (not a real antivirus)"
