"""Plugin backend: a Python file that calls a vendor SDK.

For engines reached through an SDK (gRPC, a vendor library ...). The plugin is
a small Python file with a scan(path, timeout) function; the kit's engines/
folder has an EICAR-only example and a Trend Vision One template. The wizard
copies engines/ to /opt/fpolicy-av/engines/; put your own plugin there too
(owner root, not writable by others: the service refuses it otherwise).
"""

import os
import re

from .third_party import KIT_DIR, OPT_ENGINES, ThirdPartyBackend

RESERVED = ("module", "sys_path")


def v_plugin_path(x):
    x = x.strip()
    if not x.startswith("/") or not x.endswith(".py"):
        return False, "enter the absolute path of a .py file, e.g. /opt/fpolicy-av/engines/vendor.py"
    return True, x


def v_options(x):
    """'key=value, key2=value2' -> normalised text."""
    items = []
    for part in [p.strip() for p in x.split(",") if p.strip()]:
        key, sep, value = part.partition("=")
        if not sep or not re.fullmatch(r"[a-z][a-z0-9_]*", key.strip()) or key.strip() in RESERVED:
            return False, f"'{part}': use key=value (lower-case key, not module or sys_path)"
        items.append(f"{key.strip()}={value.strip()}")
    return True, ", ".join(items)


def kit_plugins():
    folder = os.path.join(KIT_DIR, "engines")
    return sorted(n for n in os.listdir(folder) if n.endswith(".py")) if os.path.isdir(folder) else []


def parse_options(text):
    out = {}
    for part in [p.strip() for p in (text or "").split(",") if p.strip()]:
        key, _, value = part.partition("=")
        out[key.strip()] = value.strip()
    return out


class PluginBackend(ThirdPartyBackend):
    key = "plugin"
    name = "Plugin"
    engine_type = "plugin"
    title = "Vendor SDK through a Python plugin (engines/)"
    description = "a small Python file with scan(path, timeout); example and template included"
    required = ("module",)
    fields = (
        ("module", "the plugin file (owner root, not writable by group or others)"),
        ("sys_path", "extra import paths, comma-separated (e.g. a virtualenv's site-packages)"),
    )

    def ask_settings(self, ui, pe, eng):
        examples = kit_plugins()
        eng["module"] = ui.ask("Plugin file", pe.get("module", ""), v_plugin_path, allow_empty=True,
                               help=f"Files in the kit's engines/ folder are copied to "
                                    f"{OPT_ENGINES}/ ({', '.join(examples) or 'none'}). "
                                    f"example_eicar.py only detects the EICAR test string: use "
                                    f"it to test, never to protect data.")
        eng["sys_path"] = ui.ask("Extra import paths for the SDK (blank = none)",
                                 pe.get("sys_path", ""), allow_empty=True)
        eng["options"] = ui.ask("Plugin settings, key=value separated by commas (blank = none)",
                                pe.get("options", ""), v_options, allow_empty=True,
                                help="Passed to the plugin's setup(options) and written to "
                                     "[plugin] in scanner.conf.")

    def extra_conf_lines(self, eng):
        opts = parse_options(eng.get("options", ""))
        if not opts:
            return []
        return ["# plugin settings, passed to setup(options)"] + [f"{k} = {v}" for k, v in opts.items()]

    def describe(self, plan):
        m = plan["engine"].get("module")
        return f"plugin {m}" if m else "plugin (file not set yet)"

    def engine_notes(self):
        return ["The plugin must define scan(path, timeout) -> (infected, signature); setup(options), "
                "version() and check() are optional. See engines/example_eicar.py.",
                "Exceptions raised by the plugin are scan errors: the open is answered by the fail mode.",
                "The service refuses a plugin file that is writable by group or others."]
