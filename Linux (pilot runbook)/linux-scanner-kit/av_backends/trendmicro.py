"""Trend Micro backend: Trend Vision One File Security, through the SDK plugin.

A preset of the plugin backend: it uses engines/trendmicro_visionone.py (a
template written from the SDK documentation and NOT tested against Trend's
service), installs the SDK (pip package visionone-filesecurity) in its own
virtual environment, and stores the Vision One API key in
/etc/fpolicy-av/engine.secret. A Trend Micro product that offers ICAP instead
connects with the icap backend.
"""

import os
import re
import sys

from .plugin import PluginBackend
from .third_party import ENGINE_SECRET, OPT_DIR, OPT_ENGINES

VENV = f"{OPT_DIR}/venv"
SDK_PACKAGE = "visionone-filesecurity"
SITE_PACKAGES = f"{VENV}/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
MODULE = f"{OPT_ENGINES}/trendmicro_visionone.py"


def v_region(x):
    x = x.strip().lower()
    if re.fullmatch(r"[a-z]{2}-[a-z]+-\d", x):
        return True, x
    return False, "enter a Vision One region such as us-east-1 or eu-central-1"


class TrendVisionOneBackend(PluginBackend):
    key = "trendmicro"
    name = "Trend Micro"
    title = "Trend Vision One File Security (SDK plugin: template, test it first)"
    description = "Trend's cloud scanning via its Python SDK; Trend ICAP products: use icap"
    required = ("module", "region")
    key_prompt = "Vision One API key (blank to keep the stored one, or to add it later)"
    packages = ("python3-venv",)
    package_notes = (("python3-venv", "a virtual environment for the Vision One SDK"),)

    def ask_settings(self, ui, pe, eng):
        ui.note("This uses engines/trendmicro_visionone.py, a template written from the Vision "
                "One File Security SDK documentation and not tested against Trend's service: "
                "test it with your account before relying on it.")
        if sys.version_info < (3, 11):
            ui.note(f"This host has Python {sys.version.split()[0]}: current SDK releases need "
                    f"3.11 or later, so pip installs the newest release that supports it "
                    f"(Ubuntu 24.04 has 3.12).")
        eng["module"] = MODULE
        eng["sys_path"] = SITE_PACKAGES
        eng["region"] = ui.ask("Vision One region of the API key", pe.get("region", ""), v_region,
                               allow_empty=True,
                               help="For example us-east-1, eu-central-1, ap-southeast-1. The "
                                    "API key needs the 'Run file scan via SDK' permission.")
        eng["pml"] = "yes" if ui.ask_yes("Also use Predictive Machine Learning (PML) detection?",
                                         str(pe.get("pml", "no")) == "yes") else "no"
        eng["tags"] = ui.ask("Tags for the scan results", pe.get("tags", "fpolicy-av"))
        eng["install_sdk"] = ui.ask_yes(f"Install the SDK now (pip install {SDK_PACKAGE}, needs "
                                        f"HTTPS to PyPI)?", pe.get("install_sdk", True))
        eng["options"] = ""

    def missing(self, plan):
        missing = super().missing(plan)
        if not plan.get("engine_secret") and not os.path.exists(ENGINE_SECRET):
            missing.append("API key")
        return missing

    def extra_conf_lines(self, eng):
        return ["# Vision One settings (see the plugin file for each one)",
                f"region = {eng.get('region', '')}", f"api_key_file = {ENGINE_SECRET}",
                f"pml = {eng.get('pml', 'no')}", f"tags = {eng.get('tags', 'fpolicy-av')}",
                "sdk_timeout_s = 300"]

    def describe(self, plan):
        r = plan["engine"].get("region")
        return f"Trend Vision One File Security ({r})" if r else "Trend Vision One (region not set yet)"

    def extra_steps(self):
        return [("Install the Trend Vision One SDK", f"pip install {SDK_PACKAGE} in {VENV} (its "
                 "own virtual environment).", self.step_sdk)]

    def step_sdk(self, ui, plan, facts):
        if not plan["engine"].get("install_sdk"):
            ui.skip(f"not installed: run  sudo {VENV}/bin/pip install {SDK_PACKAGE}  later")
            return "skip"
        ui.run([sys.executable, "-m", "venv", VENV], timeout=300)
        ui.run([f"{VENV}/bin/pip", "install", "--upgrade", SDK_PACKAGE], timeout=900)
        ui.run([f"{VENV}/bin/pip", "show", SDK_PACKAGE], check=False, changes=False)
        ui.ok(f"SDK installed in {VENV}")
        return None

    def engine_notes(self):
        return [f"Plugin: {MODULE} (template from the SDK documentation: test with your account).",
                f"SDK: {VENV} (sudo {VENV}/bin/pip install --upgrade {SDK_PACKAGE} to update it).",
                "The scanners need outbound HTTPS to the Vision One region.",
                "Files are sent to Trend's cloud service for scanning: check this fits your data "
                "policy.",
                "A Trend Micro product that offers ICAP connects with the icap engine instead."]
