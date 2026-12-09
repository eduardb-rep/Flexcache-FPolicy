"""What the ICAP, HTTP and plugin backends share.

They don't install an antivirus engine: they connect the scanners to one that
runs elsewhere (an ICAP service, a REST scanning API) or that a vendor SDK
reaches (a plugin). The wizard asks for the connection settings and writes them
to scanner.conf ([engine] plus the engine's own section). Settings left blank
can be filled in later: the service is then installed but not started, and
/etc/fpolicy-av/ENGINE-SETUP.txt lists what to finish.
"""

import configparser
import os
import shutil
import sys
import tempfile

from fpav_common import StepError

from .base import AVBackend

KIT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVC_USER = "fpolicy-av"
OPT_DIR = "/opt/fpolicy-av"
OPT_ENGINES = os.path.join(OPT_DIR, "engines")
ENGINE_SECRET = os.path.join("/etc/fpolicy-av", "engine.secret")   # path of the API key file
SETUP_NOTES = "/etc/fpolicy-av/ENGINE-SETUP.txt"
SERVER_DST = os.path.join(OPT_DIR, "fpolicy_av_linux.py")
CLIENT_NAME = "fpav_engines.py"
EICAR_HEX = ("58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d"
             "5354414e444152442d414e544956495255532d544553542d46494c452124482b482a")
BLANK_NOTE = ("Leave a value blank to fill it in later in /etc/fpolicy-av/scanner.conf: the "
              "service is then installed but not started, and ENGINE-SETUP.txt lists what to "
              "finish.")


def engines_module():
    """The kit's fpav_engines.py (the same engine code the server runs)."""
    if KIT_DIR not in sys.path:
        sys.path.insert(0, KIT_DIR)
    try:
        import fpav_engines
    except ImportError as e:
        raise StepError(f"{CLIENT_NAME} not found in {KIT_DIR} ({e})")
    return fpav_engines


def install_engine_files(ui):
    """Copy the engine client and the engines/ folder (plugins) next to the server."""
    ui.mkdir(OPT_DIR, 0o755)
    ui.mkdir(OPT_ENGINES, 0o750, ("root", SVC_USER) if not ui.dry_run else None)
    items = [(os.path.join(KIT_DIR, CLIENT_NAME), os.path.join(OPT_DIR, CLIENT_NAME))]
    src_dir = os.path.join(KIT_DIR, "engines")
    if os.path.isdir(src_dir):
        items += [(os.path.join(src_dir, n), os.path.join(OPT_ENGINES, n))
                  for n in sorted(os.listdir(src_dir)) if n.endswith(".py")]
    for src, dst in items:
        ui.say(f"copy {src} -> {dst} (mode 0640, owner root:{SVC_USER})")
        if not ui.dry_run:
            shutil.copy2(src, dst)
            shutil.chown(dst, "root", SVC_USER)
            os.chmod(dst, 0o640)


class ThirdPartyBackend(AVBackend):
    """Common questions, scanner.conf text, install steps and notes."""
    engine_type = ""        # icap | http | plugin
    required = ()           # engine keys needed before the service can start
    key_prompt = ""         # question for an API key; empty: this engine uses none
    secret_keys = ("engine_secret",)
    fields = ()             # (key, comment) written to the engine's section, in order

    # ---- questions ----
    def previous(self, prev):
        """Previous engine answers, when the previous run used the same backend."""
        return dict(prev.get("engine") or {}) if prev.get("av_backend") == self.key else {}

    def ask_settings(self, ui, pe, eng):
        """The engine's own questions (subclasses)."""
        return None

    def collect(self, ui, facts, prev, plan):
        pe = self.previous(prev)
        ui.section(f"{self.name} engine")
        ui.note(BLANK_NOTE)
        eng = {"type": self.engine_type}
        self.ask_settings(ui, pe, eng)
        eng["max_mb"] = ui.ask_int(
            "Largest file sent to the engine, in MB", pe.get("max_mb", 2000), 1, 100000,
            help="Bigger files are not scanned (logged as an error and answered by the fail "
                 "mode). Keep it at or below the engine's own limit.")
        eng["version"] = ui.ask(
            "Text added to the verdict cache key (blank = none)", pe.get("version", ""),
            allow_empty=True,
            help="The scanners reuse cached verdicts until the engine reports a new version. "
                 "Change this text to make them rescan everything (for example after an "
                 "engine update the engine doesn't report).")
        if self.key_prompt:
            self.collect_secret(ui, plan, eng)
        plan["engine"] = eng

    def collect_secret(self, ui, plan, eng):
        secret = ui.ask_secret(self.key_prompt, ("FPAV_ENGINE_SECRET",), allow_empty=True)
        plan["engine_secret"] = secret
        stored = os.path.exists(ENGINE_SECRET)
        eng["secret_file"] = ENGINE_SECRET if (secret or stored) else ""
        if stored and not secret:
            ui.note(f"keeping the key already stored in {ENGINE_SECRET}")

    # ---- what the common steps use ----
    def missing(self, plan):
        eng = plan.get("engine") or {}
        return [k for k in self.required if not str(eng.get(k, "")).strip()]

    def ready(self, plan):
        return not self.missing(plan)

    def conf_lines(self, plan):
        eng = plan["engine"]
        lines = ["[engine]", f"type = {self.engine_type}", f"max_mb = {eng.get('max_mb', 2000)}",
                 f"version = {eng.get('version', '')}", "", f"[{self.engine_type}]"]
        for key, comment in self.fields:
            lines += [f"# {comment}", f"{key} = {eng.get(key, '')}"]
        lines += self.extra_conf_lines(eng)
        return lines

    def extra_conf_lines(self, eng):
        return []

    def describe(self, plan):
        return self.engine_type

    def summary_rows(self, plan):
        missing = self.missing(plan)
        return [("engine", self.describe(plan)),
                ("engine settings", "complete" if not missing else
                 f"to finish later: {', '.join(missing)} (service not started)")]

    def install_steps(self):
        steps = [("Install the engine client", f"{CLIENT_NAME} and the plugins in engines/, "
                  "next to the FPolicy server.", self.step_client)]
        if self.key_prompt:
            steps.append(("Store the engine secret", f"The API key, in {ENGINE_SECRET} (root "
                          "and the service account only).", self.step_secret))
        steps += self.extra_steps()
        steps.append(("Test the scanning engine", "Connect, then scan an EICAR and a clean test "
                      "file through the engine.", self.step_test))
        return steps

    def extra_steps(self):
        """Steps between the secret and the test (subclasses)."""
        return []

    # ---- install steps ----
    def step_client(self, ui, plan, facts):
        install_engine_files(ui)
        ui.ok("engine client installed")

    def step_secret(self, ui, plan, facts):
        secret = plan.get("engine_secret") or ""
        if not secret:
            ui.skip("no new key given" + (f" (keeping {ENGINE_SECRET})"
                                          if os.path.exists(ENGINE_SECRET) else ""))
            return "skip"
        ui.write_file(ENGINE_SECRET, secret + "\n", 0o640,
                      ("root", SVC_USER) if not ui.dry_run else None, show="none")
        ui.ok(f"key stored in {ENGINE_SECRET}")
        return None

    def build_engine(self, plan):
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string("\n".join(self.conf_lines(plan)) + "\n")
        try:
            return engines_module().build(cfg)
        except (ValueError, OSError, ImportError) as e:
            raise StepError(f"engine settings: {e}")

    def step_test(self, ui, plan, facts):
        missing = self.missing(plan)
        if missing:
            ui.warn(f"not configured yet ({', '.join(missing)}): the engine can't be tested. "
                    f"The service is installed but not started; see {SETUP_NOTES}.")
            return None
        if ui.dry_run:
            ui.skip("dry run: not connecting to the engine")
            return "skip"
        engine = self.build_engine(plan)
        ui.say(f"engine: {engine.describe()}")
        report = {"OK": ui.ok, "WARN": ui.warn, "FAIL": ui.fail, "INFO": ui.say}
        rows = engine.check(timeout=10)
        for status, msg in rows:
            report.get(status, ui.say)(msg)
        if any(status == "FAIL" for status, _ in rows):
            raise StepError("the engine is not reachable or refused the request (FAIL above): "
                            "check its address, the network path / security group and the "
                            "settings, then retry")
        self.test_scans(ui, engine)
        return None

    @staticmethod
    def test_scans(ui, engine):
        tmp = tempfile.mkdtemp(prefix="fpav-engine-")
        try:
            for label, data, expect in (("EICAR", bytes.fromhex(EICAR_HEX), True),
                                        ("clean", b"fpolicy-av clean test\n", False)):
                p = os.path.join(tmp, f"{label}.txt")
                with open(p, "wb") as f:
                    f.write(data)
                try:
                    infected, sig, used = engine.scan(p, 30)
                except (OSError, RuntimeError) as e:
                    raise StepError(f"scan of the {label} test file failed: {e}")
                res = f"FOUND {sig}" if infected else "clean"
                if infected != expect:
                    raise StepError(f"{label} test file -> {res} (unexpected)")
                ui.ok(f"{label} test file -> {res} (via {used})")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ---- notes for the operator ----
    def engine_notes(self):
        """Engine-specific lines for ENGINE-SETUP.txt (subclasses)."""
        return []

    def setup_notes(self, plan):
        missing = self.missing(plan)
        lines = [f"FPolicy AV scanner: {self.name} engine", "=" * 60, ""]
        if missing:
            lines += [f"NOT FINISHED: these settings are empty: {', '.join(missing)}.",
                      "The fpolicy-av service is installed but not started.", ""]
        lines += [f"1. Settings: /etc/fpolicy-av/scanner.conf, sections [engine] and "
                  f"[{self.engine_type}]", "   (each field has a comment above it)."]
        if self.key_prompt:
            lines += [f"   The API key is in {ENGINE_SECRET} (mode 0640, root:{SVC_USER}).",
                      "   To change it: sudoedit " + ENGINE_SECRET]
        lines += ["", "2. Check the engine and the shares:",
                  f"   sudo -u {SVC_USER} python3 {SERVER_DST} --check",
                  "   It must end with 'all checks passed'.", "",
                  "3. Start (or restart after a change):",
                  "   sudo systemctl enable --now fpolicy-av     # or: sudo systemctl restart fpolicy-av",
                  "", "4. Play ONTAP against the running service:",
                  f"   sudo -u {SVC_USER} python3 {SERVER_DST} --selftest", ""]
        notes = self.engine_notes()
        if notes:
            lines += ["Notes for this engine:"] + [f"  - {n}" for n in notes] + [""]
        lines += ["Decisions and errors: /var/log/fpolicy-av/fpolicy_av.log ('via "
                  f"{self.engine_type}' on each scanned file)."]
        return "\n".join(lines) + "\n"
