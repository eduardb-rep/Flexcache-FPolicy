"""Offline test of the antivirus-backend choice in setup_scanner.py.

No root, no network, nothing installed. Run from the kit folder:
    python3 tests/test_backends.py
"""
import builtins
import contextlib
import io
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import av_backends  # noqa: E402
import setup_scanner as wizard  # noqa: E402
from fpav_common import UI  # noqa: E402

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'}  {name}")


def choose(answers, interactive=True, prev=None):
    """Run the engine question with scripted answers: (backend or exit code, output)."""
    it = iter(answers)
    builtins.input = lambda prompt="": next(it)
    ui = UI(dry_run=True, interactive=interactive)
    ui.color = False
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            result = wizard.choose_backend(ui, prev or {})
        except SystemExit as e:
            result = e.code
    return result, out.getvalue()


class Placeholder(av_backends.AVBackend):
    """A backend that is not written yet (the wizard's not-implemented path)."""
    key, name, title, description = "future", "Future engine", "Future engine", "not written yet"

    def prepare(self, ui):
        raise av_backends.BackendNotImplemented("the Future engine is only a placeholder")


def test_registry():
    check("registry: clamav, icap, http, plugin, trendmicro",
          list(av_backends.BACKENDS) == ["clamav", "icap", "http", "plugin", "trendmicro"])
    check("default is clamav", av_backends.get(None).key == "clamav")
    clam = av_backends.BACKENDS["clamav"]
    check("clamav has 3 install steps", len(clam.install_steps()) == 3)
    steps = wizard.install_steps(clam)
    titles = [t for t, _, _ in steps]
    check("clamav steps come after the service account",
          titles.index("Configure clamd") == titles.index("Create the service account") + 1)
    check("19 install steps with clamav", len(steps) == 19)
    check("clamav: service account joins clamav", clam.service_groups == ("clamav",))
    icap = av_backends.BACKENDS["icap"]
    titles = [t for t, _, _ in wizard.install_steps(icap)]
    check("icap: no ClamAV steps, engine client + test instead",
          "Configure clamd" not in titles and "Test the scanning engine" in titles)
    check("icap: no clamav group", icap.service_groups == ())
    tm = av_backends.BACKENDS["trendmicro"]
    check("trendmicro: SDK install step", "Install the Trend Vision One SDK"
          in [t for t, _, _ in tm.install_steps()])


def test_third_party_plan():
    icap = av_backends.BACKENDS["icap"]
    plan = {"engine": {"type": "icap", "host": "", "port": 1344, "service": "avscan",
                       "method": "RESPMOD", "max_mb": 2000, "version": ""}}
    check("icap without host: not ready", not icap.ready(plan) and icap.missing(plan) == ["host"])
    plan["engine"]["host"] = "10.0.3.20"
    check("icap with host: ready", icap.ready(plan))
    text = "\n".join(icap.conf_lines(plan))
    check("icap: scanner.conf has [engine] type = icap and [icap] host",
          "[engine]\ntype = icap" in text and "host = 10.0.3.20" in text)
    notes = icap.setup_notes(plan)
    check("icap: ENGINE-SETUP notes explain how to check and start", "--check" in notes
          and "systemctl enable --now fpolicy-av" in notes)


def test_choice():
    b, _ = choose([""])
    check("Enter -> clamav", getattr(b, "key", None) == "clamav")
    b, _ = choose(["icap"])
    check("icap chosen", getattr(b, "key", None) == "icap")
    av_backends.BACKENDS["future"] = Placeholder()
    try:
        b, out = choose(["future", ""])
        check("placeholder -> error shown", "Future engine: not implemented yet" in out)
        check("placeholder -> Enter continues with clamav", getattr(b, "key", None) == "clamav")
        code, out = choose(["future", "quit"])
        check("placeholder -> quit stops the wizard",
              isinstance(code, str) and "nothing was changed" in code)
        code, out = choose([], interactive=False, prev={"av_backend": "future"})
        check("--non-interactive placeholder -> exit code 3", code == 3)
    finally:
        del av_backends.BACKENDS["future"]
    code, _ = choose([], interactive=False, prev={"av_backend": "other"})
    check("--non-interactive unknown engine -> stops", isinstance(code, str))


def main():
    test_registry()
    test_third_party_plan()
    test_choice()
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)


main()
