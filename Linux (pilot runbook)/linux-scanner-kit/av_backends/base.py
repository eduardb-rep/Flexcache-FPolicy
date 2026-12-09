"""What an antivirus backend provides to the scanner wizard (setup_scanner.py).

A backend is the antivirus engine the scanners use to decide allow / deny. The
wizard asks which one to use, then calls these hooks, in this order:

  prepare(ui)                      right after the choice, before any other question.
                                   Raise BackendNotImplemented if the backend can't be
                                   used: the wizard then offers ClamAV or quits.
  collect(ui, facts, prev, plan)   the backend's own questions. Store the answers in
                                   plan (they are saved in wizard-answers.json, without
                                   passwords, and offered as defaults on the next run).
  summary_rows(plan)               (label, value) lines for the summary (phase 3).
  packages, package_notes          Ubuntu packages to install with the common ones.
  install_steps()                  [(title, why, function)] install steps, run after
                                   "Create the service account". Each function is
                                   called as function(ui, plan, facts), like the
                                   wizard's own steps (raise StepError on a failure).
  uninstall_question, uninstall(ui)
                                   what --uninstall asks, and what it removes.

and these, which the common steps use:

  conf_lines(plan)                 the engine's section(s) of scanner.conf.
  service_groups, unit_after       extra groups for the service account, and the
                                   systemd units the fpolicy-av service starts after.
  ready(plan)                      False while settings are missing: the service is
                                   then installed but not started.
  setup_notes(plan)                text for /etc/fpolicy-av/ENGINE-SETUP.txt, or None.
  secret_keys                      plan keys never saved in wizard-answers.json.
"""


class BackendNotImplemented(Exception):
    """The chosen backend is a placeholder: its code has not been written yet."""


class AVBackend:
    """Base class: a backend overrides what it needs."""

    key = ""                 # the answer in the wizard and in wizard-answers.json
    name = ""                # short name for messages
    title = ""               # shown in the menu and the summary
    description = ""         # one line for the menu
    available = True         # False: listed as planned, prepare() raises
    packages = ()            # Ubuntu packages
    package_notes = ()       # (package names, what they are for), shown before apt-get
    packages_note = ""       # shown after the packages are installed
    uninstall_question = ""  # empty: --uninstall asks nothing for this backend
    service_groups = ()      # groups the fpolicy-av account joins
    unit_after = ()          # systemd units the service starts after (and wants)
    secret_keys = ()         # plan keys removed before the answers are saved

    def prepare(self, ui):
        """Check the backend can be used (ClamAV: always). Raise BackendNotImplemented if not."""
        return None

    def collect(self, ui, facts, prev, plan):
        """Ask the backend's questions; the answers go into plan."""
        return None

    def summary_rows(self, plan):
        """(label, value) rows for the summary."""
        return []

    def install_steps(self):
        """[(title, why, function)] steps, run after the service account is created."""
        return []

    def uninstall(self, ui):
        """Remove what install_steps() added (packages are kept)."""
        return None

    def conf_lines(self, plan):
        """The engine's scanner.conf section(s), as lines."""
        return []

    def ready(self, plan):
        """True when the service can be started with these settings."""
        return True

    def setup_notes(self, plan):
        """Instructions saved as ENGINE-SETUP.txt (None: no file)."""
        return None
