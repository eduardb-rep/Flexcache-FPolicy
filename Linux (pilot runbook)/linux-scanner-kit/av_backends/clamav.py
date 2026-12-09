"""ClamAV backend: the antivirus engine of the current deployment.

ClamAV comes from the Ubuntu archive (clamav-daemon, clamav-freshclam). The
scanner hands each open file to clamd over its local UNIX socket (fdpass), so
the install steps here configure clamd for that, load the signatures, then start
clamd and test it with an EICAR and a clean file.

These steps are the ones setup_scanner.py 2.1 ran; only their place changed.
"""

import glob
import os
import re
import shutil
import sys
import tempfile
import time

from fpav_common import StepError, managed_block, read_text, remove_managed_block

from .base import AVBackend

KIT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STREAM_MAX_MB = 100   # INSTREAM cap: the largest sync limit (sync_limit_mb) the scanner accepts
APPARMOR_BLOCK = "fpolicy-av scan$ mounts"   # managed block in the clamd AppArmor local file

CLAMD_CONF = "/etc/clamav/clamd.conf"
CLAMD_SERVICE = "clamav-daemon.service"
CLAMD_SOCKET_UNIT = "clamav-daemon.socket"
FRESHCLAM_SERVICE = "clamav-freshclam"
FRESHCLAM_CONF = "/etc/clamav/freshclam.conf"
CLAMD_SOCK = "/run/clamav/clamd.ctl"
CLAMD_DB = "/var/lib/clamav"
LAB_SIG = os.path.join(CLAMD_DB, "lab_eicar.ndb")
CLAMD_DROPINS = ["/etc/systemd/system/clamav-daemon.service.d/fpolicy-av.conf",
                 "/etc/systemd/system/clamav-daemon.socket.d/fpolicy-av.conf"]
APPARMOR_PROFILE = "/etc/apparmor.d/usr.sbin.clamd"
APPARMOR_LOCAL = "/etc/apparmor.d/local/usr.sbin.clamd"
CLAMAV_CDN = "database.clamav.net"
EICAR_HEX = ("58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d"
             "5354414e444152442d414e544956495255532d544553542d46494c452124482b482a")


def clamd_settings(plan, facts):
    threads = max(8, plan["server"]["workers"] + plan["server"]["bg_workers"])
    st = {
        "LocalSocket": CLAMD_SOCK,
        "LocalSocketGroup": "clamav",
        "LocalSocketMode": "660",
        "FixStaleSocket": "true",
        "StreamMaxLength": f"{STREAM_MAX_MB}M",
        "MaxFileSize": "2000M",
        "MaxScanSize": "2000M",
        "MaxScanTime": "600000",
        "MaxThreads": str(min(threads, 64)),
        "EnableVersionCommand": "true",
    }
    if facts.get("mem_mb", 0) and facts["mem_mb"] < 3800:
        st["ConcurrentDatabaseReload"] = "false"
    return st


WHY_CLAMD = {
    "LocalSocket": "UNIX socket: needed for fdpass",
    "LocalSocketGroup": "the fpolicy-av user joins this group",
    "LocalSocketMode": "only root and the clamav group may connect",
    "FixStaleSocket": "remove a stale socket after a crash",
    "StreamMaxLength": "INSTREAM fallback cap",
    "MaxFileSize": "Ubuntu default 25M would skip bigger files",
    "MaxScanSize": "Ubuntu default 100M",
    "MaxScanTime": "10 min for large background scans",
    "MaxThreads": "screen + background workers",
    "EnableVersionCommand": "Ubuntu default false; the cache key needs it",
    "ConcurrentDatabaseReload": "less than 4 GB RAM: don't load 2 databases at once",
}


def conf_key(line):
    """Directive name of a clamd.conf / freshclam.conf line, None for blanks and comments."""
    return line.split()[0] if line.strip() and not line.lstrip().startswith("#") else None


def conf_value(line):
    parts = line.split(None, 1)
    return parts[1].strip() if len(parts) > 1 else ""


def edit_clamd_conf(text, settings):
    """Set directives in place (first occurrence), drop duplicates, append missing."""
    seen, out, changes = set(), [], []
    for line in text.splitlines():
        key = conf_key(line)
        if key not in settings:
            if line.strip() != "Example":
                out.append(line)
            continue
        if key in seen:
            continue
        seen.add(key)
        old = conf_value(line)
        if old != settings[key]:
            changes.append((key, old, settings[key]))
        out.append(f"{key} {settings[key]}")
    missing = [k for k in settings if k not in seen]
    if missing:
        out.append("# added by the fpolicy-av wizard")
        for k in missing:
            out.append(f"{k} {settings[k]}")
            changes.append((k, "(not set)", settings[k]))
    return "\n".join(out) + "\n", changes


def apparmor_parser_path():
    if shutil.which("apparmor_parser"):
        return shutil.which("apparmor_parser")
    return "/sbin/apparmor_parser" if os.path.exists("/sbin/apparmor_parser") else None


def configure_apparmor(ui, plan):
    """Let the confined clamd read the scan$ mount points (fdpass re-checks the profile)."""
    if not os.path.exists(APPARMOR_PROFILE):
        ui.skip(f"{APPARMOR_PROFILE} not present; no AppArmor change needed")
        return
    mounts = sorted({s["mnt"] for s in plan["svms"]})
    ui.say("AppArmor: Ubuntu confines clamd. Files passed with fdpass are re-checked "
           "against its profile, so clamd needs read access to the mount points.")
    rules = [f"{m}/** r," for m in mounts] + [f"{m}/ r," for m in mounts]
    cur = read_text(APPARMOR_LOCAL)
    ui.write_file(APPARMOR_LOCAL, managed_block(cur, APPARMOR_BLOCK, rules),
                  0o644, show="diff" if cur else "content")
    enabled = read_text("/sys/module/apparmor/parameters/enabled").strip() == "Y"
    parser = apparmor_parser_path()
    if enabled and parser:
        ui.run([parser, "-r", APPARMOR_PROFILE])
        ui.ok("clamd AppArmor profile reloaded with the mount rules")
    else:
        ui.skip("AppArmor is not active (or apparmor_parser missing): profile not reloaded")


def step_clamd_config(ui, plan, facts):
    settings = clamd_settings(plan, facts)
    text = read_text(CLAMD_CONF)
    if not text and not ui.dry_run:
        raise StepError(f"{CLAMD_CONF} not found: is clamav-daemon installed?")
    new, changes = edit_clamd_conf(text, settings)
    ui.say(f"{CLAMD_CONF}: directives the scanner depends on")
    for key, old, val in changes:
        ui.kv(key, f"{old} -> {val}   ({WHY_CLAMD.get(key, '')})")
    changed = [c[0] for c in changes]
    for key in settings:
        if key not in changed:
            ui.kv(key, f"{settings[key]} (already set)")
    ui.write_file(CLAMD_CONF, new, 0o644, show="none")

    ui.say("systemd drop-ins: Ubuntu's clamav-daemon units only start when main.cvd and "
           "daily.cvd exist; these let clamd start with the lab signature alone.")
    dropin = ("# fpolicy-av: start even when only the offline lab signature exists.\n"
              "# An empty Condition line clears the package's database-existence checks.\n"
              "[Unit]\nConditionPathExistsGlob=\n")
    for path in CLAMD_DROPINS:
        ui.write_file(path, dropin)
    configure_apparmor(ui, plan)
    ui.run(["systemctl", "daemon-reload"])
    ui.ok("clamd configured")


def freshclam_proxy(ui, plan):
    m = re.match(r"https?://([^:/]+):(\d+)", plan["proxy"])
    text, _ = edit_clamd_conf(read_text(FRESHCLAM_CONF),
                              {"HTTPProxyServer": m.group(1), "HTTPProxyPort": m.group(2)})
    ui.write_file(FRESHCLAM_CONF, text, 0o644, show="diff")


def run_freshclam(ui):
    """Download the official signatures now; True when they are present afterwards."""
    if ui.dry_run:
        ui.run(["systemctl", "stop", FRESHCLAM_SERVICE], check=False)
        ui.run(["freshclam", "--stdout"], check=False)
        ui.run(["systemctl", "enable", "--now", FRESHCLAM_SERVICE], check=False)
        return True
    ui.note("freshclam can't run while the clamav-freshclam service holds its lock, so the "
            "service is stopped for the manual update and started again afterwards.")
    ui.run(["systemctl", "stop", FRESHCLAM_SERVICE], check=False)
    r = ui.run(["freshclam", "--stdout"], check=False, timeout=1200)
    ui.run(["systemctl", "enable", "--now", FRESHCLAM_SERVICE], check=False)
    got_official = r.ok or bool(glob.glob(os.path.join(CLAMD_DB, "daily.c[vl]d")))
    if got_official:
        ui.ok("official signatures present")
    else:
        ui.warn("freshclam failed (see its output above). Common causes: no HTTPS to "
                "database.clamav.net, a proxy, or the CDN rate limit (try again in an hour).")
    return got_official


def step_signatures(ui, plan, facts):
    if plan["proxy"]:
        freshclam_proxy(ui, plan)
    got_official = run_freshclam(ui) if plan["freshclam"] else False
    if plan["lab_signature"] or not got_official:
        if not plan["lab_signature"]:
            ui.warn("no official signatures: installing the lab EICAR signature so clamd can "
                    "start")
        ui.write_file(LAB_SIG, f"Lab.EICAR-Test-File:0:*:{EICAR_HEX}\n", 0o644,
                      owner=("clamav", "clamav") if not ui.dry_run else None)
    ui.say(f"signature files in {CLAMD_DB}:")
    for f in sorted(glob.glob(os.path.join(CLAMD_DB, "*"))):
        if os.path.isfile(f):
            ui.kv(os.path.basename(f), f"{os.path.getsize(f) / 1048576:.1f} MB")
    ui.ok("signatures ready")


def wait_for_clamd(ui, scanner, limit_s=420):
    ui.say("waiting for clamd to load its database (the full database takes 20-90 s) ...")
    t0 = time.time()
    last = 0
    while not scanner.ping(timeout=5):
        if time.time() - t0 > limit_s:
            ui.run(["systemctl", "status", "clamav-daemon", "--no-pager", "-l", "-n", "30"],
                   check=False, changes=False)
            raise StepError("clamd did not answer PING within 7 minutes")
        if time.time() - last >= 10:
            last = time.time()
            ui.say(f"  ... {time.time() - t0:.0f} s")
        time.sleep(2)
    ui.ok(f"clamd answers PING after {time.time() - t0:.0f} s")


def scan_test_file(ui, scanner, method, label, path, expect):
    """Scan one test file with fdpass or INSTREAM; StepError unless the verdict is expect."""
    scan = scanner.scan_fd if method == "fdpass" else scanner.scan_instream
    try:
        inf, sig, _ = scan(path, 30)
    except (OSError, RuntimeError) as e:
        raise StepError(f"{method} scan of the {label} test file failed: {e}")
    res = f"FOUND {sig}" if inf else "clean"
    if inf != expect:
        raise StepError(f"{method} {label} test file -> {res} (unexpected)")
    ui.ok(f"{method:<8} {label} test file -> {res}")


def test_clamd_scans(ui, fav, scanner):
    # The directory stays private (mode 0700, from mkdtemp): with fdpass clamd gets
    # the open file descriptor, and INSTREAM sends the bytes, so clamd never needs
    # access to the directory itself.
    tmp = tempfile.mkdtemp(prefix="fpav-eicar-")
    try:
        for label, data, expect in (("EICAR", fav.EICAR, True), ("clean", b"hello\n", False)):
            p = os.path.join(tmp, f"{label}.txt")
            with open(p, "wb") as f:
                f.write(data)
            for method in ("fdpass", "INSTREAM"):
                scan_test_file(ui, scanner, method, label, p, expect)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def step_clamd_start(ui, plan, facts):
    fav = server_module()
    ui.run(["systemctl", "enable", CLAMD_SOCKET_UNIT, CLAMD_SERVICE], check=False)
    ui.run(["systemctl", "stop", CLAMD_SERVICE], check=False)
    ui.run(["systemctl", "restart", CLAMD_SOCKET_UNIT])
    ui.run(["systemctl", "start", CLAMD_SERVICE])
    if ui.dry_run:
        ui.skip("dry run: not waiting for clamd")
        return "skip"
    scanner = fav.Scanner(CLAMD_SOCK, "127.0.0.1", None, 100 * 1024 * 1024,
                          builtin_fallback=False)
    wait_for_clamd(ui, scanner)
    ver = scanner.version()
    (ui.ok if ver != "unknown" else ui.warn)(f"clamd VERSION: {ver}")
    _, out = ui.probe(["ps", "-C", "clamd", "-o", "rss="])
    if out.strip():
        ui.kv("clamd memory (RSS)", f"{int(out.split()[0]) // 1024} MB")
    test_clamd_scans(ui, fav, scanner)
    ui.run(["systemctl", "--no-pager", "-n", "0", "status", "clamav-daemon"],
           check=False, changes=False)
    return None


def uninstall_clamd(ui):
    ui.section("clamd")
    for d in CLAMD_DROPINS:
        ui.remove_path(d)
    ui.remove_path(LAB_SIG)
    if os.path.exists(APPARMOR_LOCAL):
        cur = read_text(APPARMOR_LOCAL)
        ui.write_file(APPARMOR_LOCAL, remove_managed_block(cur, APPARMOR_BLOCK),
                      0o644, show="diff")
        if shutil.which("apparmor_parser"):
            ui.run(["apparmor_parser", "-r", APPARMOR_PROFILE], check=False)
    ui.run(["systemctl", "daemon-reload"], check=False)
    ui.note(f"clamd.conf keeps the tuned settings; backups are next to it "
            f"({CLAMD_CONF}.fpav-backup-*).")


def server_module():
    """fpolicy_av_linux.py from the kit folder: its Scanner class talks to clamd."""
    if KIT_DIR not in sys.path:
        sys.path.insert(0, KIT_DIR)
    try:
        import fpolicy_av_linux
    except ImportError as e:
        raise StepError(f"fpolicy_av_linux.py not found in {KIT_DIR} ({e})")
    return fpolicy_av_linux


class ClamAVBackend(AVBackend):
    key = "clamav"
    name = "ClamAV"
    title = "ClamAV (open source, from the Ubuntu archive)"
    description = "clamd on each scanner, files passed by descriptor (fdpass)"
    packages = ("clamav", "clamav-daemon", "clamav-freshclam", "clamdscan")
    package_notes = (("clamav-daemon", "clamd, the scanning daemon"),
                     ("clamav-freshclam", "freshclam, the signature updater"),
                     ("clamav, clamdscan", "command-line scanners (for manual tests)"))
    packages_note = ("The package starts clamav-freshclam, which begins downloading signatures in "
                     "the background right away. clamd itself is configured and started in later "
                     "steps.")
    uninstall_question = ("Remove the clamd systemd drop-ins, AppArmor rules and the lab "
                          "EICAR signature?")
    service_groups = ("clamav",)            # to reach the clamd socket
    unit_after = (CLAMD_SOCKET_UNIT,)

    def conf_lines(self, plan):
        return ["[clamd]", f"socket = {CLAMD_SOCK}"]

    def collect(self, ui, facts, prev, plan):
        plan["freshclam"] = ui.ask_yes(
            "Download the official ClamAV signatures with freshclam?",
            prev.get("freshclam", facts.get("cdn_ok", False)),
            help="Needs HTTPS to database.clamav.net (~350 MB, about 1.5 GB RAM in clamd). "
                 "Without it only the lab EICAR signature is loaded.")
        plan["lab_signature"] = ui.ask_yes(
            "Install the lab EICAR signature (matches EICAR anywhere in a file)?",
            prev.get("lab_signature", True),
            help="The official EICAR signature only matches the exact 68-byte file; the lab one "
                 "also catches EICAR inside bigger files (large-file tests).")

    def summary_rows(self, plan):
        return [("signatures", ("official (freshclam)" if plan["freshclam"] else "no official") +
                 (" + lab EICAR" if plan["lab_signature"] else ""))]

    def install_steps(self):
        return [
            ("Configure clamd", "Socket, size limits and the VERSION command in clamd.conf; "
             "systemd and AppArmor adjustments Ubuntu needs.", step_clamd_config),
            ("Install virus signatures", "Official signatures with freshclam and/or the lab "
             "EICAR signature.", step_signatures),
            ("Start clamd and test it", "Start the daemon, wait for the database, and scan an "
             "EICAR and a clean test file both ways (fdpass and INSTREAM).", step_clamd_start),
        ]

    def uninstall(self, ui):
        uninstall_clamd(ui)
