#!/usr/bin/env python3
"""Scanner wizard for the Linux FPolicy AV scanner (version 4.0).

Turns an Ubuntu 22.04 / 24.04 host (an EC2 instance, for example) into an
FPolicy antivirus scanner for ONTAP / FSx for NetApp ONTAP:

  an antivirus backend  +  read-only CIFS mounts of each SVM's scan$ share
                        +  fpolicy_av_linux.py as the systemd service fpolicy-av

The antivirus backend is the first question. The backends are modules in
av_backends/: ClamAV (clamd, installed from the Ubuntu archive, the default),
or a third-party engine reached over ICAP, a REST API, or a vendor SDK plugin
(with a Trend Vision One preset).

It runs in four phases and prints everything it does:
  1. preflight checks (OS, EC2 metadata, memory, network)    - changes nothing
  2. questions                                               - changes nothing
  3. summary and confirmation                                - changes nothing
  4. numbered install steps: every command, its output, exit code and time,
     every file written (secrets masked), and a self-test at the end

Usage (from the folder that holds fpolicy_av_linux.py):
  sudo python3 setup_scanner.py                  interactive install
  sudo python3 setup_scanner.py --dry-run        show every step, change nothing
  sudo python3 setup_scanner.py --answers FILE   reuse answers (e.g. from scanner-1)
  sudo python3 setup_scanner.py --answers FILE --non-interactive
                                                 unattended (passwords from env)
  sudo python3 setup_scanner.py --uninstall      remove what this wizard installed

Environment for --non-interactive:
  FPAV_SVM_PASSWORD_<VSERVER>  (or FPAV_SVM_PASSWORD for all SVMs)
  FPAV_CACHE_PASSWORD          (only if the shared cache needs a password)
  FPAV_ENGINE_SECRET           (API key of an http or trendmicro engine)
In the answers file, "av_backend" selects the antivirus engine (clamav, icap,
http, plugin, trendmicro; answers files from version 2 have none and get ClamAV).

The ONTAP commands are printed and saved, never applied.
Lab tool. Not a NetApp-supported antivirus integration.
"""

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

WIZARD = "setup_scanner"
WIZARD_VERSION = "4.0"
HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_NAME = "fpolicy_av_linux.py"
SERVER_SRC = os.path.join(HERE, SERVER_NAME)

CONF_DIR = "/etc/fpolicy-av"
CONF = os.path.join(CONF_DIR, "scanner.conf")
CRED_DIR = os.path.join(CONF_DIR, "creds")
ANSWERS = os.path.join(CONF_DIR, "wizard-answers.json")
ONTAP_TXT = os.path.join(CONF_DIR, "ontap-commands.txt")
ENGINE_NOTES = os.path.join(CONF_DIR, "ENGINE-SETUP.txt")     # third-party engines only
ENGINE_SECRET = os.path.join(CONF_DIR, "engine.secret")       # API key of an http/SDK engine
LOG_DIR = "/var/log/fpolicy-av"
SETUP_LOG_DIR = "/var/log/fpolicy-av-setup"
OPT_DIR = "/opt/fpolicy-av"
SERVER_DST = os.path.join(OPT_DIR, SERVER_NAME)
SERVER_MODE = 0o750   # rwx root, r-x group fpolicy-av (the service account), none for others
SERVICE = "fpolicy-av.service"
SERVICE_FILE = "/etc/systemd/system/" + SERVICE
LOGROTATE = "/etc/logrotate.d/fpolicy-av"
SVC_USER = "fpolicy-av"
SVC_HOME = "/var/lib/fpolicy-av"
DEFAULT_MNT_ROOT = "/mnt/fpolicy-av"
FSTAB = "/etc/fstab"
MOUNTS_BLOCK = "fpolicy-av scan$ mounts"   # managed block in /etc/fstab

APT_PROXY_CONF = "/etc/apt/apt.conf.d/95fpolicy-av-proxy"

# installed with the antivirus backend's own packages
BASE_PACKAGES = ["cifs-utils", "keyutils", "python3-redis", "ca-certificates"]
BASE_PACKAGE_NOTES = (("cifs-utils, keyutils", "mount.cifs and its helpers, to mount scan$"),
                      ("python3-redis", "Redis/Valkey client for the shared cache"),
                      ("ca-certificates", "HTTPS to the signature CDN"))
SYNC_LIMIT_MAX_MB = 100


# Shared wizard code (console output, prompts, command runner, file writes):
# fpav_common.py, next to this file.
sys.dont_write_bytecode = True   # keep the kit folder free of __pycache__
try:
    from fpav_common import (  # noqa: E402
        StepError, UI, read_text, tcp_check, resolve_host, meminfo_mb, disk_free_mb,
        apt_mirror_hosts, Preflight, managed_block, remove_managed_block, v_host, v_port,
        v_abs_path, v_ip_list, v_host_list, v_proxy, attempt_step, APT_OPTS, APT_ENV,
        step_apt_update)
    # antivirus backends (ClamAV, Trend Micro placeholder): the av_backends folder
    import av_backends  # noqa: E402
    from av_backends import BackendNotImplemented  # noqa: E402
    # ClamAV facts shown by the preflight (signature CDN, free disk for signatures)
    from av_backends.clamav import CLAMAV_CDN, CLAMD_DB  # noqa: E402
except ImportError as _e:
    sys.exit(f"fpav_common.py or the av_backends folder is missing next to "
             f"{os.path.basename(__file__)} ({_e}).\n"
             "Copy the whole linux-scanner-kit folder and run the wizard from it.")


# ------------------------------------------------------------- validators ---
def v_share(x):
    x = x.strip()
    if not x or re.search(r'[\\/:*?"<>|\s]', x) or len(x) > 80:
        return False, "share names can't contain spaces or \\ / : * ? \" < > |"
    return True, x


def v_ns_path(x):
    x = "/" + x.strip().strip("/")
    if "\\" in x or " " in x:
        return False, "use a namespace path like /vol1 or /vol1/dept (no spaces)"
    return True, os.path.normpath(x)


def v_account(x):
    x = x.strip()
    if not x or " " in x:
        return False, "enter DOMAIN\\user, user@domain or user"
    return True, x


def split_user(account):
    if "\\" in account:
        dom, name = account.split("\\", 1)
        return name, dom
    if "@" in account:
        name, dom = account.split("@", 1)
        return name, dom
    return account, ""


def env_key(vserver):
    return "FPAV_SVM_PASSWORD_" + re.sub(r"[^A-Za-z0-9]", "_", vserver).upper()


def load_server_module():
    if not os.path.exists(SERVER_SRC):
        raise SystemExit(f"{SERVER_SRC} not found: run the wizard from the Linux Fpol folder")
    sys.path.insert(0, HERE)
    import fpolicy_av_linux
    return fpolicy_av_linux


# ============================================================== PHASE 1 =====
def _preflight_resources(ui, pf):
    cpus = os.cpu_count() or 1
    mem = meminfo_mb()
    pf.facts["cpus"], pf.facts["mem_mb"] = cpus, mem
    enough = mem >= 3800
    pf.row("OK" if enough else "WARN", "CPU / memory", f"{cpus} vCPU, {mem} MB RAM" +
           ("" if enough else " (the full ClamAV database needs ~1.5 GB, more "
                              "while reloading: 4 GB+ recommended)"))
    free = disk_free_mb(CLAMD_DB)
    pf.row("OK" if free >= 2048 else "WARN", "free disk for signatures", f"{free} MB")
    _, out = ui.probe(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    pf.row("OK" if out.strip() == "yes" else "WARN", "clock synchronised",
           out.strip() or "unknown (SMB/AD logins need a correct clock)")


def _preflight_downloads(pf):
    mirrors = apt_mirror_hosts()
    pf.facts["mirror_ok"] = True
    for scheme, host in mirrors[:3]:
        ok, ms, err = tcp_check(host, 443 if scheme == "https" else 80, 5)
        pf.row("OK" if ok else "WARN", "package mirror", f"{host} {'reachable' if ok else err} "
                                                        f"({ms:.0f} ms)")
        pf.facts["mirror_ok"] = pf.facts["mirror_ok"] and ok
    if not mirrors:
        pf.row("WARN", "package mirror", "no apt sources found")
    ok, ms, err = tcp_check(CLAMAV_CDN, 443, 5)
    pf.facts["cdn_ok"] = ok
    pf.row("OK" if ok else "WARN", "ClamAV signature CDN",
           f"{CLAMAV_CDN} {'reachable' if ok else err} ({ms:.0f} ms)")


def _preflight_host(ui, pf):
    rc, _ = ui.probe(["modinfo", "cifs"])
    pf.facts["cifs_module"] = rc == 0
    pf.row("OK" if rc == 0 else "WARN", "kernel SMB client (cifs)",
           "available" if rc == 0 else "missing: the wizard will install linux-modules-extra")
    _, out = ui.probe(["ufw", "status"])
    pf.facts["ufw_active"] = "Status: active" in out
    pf.row("INFO", "host firewall (ufw)", "active" if pf.facts["ufw_active"] else
           "inactive or not installed (normal on EC2: security groups filter traffic)")
    existing = [p for p in (CONF, SERVICE_FILE, SERVER_DST) if os.path.exists(p)]
    pf.facts["existing"] = bool(existing)
    if existing:
        pf.row("INFO", "existing installation", ", ".join(existing) +
               " (re-run: previous answers are offered as defaults)")
    else:
        pf.row("INFO", "existing installation", "none")


def preflight(ui, args):
    ui.phase(1, 4, "Preflight checks (read-only)")
    pf = Preflight(ui, args.dry_run)
    pf.check_root()
    pf.check_os()
    py_ok = sys.version_info >= (3, 8)
    pf.row("OK" if py_ok else "FAIL", "python",
           sys.version.split()[0] + ("" if py_ok else " (needs 3.8+)"))
    pf.check_systemd("not PID 1 (the service needs systemd)")
    have_server = os.path.exists(SERVER_SRC)
    pf.row("OK" if have_server else "FAIL", SERVER_NAME,
           SERVER_SRC if have_server else "missing next to this wizard")
    pf.check_ec2()
    _preflight_resources(ui, pf)
    _preflight_downloads(pf)
    _preflight_host(ui, pf)
    facts = pf.facts
    if facts["fail"] and not args.dry_run:
        ui.emit("")
        ui.fail("preflight found blocking problems (FAIL above). Fix them and re-run.")
        sys.exit(2)
    return facts


# ============================================================== PHASE 2 =====
def ask_account(ui, prev):
    """The domain account that mounts scan$: (user, NetBIOS domain)."""
    acct_default = (f"{prev['domain']}\\{prev['user']}" if prev.get("user") and prev.get("domain")
                    else prev.get("user"))
    account = ui.ask("domain account that mounts scan$", acct_default, v_account,
                     help="DOMAIN\\user or user@domain. Read-only on scan$ and NTFS read on the "
                          "files is enough; a dedicated service account is best (e.g. "
                          "CORP\\svc_fpav).")
    user, dom = split_user(account)
    if not dom:
        dom = ui.ask("  domain (NetBIOS name, e.g. CORP)", prev.get("domain"))
    return user, dom


def inside_scan_root(scan_root, spath):
    return scan_root == "/" or spath == scan_root or spath.startswith(scan_root + "/")


def share_list_done(ui, shares, vserver):
    """Blank share name: True when at least one share was given, else ask again."""
    if shares:
        return True
    ui.emit("      add at least one share", ui.YELLOW)
    if not ui.interactive:
        raise SystemExit("--non-interactive: no shares for " + vserver)
    return False


def ask_shares(ui, prev, vserver, scan_root):
    """The user-facing shares FPolicy watches: {name: namespace path}."""
    ui.say("User-facing shares under this SVM (the shares FPolicy watches):")
    shares = {}
    prev_shares = list((prev.get("shares") or {}).items())
    i = 0
    while True:
        d_name, d_path = prev_shares[i] if i < len(prev_shares) else (None, None)
        name = ui.ask("  share name (blank when done)", d_name, v_share, allow_empty=True,
                      help=("ONTAP: vserver cifs share show -vserver <svm> -fields path"
                            if i == 0 else None))
        if not name:
            if share_list_done(ui, shares, vserver):
                return shares
            continue
        spath = ui.ask(f"    namespace path of {name}", d_path or f"/{name}", v_ns_path)
        if not inside_scan_root(scan_root, spath):
            ui.emit(f"      {spath} is outside the scan$ path {scan_root}; not added", ui.YELLOW)
            continue
        shares[name] = spath
        i += 1


def ask_svm(ui, prev):
    prev = prev or {}
    ui.section("SVM")
    vserver = ui.ask("SVM (vserver) name", prev.get("vserver"),
                     help="The SVM that owns the cache shares. FSx for ONTAP: the SVM name "
                          "in the FSx console (e.g. svm1).")
    cifs = ui.ask("CIFS server name, as in \\\\NAME\\share",
                  prev.get("cifs_server") or vserver.upper(),
                  help="ONTAP puts this name in every FPolicy request (DisplayPath). "
                       "ONTAP: vserver cifs show -vserver <svm> -fields cifs-server. "
                       "FSx: the SVM's SMB server (NetBIOS) name.")
    host = ui.ask("SMB endpoint: data LIF IP or DNS name", prev.get("host"), v_host,
                  help="Where this host mounts scan$. FSx: the SVM's SMB endpoint DNS name or "
                       "IP address (Endpoints tab).")
    scan_share = ui.ask("scan$ share name", prev.get("scan_share", "scan$"), v_share,
                        help="A hidden share only the scanner uses (created with the ONTAP "
                             "commands shown in the summary). It is outside the FPolicy scope, "
                             "so the scanner's own reads are not screened.")
    scan_root = ui.ask("scan$ share path in the SVM namespace", prev.get("scan_root", "/"),
                       v_ns_path, help="'/' (the namespace root) reaches every volume.")
    mnt = ui.ask("local mount point", prev.get("mnt", f"{DEFAULT_MNT_ROOT}/{vserver}"),
                 v_abs_path)
    vers = ui.ask_choice("SMB dialect", ["3.1.1", "3.0", "2.1"], prev.get("smb_version", "3.1.1"))
    user, dom = ask_account(ui, prev)
    password = ui.ask_secret(f"password for {dom}\\{user}", (env_key(vserver), "FPAV_SVM_PASSWORD"))
    shares = ask_shares(ui, prev, vserver, scan_root)
    return {"vserver": vserver, "cifs_server": cifs, "host": host, "scan_share": scan_share,
            "scan_root": scan_root, "mnt": mnt, "smb_version": vers, "user": user,
            "domain": dom, "password": password, "shares": shares}


def backend_of(plan):
    """The antivirus backend of a plan (ClamAV when the answers predate the choice)."""
    return av_backends.get(plan.get("av_backend"))


def show_not_implemented(ui, backend, err):
    """The error box shown when a placeholder backend is chosen."""
    ui.emit("")
    ui.emit("  " + "!" * 76, ui.RED)
    ui.fail(f"{backend.name}: not implemented yet")
    for ln in textwrap.wrap(str(err), 70):
        ui.emit(f"         {ln}", ui.RED)
    ui.emit("         Nothing was changed on this host.", ui.RED)
    ui.emit("  " + "!" * 76, ui.RED)
    ui.emit("")


def use_default_backend(ui):
    """After a placeholder was chosen: continue with ClamAV, or quit."""
    default = av_backends.get(av_backends.DEFAULT)
    if not ui.interactive:
        ui.fail(f'--non-interactive: set "av_backend": "{default.key}" in the answers file')
        raise SystemExit(3)
    choice = ui.ask_choice(f"Continue with {default.name} instead, or quit",
                           [default.key, "quit"], default.key)
    if choice == "quit":
        raise SystemExit("stopped: nothing was changed on this host")
    default.prepare(ui)
    return default


def choose_backend(ui, prev):
    """First question: the antivirus engine. Returns the backend to install."""
    ui.section("Antivirus engine")
    for b in av_backends.BACKENDS.values():
        ui.emit(f"    {b.key:<12} {b.title}")
        ui.emit(f"    {'':<12} {b.description}", ui.DIM)
    key = ui.ask_choice("Antivirus engine", list(av_backends.BACKENDS),
                        prev.get("av_backend", av_backends.DEFAULT),
                        help="The engine that decides allow or deny. clamav installs ClamAV "
                             "on this host (the tested default). icap, http and plugin connect "
                             "an engine that runs elsewhere or is reached through its SDK; "
                             "trendmicro is the plugin preset for Trend Vision One.")
    backend = av_backends.BACKENDS[key]
    try:
        backend.prepare(ui)
    except BackendNotImplemented as e:
        show_not_implemented(ui, backend, e)
        backend = use_default_backend(ui)
    ui.say(f"antivirus engine: {backend.title}")
    return backend


def collect_software(ui, facts, prev, plan, backend):
    ui.section("Software and signatures")
    plan["proxy"] = ui.ask("HTTP proxy for downloads (blank = none)", prev.get("proxy", ""),
                           v_proxy, allow_empty=True,
                           help="Only if this host reaches the internet through a proxy. "
                                "EC2 instances with an internet or NAT gateway don't need one.")
    backend.collect(ui, facts, prev, plan)


def collect_svms(ui, prev):
    ui.section("SVMs and shares")
    svms = []
    prev_svms = prev.get("svms") or []
    if prev_svms and ui.ask_yes(f"Reuse the {len(prev_svms)} SVM entr"
                                f"{'y' if len(prev_svms) == 1 else 'ies'} from the previous "
                                f"answers ({', '.join(s['vserver'] for s in prev_svms)})?", True):
        for s in prev_svms:
            s = dict(s)
            ui.say(f"SVM {s['vserver']}: //{s['host']}/{s['scan_share']} -> {s['mnt']}, "
                   f"shares {', '.join(s['shares'])}")
            s["password"] = ui.ask_secret(f"password for {s['domain']}\\{s['user']}",
                                          (env_key(s["vserver"]), "FPAV_SVM_PASSWORD"))
            svms.append(s)
    else:
        i = 0
        while True:
            svms.append(ask_svm(ui, prev_svms[i] if i < len(prev_svms) else None))
            i += 1
            if not ui.ask_yes("Add another SVM?", i < len(prev_svms)):
                break
    mounts = [s["mnt"] for s in svms]
    if len(set(mounts)) != len(mounts):
        raise SystemExit("two SVMs use the same mount point; run the wizard again")
    return svms


def collect_cache(ui, prev):
    ui.section("Shared verdict cache")
    pc = prev.get("cache") or {}
    use = ui.ask_yes("Use a shared Redis/Valkey verdict cache?", pc.get("backend", "none") != "none",
                     help="Optional. With several scanners it lets one scan serve all of them and "
                          "survives restarts. Set the cache up first with setup_cache.py. Without "
                          "it each scanner keeps its own in-memory cache.")
    cache = {"backend": "none"}
    if not use:
        return cache
    cache["backend"] = ui.ask_choice("Cache engine", ["valkey", "redis"],
                                     pc.get("backend") if pc.get("backend") in ("valkey", "redis")
                                     else "valkey")
    mode = ui.ask_choice("Connect directly or through Sentinel", ["direct", "sentinel"],
                         pc.get("mode", "direct"),
                         help="Sentinel finds the current primary after a failover.")
    cache["mode"] = mode
    if mode == "sentinel":
        cache["sentinel"] = ui.ask("Sentinel servers host:port, comma-separated",
                                   pc.get("sentinel"), v_host_list)
        cache["sentinel_master"] = ui.ask("Monitored primary name",
                                          pc.get("sentinel_master", "fpolicy-cache"))
    else:
        cache["host"] = ui.ask("Cache host", pc.get("host"), v_host)
        cache["port"] = ui.ask("Cache port", pc.get("port", 6379), v_port)
    cache["ttl_seconds"] = ui.ask_int("Verdict time-to-live (seconds)",
                                      pc.get("ttl_seconds", 86400), 60, 31536000)
    cache["password"] = ui.ask_secret("Cache password (blank if none)",
                                      ("FPAV_CACHE_PASSWORD",), allow_empty=True)
    return cache


def collect_server(ui, facts, prev):
    ui.section("Scanner behaviour")
    ps = prev.get("server") or {}
    srv = {}
    srv["sync_limit_mb"] = ui.ask_int(
        f"Scan-while-held size limit in MB (1-{SYNC_LIMIT_MAX_MB})",
        ps.get("sync_limit_mb", SYNC_LIMIT_MAX_MB), 1, SYNC_LIMIT_MAX_MB,
        help="Opens of files up to this size wait for the scan. Bigger files are allowed at "
             "once and scanned in the background; the next open is denied if infected.")
    srv["sync_deadline_s"] = ui.ask_int(
        "Answer ONTAP after at most N seconds (5-19)", ps.get("sync_deadline_s", 15), 5, 19,
        help="ONTAP cancels a screen request after 20 s. If a scan isn't done by then, the "
             "scanner answers by the fail mode and finishes the scan in the background.")
    closed = ui.ask_yes("Fail closed (deny when the scanner can't decide)?",
                        ps.get("fail_mode", "open") == "closed",
                        help="Open = allow when clamd is down or a file can't be read. Must match "
                             "ONTAP: -is-mandatory true for closed, false for open.")
    srv["fail_mode"] = "closed" if closed else "open"
    # every interface by default (ONTAP connects from the data LIFs): allowed_clients and
    # the security group restrict who can connect
    srv["bind"] = ui.ask("Listen address", ps.get("bind", "0.0.0.0"), v_host)
    srv["port"] = ui.ask("Listen port", ps.get("port", 9898), v_port)
    cpus = facts.get("cpus", 2)
    srv["workers"] = ui.ask_int("Screen worker threads", ps.get("workers", 16), 2, 256)
    srv["bg_workers"] = ui.ask_int("Background scan threads", ps.get("bg_workers", max(2, cpus // 2)),
                                   1, 64)
    srv["allowed_clients"] = ui.ask(
        "Accept FPolicy connections only from (IPs/CIDRs, blank = any)",
        ps.get("allowed_clients", ""), v_ip_list, allow_empty=True,
        help="The SVM data LIFs ONTAP connects from (LIFs whose service policy includes "
             "data-fpolicy-client). A wrong list makes ONTAP fail to connect, so leave it "
             "blank first and restrict with the security group; tighten it later.")
    return srv


def collect_host(ui, facts, prev, plan):
    ui.section("This host")
    plan["scanner_ip"] = ui.ask("This scanner's IP address as ONTAP reaches it",
                                facts.get("ip") or prev.get("scanner_ip"), v_host,
                                help="Defaults to this host's private IP (answers copied from "
                                     "another scanner don't override it).")
    plan["fstab"] = ui.ask_yes("Add the scan$ mounts to /etc/fstab (remount at boot)?",
                               prev.get("fstab", True))
    plan["service"] = ui.ask_yes("Install and start the fpolicy-av service?",
                                 prev.get("service", True))
    plan["firewall"] = False
    if facts.get("ufw_active"):
        plan["firewall"] = ui.ask_yes(f"ufw is active: allow TCP {plan['server']['port']} from "
                                      f"the FPolicy clients?", prev.get("firewall", True))


def collect(ui, facts, prev):
    ui.phase(2, 4, "Questions (nothing is changed yet)")
    ui.note("Press Enter to accept the value in [brackets]. Defaults come from the previous "
            "run when there was one.")
    plan = {}
    backend = choose_backend(ui, prev)
    plan["av_backend"] = backend.key
    collect_software(ui, facts, prev, plan, backend)
    plan["svms"] = collect_svms(ui, prev)
    plan["cache"] = collect_cache(ui, prev)
    plan["server"] = collect_server(ui, facts, prev)
    collect_host(ui, facts, prev, plan)
    return plan


# ============================================================== PHASE 3 =====
def mount_opts(s, for_fstab):
    opts = ["ro", f"vers={s['smb_version']}",
            f"credentials={os.path.join(CRED_DIR, s['vserver'] + '.cred')}",
            f"uid={SVC_USER}", f"gid={SVC_USER}", "file_mode=0440", "dir_mode=0550",
            "cache=none", "actimeo=0", "noserverino"]
    if for_fstab:
        opts += ["_netdev", "nofail", "x-systemd.mount-timeout=30s"]
    return ",".join(opts)


def local_share_path(s, spath):
    rel = os.path.relpath(spath, s["scan_root"]) if s["scan_root"] != "/" else spath.lstrip("/")
    return os.path.normpath(os.path.join(s["mnt"], rel)) if rel not in ("", ".") else s["mnt"]


def ontap_scan_share_cmds(s):
    v, sh = s["vserver"], s["scan_share"]
    acct = f"{s['domain']}\\{s['user']}"
    return [
        f"vserver cifs share create -vserver {v} -share-name {sh} -path {s['scan_root']}",
        f"vserver cifs share access-control delete -vserver {v} -share {sh} -user-or-group Everyone",
        f"vserver cifs share access-control create -vserver {v} -share {sh} "
        f"-user-or-group \"{acct}\" -permission Read",
        f"vserver cifs share modify -vserver {v} -share-name {sh} -vscan-fileop-profile no-scan",
    ]


def ontap_text(plan):
    srv = plan["server"]
    mandatory = "true" if srv["fail_mode"] == "closed" else "false"
    ip, port = plan["scanner_ip"], srv["port"]
    out = [f"# ONTAP commands generated by {WIZARD}.py {WIZARD_VERSION} on "
           f"{datetime.datetime.now():%Y-%m-%d %H:%M}",
           "# Run them on the cluster that owns the cache SVM (FSx: ssh fsxadmin@<management "
           "endpoint>).",
           "# Nothing here was applied by the wizard.", ""]
    for s in plan["svms"]:
        v, shares = s["vserver"], ",".join(s["shares"])
        out += [f"# ======== SVM {v} ========",
                "# 1. scan$: hidden, read-only for the scanner account, never virus-scanned"]
        out += ontap_scan_share_cmds(s)
        out += ["#    The account also needs NTFS read access to the files it scans.", "",
                "# 2a. NEW FPolicy setup",
                f"vserver fpolicy policy external-engine create -vserver {v} -engine-name av_engine "
                f"-primary-servers {ip} -port {port} -extern-engine-type synchronous "
                f"-ssl-option no-auth -extern-engine-format xml",
                f"vserver fpolicy policy event create -vserver {v} -event-name av_open "
                f"-protocol cifs -file-operations open -filters exclude-directory",
                f"vserver fpolicy policy event create -vserver {v} -event-name av_close "
                f"-protocol cifs -file-operations close -filters close-with-modification,"
                f"exclude-directory",
                f"vserver fpolicy policy create -vserver {v} -policy-name av_pol "
                f"-events av_open,av_close -engine av_engine -is-mandatory {mandatory}",
                f"vserver fpolicy policy scope create -vserver {v} -policy-name av_pol "
                f"-shares-to-include {shares}",
                f"vserver fpolicy enable -vserver {v} -policy-name av_pol -sequence-number 1", "",
                "# 2b. EXISTING av_engine (add this scanner; list every scanner IP)",
                f"vserver fpolicy disable -vserver {v} -policy-name av_pol",
                f"vserver fpolicy policy external-engine modify -vserver {v} -engine-name av_engine "
                f"-primary-servers {ip},<other scanner IPs> -port {port}",
                f"vserver fpolicy policy modify -vserver {v} -policy-name av_pol "
                f"-is-mandatory {mandatory}",
                f"vserver fpolicy enable -vserver {v} -policy-name av_pol -sequence-number 1", "",
                "# 3. Check",
                f"vserver fpolicy show-engine -vserver {v}",
                f"vserver fpolicy show -vserver {v}",
                f"network interface show -vserver {v} -fields address,service-policy",
                "#    FPolicy connects from data LIFs whose service policy includes "
                "data-fpolicy-client.", ""]
    out += ["# ======== AWS security groups (EC2 + FSx for ONTAP) ========",
            f"# scanner SG   inbound TCP {port} from the SVM data LIF IPs (FSx Endpoints tab;"
            " Multi-AZ endpoints",
            "#              use the endpoint IP address range) or from the FSx file system's SG",
            "# FSx SG       inbound TCP 445 from the scanner SG (scan$ mount)"]
    if plan["cache"]["backend"] != "none":
        out += ["# cache SG     inbound TCP 6379 (and 26379 with Sentinel) from the scanner SG"]
    out += ["# scanner SG   outbound: 445 to the SVM, 443 to database.clamav.net, 80/443 to the "
            "Ubuntu mirror", ""]
    return "\n".join(out) + "\n"


def yes_no(flag):
    return "yes" if flag else "no"


def cache_summary(c):
    if c["backend"] == "none":
        return "local only"
    target = c.get("sentinel") if c.get("mode") == "sentinel" else f"{c['host']}:{c['port']}"
    return f"{c['backend']} {c.get('mode')} {target}, TTL {c['ttl_seconds']} s"


def summary(ui, plan, facts):
    ui.phase(3, 4, "Summary (nothing is changed yet)")
    ui.section("What will be configured")
    backend = backend_of(plan)
    ui.kv("antivirus engine", backend.title)
    ui.kv("proxy", plan["proxy"] or "none")
    for label, value in backend.summary_rows(plan):
        ui.kv(label, value)
    for s in plan["svms"]:
        ui.kv(f"SVM {s['vserver']}", f"//{s['host']}/{s['scan_share']} -> {s['mnt']} "
                                     f"(SMB {s['smb_version']}, {s['domain']}\\{s['user']})")
        for name, spath in s["shares"].items():
            ui.kv(f"  share {name}", f"{spath} -> {local_share_path(s, spath)}")
    ui.kv("verdict cache", cache_summary(plan["cache"]))
    srv = plan["server"]
    ui.kv("listen", f"{srv['bind']}:{srv['port']} (ONTAP connects to {plan['scanner_ip']})")
    ui.kv("sync limit / deadline", f"{srv['sync_limit_mb']} MB / {srv['sync_deadline_s']} s")
    ui.kv("fail mode", f"{srv['fail_mode']} (ONTAP -is-mandatory "
                       f"{'true' if srv['fail_mode'] == 'closed' else 'false'})")
    ui.kv("workers", f"{srv['workers']} screen, {srv['bg_workers']} background")
    ui.kv("allowed FPolicy clients", srv["allowed_clients"] or "any")
    ui.kv("fstab / service / ufw", f"{yes_no(plan['fstab'])} / {yes_no(plan['service'])} / "
                                   f"{yes_no(plan['firewall'])}")
    ui.section("ONTAP prerequisite: create scan$ BEFORE the mount step")
    ui.note("The mount step fails if the share doesn't exist yet. Run these on the cluster now "
            "if you haven't (all ONTAP commands are also printed and saved at the end):")
    for s in plan["svms"]:
        ui.block("\n".join(ontap_scan_share_cmds(s)), prefix="    ")


# ============================================================== PHASE 4 =====
def step_proxy(ui, plan, facts):
    if not plan["proxy"]:
        if os.path.exists(APT_PROXY_CONF):
            ui.remove_path(APT_PROXY_CONF)
        ui.skip("no proxy configured")
        return "skip"
    ui.write_file(APT_PROXY_CONF, f'Acquire::http::Proxy "{plan["proxy"]}";\n'
                                  f'Acquire::https::Proxy "{plan["proxy"]}";\n')
    os.environ["http_proxy"] = os.environ["https_proxy"] = plan["proxy"]
    ui.ok("apt will use the proxy")


def step_packages(ui, plan, facts):
    backend = backend_of(plan)
    packages = list(backend.packages) + BASE_PACKAGES
    for p, why in tuple(backend.package_notes) + BASE_PACKAGE_NOTES:
        ui.kv(p, why)
    ui.run(["apt-get"] + APT_OPTS + ["install", "-y"] + packages,
           env=APT_ENV, timeout=1800)
    _, out = ui.probe(["dpkg-query", "-W", "-f", "${Package} ${Version}\n"] + packages)
    ui.say("package versions now installed:")
    ui.block(out)
    if backend.packages_note:
        ui.note(backend.packages_note)
    ui.ok("packages installed")


def step_cifs(ui, plan, facts):
    rc, out = ui.probe(["modinfo", "-F", "filename", "cifs"])
    if rc != 0:
        rel = os.uname().release
        ui.warn(f"cifs.ko not found for kernel {rel}; installing linux-modules-extra-{rel}")
        ui.run(["apt-get"] + APT_OPTS + ["install", "-y", f"linux-modules-extra-{rel}"],
               env=APT_ENV, timeout=900)
    ui.run(["modprobe", "cifs"], check=False)
    rc, out = ui.probe(["modinfo", "-F", "version", "cifs"])
    ui.ok(f"kernel SMB client ready (cifs module version {out or 'n/a'})")


def step_user(ui, plan, facts):
    groups = backend_of(plan).service_groups
    ui.note(f"The service runs as the unprivileged user {SVC_USER}. The scan$ mounts are "
            f"readable only by this user (and root)" +
            (f", and it joins the {', '.join(groups)} group to reach the clamd socket."
             if groups else "."))
    rc, _ = ui.probe(["id", SVC_USER])
    if rc == 0:
        ui.say(f"user {SVC_USER} already exists")
    else:
        ui.run(["useradd", "--system", "--home-dir", SVC_HOME, "--create-home",
                "--shell", "/usr/sbin/nologin", "--comment", "FPolicy AV scanner", SVC_USER])
    for group in groups:
        ui.run(["usermod", "-a", "-G", group, SVC_USER])
    ui.run(["id", SVC_USER], changes=False, check=False)
    ui.mkdir(LOG_DIR, 0o750, (SVC_USER, SVC_USER))
    ui.ok(f"service account {SVC_USER} ready")


def step_creds(ui, plan, facts):
    ui.mkdir(CONF_DIR, 0o750, ("root", SVC_USER) if not ui.dry_run else None)
    ui.mkdir(CRED_DIR, 0o700, ("root", "root"))
    for s in plan["svms"]:
        ui.write_file(os.path.join(CRED_DIR, s["vserver"] + ".cred"),
                      f"username={s['user']}\npassword={s['password']}\ndomain={s['domain']}\n",
                      0o600, ("root", "root"))
    ui.ok("credentials stored (root only; mount.cifs reads them, the password never appears "
          "on a command line)")


def step_network(ui, plan, facts):
    bad = False
    for s in plan["svms"]:
        ips = resolve_host(s["host"])
        if ips:
            ui.ok(f"{s['host']} resolves to {', '.join(ips)}")
        else:
            ui.fail(f"{s['host']} does not resolve (DNS)")
            bad = True
            continue
        ok, ms, err = tcp_check(s["host"], 445, 5)
        if ok:
            ui.ok(f"TCP 445 to {s['host']} open ({ms:.0f} ms)")
        else:
            ui.fail(f"TCP 445 to {s['host']}: {err}")
            ui.note("Check the FSx/SVM security group (inbound TCP 445 from this instance), "
                    "the route to the SVM, and the address.")
            bad = True
    if bad:
        raise StepError("an SVM is not reachable on TCP 445")


MOUNT_HINTS = {
    "13": "Permission denied: wrong user/password/domain, or the account has no permission on "
          "scan$ (vserver cifs share access-control show -share scan$).",
    "2": "No such file or directory: the scan$ share doesn't exist yet (see the ONTAP "
         "prerequisite in the summary) or the share name is wrong.",
    "95": "Operation not supported: try another SMB dialect (3.0).",
    "112": "Host is down: network path or security group.",
    "113": "No route to host: routing or security group.",
    "110": "Timed out: network path or security group.",
    "111": "Connection refused: nothing listens on 445 at that address.",
    "115": "Operation in progress: network path or security group.",
}

SAMPLE_READ = r"""
import os, sys
ok = bad = 0
for root, dirs, files in os.walk(sys.argv[1]):
    for n in files:
        p = os.path.join(root, n)
        try:
            with open(p, 'rb') as f: f.read(1)
            ok += 1
        except OSError as e:
            bad += 1
            if bad <= 3: print('cannot read', p, '-', e)
        if ok + bad >= 20: break
    if ok + bad >= 20: break
print(f'read test: {ok} readable, {bad} not readable (sampled up to 20 files)')
sys.exit(1 if bad and not ok else 0)
"""


def show_kernel_cifs_messages(ui, limit=12):
    """The last kernel messages about cifs (like dmesg | grep -i cifs | tail, without a shell)."""
    ui.say("last kernel messages about cifs (dmesg):")
    rc, out = ui.probe(["dmesg"])
    lines = [ln for ln in out.splitlines() if "cifs" in ln.lower()][-limit:]
    if lines:
        ui.block("\n".join(lines))
    elif rc != 0:
        ui.block(f"dmesg failed: {out}")
    else:
        ui.block("(no cifs messages)")


def mount_scan_share(ui, s, unc):
    """Mount one scan$ share read-only: 'mounted', 'busy' (left as it was) or 'failed'."""
    ui.mkdir(s["mnt"], 0o755)
    opts = mount_opts(s, for_fstab=False)
    ui.note("Options: ro = read-only; credentials = root-only file; uid/gid/file_mode/"
            "dir_mode = only the fpolicy-av user can read; cache=none,actimeo=0 = every "
            "stat() returns the current size and mtime (no stale verdicts); noserverino = "
            "stable inode numbers on SMB.")
    if os.path.ismount(s["mnt"]):
        ui.say(f"{s['mnt']} is already mounted: remounting with the current options")
        if not ui.run(["umount", s["mnt"]], check=False).ok and os.path.ismount(s["mnt"]):
            ui.warn(f"{s['mnt']} is busy and stays mounted with its old options")
            return "busy"
    r = ui.run(["mount", "-t", "cifs", unc, s["mnt"], "-o", opts], check=False, timeout=60)
    if r.ok:
        return "mounted"
    m = re.search(r"mount error\((\d+)\)", r.out)
    hint = MOUNT_HINTS.get(m.group(1) if m else "", "see the kernel messages below")
    ui.fail(f"mount failed: {hint}")
    show_kernel_cifs_messages(ui)
    return "failed"


def check_share_folders(ui, s):
    """Listing and read test as the service user; returns the shares whose folder is missing."""
    ui.run(["findmnt", "-T", s["mnt"], "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"],
           check=False, changes=False)
    ui.run(["runuser", "-u", SVC_USER, "--", "ls", "-la", s["mnt"]], check=False,
           changes=False)
    missing = []
    for name, spath in s["shares"].items():
        local = local_share_path(s, spath)
        if not os.path.isdir(local):
            ui.fail(f"share {name}: {local} not found under the mount (check the share's "
                    f"namespace path: vserver cifs share show -share-name {name} -fields path)")
            missing.append(f"{name} path")
            continue
        ui.ok(f"share {name}: {local} exists")
        r2 = ui.run(["runuser", "-u", SVC_USER, "--", sys.executable, "-c",
                     SAMPLE_READ, local], check=False, changes=False, quiet_cmd=True)
        if not r2.ok:
            ui.warn(f"the account can't read files under {local}: grant it NTFS read "
                    f"access")
    return missing


def step_mount(ui, plan, facts):
    failed = []
    _, out = ui.probe(["systemctl", "is-active", SERVICE])
    if out.strip() == "active":
        ui.say(f"{SERVICE} is running from an earlier install: stopping it so the mounts can be "
               f"replaced (it is started again in a later step)")
        ui.run(["systemctl", "stop", SERVICE], check=False)
    for s in plan["svms"]:
        unc = f"//{s['host']}/{s['scan_share']}"
        ui.section(f"{unc} -> {s['mnt']}")
        state = mount_scan_share(ui, s, unc)
        if state == "failed":
            failed.append(unc)
        if state == "mounted" and not ui.dry_run:
            failed += check_share_folders(ui, s)
    if failed:
        raise StepError("mount problems: " + ", ".join(failed))


def step_fstab(ui, plan, facts):
    lines = [f"//{s['host']}/{s['scan_share']}\t{s['mnt']}\tcifs\t{mount_opts(s, True)}\t0\t0"
             for s in plan["svms"]]
    ui.note("_netdev = mount after the network is up; nofail = boot neither waits for nor "
            "fails on an unreachable SVM; x-systemd.mount-timeout = give up after 30 s.")
    cur = read_text(FSTAB)
    ui.write_file(FSTAB, managed_block(cur, MOUNTS_BLOCK, lines), 0o644,
                  show="diff")
    ui.run(["systemctl", "daemon-reload"])
    ui.say("syntax check of the new lines (findmnt --verify on a copy holding only them):")
    fd, tmp = tempfile.mkstemp(prefix="fpav-fstab-")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    ui.run(["findmnt", "--verify", "--verbose", "--tab-file", tmp], check=False, changes=False)
    os.unlink(tmp)
    ui.say("proving the fstab lines work: unmount, then mount by mount point (reads /etc/fstab)")
    for s in plan["svms"]:
        if not ui.run(["umount", s["mnt"]], check=False).ok and os.path.ismount(s["mnt"]):
            ui.warn(f"{s['mnt']} is busy: fstab remount test skipped")
            continue
        ui.run(["mount", s["mnt"]], timeout=60)
        if not ui.dry_run:
            ui.run(["findmnt", "-T", s["mnt"], "-o", "TARGET,SOURCE,FSTYPE"], check=False,
                   changes=False)
    ui.ok("mounts persist across reboots")


def step_cache(ui, plan, facts):
    c = plan["cache"]
    if c["backend"] == "none":
        ui.skip("no shared cache: verdicts stay in this scanner's memory")
        return "skip"
    if ui.dry_run:
        ui.skip("dry run: not connecting")
        return "skip"
    fav = load_server_module()
    cfg = {k: str(v) for k, v in c.items() if k != "mode"}
    t0 = time.time()
    vc = fav.VerdictCache(cfg)
    ui.kv("connect", f"{(time.time() - t0) * 1000:.0f} ms: {vc.describe()}")
    if vc.redis is None:
        ui.warn("the cache is unreachable. The scanner still works (local cache only) and "
                "keeps retrying every 30 s. Check the cache SG (TCP 6379/26379), the address "
                "and the password.")
        return
    try:
        info = vc.redis.info("replication")
        ui.kv("role", f"{info.get('role')} (connected replicas: "
                      f"{info.get('connected_slaves', '-')})")
        if info.get("role") not in ("master", None):
            ui.warn("this is a read-only replica: point the scanners at the primary, or use "
                    "Sentinel")
            return
        vc.redis.set("verdict:__fpav_setup_test__", "0:", ex=60)
        ui.kv("write/read test", "ok" if vc.redis.get("verdict:__fpav_setup_test__") else "failed")
    except Exception as e:
        ui.warn(f"cache test failed ({e.__class__.__name__}: {e}); the scanner still works "
                f"with its local cache")
        return
    ui.ok("shared verdict cache reachable")


def scanner_conf_text(plan):
    srv = plan["server"]
    lines = ["# fpolicy_av_linux.py configuration, written by setup_scanner.py "
             f"{WIZARD_VERSION} on {datetime.datetime.now():%Y-%m-%d %H:%M}",
             "[server]",
             f"bind = {srv['bind']}", f"port = {srv['port']}",
             f"sync_limit_mb = {srv['sync_limit_mb']}",
             f"sync_deadline_s = {srv['sync_deadline_s']}",
             f"fail_mode = {srv['fail_mode']}",
             "allow_code = 1", "deny_code = 2",
             f"workers = {srv['workers']}", f"bg_workers = {srv['bg_workers']}",
             "bg_timeout_s = 900",
             f"allowed_clients = {srv['allowed_clients']}",
             "stats_interval_s = 300", "sigver_refresh_s = 300", "raw_dump = 10",
             "require_cifs_mount = true", "probe_codes = false",
             f"log = {LOG_DIR}/fpolicy_av.log", "log_level = info", ""]
    lines += backend_of(plan).conf_lines(plan) + ["", "[cache]"]
    c = plan["cache"]
    lines += [f"{k} = {v}" for k, v in c.items() if k != "mode" and v != ""]
    lines += ["", "[shares]",
              "# <CIFS server>/<share> = folder holding the same files under the scan$ mount"]
    for s in plan["svms"]:
        for name, spath in s["shares"].items():
            lines.append(f"{s['cifs_server'].lower()}/{name.lower()} = {local_share_path(s, spath)}")
    return "\n".join(lines) + "\n"


def step_config(ui, plan, facts):
    ui.write_file(CONF, scanner_conf_text(plan), 0o640,
                  ("root", SVC_USER) if not ui.dry_run else None)
    ui.ok(f"{CONF} written (readable by root and {SVC_USER}; it may hold the cache password)")


def step_install_server(ui, plan, facts):
    ui.mkdir(OPT_DIR, 0o755)
    ui.say(f"copy {SERVER_SRC} -> {SERVER_DST} (mode 0750, owner root:{SVC_USER}: "
           f"root and the service account only)")
    if not ui.dry_run:
        shutil.copy2(SERVER_SRC, SERVER_DST)
        shutil.chown(SERVER_DST, "root", SVC_USER)
        os.chmod(SERVER_DST, SERVER_MODE)
        readme = os.path.join(HERE, "README.md")
        if os.path.exists(readme):
            shutil.copy2(readme, os.path.join(OPT_DIR, "README.md"))
    ui.say(f"health check as {SVC_USER} (the same user the service runs as):")
    r = ui.run(["runuser", "-u", SVC_USER, "--", sys.executable, SERVER_DST, "--config", CONF,
                "--check"], check=False, changes=ui.dry_run)
    if not backend_of(plan).ready(plan):
        ui.warn(f"the engine settings are not finished, so the health check can't pass yet: "
                f"see {ENGINE_NOTES}")
        return None
    if not r.ok and not ui.dry_run:
        raise StepError("health check failed (FAIL lines above)")
    ui.ok("server installed and healthy")
    return None


def mount_unit(path):
    """systemd unit name of a mount point, e.g. mnt-fpolicy\\x2dav-svm1.mount."""
    try:
        out = subprocess.run(["systemd-escape", "--path", "--suffix=mount", path],
                             capture_output=True, text=True, timeout=5).stdout.strip()
        if out:
            return out
    except (OSError, subprocess.TimeoutExpired):
        pass
    esc = "".join(c if c.isalnum() or c in "_." else f"\\x{ord(c):02x}"
                  for c in path.strip("/")).replace("\\x2f", "-")
    return esc + ".mount"


def unit_text(plan):
    mounts = " ".join(mount_unit(s["mnt"]) for s in plan["svms"]) if plan["fstab"] else ""
    backend = backend_of(plan)
    after = " ".join(("network-online.target", "remote-fs.target") + tuple(backend.unit_after))
    wants = " ".join(("network-online.target",) + tuple(backend.unit_after))
    text = textwrap.dedent(f"""\
        # Written by setup_scanner.py {WIZARD_VERSION}
        [Unit]
        Description=ONTAP FPolicy antivirus scanner (lab, fpolicy_av_linux.py)
        Documentation=file:{OPT_DIR}/README.md
        # Wait for the scan$ mount attempts (fstab nofail: the service still starts if a
        # mount fails, and then answers by fail_mode instead of allowing unscanned).
        After={after} {mounts}
        Wants={wants} {mounts}

        [Service]
        Type=simple
        User={SVC_USER}
        Group={SVC_USER}
        SupplementaryGroups=@GROUPS@
        ExecStart=/usr/bin/python3 {SERVER_DST} --config {CONF}
        Restart=always
        RestartSec=5
        LimitNOFILE=65536
        # hardening: read-only system, writable log directory only
        NoNewPrivileges=yes
        ProtectSystem=strict
        ReadWritePaths={LOG_DIR}
        ProtectHome=yes
        PrivateTmp=yes
        PrivateDevices=yes
        ProtectKernelTunables=yes
        ProtectKernelModules=yes
        ProtectControlGroups=yes
        RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
        RestrictRealtime=yes
        LockPersonality=yes

        [Install]
        WantedBy=multi-user.target
        """)
    if backend.service_groups:
        return text.replace("@GROUPS@", " ".join(backend.service_groups))
    return text.replace("SupplementaryGroups=@GROUPS@\n", "")


LOGROTATE_TEXT = f"""# Written by setup_scanner.py
{LOG_DIR}/fpolicy_av.log {LOG_DIR}/fpolicy_av_raw.log {{
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su {SVC_USER} {SVC_USER}
}}
"""


def step_service(ui, plan, facts):
    if not plan["service"]:
        ui.skip(f"not installed; run it by hand: sudo -u {SVC_USER} python3 {SERVER_DST} "
                f"--config {CONF}")
        return "skip"
    ui.write_file(SERVICE_FILE, unit_text(plan))
    ui.write_file(LOGROTATE, LOGROTATE_TEXT)
    ui.run(["systemctl", "daemon-reload"])
    if not backend_of(plan).ready(plan):
        ui.warn(f"installed but not started: finish the engine settings ({ENGINE_NOTES}), then "
                f"run  sudo systemctl enable --now {SERVICE}")
        return None
    ui.run(["systemctl", "enable", SERVICE])
    ui.run(["systemctl", "restart", SERVICE])
    if ui.dry_run:
        return
    port = int(plan["server"]["port"])
    host = "127.0.0.1" if plan["server"]["bind"] in ("0.0.0.0", "::") else plan["server"]["bind"]
    t0 = time.time()
    while not tcp_check(host, port, 1)[0]:
        if time.time() - t0 > 20:
            ui.run(["journalctl", "-u", SERVICE, "-n", "40", "--no-pager"], check=False,
                   changes=False)
            raise StepError(f"{SERVICE} is not listening on {port} after 20 s")
        time.sleep(1)
    ui.ok(f"listening on {plan['server']['bind']}:{port} after {time.time() - t0:.1f} s")
    ui.run(["ss", "-ltnp", f"sport = :{port}"], check=False, changes=False)
    ui.run(["systemctl", "--no-pager", "-n", "8", "status", SERVICE], check=False, changes=False)


def step_selftest(ui, plan, facts):
    if not plan["service"]:
        ui.skip("service not installed")
        return "skip"
    if not backend_of(plan).ready(plan):
        ui.skip("service not started (engine settings not finished)")
        return "skip"
    ui.note("This process plays ONTAP: it opens an FPolicy connection to the scanner, does the "
            "handshake and sends screen requests for a real file, a missing file and an "
            "unconfigured share.")
    r = ui.run(["runuser", "-u", SVC_USER, "--", sys.executable, SERVER_DST, "--config", CONF,
                "--selftest"], check=False, changes=ui.dry_run)
    if not r.ok and not ui.dry_run:
        raise StepError("FPolicy self-test failed")
    if not ui.dry_run:
        ui.say("the scanner logged:")
        ui.run(["tail", "-n", "8", f"{LOG_DIR}/fpolicy_av.log"], check=False, changes=False)
    ui.ok("the scanner answers FPolicy requests")


def step_firewall(ui, plan, facts):
    port = plan["server"]["port"]
    if not facts.get("ufw_active"):
        ui.skip("ufw is not active: nothing to do on the host. Filter TCP "
                f"{port} with the security group (printed in the next step).")
        return "skip"
    if not plan["firewall"]:
        ui.skip("you chose not to add ufw rules")
        return "skip"
    sources = [x for x in plan["server"]["allowed_clients"].split(",") if x]
    if sources:
        for src in sources:
            ui.run(["ufw", "allow", "proto", "tcp", "from", src, "to", "any", "port", str(port),
                    "comment", "fpolicy-av"])
    else:
        ui.run(["ufw", "allow", f"{port}/tcp", "comment", "fpolicy-av"])
    ui.run(["ufw", "status", "numbered"], check=False, changes=False)
    ui.ok("ufw rules added (ufw itself was not enabled or disabled)")


def step_handoff(ui, plan, facts):
    text = ontap_text(plan)
    ui.write_file(ONTAP_TXT, text, 0o644, show="none")
    ui.write_file(ANSWERS, json.dumps(answers_to_save(plan), indent=2) + "\n", 0o600,
                  show="none")
    ui.note(f"Copy {ANSWERS} to the next scanner and run the wizard there with "
            f"--answers to reuse every answer except the passwords.")
    ui.say("ONTAP commands (saved in " + ONTAP_TXT + "):")
    ui.block(text, prefix="    ", limit=400)
    notes = backend_of(plan).setup_notes(plan)
    if notes:
        ui.write_file(ENGINE_NOTES, notes, 0o640, ("root", SVC_USER) if not ui.dry_run else None,
                      show="none")
        ui.say(f"engine set-up notes (saved in {ENGINE_NOTES}):")
        ui.block(notes, prefix="    ", limit=200)
    ui.ok("hand-off files written")


def answers_to_save(plan):
    a = json.loads(json.dumps(plan))
    for s in a["svms"]:
        s.pop("password", None)
    a["cache"].pop("password", None)
    for key in backend_of(plan).secret_keys:
        a.pop(key, None)
    a["wizard"], a["version"] = WIZARD, WIZARD_VERSION
    a["saved"] = datetime.datetime.now().isoformat(timespec="seconds")
    return a


BASE_STEPS_BEFORE = [
    ("Configure the download proxy", "Only when you gave a proxy: apt (and freshclam) use it.",
     step_proxy),
    ("Refresh the package index", "apt-get update, with timeouts so it can't hang.",
     step_apt_update),
    ("Install packages", "ClamAV daemon and updater, cifs-utils for the mounts, and the "
     "Python Redis client.", step_packages),
    ("Check the kernel SMB client", "mount -t cifs needs the cifs kernel module.", step_cifs),
    ("Create the service account", "A dedicated unprivileged user runs the scanner.",
     step_user),
]
# here: the antivirus backend's steps (av_backends/, e.g. clamav.py)
BASE_STEPS_AFTER = [
    ("Store the SMB credentials", "One root-only credentials file per SVM for mount.cifs.",
     step_creds),
    ("Check network access to the SVMs", "DNS and TCP 445 to each SMB endpoint before "
     "mounting.", step_network),
    ("Mount the scan$ shares", "Read-only CIFS mounts, then a listing and a read test as the "
     "service user.", step_mount),
    ("Persist the mounts in /etc/fstab", "A managed block, then a remount from fstab to "
     "prove it works.", step_fstab),
    ("Test the shared verdict cache", "Connect, check the role and do a write/read test.",
     step_cache),
    ("Write the scanner configuration", "/etc/fpolicy-av/scanner.conf from your answers.",
     step_config),
    ("Install the FPolicy server", "Copy fpolicy_av_linux.py to /opt and run its health "
     "check as the service user.", step_install_server),
    ("Start the fpolicy-av service", "systemd unit (hardened), log rotation, start, and "
     "wait until it listens.", step_service),
    ("FPolicy protocol self-test", "Play ONTAP against the running service.", step_selftest),
    ("Host firewall", "Only when ufw is active; it is never switched on or off.",
     step_firewall),
    ("Save the ONTAP commands and answers", "Everything you run on ONTAP, plus your answers "
     "for the next scanner.", step_handoff),
]


def install_steps(backend):
    """The install steps: the common ones, with the antivirus backend's steps after
    the service account is created (ClamAV: configure, signatures, start and test)."""
    return BASE_STEPS_BEFORE + backend.install_steps() + BASE_STEPS_AFTER


STEPS = install_steps(av_backends.get(av_backends.DEFAULT))   # the ClamAV install


def skip_step(fn, plan):
    if fn is step_fstab and not plan["fstab"]:
        return "you chose not to add fstab entries"
    return None


def saved_answers():
    """The answers saved by the last install ({} when there are none)."""
    return json.loads(read_text(ANSWERS) or "{}") if os.path.exists(ANSWERS) else {}


def installed_mounts():
    """Mount points to remove: from the saved answers and the fstab block.

    Returns (mount points, current /etc/fstab text, True when the block is there).
    """
    prev = saved_answers()
    mounts = [s["mnt"] for s in prev.get("svms", [])]
    fstab = read_text(FSTAB)
    m = re.search(r">>> fpolicy-av scan\$ mounts.*?<<<", fstab, re.DOTALL)
    if m:
        for line in m.group(0).splitlines()[1:-1]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] not in mounts:
                mounts.append(parts[1])
    return mounts, fstab, bool(m)


def uninstall_service(ui):
    ui.section("Service")
    ui.run(["systemctl", "disable", "--now", SERVICE], check=False)
    ui.remove_path(SERVICE_FILE)
    ui.remove_path(LOGROTATE)
    ui.run(["systemctl", "daemon-reload"], check=False)


def uninstall_mounts(ui, mounts, fstab, in_fstab):
    ui.section("Mounts")
    for mnt in mounts:
        if os.path.ismount(mnt):
            ui.run(["umount", mnt], check=False)
        else:
            ui.say(f"not mounted: {mnt}")
    if in_fstab:
        ui.write_file(FSTAB, remove_managed_block(fstab, MOUNTS_BLOCK),
                      0o644, show="diff")
    for mnt in mounts:
        if os.path.isdir(mnt) and not os.path.ismount(mnt) and not os.listdir(mnt):
            ui.remove_path(mnt)


def uninstall_files(ui, keep_logs):
    ui.section("Files")
    ui.remove_path(OPT_DIR)
    for path in (CONF, CRED_DIR, ANSWERS, ONTAP_TXT, ENGINE_NOTES, ENGINE_SECRET):
        ui.remove_path(path)
    for path in glob.glob(CONF + ".fpav-backup-*"):
        ui.remove_path(path)
    if os.path.isdir(CONF_DIR) and not os.listdir(CONF_DIR):
        ui.remove_path(CONF_DIR)
    elif os.path.isdir(CONF_DIR):
        ui.note(f"{CONF_DIR} kept: it still holds {', '.join(os.listdir(CONF_DIR))}")
    if not keep_logs:
        ui.remove_path(LOG_DIR)
    if os.path.exists(APT_PROXY_CONF):
        ui.remove_path(APT_PROXY_CONF)


def execute(ui, steps, plan, facts):
    ui.phase(4, 4, "Install" + (" (DRY RUN: nothing is changed)" if ui.dry_run else ""))
    results = []
    n = len(steps)
    for i, (title, why, fn) in enumerate(steps, start=1):
        ui.step_header(i, n, title, why)
        reason = skip_step(fn, plan)
        if reason:
            ui.skip(reason)
            results.append((title, "skip", 0.0))
            continue
        if attempt_step(ui, title, fn, plan, facts, results, explain=True) == "abort":
            finish(ui, results, plan, aborted=True)
            sys.exit(1)
    return results


def finish(ui, results, plan, aborted=False):
    ui.emit("")
    ui.emit(ui.RULE, ui.BOLD)
    ui.emit(" RESULT" + (" (aborted)" if aborted else "") + (" (dry run)" if ui.dry_run else ""),
            ui.BOLD)
    ui.emit(ui.RULE, ui.BOLD)
    colors = {"ok": ui.GREEN, "warn": ui.YELLOW, "fail": ui.RED, "skip": ui.DIM}
    for i, (title, status, dt) in enumerate(results, start=1):
        ui.emit(f"  {i:>2}. [{status.upper():^4}] {title:<44} {dt:6.1f} s", colors.get(status))
    if aborted:
        ui.emit(f"\n  Install log: {ui.log_path}")
        return
    port = plan["server"]["port"]
    ui.emit("")
    ui.say("Files:")
    for path, what in ((CONF, "scanner configuration"), (CRED_DIR, "SMB credentials"),
                       (SERVER_DST, "FPolicy server"), (SERVICE_FILE, "systemd unit"),
                       (ONTAP_TXT, "ONTAP + SG commands"),
                       (ANSWERS, "answers for the next scanner"),
                       (f"{LOG_DIR}/fpolicy_av.log", "decision log"),
                       (ui.log_path, "this install log")):
        ui.kv(what, path)
    ui.emit("")
    ui.say("Next:")
    for ln in (f"1. Security groups: allow TCP {port} to this instance from the SVM data LIFs, "
               "and TCP 445 from this instance to the SVM.",
               f"2. Run the ONTAP commands in {ONTAP_TXT} on the cluster.",
               "3. ONTAP: vserver fpolicy show-engine -vserver <svm>   -> status connected",
               f"4. Watch decisions: sudo tail -f {LOG_DIR}/fpolicy_av.log  "
               f"(or journalctl -u fpolicy-av -f)",
               "5. Test: save the EICAR string to a file on a watched share, close it, open it "
               "again -> Access denied.",
               f"Health check any time: sudo -u {SVC_USER} python3 {SERVER_DST} --check",
               f"Remove everything: sudo python3 {os.path.abspath(__file__)} --uninstall"):
        ui.say("  " + ln)


# ============================================================= UNINSTALL ====
def uninstall(ui):
    ui.banner(f"{WIZARD}.py {WIZARD_VERSION}: UNINSTALL" + (" (dry run)" if ui.dry_run else ""),
              "Removes what this wizard installed. Packages (ClamAV, cifs-utils) are kept.")
    mounts, fstab, in_fstab = installed_mounts()
    backend = backend_of(saved_answers())
    ui.section("Plan")
    ui.kv("service", SERVICE_FILE)
    ui.kv("mounts", ", ".join(mounts) or "none found")
    ui.kv("files", f"{OPT_DIR}, {CONF}, {CRED_DIR}, {LOGROTATE}")
    if not ui.ask_yes("Proceed?", not ui.interactive):
        sys.exit("aborted")
    keep_logs = ui.ask_yes(f"Keep the decision logs in {LOG_DIR}?", True)
    revert_backend = bool(backend.uninstall_question) and ui.ask_yes(backend.uninstall_question,
                                                                     True)
    remove_user = ui.ask_yes(f"Remove the {SVC_USER} user?", True)

    uninstall_service(ui)
    uninstall_mounts(ui, mounts, fstab, in_fstab)
    uninstall_files(ui, keep_logs)
    if revert_backend:
        backend.uninstall(ui)
    if remove_user:
        ui.section("User")
        ui.run(["userdel", "--remove", SVC_USER], check=False)
    ui.section("Done")
    ui.say("Packages were kept. To remove them too:")
    ui.say("  sudo apt-get purge clamav clamav-daemon clamav-freshclam clamdscan cifs-utils")
    ui.say("On ONTAP, remove the scanner IP from av_engine (or delete the policy), and the scan$ "
           "share if no scanner uses it any more.")


# ================================================================== MAIN ====
def main():
    ap = argparse.ArgumentParser(
        description="Install the Linux FPolicy AV scanner (antivirus backend + "
                    "fpolicy_av_linux.py).",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Usage")[1]
        if "Usage" in __doc__ else None)
    ap.add_argument("--dry-run", action="store_true",
                    help="ask the questions and show every step and file, change nothing")
    ap.add_argument("--answers", metavar="FILE",
                    help=f"reuse answers from FILE (default: {ANSWERS} if it exists)")
    ap.add_argument("--non-interactive", action="store_true",
                    help="no prompts: use the answers file; passwords from environment")
    ap.add_argument("--uninstall", action="store_true", help="remove what the wizard installed")
    ap.add_argument("--version", action="version", version=f"{WIZARD}.py {WIZARD_VERSION}")
    args = ap.parse_args()

    if sys.platform != "linux":
        sys.exit("Run this on the Linux scanner host.")
    ui = UI(dry_run=args.dry_run, interactive=not args.non_interactive)
    if os.geteuid() != 0 and not args.dry_run:
        sys.exit("Run as root:  sudo python3 " + " ".join(sys.argv))
    ui.open_log(SETUP_LOG_DIR, WIZARD)

    if args.uninstall:
        uninstall(ui)
        return

    ui.banner(f"Linux FPolicy AV scanner - {WIZARD}.py {WIZARD_VERSION}"
              + ("   [DRY RUN]" if args.dry_run else ""),
              "Antivirus backend + read-only scan$ mounts + fpolicy_av_linux.py as the "
              "fpolicy-av service.\n"
              f"Install log: {ui.log_path}\n"
              "Lab tool, not a NetApp-supported antivirus integration.")
    answers_path = args.answers or (ANSWERS if os.path.exists(ANSWERS) else None)
    prev = {}
    if answers_path:
        try:
            prev = json.loads(read_text(answers_path) or "{}")
            ui.note(f"answers loaded from {answers_path} (saved {prev.get('saved', '?')})")
        except ValueError as e:
            sys.exit(f"{answers_path}: not valid JSON ({e})")
    elif args.non_interactive:
        sys.exit("--non-interactive needs --answers FILE")

    facts = preflight(ui, args)
    plan = collect(ui, facts, prev)
    summary(ui, plan, facts)
    steps = install_steps(backend_of(plan))
    ui.emit("")
    if not ui.ask_yes(f"Run the {len(steps)} install steps"
                      + (" in dry-run mode" if ui.dry_run else "") + " now?", True):
        sys.exit("aborted: nothing was changed")
    results = execute(ui, steps, plan, facts)
    finish(ui, results, plan)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
