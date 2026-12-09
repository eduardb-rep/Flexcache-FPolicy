#!/usr/bin/env python3
"""Cache wizard for the Linux FPolicy AV scanners (version 4.0).

Installs the shared verdict cache (Redis or Valkey) on an Ubuntu 22.04 / 24.04
host (an EC2 instance, for example), in one of three roles:

  primary    takes the writes from every scanner
  replica    keeps a live copy of the primary (replicaof), read-only
  sentinel   Sentinel only, no data (e.g. the third Sentinel on a scanner host)

Primary and replica can also run Sentinel, for automatic failover (you need
at least three Sentinels in total).

It runs in four phases and prints everything it does:
  1. preflight checks                     - changes nothing
  2. questions                            - changes nothing
  3. summary and confirmation             - changes nothing
  4. numbered install steps: every command with its output, exit code and
     time, every config change (passwords masked), and checks at the end

Usage:
  sudo python3 setup_cache.py                  interactive install
  sudo python3 setup_cache.py --dry-run        show every step, change nothing
  sudo python3 setup_cache.py --answers FILE   reuse answers
  sudo python3 setup_cache.py --answers FILE --non-interactive
                                               unattended (FPAV_CACHE_PASSWORD)
  sudo python3 setup_cache.py --uninstall      remove the wizard's configuration

Engines: Valkey is packaged on Ubuntu 24.04 (noble-updates). On 22.04 Valkey is
built from source (needs GitHub and build tools); Redis is packaged on both.

Lab tool. Not a NetApp-supported antivirus integration.
"""

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.request

WIZARD = "setup_cache"
WIZARD_VERSION = "4.0"
STATE_DIR = "/etc/fpolicy-av"
ANSWERS = os.path.join(STATE_DIR, "cache-wizard-answers.json")
SETUP_LOG_DIR = "/var/log/fpolicy-av-setup"
APT_PROXY_CONF = "/etc/apt/apt.conf.d/95fpolicy-av-proxy"
VALKEY_FALLBACK_VERSION = "9.1.3"
BLOCK = "fpolicy-av verdict cache"
NO_AUTH_WARNING = "--no-auth-warning"   # redis-cli: the password comes from the environment
VALKEY_DIR = "/var/lib/valkey"
SENTINEL_BLOCK = "fpolicy-av sentinel"

LAYOUT = {
    "redis": {"server_pkg": ["redis-server", "redis-tools"],
              "sentinel_pkg": ["redis-sentinel", "redis-tools"],
              "service": "redis-server", "conf": "/etc/redis/redis.conf",
              "sentinel_service": "redis-sentinel", "sentinel_conf": "/etc/redis/sentinel.conf",
              "cli": "redis-cli", "user": "redis", "dir": "/var/lib/redis", "source": False},
    "valkey": {"server_pkg": ["valkey-server", "valkey-tools"],
               "sentinel_pkg": ["valkey-sentinel", "valkey-tools"],
               "service": "valkey-server", "conf": "/etc/valkey/valkey.conf",
               "sentinel_service": "valkey-sentinel", "sentinel_conf": "/etc/valkey/sentinel.conf",
               "cli": "valkey-cli", "user": "valkey", "dir": VALKEY_DIR, "source": False},
}
SOURCE_LAYOUT = dict(LAYOUT["valkey"], source=True, cli="/usr/local/bin/valkey-cli",
                     server_bin="/usr/local/bin/valkey-server",
                     sentinel_bin="/usr/local/bin/valkey-sentinel")
BUILD_DEPS = ["build-essential", "pkg-config", "libssl-dev", "curl", "ca-certificates"]

# Shared wizard code (console output, prompts, command runner, file writes):
# fpav_common.py, next to this file.
sys.dont_write_bytecode = True   # keep the kit folder free of __pycache__
try:
    from fpav_common import (  # noqa: E402
        StepError, UI, read_text, tcp_check, meminfo_mb, disk_free_mb, apt_mirror_hosts,
        Preflight, managed_block, remove_managed_block, v_host, v_port, v_ip_list, v_proxy,
        attempt_step, APT_OPTS, APT_ENV, step_apt_update)
except ImportError as _e:
    sys.exit(f"fpav_common.py not found next to {os.path.basename(__file__)} ({_e}).\n"
             "Copy the whole linux-scanner-kit folder and run the wizard from it.")


# ------------------------------------------------------------- helpers ------
def v_ip(x):
    try:
        return True, str(ipaddress.ip_address(x.strip()))
    except ValueError:
        return False, "enter an IP address (not a DNS name)"


def v_mem(x):
    x = x.strip().lower()
    return (True, x) if re.fullmatch(r"\d+(mb|gb)", x) else (False, "use e.g. 512mb or 2gb")


def apt_candidate(pkg):
    """Candidate version from apt-cache, '' if none/unknown."""
    try:
        out = subprocess.run(["apt-cache", "policy", pkg], capture_output=True, text=True,
                             timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"Candidate:\s*(\S+)", out)
    return "" if not m or m.group(1) == "(none)" else m.group(1)


def cli_env(password):
    # redis-cli / valkey-cli read the password from the environment, so it
    # never appears on a command line or in this wizard's output.
    return {"REDISCLI_AUTH": password, "VALKEYCLI_AUTH": password} if password else {}


def layout_for(plan):
    if plan["engine"] == "valkey" and plan.get("valkey_source"):
        return dict(SOURCE_LAYOUT)
    return dict(LAYOUT[plan["engine"]])


def server_block_lines(plan, lay):
    lines = [f"bind 127.0.0.1 {plan['ip']}" if plan["ip"] not in ("127.0.0.1", "")
             else "bind 127.0.0.1",
             # Redis 7 / Valkey refuse remote clients without a password while
             # protected-mode is on, whatever 'bind' says
             "protected-mode yes" if plan["password"] else "protected-mode no",
             f"port {plan['port']}",
             f"maxmemory {plan['maxmemory']}",
             "maxmemory-policy allkeys-lru"]
    if plan["password"]:
        # the same password on every node: requirepass for clients, masterauth so
        # any node can replicate from any other after a failover
        lines += [f"requirepass {plan['password']}", f"masterauth {plan['password']}"]
    # 'save ""' clears the package defaults first; one pair per line works on
    # Redis 6 (Ubuntu 22.04) and Redis 7 / Valkey.
    p = plan["persistence"]
    lines += ['save ""']
    if p in ("rdb", "both"):
        lines += ["save 3600 1", "save 300 100", "save 60 10000"]
    lines += ["appendonly yes", "appendfsync everysec"] if p in ("aof", "both") \
        else ["appendonly no"]
    if plan["role"] == "replica":
        lines += [f"replicaof {plan['primary_host']} {plan['primary_port']}",
                  "replica-read-only yes"]
    if lay.get("source"):
        lines += [f"dir {lay['dir']}", "daemonize no", "supervised no", 'logfile ""']
    return lines


def sentinel_block_lines(plan, lay):
    s = plan["sentinel"]
    name = s["name"]
    lines = [f"bind 127.0.0.1 {plan['ip']}" if plan["ip"] not in ("127.0.0.1", "")
             else "bind 127.0.0.1",
             f"port {s['port']}",
             f"sentinel monitor {name} {s['monitor_host']} {s['monitor_port']} {s['quorum']}",
             f"sentinel down-after-milliseconds {name} {s['down_after_ms']}",
             f"sentinel failover-timeout {name} {s['failover_timeout_ms']}",
             f"sentinel parallel-syncs {name} 1"]
    if plan["password"]:
        lines += [f"sentinel auth-pass {name} {plan['password']}",
                  f"requirepass {plan['password']}"]
    if lay.get("source"):
        lines += [f"dir {lay['dir']}", "daemonize no"]
    return lines


def disable_default_master(text):
    """Comment out the package's 'mymaster' example monitor (it points at 127.0.0.1)."""
    out = []
    for line in text.splitlines():
        if re.match(r"\s*sentinel\s+\S+\s+mymaster\b", line, re.I) or \
                re.match(r"\s*sentinel\s+monitor\s+mymaster\b", line, re.I):
            out.append("# fpav-disabled: " + line)
        else:
            out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") or text else "")


# Redis 6.2+ / Valkey Sentinel saves the default user as a "user default ..." line whenever it
# rewrites its config. That line wins over requirepass at the next start: the "nopass" line written
# when the package first started Sentinel would leave it without a password. Sentinel writes the
# line again from requirepass after the restart.
GENERATED_DEFAULT_USER = re.compile(r"(?m)^user default .*\n?")


def drop_generated_default_user(text):
    return GENERATED_DEFAULT_USER.sub("", text)


def restore_default_master(text):
    return re.sub(r"(?m)^# fpav-disabled: ", "", text)


def mem_default(mem_mb):
    return f"{max(256, min(mem_mb // 4, 8192)) // 256 * 256}mb" if mem_mb else "1gb"


# ============================================================== PHASE 1 =====
def _preflight_resources(pf):
    mem = meminfo_mb()
    pf.facts["mem_mb"] = mem
    pf.row("OK" if mem >= 1800 else "WARN", "CPU / memory",
           f"{os.cpu_count()} vCPU, {mem} MB RAM (verdicts are ~200 bytes each: 1 GB holds "
           f"about 5 million)")
    pf.row("OK" if disk_free_mb("/var/lib") >= 1024 else "WARN", "free disk in /var/lib",
           f"{disk_free_mb('/var/lib')} MB")


def _preflight_downloads(ui, pf):
    for scheme, host in apt_mirror_hosts()[:2]:
        ok, _, err = tcp_check(host, 443 if scheme == "https" else 80, 5)
        pf.row("OK" if ok else "WARN", "package mirror", f"{host} {'reachable' if ok else err}")
    ok, _, err = tcp_check("github.com", 443, 5)
    pf.facts["github_ok"] = ok
    pf.row("OK" if ok else "INFO", "github.com (Valkey source)",
           "reachable" if ok else f"{err} (only needed to build Valkey on 22.04)")
    facts = pf.facts
    facts["valkey_pkg"] = apt_candidate("valkey-server")
    facts["redis_pkg"] = apt_candidate("redis-server")
    pf.row("INFO", "packaged engines", f"valkey-server {facts['valkey_pkg'] or 'not in apt (yet)'}, "
                                       f"redis-server {facts['redis_pkg'] or 'not in apt (yet)'}")
    if not facts["valkey_pkg"] and not facts["redis_pkg"]:
        ui.note("apt has no package lists yet (fresh image?): availability is checked again "
                "after apt-get update.")


def _preflight_services(ui, pf):
    _, out = ui.probe(["ufw", "status"])
    pf.facts["ufw_active"] = "Status: active" in out
    pf.row("INFO", "host firewall (ufw)", "active" if pf.facts["ufw_active"] else
           "inactive or not installed (normal on EC2: security groups filter traffic)")
    running = []
    for svc in ("redis-server", "valkey-server", "redis-sentinel", "valkey-sentinel"):
        _, out = ui.probe(["systemctl", "is-active", svc])
        if out.strip() == "active":
            running.append(svc)
    pf.facts["running"] = running
    pf.row("INFO", "running cache services", ", ".join(running) or "none")


def preflight(ui, args):
    ui.phase(1, 4, "Preflight checks (read-only)")
    pf = Preflight(ui, args.dry_run)
    pf.check_root()
    pf.check_os()
    pf.row("OK" if sys.version_info >= (3, 8) else "FAIL", "python", sys.version.split()[0])
    pf.check_systemd("not PID 1")
    pf.check_ec2()
    _preflight_resources(pf)
    _preflight_downloads(ui, pf)
    _preflight_services(ui, pf)
    facts = pf.facts
    if facts["fail"] and not args.dry_run:
        ui.fail("preflight found blocking problems (FAIL above). Fix them and re-run.")
        sys.exit(2)
    return facts


# ============================================================== PHASE 2 =====
def current_master(lay, port, name, password):
    """Primary that a running Sentinel on this host knows about, or None."""
    cli = lay["cli"] if shutil.which(lay["cli"]) or os.path.exists(lay["cli"]) else None
    if not cli:
        return None
    try:
        out = subprocess.run([cli, "-p", str(port), NO_AUTH_WARNING, "sentinel",
                              "get-master-addr-by-name", name], capture_output=True, text=True,
                             timeout=5, env=dict(os.environ, **cli_env(password))).stdout.split()
        return (out[0], out[1]) if len(out) >= 2 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def v_release(x):
    if re.fullmatch(r"[vV]?\d+\.\d+\.\d+", x.strip()):
        return True, x.strip().lstrip("vV")
    return False, "use a release number like 8.1.4"


def collect_engine(ui, facts, prev, plan):
    ui.section("Software")
    plan["proxy"] = ui.ask("HTTP proxy for downloads (blank = none)", prev.get("proxy", ""),
                           v_proxy, allow_empty=True,
                           help="Only if this host reaches the internet through a proxy.")
    jammy = facts["os"].get("VERSION_ID") == "22.04"
    default_engine = prev.get("engine") or ("redis" if jammy and not facts["valkey_pkg"]
                                            else "valkey")
    plan["engine"] = ui.ask_choice(
        "Cache engine", ["valkey", "redis"], default_engine,
        help="Valkey (BSD licence, Linux Foundation fork of Redis) and Redis behave the same "
             "for the scanner. Ubuntu 24.04 packages Valkey; 22.04 only packages Redis, so "
             "Valkey there is built from source (a few minutes, needs GitHub).")
    plan["valkey_source"] = False
    if plan["engine"] != "valkey" or facts["valkey_pkg"] or not jammy:
        return
    plan["valkey_source"] = ui.ask_yes(
        "No Valkey package on this release: build Valkey from source?",
        prev.get("valkey_source", True),
        help="Installs build-essential, pkg-config and libssl-dev, downloads the release "
             "from GitHub, builds it with TLS support and installs it in /usr/local with "
             "its own systemd units. Answer no to stop and pick Redis instead.")
    if not plan["valkey_source"]:
        raise SystemExit("choose redis as the engine, or allow the source build")
    plan["valkey_version"] = ui.ask("Valkey version to build",
                                    prev.get("valkey_version") or latest_valkey(),
                                    v_release, help="Defaults to the latest GitHub release.")


def collect_role(ui, facts, prev, plan):
    ui.section("Role")
    plan["role"] = ui.ask_choice(
        "Role of this host", ["primary", "replica", "sentinel"], prev.get("role", "primary"),
        help="primary = the scanners write here; replica = a live read-only copy that Sentinel "
             "can promote; sentinel = only a Sentinel process (e.g. the third one, on a "
             "scanner host).")
    plan["ip"] = ui.ask("This host's IP address (to listen on)",
                        facts.get("ip") or prev.get("ip"), v_ip,
                        help="The private IP the scanners and the other cache nodes use. "
                             "127.0.0.1 is always added.")
    plan["password"] = ui.ask_secret(
        "Cache password (the same on every cache node and in setup_scanner.py)",
        ("FPAV_CACHE_PASSWORD",), allow_empty=True)
    if not plan["password"]:
        ui.warn("no password: anyone who can reach the port can read and change verdicts")


def collect_data_node(ui, facts, prev, plan):
    """Port, memory, persistence (and the primary, for a replica). True to add Sentinel."""
    ui.section("Data node")
    plan["port"] = ui.ask("Port", prev.get("port", 6379), v_port)
    plan["maxmemory"] = ui.ask("Memory limit for verdicts", prev.get("maxmemory")
                               or mem_default(facts.get("mem_mb", 0)), v_mem,
                               help="When full, the least recently used verdicts are "
                                    "evicted (allkeys-lru): a lost verdict only costs one "
                                    "rescan.")
    plan["persistence"] = ui.ask_choice(
        "Persistence", ["none", "rdb", "aof", "both"], prev.get("persistence", "rdb"),
        help="rdb = periodic snapshot (verdicts survive a restart); aof = append log; "
             "none = memory only (the scanners rebuild the cache by scanning).")
    if plan["role"] == "replica":
        plan["primary_host"] = ui.ask("Primary host/IP to replicate from",
                                      prev.get("primary_host"), v_host)
        plan["primary_port"] = ui.ask("Primary port", prev.get("primary_port", 6379), v_port)
    return ui.ask_yes(
        "Also run Sentinel on this host (automatic failover)?",
        prev.get("sentinel") is not None if prev else False,
        help="Sentinels watch the primary and promote a replica if it fails. You need "
             "three in total, e.g. on both cache nodes and on one scanner.")


def monitor_default(plan, ps, known):
    """Default primary for Sentinel to monitor: what a running Sentinel reports, else
    this host (primary), the replica's primary, or the previous answer."""
    if known:
        return known
    if plan["role"] == "primary":
        return plan["ip"], plan["port"]
    if plan["role"] == "replica":
        return plan["primary_host"], plan["primary_port"]
    return ps.get("monitor_host"), ps.get("monitor_port", 6379)


def collect_sentinel(ui, prev, plan, lay):
    ui.section("Sentinel")
    ps = prev.get("sentinel") or {}
    s = {}
    s["name"] = ui.ask("Monitored primary name", ps.get("name", "fpolicy-cache"),
                       help="The scanners use this name to ask Sentinel for the primary.")
    s["port"] = ui.ask("Sentinel port", ps.get("port", 26379), v_port)
    known = current_master(lay, s["port"], s["name"], plan["password"])
    if known:
        ui.note(f"the Sentinel running here reports the current primary as {known[0]}:"
                f"{known[1]} (after a failover this differs from the original primary)")
    d_host, d_port = monitor_default(plan, ps, known)
    s["monitor_host"] = ui.ask("Primary to monitor: IP address", d_host, v_ip,
                               help="An IP address: Sentinel on Redis 6 can't use names.")
    s["monitor_port"] = ui.ask("Primary to monitor: port", d_port, v_port)
    s["quorum"] = ui.ask_int("Quorum (Sentinels that must agree the primary is down)",
                             ps.get("quorum", 2), 1, 9)
    s["down_after_ms"] = ui.ask_int("Declare the primary down after (ms)",
                                    ps.get("down_after_ms", 5000), 1000, 600000)
    s["failover_timeout_ms"] = ui.ask_int("Failover timeout (ms)",
                                          ps.get("failover_timeout_ms", 60000), 5000, 3600000)
    return s


def collect(ui, facts, prev):
    ui.phase(2, 4, "Questions (nothing is changed yet)")
    ui.note("Press Enter to accept the value in [brackets].")
    plan = {}
    collect_engine(ui, facts, prev, plan)
    lay = layout_for(plan)
    collect_role(ui, facts, prev, plan)
    want_sentinel = True if plan["role"] == "sentinel" else collect_data_node(ui, facts, prev,
                                                                              plan)
    plan["sentinel"] = collect_sentinel(ui, prev, plan, lay) if want_sentinel else None
    plan["firewall_sources"] = ""
    if facts.get("ufw_active"):
        plan["firewall_sources"] = ui.ask(
            "ufw is active: allow the cache ports from (IPs/CIDRs: scanners and the other "
            "cache nodes)", prev.get("firewall_sources", ""), v_ip_list, allow_empty=True)
    return plan


def latest_valkey():
    """Latest release tag: GitHub API, then the releases/latest redirect, then a constant."""
    try:
        with urllib.request.urlopen("https://api.github.com/repos/valkey-io/valkey/releases/latest",
                                    timeout=10) as r:
            return json.load(r)["tag_name"].lstrip("v")
    except Exception:
        pass
    try:
        with urllib.request.urlopen("https://github.com/valkey-io/valkey/releases/latest",
                                    timeout=10) as r:
            m = re.search(r"/releases/tag/v?(\d[\d.]*)$", r.geturl())
            if m:
                return m.group(1)
    except Exception:
        pass
    return VALKEY_FALLBACK_VERSION


# ============================================================== PHASE 3 =====
def summary(ui, plan, facts):
    ui.phase(3, 4, "Summary (nothing is changed yet)")
    lay = layout_for(plan)
    ui.section("What will be configured")
    ui.kv("engine", plan["engine"] + (f" {plan.get('valkey_version')} (built from source)"
                                      if plan.get("valkey_source") else " (Ubuntu package)"))
    ui.kv("role", plan["role"])
    ui.kv("listen IP", f"127.0.0.1 + {plan['ip']}")
    ui.kv("password", "set" if plan["password"] else "NONE")
    if plan["role"] != "sentinel":
        ui.kv("data node", f"port {plan['port']}, maxmemory {plan['maxmemory']} "
                           f"(allkeys-lru), persistence {plan['persistence']}")
        ui.kv("config file", lay["conf"])
        if plan["role"] == "replica":
            ui.kv("replicates from", f"{plan['primary_host']}:{plan['primary_port']}")
    s = plan["sentinel"]
    if s:
        ui.kv("sentinel", f"port {s['port']}, monitors {s['name']} at {s['monitor_host']}:"
                          f"{s['monitor_port']}, quorum {s['quorum']}, down after "
                          f"{s['down_after_ms']} ms")
        ui.kv("sentinel config file", lay["sentinel_conf"])
    ui.kv("ufw", plan["firewall_sources"] or ("active, no rules" if facts.get("ufw_active")
                                              else "inactive: use security groups"))


def step_proxy(ui, plan, facts):
    if not plan["proxy"]:
        ui.skip("no proxy configured")
        return "skip"
    ui.write_file(APT_PROXY_CONF, f'Acquire::http::Proxy "{plan["proxy"]}";\n'
                                  f'Acquire::https::Proxy "{plan["proxy"]}";\n')
    os.environ["http_proxy"] = os.environ["https_proxy"] = plan["proxy"]
    ui.ok("apt and the downloads will use the proxy")


def packages_for(plan):
    lay = LAYOUT[plan["engine"]]
    pkgs = []
    if plan["role"] != "sentinel":
        pkgs += lay["server_pkg"]
    if plan["sentinel"]:
        pkgs += [p for p in lay["sentinel_pkg"] if p not in pkgs]
    return pkgs


def step_install(ui, plan, facts):
    if plan.get("valkey_source"):
        return build_valkey(ui, plan)
    pkgs = packages_for(plan)
    for p in pkgs:
        cand = apt_candidate(p) if not ui.dry_run else ""
        ui.kv(p, cand or "(candidate checked by apt)")
    ui.run(["apt-get"] + APT_OPTS + ["install", "-y"] + pkgs, env=APT_ENV, timeout=1200)
    _, out = ui.probe(["dpkg-query", "-W", "-f", "${Package} ${Version}\n"] + pkgs)
    ui.say("package versions now installed:")
    ui.block(out)
    ui.note("The packages start their services with the stock configuration (listening on "
            "127.0.0.1 only); the next steps reconfigure and restart them.")
    ui.ok("packages installed")


def build_valkey(ui, plan):
    ver = plan["valkey_version"]
    lay = dict(SOURCE_LAYOUT)
    ui.say(f"building Valkey {ver} from source (no Ubuntu package on this release)")
    ui.run(["apt-get"] + APT_OPTS + ["install", "-y"] + BUILD_DEPS, env=APT_ENV, timeout=1200)
    src = f"/usr/local/src/valkey-{ver}"
    if not os.path.isfile(os.path.join(src, "Makefile")):
        url = f"https://github.com/valkey-io/valkey/archive/refs/tags/{ver}.tar.gz"
        ui.mkdir("/usr/local/src", 0o755)
        tgz = f"/usr/local/src/valkey-{ver}.tar.gz"
        work = f"/usr/local/src/.valkey-{ver}.unpack"
        # download and unpack into a scratch directory first, so an interrupted
        # download never leaves a half source tree behind
        ui.run(["curl", "-fSL", "--retry", "2", "--max-time", "300", "-o", tgz, url], timeout=360)
        ui.run(["rm", "-rf", work, src])
        ui.run(["mkdir", "-p", work])
        ui.run(["tar", "-xzf", tgz, "-C", work])
        ui.run(["mv", f"{work}/valkey-{ver}", src])
        ui.run(["rm", "-rf", work, tgz])
    else:
        ui.say(f"source tree already present: {src}")
    jobs = str(os.cpu_count() or 2)
    ui.run(["make", "-C", src, "-j", jobs, "BUILD_TLS=yes"], timeout=3600)
    ui.run(["make", "-C", src, "install", "PREFIX=/usr/local"], timeout=600)
    rc, _ = ui.probe(["id", "valkey"])
    if rc != 0:
        ui.run(["useradd", "--system", "--home-dir", VALKEY_DIR, "--shell",
                "/usr/sbin/nologin", "--comment", "Valkey", "valkey"])
    for d, mode in (("/etc/valkey", 0o750), (VALKEY_DIR, 0o750), ("/var/log/valkey", 0o750)):
        ui.mkdir(d, mode, ("valkey", "valkey") if not ui.dry_run else None)
    if not os.path.exists(lay["conf"]):
        ui.say(f"base configuration: {src}/valkey.conf -> {lay['conf']}")
        if not ui.dry_run:
            shutil.copy(os.path.join(src, "valkey.conf"), lay["conf"])
            shutil.chown(lay["conf"], "valkey", "valkey")
            os.chmod(lay["conf"], 0o640)
    if plan["sentinel"] and not os.path.exists(lay["sentinel_conf"]):
        ui.write_file(lay["sentinel_conf"], "# Valkey Sentinel (built from source)\n", 0o640,
                      ("valkey", "valkey") if not ui.dry_run else None)
    for name, exe, conf, desc in (("valkey-server", lay["server_bin"], lay["conf"], "Valkey"),
                                  ("valkey-sentinel", lay["sentinel_bin"], lay["sentinel_conf"],
                                   "Valkey Sentinel")):
        ui.write_file(f"/etc/systemd/system/{name}.service", textwrap.dedent(f"""\
            # Written by setup_cache.py {WIZARD_VERSION} (Valkey built from source)
            [Unit]
            Description={desc}
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            User=valkey
            Group=valkey
            ExecStart={exe} {conf} --daemonize no
            Restart=always
            LimitNOFILE=65535
            NoNewPrivileges=yes
            ProtectSystem=full
            ReadWritePaths=/var/lib/valkey /var/log/valkey /etc/valkey

            [Install]
            WantedBy=multi-user.target
            """))
    ui.run(["systemctl", "daemon-reload"])
    ui.run([lay["server_bin"], "--version"], check=False, changes=ui.dry_run)
    ui.ok(f"Valkey {ver} built and installed in /usr/local/bin")


def wait_ping(ui, lay, port, password, timeout=60):
    t0 = time.time()
    while True:
        try:
            r = subprocess.run([lay["cli"], "-h", "127.0.0.1", "-p", str(port),
                                NO_AUTH_WARNING, "ping"], capture_output=True, text=True,
                               timeout=5, env=dict(os.environ, **cli_env(password)))
        except subprocess.TimeoutExpired:
            r = subprocess.CompletedProcess([], 1, "", "timeout")
        if "PONG" in r.stdout:
            ui.ok(f"PING -> PONG on port {port} after {time.time() - t0:.1f} s")
            return True
        if time.time() - t0 > timeout:
            ui.fail(f"no PONG on port {port}: {(r.stdout + r.stderr).strip()}")
            return False
        time.sleep(1)


SERVER_DIRECTIVES = {
    "bind": "listen on localhost and this host's IP only",
    "protected-mode": "refuse remote clients unless a password is set",
    "maxmemory": "memory cap for verdicts",
    "maxmemory-policy": "evict least recently used verdicts when full",
    "requirepass": "password for clients (scanners)",
    "masterauth": "password used when this node replicates",
    "save": "RDB snapshot schedule ('' clears the package defaults)",
    "appendonly": "append-only log", "replicaof": "replicate from the primary",
    "replica-read-only": "replicas refuse writes", "dir": "data directory",
    "port": "TCP port for clients and replication",
    "appendfsync": "fsync the append log every second",
    "daemonize": "systemd runs it in the foreground",
    "supervised": "plain foreground process", "logfile": "log to the journal"}


def wait_replication_link(base, env, limit_s=60):
    """Poll INFO replication quietly until master_link_status:up (at most limit_s)."""
    t0 = time.time()
    while time.time() - t0 < limit_s:
        try:
            r = subprocess.run(base + ["info", "replication"], capture_output=True,
                               text=True, timeout=5, env=dict(os.environ, **env))
            if "master_link_status:up" in r.stdout:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(2)


def check_replica(ui, plan, base, env):
    ui.say("waiting for the replication link to come up ...")
    wait_replication_link(base, env)
    r = ui.run(base + ["info", "replication"], env=env, changes=False, check=False)
    if "master_link_status:up" in r.out:
        ui.ok("replicating from the primary (master_link_status:up)")
    else:
        ui.warn("replication link not up yet: check the primary's address and password, "
                "and that TCP {} is open from this host to the primary".format(
                    plan["primary_port"]))


def check_primary(ui, base, env):
    ui.run(base + ["info", "replication"], env=env, changes=False, check=False)
    ui.run(base + ["set", "verdict:__fpav_setup_test__", "0:", "EX", "60"], env=env,
           changes=False, check=False)
    r = ui.run(base + ["get", "verdict:__fpav_setup_test__"], env=env, changes=False,
               check=False)
    if r.out.strip() == "0:":
        ui.ok("write/read test passed")
    else:
        ui.warn("write/read test failed")


def step_configure_server(ui, plan, facts):
    if plan["role"] == "sentinel":
        ui.skip("sentinel-only host: no data node")
        return "skip"
    lay = layout_for(plan)
    conf = lay["conf"]
    cur = read_text(conf)
    if not cur and not ui.dry_run:
        raise StepError(f"{conf} not found: was the package installed?")
    ui.say(f"{conf}: the managed block goes at the end (later directives win, so the "
           f"package defaults above it stay untouched)")
    lines = server_block_lines(plan, lay)
    for ln in lines:
        key = ln.split()[0]
        ui.kv(f"{key} ********" if key in ("requirepass", "masterauth") else ln,
              SERVER_DIRECTIVES.get(key, ""))
    new = managed_block(cur, BLOCK, lines)
    ui.write_file(conf, new, 0o640, (lay["user"], lay["user"]) if not ui.dry_run else None,
                  show="none")
    ui.run(["systemctl", "enable", lay["service"]])
    ui.run(["systemctl", "restart", lay["service"]])
    if ui.dry_run:
        return None
    if not wait_ping(ui, lay, plan["port"], plan["password"]):
        ui.run(["journalctl", "-u", lay["service"], "-n", "30", "--no-pager"], check=False,
               changes=False)
        raise StepError(f"{lay['service']} does not answer after the restart")
    env = cli_env(plan["password"])
    base = [lay["cli"], "-h", "127.0.0.1", "-p", str(plan["port"]), NO_AUTH_WARNING]
    ui.run(base + ["config", "get", "bind"], env=env, changes=False, check=False)
    ui.run(base + ["config", "get", "save"], env=env, changes=False, check=False)
    ui.run(base + ["config", "get", "maxmemory"], env=env, changes=False, check=False)
    if plan["role"] == "replica":
        check_replica(ui, plan, base, env)
    else:
        check_primary(ui, base, env)
    ui.ok(f"{lay['service']} configured and running")
    return None


def check_sentinel_password(ui, lay, port, password):
    """With a password, Sentinel must refuse a client that doesn't send it."""
    if not password:
        return
    _, out = ui.probe([lay["cli"], "-h", "127.0.0.1", "-p", str(port), "ping"])
    if "NOAUTH" not in out:
        raise StepError(f"Sentinel answers without the password ({out or 'no reply'}): "
                        f"requirepass is not in effect. Check {lay['sentinel_conf']} for a "
                        f"'user default' line and run the wizard again.")
    ui.ok("Sentinel refuses clients without the password")


def step_configure_sentinel(ui, plan, facts):
    if not plan["sentinel"]:
        ui.skip("no Sentinel on this host")
        return "skip"
    lay = layout_for(plan)
    s = plan["sentinel"]
    conf = lay["sentinel_conf"]
    cur = read_text(conf)
    ui.note("Sentinel rewrites its own config file while running (it appends its id and the "
            "replicas and Sentinels it discovers). The wizard only owns the marked block.")
    cur2 = disable_default_master(cur)
    if cur2 != cur:
        ui.say("commenting out the package's example monitor 'mymaster' (127.0.0.1:6379)")
    cur3 = drop_generated_default_user(cur2)
    if cur3 != cur2:
        ui.say("removing the 'user default' line Sentinel saved earlier: it would override "
               "the password (requirepass)")
    lines = sentinel_block_lines(plan, lay)
    for ln in lines:
        ui.kv(ln if "pass" not in ln else " ".join(ln.split()[:-1]) + " ********", "")
    ui.write_file(conf, managed_block(cur3, SENTINEL_BLOCK, lines), 0o640,
                  (lay["user"], lay["user"]) if not ui.dry_run else None, show="none")
    ui.run(["systemctl", "enable", lay["sentinel_service"]])
    ui.run(["systemctl", "restart", lay["sentinel_service"]])
    if ui.dry_run:
        return
    if not wait_ping(ui, lay, s["port"], plan["password"], timeout=30):
        ui.run(["journalctl", "-u", lay["sentinel_service"], "-n", "30", "--no-pager"],
               check=False, changes=False)
        raise StepError("Sentinel does not answer")
    check_sentinel_password(ui, lay, s["port"], plan["password"])
    env = cli_env(plan["password"])
    base = [lay["cli"], "-h", "127.0.0.1", "-p", str(s["port"]), NO_AUTH_WARNING]
    time.sleep(2)
    ui.run(base + ["sentinel", "get-master-addr-by-name", s["name"]], env=env, changes=False,
           check=False)
    r = ui.run(base + ["sentinel", "ckquorum", s["name"]], env=env, changes=False, check=False)
    if "OK" in r.out:
        ui.ok("quorum reachable")
    else:
        ui.warn("quorum not reachable yet: normal until the other Sentinels are installed "
                "(TCP 26379 must be open between them)")
    ui.ok(f"{lay['sentinel_service']} configured and running")


def step_firewall(ui, plan, facts):
    if not facts.get("ufw_active"):
        ui.skip("ufw is not active: use security groups (printed below)")
        return "skip"
    ports = []
    if plan["role"] != "sentinel":
        ports.append(plan["port"])
    if plan["sentinel"]:
        ports.append(plan["sentinel"]["port"])
    srcs = [x for x in plan["firewall_sources"].split(",") if x]
    if not srcs:
        ui.skip("no source addresses given: no rules added")
        return "skip"
    for src in srcs:
        for p in ports:
            ui.run(["ufw", "allow", "proto", "tcp", "from", src, "to", "any", "port", str(p),
                    "comment", "fpolicy-av cache"])
    ui.run(["ufw", "status", "numbered"], check=False, changes=False)
    ui.ok("ufw rules added (ufw itself was not enabled or disabled)")


def step_handoff(ui, plan, facts):
    a = json.loads(json.dumps(plan))
    a.pop("password", None)
    a["wizard"], a["version"] = WIZARD, WIZARD_VERSION
    a["saved"] = datetime.datetime.now().isoformat(timespec="seconds")
    ui.mkdir(STATE_DIR, 0o755, enforce=False)
    ui.write_file(ANSWERS, json.dumps(a, indent=2) + "\n", 0o600, show="none")
    ui.say("Give these to setup_scanner.py on every scanner:")
    ui.kv("cache engine", plan["engine"])
    if plan["sentinel"]:
        ui.kv("connect", "through Sentinel")
        ui.kv("Sentinel servers", f"{plan['ip']}:{plan['sentinel']['port']},"
                                  f"<sentinel-2>:{plan['sentinel']['port']},"
                                  f"<sentinel-3>:{plan['sentinel']['port']}")
        ui.kv("primary name", plan["sentinel"]["name"])
    if plan["role"] != "sentinel":
        ui.kv("or directly", f"{plan['ip']}:{plan['port']}" +
              ("  (the primary)" if plan["role"] == "primary" else "  (a replica: read-only)"))
    ui.kv("password", "the one you entered" if plan["password"] else "none")
    ui.say("AWS security group for the cache nodes:")
    ports = "6379" + (" and 26379" if plan["sentinel"] else "")
    ui.say(f"  inbound TCP {ports} from the scanner SG and from the cache SG itself "
           f"(replication and Sentinel traffic between cache nodes)")
    ui.ok("done")


STEPS = [
    ("Configure the download proxy", "Only when you gave a proxy.", step_proxy),
    ("Refresh the package index", "apt-get update, with timeouts so it can't hang.",
     step_apt_update),
    ("Install the cache engine", "Ubuntu packages, or a Valkey source build on 22.04.",
     step_install),
    ("Configure the data node", "Managed block in the engine's config file, restart, and "
     "checks (PING, bind, save, replication, write/read).", step_configure_server),
    ("Configure Sentinel", "Managed block in sentinel.conf, restart, and quorum check.",
     step_configure_sentinel),
    ("Host firewall", "Only when ufw is active; it is never switched on or off.",
     step_firewall),
    ("Hand-off", "Values for setup_scanner.py, security-group rules, saved answers.",
     step_handoff),
]


def managed_targets():
    """(config file, service, block name) of every managed block found on this host."""
    targets = []
    for engine in ("redis", "valkey"):
        lay = LAYOUT[engine]
        for conf, svc, block in ((lay["conf"], lay["service"], BLOCK),
                                 (lay["sentinel_conf"], lay["sentinel_service"], SENTINEL_BLOCK)):
            if f">>> {block} (managed by fpolicy-av wizard) >>>" in read_text(conf):
                targets.append((conf, svc, block))
    return targets


def without_block(cur, block):
    """The config text without our block (for Sentinel also its generated state lines)."""
    text = remove_managed_block(cur, block)
    if block != SENTINEL_BLOCK:
        return text
    m = re.search(r"(?m)^sentinel monitor (\S+)", cur)
    if m:
        # state lines Sentinel generated for our master would stop it starting
        text = re.sub(rf"(?m)^sentinel \S+ {re.escape(m.group(1))}\b.*\n?", "", text)
    return restore_default_master(text)


def execute(ui, plan, facts):
    ui.phase(4, 4, "Install" + (" (DRY RUN: nothing is changed)" if ui.dry_run else ""))
    results = []
    for i, (title, why, fn) in enumerate(STEPS, start=1):
        ui.step_header(i, len(STEPS), title, why)
        if attempt_step(ui, title, fn, plan, facts, results, explain=False) == "abort":
            report(ui, results, aborted=True)
            sys.exit(1)
    report(ui, results)


def report(ui, results, aborted=False):
    ui.emit("")
    ui.emit(ui.RULE, ui.BOLD)
    ui.emit(" RESULT" + (" (aborted)" if aborted else "") + (" (dry run)" if ui.dry_run else ""),
            ui.BOLD)
    ui.emit(ui.RULE, ui.BOLD)
    colors = {"ok": ui.GREEN, "warn": ui.YELLOW, "fail": ui.RED, "skip": ui.DIM}
    for i, (title, status, dt) in enumerate(results, start=1):
        ui.emit(f"  {i:>2}. [{status.upper():^4}] {title:<44} {dt:6.1f} s", colors.get(status))
    ui.emit(f"\n  Install log: {ui.log_path}")
    if not aborted:
        ui.say(f"Answers saved for a re-run: {ANSWERS}")
        ui.say(f"Remove the configuration: sudo python3 {os.path.abspath(__file__)} --uninstall")


# ============================================================= UNINSTALL ====
def uninstall(ui):
    ui.banner(f"{WIZARD}.py {WIZARD_VERSION}: UNINSTALL" + (" (dry run)" if ui.dry_run else ""),
              "Removes the wizard's configuration blocks. Packages and data are kept.")
    prev = json.loads(read_text(ANSWERS) or "{}")
    targets = managed_targets()
    ui.section("Plan")
    for conf, svc, _ in targets:
        ui.kv(conf, f"remove the managed block, then stop/restart {svc}")
    if not targets:
        ui.say("no managed blocks found")
        sys.exit("nothing to do")
    if not ui.ask_yes("Proceed?", not ui.interactive):
        sys.exit("aborted")
    stop = ui.ask_yes("Stop and disable the services as well (otherwise they restart with "
                      "the package defaults)?", True)
    for conf, svc, block in targets:
        ui.section(conf)
        ui.write_file(conf, without_block(read_text(conf), block), 0o640, show="diff")
        ui.run(["systemctl", "disable", "--now", svc] if stop else ["systemctl", "restart", svc],
               check=False)
    if prev.get("valkey_source"):
        ui.note("Valkey was built from source: binaries stay in /usr/local/bin and the units "
                "in /etc/systemd/system/valkey-*.service. Remove them by hand if needed.")
    ui.remove_path(ANSWERS)
    ui.say("Packages kept. To remove them: sudo apt-get purge redis-server redis-sentinel "
           "redis-tools valkey-server valkey-sentinel valkey-tools")


# ================================================================== MAIN ====
def main():
    ap = argparse.ArgumentParser(description="Install the shared verdict cache "
                                             "(Redis or Valkey) for the FPolicy AV scanners.")
    ap.add_argument("--dry-run", action="store_true",
                    help="ask the questions and show every step, change nothing")
    ap.add_argument("--answers", metavar="FILE",
                    help=f"reuse answers from FILE (default: {ANSWERS} if it exists)")
    ap.add_argument("--non-interactive", action="store_true",
                    help="no prompts: use the answers file; password from FPAV_CACHE_PASSWORD")
    ap.add_argument("--uninstall", action="store_true",
                    help="remove the wizard's configuration blocks")
    ap.add_argument("--version", action="version", version=f"{WIZARD}.py {WIZARD_VERSION}")
    args = ap.parse_args()
    if sys.platform != "linux":
        sys.exit("Run this on the Linux cache host.")
    if os.geteuid() != 0 and not args.dry_run:
        sys.exit("Run as root:  sudo python3 " + " ".join(sys.argv))
    ui = UI(dry_run=args.dry_run, interactive=not args.non_interactive)
    ui.open_log(SETUP_LOG_DIR, WIZARD)
    if args.uninstall:
        uninstall(ui)
        return
    ui.banner(f"FPolicy AV verdict cache - {WIZARD}.py {WIZARD_VERSION}"
              + ("   [DRY RUN]" if args.dry_run else ""),
              "Redis or Valkey as primary, replica or Sentinel.\n"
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
    ui.emit("")
    if not ui.ask_yes(f"Run the {len(STEPS)} install steps"
                      + (" in dry-run mode" if ui.dry_run else "") + " now?", True):
        sys.exit("aborted: nothing was changed")
    execute(ui, plan, facts)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
