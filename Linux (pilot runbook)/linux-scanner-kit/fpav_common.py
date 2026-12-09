"""Shared code of the two install wizards (setup_scanner.py and setup_cache.py).

Console and log output, prompts, the command runner, file writes and small
system helpers. It is imported by the wizards only: the FPolicy server
(fpolicy_av_linux.py) doesn't use it and the wizards don't install it.

Keep this file next to setup_scanner.py and setup_cache.py.
"""

import difflib
import getpass
import glob
import ipaddress
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.request

# Instance metadata service (IMDSv2). AWS serves it only over plain HTTP on this
# link-local address, reachable from the instance itself; the wizard reads
# non-secret facts (instance id, type, AZ, VPC, subnet, security groups).
IMDS_BASE_URL = "http://169.254.169.254/latest/"
# Any non-local address: connecting a UDP socket sends no packet, it only makes
# the kernel pick the source address of the default route (the primary IP).
ROUTE_PROBE_ADDRESS = ("10.255.255.255", 1)
VALUE_REQUIRED = "      a value is required"


class StepError(Exception):
    """A step failed: the wizard offers retry, skip or abort."""


class Result:
    def __init__(self, rc, out, timed_out=False):
        self.rc, self.out, self.timed_out = rc, out, timed_out

    @property
    def ok(self):
        return self.rc == 0


class UI:
    """Console + log output, prompts and command runner.

    Everything printed also goes to the install log, with secrets masked.
    """
    BOLD, DIM, RED, GREEN, YELLOW, CYAN = "1", "2", "31", "32", "33", "36"
    RULE = "=" * 78
    LINE = "-" * 78

    def __init__(self, dry_run=False, interactive=True):
        self.dry_run = dry_run
        self.interactive = interactive
        self.color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.secrets = []
        self.log_fh = None
        self.log_path = None
        self.pending = []
        self.backed_up = set()
        self.run_stamp = time.strftime("%Y%m%d-%H%M%S")
        self.step_status = "ok"

    # ---- output ----
    def add_secret(self, value):
        if value and len(value) >= 3 and value not in self.secrets:
            self.secrets.append(value)

    def mask(self, text):
        for s in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(s, "********")
        return text

    def _paint(self, code, text):
        return f"\033[{code}m{text}\033[0m" if (self.color and code) else text

    def _log(self, text):
        line = f"{time.strftime('%H:%M:%S')} {text}\n"
        if self.log_fh:
            self.log_fh.write(line)
            self.log_fh.flush()
        else:
            self.pending.append(line)

    def emit(self, text="", code=None):
        text = self.mask(str(text))
        print(self._paint(code, text), flush=True)
        self._log(text)

    def open_log(self, directory, name):
        if self.dry_run:
            # a private directory (mode 0700, random name) instead of a fixed
            # file name in the shared temporary directory
            directory = tempfile.mkdtemp(prefix=name + "-dryrun-")
            name = name + "-dryrun"
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.log_path = os.path.join(directory, f"{name}-{self.run_stamp}.log")
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.log_fh = os.fdopen(fd, "a", encoding="utf-8")
        for line in self.pending:
            self.log_fh.write(line)
        self.pending = []
        self.log_fh.flush()

    def banner(self, title, subtitle=""):
        self.emit(self.RULE, self.BOLD)
        self.emit(f" {title}", self.BOLD)
        if subtitle:
            for ln in subtitle.splitlines():
                self.emit(f" {ln}")
        self.emit(self.RULE, self.BOLD)

    def phase(self, n, total, title):
        self.emit("")
        self.emit(self.RULE, self.BOLD)
        self.emit(f" PHASE {n} of {total}: {title}", self.BOLD)
        self.emit(self.RULE, self.BOLD)

    def section(self, title):
        self.emit("")
        self.emit(f"--- {title} " + "-" * max(3, 74 - len(title)), self.BOLD)

    def step_header(self, i, n, title, why):
        self.step_status = "ok"
        self.emit("")
        self.emit(self.LINE, self.CYAN)
        self.emit(f"[{i:>2}/{n}] {title}", self.BOLD)
        for ln in textwrap.wrap(why, 70):
            self.emit(f"        {ln}", self.DIM)
        self.emit(self.LINE, self.CYAN)

    def say(self, msg):
        self.emit(f"  {msg}")

    def note(self, msg):
        for i, ln in enumerate(textwrap.wrap(msg, 74) or [""]):
            self.emit(f"  {'-' if i == 0 else ' '} {ln}", self.DIM)

    def kv(self, key, value):
        self.emit(f"    {key:<28} {value}")

    def ok(self, msg):
        self.emit(f"  [ OK ] {msg}" + ("  (dry run)" if self.dry_run else ""), self.GREEN)

    def warn(self, msg):
        if self.step_status == "ok":
            self.step_status = "warn"
        self.emit(f"  [WARN] {msg}", self.YELLOW)

    def fail(self, msg):
        self.step_status = "fail"
        self.emit(f"  [FAIL] {msg}", self.RED)

    def skip(self, msg):
        """Something was skipped; a step function returns "skip" when all of it was."""
        self.emit(f"  [SKIP] {msg}", self.DIM)

    def block(self, text, prefix="    | ", limit=200):
        lines = text.splitlines()
        for ln in lines[:limit]:
            self.emit(prefix + ln, self.DIM)
        if len(lines) > limit:
            self.emit(f"{prefix}... ({len(lines) - limit} more lines)", self.DIM)

    # ---- prompts ----
    def _input(self, prompt, secret=False):
        try:
            return getpass.getpass(prompt) if secret else input(prompt)
        except EOFError:
            raise SystemExit("\ninput closed: aborted")

    def _show_help(self, help_text):
        if help_text and self.interactive:
            for ln in textwrap.wrap(help_text, 72):
                self.emit(f"      {ln}", self.DIM)

    def _read_value(self, prompt, default):
        """The raw answer: typed (Enter = default) or, non-interactive, the default."""
        if not self.interactive:
            return "" if default is None else str(default)
        suffix = f" [{default}]" if default not in (None, "") else ""
        val = self._input(f"  ? {prompt}{suffix}: ").strip()
        if val == "" and default is not None:
            val = str(default)
        return val

    def _check_value(self, prompt, val, validate, allow_empty):
        """(True, value to use) or (False, None) after printing why it was refused."""
        if val == "":
            if allow_empty:
                return True, val
            if not self.interactive:
                raise SystemExit(f"--non-interactive: no value for: {prompt}")
            self.emit(VALUE_REQUIRED, self.YELLOW)
            return False, None
        if not validate:
            return True, val
        good, res = validate(val)
        if good:
            return True, res
        if not self.interactive:
            raise SystemExit(f"--non-interactive: {prompt}: {res}")
        self.emit(f"      {res}", self.YELLOW)
        return False, None

    def ask(self, prompt, default=None, validate=None, help=None, allow_empty=False):
        self._show_help(help)
        while True:
            good, val = self._check_value(prompt, self._read_value(prompt, default), validate,
                                          allow_empty)
            if not good:
                continue
            self._log(f"  ? {prompt}: {val}")
            if not self.interactive:
                self.emit(f"  ? {prompt}: {val}  (from answers)")
            return val

    @staticmethod
    def _parse_yes(val, default):
        """True / False for an answer, None when it isn't y, yes, n, no or empty."""
        if val == "":
            return default
        if val in ("y", "yes"):
            return True
        if val in ("n", "no"):
            return False
        return None

    def ask_yes(self, prompt, default=True, help=None):
        d = "Y/n" if default else "y/N"
        self._show_help(help)
        if not self.interactive:
            self.emit(f"  ? {prompt}: {'yes' if default else 'no'}  (from answers)")
            return default
        while True:
            ans = self._parse_yes(self._input(f"  ? {prompt} ({d}): ").strip().lower(), default)
            if ans is None:
                self.emit("      answer y or n", self.YELLOW)
                continue
            self._log(f"  ? {prompt}: {'yes' if ans else 'no'}")
            return ans

    def ask_int(self, prompt, default, lo, hi, help=None):
        def v(x):
            try:
                n = int(x)
            except ValueError:
                return False, "enter a whole number"
            return (True, n) if lo <= n <= hi else (False, f"must be between {lo} and {hi}")
        return self.ask(prompt, default, v, help)

    def ask_choice(self, prompt, choices, default, help=None):
        def v(x):
            x = x.lower()
            return (True, x) if x in choices else (False, f"choose one of: {', '.join(choices)}")
        return self.ask(f"{prompt} ({'/'.join(choices)})", default, v, help)

    def _secret_from_env(self, prompt, env_names, allow_empty):
        """--non-interactive: the first environment variable that is set."""
        for name in env_names:
            value = os.environ.get(name)
            if not value:
                continue
            if len(value) < 4:
                raise SystemExit(f"${name}: use at least 4 characters")
            self.emit(f"  ? {prompt}: ******** (from ${name})")
            self.add_secret(value)
            return value
        if allow_empty:
            return ""
        raise SystemExit(f"--non-interactive: set {' or '.join(env_names)}")

    def _secret_problem(self, pw, confirm, allow_empty):
        """Why a typed secret is refused (asks for the confirmation), or None."""
        if not pw:
            return None if allow_empty else VALUE_REQUIRED.strip()
        if len(pw) < 4:
            return "use at least 4 characters"
        if confirm and self._input("  ? again, to confirm: ", secret=True) != pw:
            return "the two entries differ, try again"
        return None

    def ask_secret(self, prompt, env_names=(), confirm=True, allow_empty=False):
        if not self.interactive:
            return self._secret_from_env(prompt, env_names, allow_empty)
        while True:
            pw = self._input(f"  ? {prompt}: ", secret=True)
            problem = self._secret_problem(pw, confirm, allow_empty)
            if problem:
                self.emit(f"      {problem}", self.YELLOW)
                continue
            self.add_secret(pw)
            self._log(f"  ? {prompt}: ********")
            return pw

    # ---- commands ----
    @staticmethod
    def _argv(cmd):
        """Commands are argument lists and never go through a shell."""
        return shlex.split(cmd) if isinstance(cmd, str) else [str(c) for c in cmd]

    @staticmethod
    def _spawn(argv, env, input_text):
        full_env = dict(os.environ)
        full_env.update(env or {})
        return subprocess.Popen(argv, shell=False, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=full_env,
                                stdin=subprocess.PIPE if input_text else subprocess.DEVNULL)

    @staticmethod
    def _watchdog(p, timeout, timed_out):
        """Kill the process after timeout seconds (records it in timed_out)."""
        if not timeout:
            return None

        def kill():
            timed_out.append(True)
            p.kill()
        timer = threading.Timer(timeout, kill)
        timer.start()
        return timer

    def _collect_output(self, p, show):
        lines = []
        for raw in p.stdout:
            # keep only the last state of \r progress updates
            line = raw.decode("utf-8", "replace").rstrip("\n").split("\r")[-1].rstrip()
            lines.append(line)
            if show:
                self.emit(f"    | {line}", self.DIM)
        return lines

    def _report_exit(self, rc, dt, timeout, timed_out):
        if timed_out:
            self.emit(f"    -> killed after {timeout:.0f} s timeout", self.RED)
            return 124
        self.emit(f"    -> exit {rc} ({dt:.1f} s)", self.GREEN if rc == 0 else self.YELLOW)
        return rc

    def run(self, cmd, check=True, timeout=None, env=None, changes=True, show=True,
            input_text=None, quiet_cmd=False):
        """Run a command, print it, stream its output, print exit code and time.

        changes=False marks read-only commands: they also run in --dry-run.
        """
        argv = self._argv(cmd)
        disp = cmd if isinstance(cmd, str) else " ".join(shlex.quote(c) for c in argv)
        if not quiet_cmd:
            self.emit(f"  $ {disp}", self.CYAN)
        if self.dry_run and changes:
            self.emit("    (dry run: not executed)", self.DIM)
            return Result(0, "")
        t0 = time.time()
        try:
            p = self._spawn(argv, env, input_text)
        except OSError as e:
            self.emit(f"    -> cannot run: {e}", self.RED)
            if check:
                raise StepError(f"cannot run {disp}: {e}")
            return Result(127, str(e))
        timed_out = []
        timer = self._watchdog(p, timeout, timed_out)
        if input_text:
            p.stdin.write(input_text.encode())
            p.stdin.close()
        lines = self._collect_output(p, show)
        rc = p.wait()
        if timer:
            timer.cancel()
        rc = self._report_exit(rc, time.time() - t0, timeout, timed_out)
        if check and rc != 0:
            raise StepError(f"command failed (exit {rc}): {self.mask(disp)}")
        return Result(rc, "\n".join(lines), bool(timed_out))

    def probe(self, cmd, timeout=15):
        """Quiet read-only command: returns (rc, output) without printing."""
        try:
            p = subprocess.run(self._argv(cmd), shell=False, capture_output=True,
                               text=True, timeout=timeout)
            return p.returncode, (p.stdout + p.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            return 127, str(e)

    # ---- files ----
    @staticmethod
    def _read_existing(path):
        if not os.path.exists(path):
            return None
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def _describe_write(self, path, old, content, mode, owner, show):
        own = f", owner {owner[0]}:{owner[1]}" if owner else ""
        if old == content:
            self.say(f"unchanged: {path} (mode {mode:04o}{own})")
            return
        verb = "update" if old is not None else "create"
        self.say(f"{verb}: {path} (mode {mode:04o}{own}, {len(content.splitlines())} lines)")
        if show == "diff" and old is not None:
            diff = list(difflib.unified_diff(old.splitlines(), content.splitlines(),
                                             "before", "after", n=1, lineterm=""))
            self.block("\n".join(diff[2:]) or "(whitespace only)", limit=120)
        elif show != "none":
            self.block(content, limit=120)

    def _backup_once(self, path, old, content, backup):
        if old is None or old == content or not backup or path in self.backed_up:
            return
        bak = f"{path}.fpav-backup-{self.run_stamp}"
        shutil.copy2(path, bak)
        self.backed_up.add(path)
        self.note(f"previous version saved as {bak}")

    @staticmethod
    def _replace_file(path, content, mode, owner, old):
        """Atomic write: a temporary file in the same directory, then rename."""
        d = os.path.dirname(path)
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".fpav-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp, mode)
        if owner:
            shutil.chown(tmp, owner[0], owner[1])
        elif old is not None:
            st = os.stat(path)   # keep the current owner (e.g. redis:redis)
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
        if old == content:
            os.chmod(path, mode)
            if owner:
                shutil.chown(path, owner[0], owner[1])

    def write_file(self, path, content, mode=0o644, owner=None, show="content",
                   backup=True):
        """Write a file (atomically), printing what changes. show: content|diff|none."""
        old = self._read_existing(path)
        self._describe_write(path, old, content, mode, owner, show)
        if self.dry_run:
            self.emit("    (dry run: not written)", self.DIM)
            return
        self._backup_once(path, old, content, backup)
        self._replace_file(path, content, mode, owner, old)

    def remove_path(self, path):
        if not os.path.lexists(path):
            self.say(f"not present: {path}")
            return
        self.say(f"remove: {path}")
        if self.dry_run:
            self.emit("    (dry run: not removed)", self.DIM)
            return
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)

    def mkdir(self, path, mode=0o755, owner=None, enforce=True):
        """Create a directory; enforce=False leaves an existing one's mode/owner alone."""
        exists = os.path.isdir(path)
        if exists and os.path.ismount(path):
            self.say(f"directory exists: {path} (a mount point: left as it is)")
            return
        if exists and not enforce:
            self.say(f"directory exists: {path} (left as it is)")
            return
        own = f", owner {owner[0]}:{owner[1]}" if owner else ""
        self.say(f"{'directory exists' if exists else 'create directory'}: {path} "
                 f"(mode {mode:04o}{own})")
        if self.dry_run:
            return
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)
        if owner:
            shutil.chown(path, owner[0], owner[1])


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def tcp_check(host, port, timeout=3.0):
    t0 = time.time()
    try:
        socket.create_connection((host, int(port)), timeout=timeout).close()
        return True, (time.time() - t0) * 1000, ""
    except OSError as e:
        return False, (time.time() - t0) * 1000, str(e) or e.__class__.__name__


def resolve_host(host):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


def os_release():
    info = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v.strip().strip('"')
    return info


def meminfo_mb():
    m = re.search(r"MemTotal:\s+(\d+)", read_text("/proc/meminfo"))
    return int(m.group(1)) // 1024 if m else 0


def disk_free_mb(path):
    while path and not os.path.exists(path):
        path = os.path.dirname(path)
    st = os.statvfs(path or "/")
    return st.f_bavail * st.f_frsize // (1024 * 1024)


def primary_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(ROUTE_PROBE_ADDRESS)   # no packet is sent
            return s.getsockname()[0]
    except OSError:
        return ""


def ec2_metadata():
    """IMDSv2 lookup (1 s timeouts, no proxy). None when not on EC2."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        req = urllib.request.Request(IMDS_BASE_URL + "api/token", method="PUT",
                                     headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"})
        token = opener.open(req, timeout=1).read().decode()
    except Exception:
        return None

    def get(path):
        try:
            r = urllib.request.Request(IMDS_BASE_URL + "meta-data/" + path,
                                       headers={"X-aws-ec2-metadata-token": token})
            return opener.open(r, timeout=1).read().decode().strip()
        except Exception:
            return ""
    md = {k: get(p) for k, p in (("instance_id", "instance-id"),
                                 ("instance_type", "instance-type"),
                                 ("az", "placement/availability-zone"),
                                 ("region", "placement/region"),
                                 ("private_ip", "local-ipv4"),
                                 ("mac", "mac"))}
    if md.get("mac"):
        md["vpc_id"] = get(f"network/interfaces/macs/{md['mac']}/vpc-id")
        md["subnet_id"] = get(f"network/interfaces/macs/{md['mac']}/subnet-id")
        md["sg_ids"] = get(f"network/interfaces/macs/{md['mac']}/security-group-ids").replace("\n", ",")
    return md


def apt_mirror_hosts():
    hosts = []
    files = ["/etc/apt/sources.list"] + glob.glob("/etc/apt/sources.list.d/*.list") \
        + glob.glob("/etc/apt/sources.list.d/*.sources")
    for f in files:
        for m in re.finditer(r"(?m)^(?:deb\s+(?:\[[^\]]*\]\s+)?|URIs:\s*)(https?)://([^/\s:]+)",
                             read_text(f)):
            item = (m.group(1), m.group(2))
            if item not in hosts:
                hosts.append(item)
    return hosts


def systemd_running():
    return os.path.isdir("/run/systemd/system")


def status_word(good, dry_run):
    """Preflight status: OK when good; otherwise WARN in a dry run, FAIL in a real one."""
    if good:
        return "OK"
    return "WARN" if dry_run else "FAIL"


class Preflight:
    """Prints the preflight rows; a FAIL row sets facts["fail"] (blocks the install)."""
    OS_LABEL = "operating system"

    def __init__(self, ui, dry_run):
        self.ui, self.dry_run = ui, dry_run
        self.facts = {"fail": False}

    def row(self, status, label, detail):
        ui = self.ui
        fn = {"OK": ui.ok, "WARN": ui.warn, "FAIL": ui.fail, "INFO": ui.say}[status]
        fn(f"{label:<26} {detail}" if status != "INFO" else f"[INFO] {label:<26} {detail}")
        if status == "FAIL":
            self.facts["fail"] = True

    def check_root(self):
        is_root = os.geteuid() == 0
        self.row(status_word(is_root, self.dry_run), "running as root",
                 "yes" if is_root else "no (run with sudo)")

    def check_os(self):
        osr = os_release()
        self.facts["os"] = osr
        name = osr.get("PRETTY_NAME", "unknown")
        if osr.get("ID") == "ubuntu" and osr.get("VERSION_ID") in ("22.04", "24.04"):
            self.row("OK", self.OS_LABEL, name)
        elif shutil.which("apt-get"):
            self.row("WARN", self.OS_LABEL, f"{name} (tested on Ubuntu 22.04 and 24.04 only)")
        else:
            self.row("FAIL", self.OS_LABEL, f"{name}: needs Ubuntu (apt)")

    def check_systemd(self, missing_detail):
        running = systemd_running()
        self.row(status_word(running, self.dry_run), "systemd",
                 "running" if running else missing_detail)

    def check_ec2(self):
        """EC2 instance facts from IMDS, then the IP address ONTAP / scanners reach."""
        md = ec2_metadata()
        self.facts["ec2"] = md
        if md:
            self.row("OK", "EC2 instance", f"{md.get('instance_id')} ({md.get('instance_type')}, "
                                           f"{md.get('az')})")
            self.ui.kv("private IP", md.get("private_ip", ""))
            self.ui.kv("VPC / subnet", f"{md.get('vpc_id', '')} / {md.get('subnet_id', '')}")
            self.ui.kv("security groups", md.get("sg_ids", ""))
        else:
            self.row("INFO", "EC2 instance", "no instance metadata (not EC2, or IMDS disabled)")
        self.facts["ip"] = (md or {}).get("private_ip") or primary_ip()
        self.row("INFO", "primary IP address", self.facts["ip"] or "unknown")


def managed_block(text, name, lines, comment="#"):
    """Replace or append the block between our markers."""
    begin = f"{comment} >>> {name} (managed by fpolicy-av wizard) >>>"
    end = f"{comment} <<< {name} <<<"
    body = "\n".join([begin] + list(lines) + [end])
    pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.DOTALL)
    if pattern.search(text):
        return pattern.sub(lambda _: body, text, count=1)
    if text and not text.endswith("\n"):
        text += "\n"
    return text + ("\n" if text else "") + body + "\n"


def remove_managed_block(text, name, comment="#"):
    begin = f"{comment} >>> {name} (managed by fpolicy-av wizard) >>>"
    end = f"{comment} <<< {name} <<<"
    pattern = re.compile(r"\n?" + re.escape(begin) + r".*?" + re.escape(end) + r"\n?", re.DOTALL)
    return pattern.sub("\n", text).rstrip("\n") + "\n" if pattern.search(text) else text


def v_host(x):
    x = x.strip()
    try:
        ipaddress.ip_address(x)
        return True, x
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", x):
        return True, x
    return False, "enter an IP address or a DNS name"


def v_port(x):
    return (True, int(x)) if x.isdigit() and 1 <= int(x) <= 65535 else (False, "enter a port 1-65535")


def v_abs_path(x):
    x = x.strip().rstrip("/") or "/"
    if not x.startswith("/") or " " in x:
        return False, "enter an absolute path without spaces"
    return True, os.path.normpath(x)


def v_ip_list(x):
    out = []
    for item in re.split(r"[,\s]+", x.strip()):
        if not item:
            continue
        try:
            out.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError:
            return False, f"'{item}' is not an IP address or CIDR"
    return True, ",".join(out)


def v_host_list(x):
    out = []
    for item in re.split(r"[,\s]+", x.strip()):
        if not item:
            continue
        host, _, port = item.rpartition(":")
        if not host or not port.isdigit():
            return False, f"'{item}': use host:port"
        out.append(item)
    return (True, ",".join(out)) if out else (False, "enter at least one host:port")


def v_proxy(x):
    if re.fullmatch(r"https?://[^\s/:]+:\d+/?", x.strip()):
        return True, x.strip().rstrip("/")
    return False, "use http://host:port"


# ----------------------------------------------------------- install steps ---
STEP_ERRORS = (StepError, OSError, ValueError, RuntimeError)


def after_failure(ui, explain):
    """What to do after a failed step: 'retry', 'next' or 'abort'.

    A dry run goes on with the next step, --non-interactive aborts, otherwise
    the user chooses. explain=True prints a line about the choice.
    """
    if ui.dry_run:
        if explain:
            ui.note("dry run: continuing with the next step")
        return "next"
    if not ui.interactive:
        return "abort"
    choice = ui.ask_choice("Retry, skip this step, or abort", ["r", "s", "a"], "r")
    if choice == "r":
        return "retry"
    if choice == "s":
        if explain:
            ui.warn("step skipped after a failure")
        return "next"
    return "abort"


def attempt_step(ui, title, fn, plan, facts, results, explain=True):
    """Run one install step (retrying when asked); adds (title, status, seconds) to results.

    Returns 'next', or 'abort' when the install must stop.
    """
    t0 = time.time()
    while True:
        try:
            ret = fn(ui, plan, facts)
        except STEP_ERRORS as e:
            ui.fail(str(e) if isinstance(e, StepError) else f"{e.__class__.__name__}: {e}")
            action = after_failure(ui, explain)
            if action == "retry":
                ui.step_status = "ok"
                continue
            results.append((title, "fail", time.time() - t0))
            return action
        status = "skip" if ret == "skip" and ui.step_status == "ok" else ui.step_status
        results.append((title, status, time.time() - t0))
        return "next"


# ----------------------------------------------------------------- apt ---
# Timeouts so a host without internet fails fast; wait up to 10 min for the dpkg lock
# (unattended-upgrades often holds it right after boot); keep edited config files
# on package upgrades instead of prompting.
APT_OPTS = ["-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30",
            "-o", "Acquire::Retries=2", "-o", "Dpkg::Use-Pty=0",
            "-o", "DPkg::Lock::Timeout=600",
            "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}


def step_apt_update(ui, plan, facts):
    ui.note("Timeouts are set so a host without internet access fails in about a minute "
            "instead of hanging.")
    ui.run(["apt-get"] + APT_OPTS + ["update"], env=APT_ENV, timeout=600)
    ui.ok("package index refreshed")
