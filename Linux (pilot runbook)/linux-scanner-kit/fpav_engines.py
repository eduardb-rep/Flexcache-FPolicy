"""Third-party scanning engines for fpolicy_av_linux.py: ICAP, HTTP (REST API) and plugin.

scanner.conf selects the engine:

  [engine]
  type = icap          clamav (default) | icap | http | plugin
  max_mb = 2000        files larger than this are not sent to the engine
  version =            optional text added to the verdict cache key

and the engine's own section ([icap], [http] or [plugin]) holds its settings.

Every engine offers what the server expects from its ClamAV client:

  scan(path, timeout, large=False)  -> (infected, signature or None, engine label)
  version(timeout=5)                -> text that changes when the engine or its
                                       signatures change ("unknown" if it can't tell)
  describe()                        -> one line for the startup log
  check(timeout)                    -> [(status, message)] rows for --check

A slow engine raises socket.timeout; any other failure raises OSError or
RuntimeError. The server then answers by its fail_mode, as it does for clamd.
The engines read the file from the scan$ mount and send its content: nothing is
copied to disk.
"""

import concurrent.futures
import importlib.util
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

MB = 1024 * 1024
CHUNK = 64 * 1024
DEFAULT_ICAP_HEADERS = "X-Infection-Found, X-Violations-Found, X-Virus-ID, X-Virus-Name"
DEFAULT_INFECTED_VALUES = "infected, malicious, malware, virus, true, 1"


def as_bool(value, default=False):
    text = str(value).strip().lower()
    if not text:
        return default
    return text in ("1", "yes", "true", "on")


def as_list(value):
    return [x.strip() for x in re.split(r"[,\n]", str(value or "")) if x.strip()]


def tls_context(ca_file):
    """TLS settings shared by the ICAP and HTTP engines: the server certificate and
    host name are always verified; ca_file adds a private CA (or a lab engine's own
    self-signed certificate) to trust."""
    return ssl.create_default_context(cafile=ca_file or None)


def check_size(path, max_bytes):
    size = os.path.getsize(path)
    if size > max_bytes:
        raise RuntimeError(f"file is {size // MB} MB, over [engine] max_mb "
                           f"({max_bytes // MB} MB): not sent to the engine")
    return size


class Engine:
    """Common parts: version text with the optional [engine] version suffix."""
    label = "engine"
    extra_version = ""

    def version(self, timeout=5):
        v = self.engine_version(timeout)
        if v == "unknown" or not self.extra_version:
            return v
        return f"{v}+{self.extra_version}"

    def engine_version(self, timeout):
        return f"{self.label}/static"

    def describe(self):
        return self.label

    def check(self, timeout=10):
        return []


# ------------------------------------------------------------------- ICAP ---
class ICAPEngine(Engine):
    """ICAP client (RFC 3507). The file is the body of an encapsulated HTTP
    response (RESPMOD, what antivirus ICAP services usually expect) or request
    (REQMOD). 204 = unmodified = clean; a threat header or a blocked HTTP
    response = infected. The version is the service's ISTag, which ICAP servers
    change when their engine or signatures change."""
    label = "icap"

    def __init__(self, sect, max_bytes):
        self.host = sect.get("host", "").strip()
        if not self.host:
            raise ValueError("[icap] host is empty")
        self.port = int(sect.get("port", "1344") or "1344")
        self.tls = as_bool(sect.get("tls", "no"))
        self.ctx = tls_context(sect.get("ca_file", "").strip()) if self.tls else None
        self.service = sect.get("service", "avscan").strip().lstrip("/")
        self.method = sect.get("method", "RESPMOD").strip().upper()
        if self.method not in ("RESPMOD", "REQMOD"):
            raise ValueError("[icap] method: use RESPMOD or REQMOD")
        self.threat_headers = [h.lower() for h in as_list(
            sect.get("infected_headers", DEFAULT_ICAP_HEADERS))]
        self.max_bytes = max_bytes

    @property
    def url(self):
        return f"icap://{self.host}:{self.port}/{self.service}"

    def describe(self):
        return f"{self.url} {self.method}{' (TLS)' if self.tls else ''}"

    def _connect(self, timeout):
        s = socket.create_connection((self.host, self.port), timeout=timeout)
        s.settimeout(timeout)
        if self.ctx is not None:
            s = self.ctx.wrap_socket(s, server_hostname=self.host)
        return s

    @staticmethod
    def _read_head(s, limit=65536):
        """Status code, reason, headers (lower-case names; folded lines joined
        with '\\n') and the bytes received after the header block."""
        data = b""
        while b"\r\n\r\n" not in data:
            part = s.recv(4096)
            if not part:
                break
            data += part
            if len(data) > limit:
                raise RuntimeError("ICAP reply header too long")
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"ICAP/\d\.\d\s+(\d{3})\s*(.*)", lines[0] if lines else "")
        if not m:
            raise RuntimeError(f"not an ICAP reply: {lines[0][:80] if lines and lines[0] else 'empty'}")
        headers, last = {}, None
        for ln in lines[1:]:
            if ln[:1] in (" ", "\t") and last:
                headers[last] += "\n" + ln.strip()
            elif ":" in ln:
                name, value = ln.split(":", 1)
                last = name.strip().lower()
                headers[last] = value.strip()
        return int(m.group(1)), m.group(2).strip(), headers, rest

    @staticmethod
    def parse_threat(name, value):
        """Threat name in one header value, or None.

        X-Infection-Found: Type=0; Resolution=2; Threat=<name>;
        X-Violations-Found: <count>, then folded lines: file, threat, ids
        X-Virus-ID / X-Virus-Name / others: the value is the name
        """
        if name == "x-infection-found":
            m = re.search(r"Threat=([^;]+)", value)
            return m.group(1).strip() if m else value
        if name == "x-violations-found":
            lines = value.split("\n")
            if lines[0].strip() in ("", "0"):
                return None
            return lines[2].strip() if len(lines) > 2 else "violation found"
        return value

    def threat(self, headers):
        """Threat name from the configured headers, or None."""
        for name in self.threat_headers:
            value = headers.get(name, "").strip()
            sig = self.parse_threat(name, value) if value else None
            if sig:
                return sig
        return None

    def _send_body(self, s, path):
        """The file as an ICAP chunked body."""
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                s.sendall(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
        s.sendall(b"0\r\n\r\n")

    def _encapsulated(self, path, size):
        name = urllib.parse.quote(os.path.basename(path))
        if self.method == "REQMOD":
            req = (f"PUT /{name} HTTP/1.1\r\nHost: fpolicy-av\r\n"
                   f"Content-Type: application/octet-stream\r\nContent-Length: {size}\r\n\r\n")
            return req.encode(), f"req-hdr=0, req-body={len(req)}"
        req = f"GET /{name} HTTP/1.1\r\nHost: fpolicy-av\r\n\r\n"
        res = (f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
               f"Content-Length: {size}\r\n\r\n")
        return (req + res).encode(), f"req-hdr=0, res-hdr={len(req)}, res-body={len(req) + len(res)}"

    def scan(self, path, timeout, large=False):
        size = check_size(path, self.max_bytes)
        http_part, enc = self._encapsulated(path, size)
        head = (f"{self.method} {self.url} ICAP/1.0\r\nHost: {self.host}\r\nAllow: 204\r\n"
                f"Connection: close\r\nEncapsulated: {enc}\r\n\r\n").encode()
        with self._connect(timeout) as s:
            s.sendall(head + http_part)
            self._send_body(s, path)
            status, reason, headers, rest = self._read_head(s)
            return self._verdict(s, status, reason, headers, rest)

    def _verdict(self, s, status, reason, headers, rest):
        if status == 204:
            return False, None, self.label
        if status != 200:
            raise RuntimeError(f"ICAP {status} {reason}")
        sig = self.threat(headers)
        if sig:
            return True, sig, self.label
        # No threat header: look at the HTTP response the service sent back. A
        # block page (403 or another error) means infected; 200 means unmodified.
        if "res-hdr" not in headers.get("encapsulated", ""):
            return False, None, self.label
        while b"\r\n" not in rest:
            part = s.recv(4096)
            if not part:
                break
            rest += part
        m = re.match(rb"HTTP/\d\.\d\s+(\d{3})", rest)
        code = int(m.group(1)) if m else 200
        if code >= 400:
            return True, f"blocked by the ICAP service (HTTP {code})", self.label
        return False, None, self.label

    def options(self, timeout=5):
        head = (f"OPTIONS {self.url} ICAP/1.0\r\nHost: {self.host}\r\n"
                f"Encapsulated: null-body=0\r\n\r\n").encode()
        with self._connect(timeout) as s:
            s.sendall(head)
            status, reason, headers, _ = self._read_head(s)
        if status != 200:
            raise RuntimeError(f"ICAP OPTIONS {status} {reason}")
        return headers

    def engine_version(self, timeout):
        try:
            istag = self.options(timeout).get("istag", "").strip('"')
        except (OSError, RuntimeError):
            return "unknown"
        return f"icap/{istag}" if istag else "icap/no-istag"

    def check(self, timeout=10):
        rows = []
        if not self.tls:
            rows.append(("INFO", "plain ICAP (no TLS): file contents cross the network unencrypted"))
        try:
            h = self.options(timeout)
        except (OSError, RuntimeError) as e:
            return rows + [("FAIL", f"OPTIONS {self.url}: {e}")]
        methods = h.get("methods", "")
        rows.append(("OK" if self.method in methods.upper() else "FAIL",
                     f"OPTIONS {self.url}: methods {methods or '?'} (using {self.method})"))
        rows.append(("OK" if h.get("istag") else "WARN",
                     f"ISTag {h.get('istag', 'missing: verdicts are not renewed after updates')}"))
        rows.append(("OK" if "204" in h.get("allow", "") else "INFO",
                     f"Allow: {h.get('allow', 'not announced (clean files come back as 200)')}"))
        if h.get("service"):
            rows.append(("INFO", f"service: {h['service']}"))
        return rows


# ------------------------------------------------------------------- HTTP ---
class _MultipartStream:
    """prefix + file content + suffix, read in blocks by http.client."""

    def __init__(self, prefix, path, suffix):
        self.parts = [prefix, None, suffix]
        self.f = open(path, "rb")

    def read(self, n=-1):
        while self.parts:
            part = self.parts[0]
            if part is None:
                data = self.f.read(n if n and n > 0 else CHUNK)
                if data:
                    return data
                self.f.close()
                self.parts.pop(0)
                continue
            self.parts.pop(0)
            if part:
                return part
        return b""

    def close(self):
        self.f.close()


def json_path(doc, path):
    """Value at a dotted path such as 'result.verdict' or 'foundMalwares.0.malwareName'."""
    cur = doc
    for key in [k for k in path.split(".") if k]:
        if isinstance(cur, list) and key.isdigit() and int(key) < len(cur):
            cur = cur[int(key)]
        elif isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur


class HTTPEngine(Engine):
    """REST scanning API: upload the file (multipart or raw body), read the
    verdict from the JSON reply."""
    label = "http"

    def __init__(self, sect, max_bytes):
        self.url = sect.get("url", "").strip()
        if not re.match(r"https?://", self.url):
            raise ValueError("[http] url must start with https:// (or http://)")
        self.method = sect.get("method", "POST").strip().upper()
        self.upload = sect.get("upload", "multipart").strip().lower()
        if self.upload not in ("multipart", "raw"):
            raise ValueError("[http] upload: use multipart or raw")
        self.field = sect.get("field", "file").strip() or "file"
        self.auth_header = sect.get("auth_header", "Authorization").strip()
        self.auth_scheme = sect.get("auth_scheme", "Bearer").strip()
        self.secret = self._read_secret(sect.get("secret_file", "").strip())
        self.verdict_path = sect.get("verdict_path", "").strip()
        if not self.verdict_path:
            raise ValueError("[http] verdict_path is empty")
        self.infected_values = [v.lower() for v in as_list(
            sect.get("infected_values", DEFAULT_INFECTED_VALUES))]
        self.signature_path = sect.get("signature_path", "").strip()
        self.version_url = sect.get("version_url", "").strip()
        self.version_path = sect.get("version_path", "").strip()
        self.ctx = tls_context(sect.get("ca_file", "").strip())
        self.max_bytes = max_bytes

    @staticmethod
    def _read_secret(path):
        if not path:
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read().strip()

    def describe(self):
        tls = "" if self.url.startswith("https://") else " (clear text)"
        return f"{self.method} {self.url}{tls}"

    def _headers(self):
        h = {"Accept": "application/json", "User-Agent": "fpolicy-av"}
        if self.secret and self.auth_header:
            h[self.auth_header] = f"{self.auth_scheme} {self.secret}".strip()
        return h

    def _call(self, req, timeout):
        """Send the request, return the decoded JSON reply."""
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as r:  # nosec B310: https/http only (checked in __init__)
                body = r.read(4 * MB)
        except urllib.error.HTTPError as e:
            detail = e.read(300).decode("utf-8", "replace") if e.fp else ""
            raise RuntimeError(f"HTTP {e.code} {e.reason} {detail}".strip())
        except urllib.error.URLError as e:
            if isinstance(e.reason, socket.timeout):
                raise socket.timeout(f"{self.url}: timed out")
            raise OSError(f"{self.url}: {e.reason}")
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            raise RuntimeError(f"reply is not JSON: {body[:120]!r}")

    def _request(self, path, size):
        name = os.path.basename(path)
        headers = self._headers()
        if self.upload == "raw":
            headers.update({"Content-Type": "application/octet-stream",
                            "Content-Length": str(size), "X-File-Name": urllib.parse.quote(name)})
            return urllib.request.Request(self.url, data=open(path, "rb"), headers=headers,
                                          method=self.method)
        boundary = uuid.uuid4().hex
        safe = name.replace('"', "_")
        prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{self.field}\"; "
                  f"filename=\"{safe}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()
        headers.update({"Content-Type": f"multipart/form-data; boundary={boundary}",
                        "Content-Length": str(len(prefix) + size + len(suffix))})
        return urllib.request.Request(self.url, data=_MultipartStream(prefix, path, suffix),
                                      headers=headers, method=self.method)

    def is_infected(self, value):
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)) and "nonzero" in self.infected_values:
            return value != 0
        return str(value).strip().lower() in self.infected_values

    def scan(self, path, timeout, large=False):
        size = check_size(path, self.max_bytes)
        req = self._request(path, size)
        try:
            doc = self._call(req, timeout)
        finally:
            if hasattr(req.data, "close"):
                req.data.close()
        value = json_path(doc, self.verdict_path)
        if value is None:
            raise RuntimeError(f"no '{self.verdict_path}' in the reply")
        infected = self.is_infected(value)
        sig = json_path(doc, self.signature_path) if (infected and self.signature_path) else None
        return infected, (str(sig) if sig else ("infected" if infected else None)), self.label

    def engine_version(self, timeout):
        if not self.version_url:
            return "http/static"
        req = urllib.request.Request(self.version_url, headers=self._headers(), method="GET")
        try:
            v = json_path(self._call(req, timeout), self.version_path) if self.version_path else None
        except (OSError, RuntimeError):
            return "unknown"
        return f"http/{v}" if v is not None else "unknown"

    def check(self, timeout=10):
        rows = []
        if self.url.startswith("http://"):
            rows.append(("WARN", "clear-text http: file contents and the API key cross the "
                                 "network unencrypted"))
        rows.append(("OK" if self.secret else "INFO",
                     "API key loaded from secret_file" if self.secret else "no API key configured"))
        if self.version_url:
            v = self.engine_version(timeout)
            rows.append(("OK" if v != "unknown" else "WARN", f"version: {v}"))
        else:
            rows.append(("INFO", "no version_url: verdicts are renewed by TTL only, or by "
                                 "changing [engine] version"))
        return rows


# ----------------------------------------------------------------- plugin ---
class PluginEngine(Engine):
    """A Python file that calls a vendor SDK. It must define

        scan(path, timeout) -> (infected, signature or None)

    and may define setup(options), version() and check() (see engines/ in the
    kit). Exceptions it raises become scan errors (answered by fail_mode).
    """
    label = "plugin"

    def __init__(self, sect, max_bytes):
        path = sect.get("module", "").strip()
        if not path:
            raise ValueError("[plugin] module is empty")
        self.path = os.path.abspath(path)
        self._check_file(self.path)
        for p in reversed(as_list(sect.get("sys_path", ""))):
            if p not in sys.path:
                sys.path.insert(0, p)
        name = "fpav_plugin_" + re.sub(r"\W", "_", os.path.splitext(os.path.basename(path))[0])
        spec = importlib.util.spec_from_file_location(name, self.path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not callable(getattr(mod, "scan", None)):
            raise ValueError(f"{self.path}: no scan(path, timeout) function")
        options = {k: v for k, v in sect.items() if k not in ("module", "sys_path")}
        if callable(getattr(mod, "setup", None)):
            mod.setup(options)
        self.mod = mod
        self.label = "plugin:" + str(getattr(mod, "NAME", os.path.basename(path)))
        self.max_bytes = max_bytes
        # a stuck SDK call must not hold the screen thread past its deadline
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=32,
                                                          thread_name_prefix="plugin")

    @staticmethod
    def _check_file(path):
        """The service runs this code: only root (or the service account) may change it."""
        st = os.stat(path)
        if st.st_mode & 0o022:
            raise ValueError(f"{path} is writable by group or others: chmod go-w it")
        if st.st_uid not in (0, os.getuid()):
            raise ValueError(f"{path} must belong to root")

    def describe(self):
        return f"{self.label} ({self.path})"

    def scan(self, path, timeout, large=False):
        check_size(path, self.max_bytes)
        future = self.pool.submit(self.mod.scan, path, timeout)
        try:
            result = future.result(timeout=timeout)
        except concurrent.futures.TimeoutError:
            raise socket.timeout(f"{self.label}: no answer after {timeout:.0f} s")
        except (OSError, RuntimeError):
            raise
        except Exception as e:  # any SDK error becomes a scan error
            raise RuntimeError(f"{self.label}: {e.__class__.__name__}: {e}") from e
        infected = bool(result[0])
        sig = result[1] if len(result) > 1 else None
        return infected, (sig or ("infected" if infected else None)), self.label

    def engine_version(self, timeout):
        fn = getattr(self.mod, "version", None)
        if not callable(fn):
            return "plugin/static"
        try:
            v = fn()
        except Exception:
            return "unknown"
        return f"plugin/{v}" if v else "unknown"

    def check(self, timeout=10):
        rows = [("OK", f"loaded {self.path} ({self.label})")]
        fn = getattr(self.mod, "check", None)
        if callable(fn):
            try:
                rows.append(("OK", f"plugin check: {fn() or 'ok'}"))
            except Exception as e:
                rows.append(("FAIL", f"plugin check: {e.__class__.__name__}: {e}"))
        rows.append(("INFO", f"version: {self.version(timeout)}"))
        return rows


ENGINES = {"icap": ICAPEngine, "http": HTTPEngine, "plugin": PluginEngine}


def build(cfg):
    """The engine selected by [engine] type in scanner.conf (not ClamAV)."""
    sect = cfg["engine"]
    kind = sect.get("type", "clamav").strip().lower()
    if kind not in ENGINES:
        raise ValueError(f"[engine] type = {kind}: use clamav, icap, http or plugin")
    if not cfg.has_section(kind):
        raise ValueError(f"[engine] type = {kind} needs a [{kind}] section")
    max_bytes = max(1, int(sect.get("max_mb", "2000") or "2000")) * MB
    engine = ENGINES[kind](cfg[kind], max_bytes)
    engine.extra_version = sect.get("version", "").strip()
    return engine
