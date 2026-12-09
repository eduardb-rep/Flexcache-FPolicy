"""End-to-end test of the third-party engines (ICAP, HTTP, plugin) of fpolicy_av_linux.py.

It needs no antivirus product: it starts its own small ICAP server and HTTP scan
API (both detect the EICAR test string), uses the example plugin from engines/,
and plays ONTAP against the FPolicy server on 127.0.0.1:19910-19930.

    python3 tests/test_engines.py ./fpolicy_av_linux.py /tmp/fpav-engines-test [icap_host:port[/service]]

The optional last argument also tests a real ICAP antivirus service (for example
c-icap with its virus_scan module, or a commercial ICAP engine) with EICAR and a
clean file.
"""
import contextlib
import http.server
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time

SRV, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
REAL_ICAP = sys.argv[3] if len(sys.argv) > 3 else None
KIT = os.path.dirname(SRV)
sys.path.insert(0, KIT)
sys.dont_write_bytecode = True
import fpolicy_av_linux as f  # noqa: E402

PY = sys.executable
SHARE = os.path.join(WORK, "mnt", "share1")
CLEAN, EICAR_FILE = r"\\SVM1\share1\clean.txt", r"\\SVM1\share1\eicar.txt"
API_KEY = "test-api-key-123"
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")


# ------------------------------------------------------------ fake ICAP ---
ICAP = {"istag": "TEST-1", "delay": 0.0, "style": "headers"}


class FakeICAP(socketserver.BaseRequestHandler):
    """Just enough ICAP: OPTIONS, and RESPMOD/REQMOD with a chunked body."""

    def _read(self):
        data = b""
        while b"\r\n\r\n" not in data:
            part = self.request.recv(65536)
            if not part:
                return None, b""
            data += part
        head, _, rest = data.partition(b"\r\n\r\n")
        return head.decode("latin-1"), rest

    def _body(self, rest, head):
        enc = re.search(r"Encapsulated:\s*(.*)", head, re.I).group(1)
        offset = int(re.search(r"(?:req|res)-body=(\d+)", enc).group(1))
        data = rest
        while not data.endswith(b"0\r\n\r\n"):
            part = self.request.recv(65536)
            if not part:
                break
            data += part
        chunks, body = data[offset:], b""
        while chunks:
            size_line, _, chunks = chunks.partition(b"\r\n")
            n = int(size_line.split(b";")[0] or b"0", 16)
            if n == 0:
                break
            body, chunks = body + chunks[:n], chunks[n + 2:]
        return body

    def handle(self):
        head, rest = self._read()
        if head is None:
            return
        if head.startswith("OPTIONS"):
            self.request.sendall((f"ICAP/1.0 200 OK\r\nMethods: RESPMOD, REQMOD\r\nISTag: \"{ICAP['istag']}\"\r\n"
                                  "Allow: 204\r\nService: fake-icap\r\nEncapsulated: null-body=0\r\n\r\n").encode())
            return
        body = self._body(rest, head)
        time.sleep(ICAP["delay"])
        if f.EICAR not in body:
            self.request.sendall(f"ICAP/1.0 204 No Content\r\nISTag: \"{ICAP['istag']}\"\r\n\r\n".encode())
            return
        page = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n"
        threat = {"headers": "X-Infection-Found: Type=0; Resolution=2; Threat=Fake.EICAR;\r\n",
                  "violations": "X-Violations-Found: 1\r\n\t-\r\n\tFake.EICAR.Violation\r\n\t0\r\n\t2\r\n",
                  "blockpage": ""}[ICAP["style"]]
        self.request.sendall((f"ICAP/1.0 200 OK\r\nISTag: \"{ICAP['istag']}\"\r\n{threat}"
                              f"Encapsulated: res-hdr=0, res-body={len(page)}\r\n\r\n").encode()
                             + page + b"0\r\n\r\n")


# ------------------------------------------------------------- fake HTTP ---
class FakeAPI(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, doc):
        data = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._json(200, {"engine": {"pattern": "7.1"}})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.headers.get("Authorization") != f"Bearer {API_KEY}":
            self._json(401, {"error": "bad key"})
            return
        infected = f.EICAR in body
        self._json(200, {"result": {"verdict": "malicious" if infected else "clean",
                                    "threat_name": "Fake.API.EICAR" if infected else None,
                                    "raw": self.path == "/scan-raw"}})


def start_fakes():
    icap = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeICAP)
    icap.daemon_threads = True
    api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
    for s in (icap, api):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return icap.server_address[1], api.server_address[1]


# ------------------------------------------------------------ the server ---
def write_conf(name, port, engine, extra_server=""):
    opts = {"bind": "127.0.0.1", "port": str(port), "sync_limit_mb": "100",
            "sync_deadline_s": "15", "fail_mode": "open", "workers": "8", "bg_workers": "2",
            "stats_interval_s": "3", "raw_dump": "0", "log": f"{WORK}/log/{name}.log",
            "require_cifs_mount": "false"}
    for ln in extra_server.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            opts[k.strip()] = v.strip()
    server = "".join(f"{k} = {v}\n" for k, v in opts.items())
    conf = os.path.join(WORK, f"{name}.conf")
    with open(conf, "w") as fh:
        fh.write(f"[server]\n{server}\n{engine}\n"
                 f"[cache]\nbackend = none\n\n[shares]\nsvm1/share1 = {SHARE}\n")
    return conf


@contextlib.contextmanager
def running(conf, port):
    p = subprocess.Popen([PY, SRV, "-c", conf], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        for _ in range(300):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                if p.poll() is not None:
                    raise RuntimeError(f"server exited with {p.returncode}")
                time.sleep(0.1)
        yield p
    finally:
        p.terminate()
        p.wait()


def screen(port, display, timeout=30):
    """One FPolicy open: (NotfResp code, seconds)."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(f.frame("NEGO_REQ", "<Handshake><VsUUID>u</VsUUID><PolicyName>p</PolicyName>"
                                      "<SessionId>s</SessionId><ProtVersion><Vers>1.2</Vers>"
                                      "</ProtVersion></Handshake>"))
        f.read_message(s)
        body = (f"<FscreenReq><ReqId>1</ReqId><ReqType>SMB_OPEN</ReqType><NotfInfo><SmbOpenReq>"
                f"<CommonInfo><ProtCommonInfo><ClientIp>10.0.0.9</ClientIp></ProtCommonInfo>"
                f"<DisplayPath>{display}</DisplayPath></CommonInfo></SmbOpenReq></NotfInfo></FscreenReq>")
        t0 = time.time()
        s.sendall(f.frame("SCREEN_REQ", body))
        _, reply = f.split_message(f.read_message(s))
        return f.tag(reply, "NotfResp"), time.time() - t0


def run_check(conf):
    out = subprocess.run([PY, SRV, "-c", conf, "--check"], capture_output=True, text=True)
    return out.returncode, out.stdout + out.stderr


def log_of(name):
    with open(os.path.join(WORK, "log", f"{name}.log")) as fh:
        return fh.read()


def mkfiles():
    os.makedirs(SHARE, exist_ok=True)
    os.makedirs(os.path.join(WORK, "log"), exist_ok=True)
    with open(os.path.join(SHARE, "clean.txt"), "w") as fh:
        fh.write("hello\n")
    with open(os.path.join(SHARE, "eicar.txt"), "wb") as fh:
        fh.write(b"prefix " + f.EICAR + b" suffix")
    with open(os.path.join(SHARE, "two_mb.bin"), "wb") as fh:
        fh.write(b"\0" * (2 * 1024 * 1024))


# ----------------------------------------------------------------- tests ---
def basic_pair(name, port, conf, label):
    """--check, clean -> 1, EICAR -> 2, second EICAR open cached."""
    rc, out = run_check(conf)
    check(f"{label}: --check exits 0", rc == 0, "" if rc == 0 else out[-400:])
    with running(conf, port):
        code, dt = screen(port, CLEAN)
        check(f"{label}: clean -> allow", code == "1", f"{dt:.3f}s")
        code, dt = screen(port, EICAR_FILE)
        check(f"{label}: eicar -> deny", code == "2", f"{dt:.3f}s")
        code, _ = screen(port, EICAR_FILE)
        check(f"{label}: eicar again -> deny", code == "2")
        time.sleep(0.5)
    text = log_of(name)
    check(f"{label}: second open answered from the cache", "cached local" in text)
    return text


def test_icap(icap_port):
    engine = f"[engine]\ntype = icap\n[icap]\nhost = 127.0.0.1\nport = {icap_port}\nservice = avscan\n"
    text = basic_pair("icap", 19910, write_conf("icap", 19910, engine), "icap")
    check("icap: signature and engine in the log", "Fake.EICAR via icap" in text)
    check("icap: ISTag in the startup line", "icap/TEST-1" in text)
    rc, out = run_check(write_conf("icap_chk", 19910, engine))
    check("icap: --check shows the ISTag", "ISTag" in out and "TEST-1" in out)
    for style in ("violations", "blockpage"):
        ICAP["style"] = style
        with running(write_conf(f"icap_{style}", 19911, engine), 19911):
            code, _ = screen(19911, EICAR_FILE)
        check(f"icap: {style} reply -> deny", code == "2")
    ICAP["style"] = "headers"
    with running(write_conf("icap_req", 19912, engine + "method = REQMOD\n"), 19912):
        code, _ = screen(19912, EICAR_FILE)
    check("icap: REQMOD -> deny", code == "2")


def test_icap_istag_change(icap_port):
    engine = f"[engine]\ntype = icap\n[icap]\nhost = 127.0.0.1\nport = {icap_port}\n"
    conf = write_conf("icap_istag", 19913, engine, "sigver_refresh_s = 1")
    ICAP["istag"] = "TEST-1"
    with running(conf, 19913):
        screen(19913, CLEAN)
        screen(19913, CLEAN)
        ICAP["istag"] = "TEST-2"
        time.sleep(7)
        screen(19913, CLEAN)
    text = log_of("icap_istag")
    check("icap: new ISTag noticed", "icap/TEST-1 -> icap/TEST-2" in text)
    check("icap: verdict renewed after the ISTag change", text.count("clean via icap") == 2)
    ICAP["istag"] = "TEST-1"


def test_icap_failures(icap_port):
    down = "[engine]\ntype = icap\n[icap]\nhost = 127.0.0.1\nport = 1\n"
    for mode, expect in (("open", "1"), ("closed", "2")):
        conf = write_conf(f"icap_down_{mode}", 19914, down, f"fail_mode = {mode}")
        with running(conf, 19914):
            code, _ = screen(19914, EICAR_FILE)
        check(f"icap down, fail_mode={mode}: eicar -> {expect}", code == expect)
    rc, _ = run_check(write_conf("icap_down_chk", 19914, down))
    check("icap down: --check exits 1", rc == 1)
    ICAP["delay"] = 5
    slow = f"[engine]\ntype = icap\n[icap]\nhost = 127.0.0.1\nport = {icap_port}\n"
    with running(write_conf("icap_slow", 19915, slow, "sync_deadline_s = 2\nfail_mode = closed"), 19915):
        code, dt = screen(19915, CLEAN)
    check("icap slow: answered at the deadline by fail_mode", code == "2" and 1.5 < dt < 4, f"{dt:.2f}s")
    ICAP["delay"] = 0
    big = slow.replace("[icap]", "max_mb = 1\n[icap]")
    with running(write_conf("icap_big", 19916, big), 19916):
        code, _ = screen(19916, r"\\SVM1\share1\two_mb.bin")
        time.sleep(0.5)   # the decision is logged just after the answer
    check("icap: file over max_mb -> undecided (fail open: 1)", code == "1"
          and "over [engine] max_mb" in log_of("icap_big"))


def test_http(api_port):
    secret = os.path.join(WORK, "engine.secret")
    with open(secret, "w") as fh:
        fh.write(API_KEY + "\n")
    engine = (f"[engine]\ntype = http\n[http]\nurl = http://127.0.0.1:{api_port}/scan\n"
              f"secret_file = {secret}\nverdict_path = result.verdict\n"
              f"signature_path = result.threat_name\n"
              f"version_url = http://127.0.0.1:{api_port}/version\nversion_path = engine.pattern\n")
    text = basic_pair("http", 19917, write_conf("http", 19917, engine), "http")
    check("http: signature in the log", "Fake.API.EICAR via http" in text)
    check("http: version from version_url", "http/7.1" in text)
    raw = engine.replace("/scan\n", "/scan-raw\nupload = raw\n")
    with running(write_conf("http_raw", 19918, raw), 19918):
        code, _ = screen(19918, EICAR_FILE)
    check("http: raw upload -> deny", code == "2")
    with open(secret, "w") as fh:
        fh.write("wrong-key\n")
    with running(write_conf("http_401", 19919, engine, "fail_mode = closed"), 19919):
        code, _ = screen(19919, CLEAN)
        time.sleep(0.5)
    check("http: API refuses the key -> fail_mode (closed: 2)", code == "2"
          and "HTTP 401" in log_of("http_401"))


def test_plugin():
    example = os.path.join(KIT, "engines", "example_eicar.py")
    engine = f"[engine]\ntype = plugin\n[plugin]\nmodule = {example}\n"
    text = basic_pair("plugin", 19920, write_conf("plugin", 19920, engine), "plugin")
    check("plugin: signature and plugin name in the log",
          "Example.EICAR-Test-File via plugin:example-eicar" in text)
    bad = os.path.join(WORK, "bad_plugin.py")
    with open(bad, "w") as fh:
        fh.write("import time\nNAME='bad'\ndef scan(path, timeout):\n"
                 "    if 'clean' in path:\n        time.sleep(30)\n    raise KeyError('sdk exploded')\n")
    os.chmod(bad, 0o644)
    conf = write_conf("plugin_bad", 19921, f"[engine]\ntype = plugin\n[plugin]\nmodule = {bad}\n",
                      "sync_deadline_s = 2\nfail_mode = closed")
    with running(conf, 19921):
        code, _ = screen(19921, EICAR_FILE)
        check("plugin error -> fail_mode (closed: 2)", code == "2")
        code, dt = screen(19921, CLEAN)
        check("plugin stuck -> answered at the deadline", code == "2" and dt < 4, f"{dt:.2f}s")
        time.sleep(0.5)
    check("plugin error logged", "KeyError: 'sdk exploded'" in log_of("plugin_bad"))
    os.chmod(bad, 0o666)   # on purpose: the server must refuse a plugin others can change
    rc, out = run_check(conf)
    check("group/world-writable plugin is refused", rc != 0 and "writable by group or others" in out)


def test_trend_template():
    """The Vision One template against a stand-in amaas.grpc that returns the documented JSON."""
    fake = os.path.join(WORK, "fake_sdk", "amaas")
    os.makedirs(fake, exist_ok=True)
    with open(os.path.join(fake, "__init__.py"), "w") as fh:
        fh.write("")
    with open(os.path.join(fake, "grpc.py"), "w") as fh:
        fh.write("import json\nEICAR = b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE'\n"
                 "def init_by_region(region, api_key, enable_tls=True, ca_cert=None):\n"
                 "    assert region == 'us-east-1' and api_key == 'tm-key'\n    return object()\n"
                 "def scan_file(handle, file_name, tags, pml=False, feedback=False, verbose=False):\n"
                 "    bad = EICAR in open(file_name, 'rb').read()\n"
                 "    return json.dumps({'scannerVersion': '1.0.0-29', 'scanResult': 1 if bad else 0,\n"
                 "        'foundMalwares': [{'fileName': file_name, 'malwareName': 'Eicar_test_file'}] if bad else []})\n")
    key = os.path.join(WORK, "tm.secret")
    with open(key, "w") as fh:
        fh.write("tm-key\n")
    module = os.path.join(KIT, "engines", "trendmicro_visionone.py")
    engine = (f"[engine]\ntype = plugin\n[plugin]\nmodule = {module}\n"
              f"sys_path = {os.path.dirname(fake)}\nregion = us-east-1\napi_key_file = {key}\n")
    with running(write_conf("trend", 19922, engine), 19922):
        c1, _ = screen(19922, CLEAN)
        c2, _ = screen(19922, EICAR_FILE)
    check("trend template: clean -> 1, eicar -> 2", c1 == "1" and c2 == "2")
    check("trend template: malware name in the log",
          "Eicar_test_file via plugin:trendmicro-visionone" in log_of("trend"))


def test_real_icap():
    hostport, _, service = REAL_ICAP.partition("/")
    host, _, port = hostport.rpartition(":")
    engine = (f"[engine]\ntype = icap\n[icap]\nhost = {host}\nport = {port}\n"
              f"service = {service or 'avscan'}\n")
    text = basic_pair("icap_real", 19923, write_conf("icap_real", 19923, engine), "real ICAP")
    m = re.search(r"DENY .*eicar.txt  \[(.*?) via icap", text)
    check("real ICAP: threat name logged", bool(m), m.group(1) if m else "")


def main():
    mkfiles()
    icap_port, api_port = start_fakes()
    test_icap(icap_port)
    test_icap_istag_change(icap_port)
    test_icap_failures(icap_port)
    test_http(api_port)
    test_plugin()
    test_trend_template()
    if REAL_ICAP:
        test_real_icap()
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)


main()
