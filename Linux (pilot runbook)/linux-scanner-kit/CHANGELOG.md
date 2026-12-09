# Changelog

## 4.0 (third-party scanning engines)

The scanners can use a third-party antivirus engine instead of ClamAV. With ClamAV, the install
is the same as in 3.0.1: same steps, same files, same decisions.

- **`fpav_engines.py`, the server's engine clients.** `[engine] type` in `scanner.conf` selects
  `clamav` (the default when the section is missing), `icap`, `http` or `plugin`.
    - **ICAP** (RFC 3507): RESPMOD or REQMOD, optional TLS (certificate always verified; a
      private CA or self-signed certificate is trusted with `ca_file`). A threat header
      (X-Infection-Found, X-Violations-Found, X-Virus-ID ...) or a block page means infected,
      204 means clean. The service's ISTag is the version in the cache key. Tested against
      c-icap 0.5 with its virus_scan module and ClamAV.
    - **HTTP**: a REST scanning API. Multipart or raw upload, API key header read from
      `/etc/fpolicy-av/engine.secret`, verdict, threat name and version read from the JSON reply
      at configurable paths.
    - **plugin**: a Python file with `scan(path, timeout)`; `setup()`, `version()` and `check()`
      are optional. It runs in the server, with a deadline (a stuck SDK call is answered by the
      fail mode), and the server refuses a plugin file that group or others can change.
    - `max_mb`: larger files are not sent to the engine (logged, answered by the fail mode).
    - `--check` tests the engine: connection, version, and an EICAR and a clean scan.
- **`engines/`**: `example_eicar.py` (EICAR-only, for tests) and `trendmicro_visionone.py`
  (Trend Vision One File Security SDK; a template from the SDK documentation, not tested
  against Trend's service).
- **Scanner wizard**: the engine menu now offers `clamav`, `icap`, `http`, `plugin` and
  `trendmicro` (the plugin preset that also installs the SDK in `/opt/fpolicy-av/venv`).
  Settings left blank can be finished later: the service is then installed but not started,
  and `/etc/fpolicy-av/ENGINE-SETUP.txt` says what to do. The wizard tests the engine before it
  goes on. The service account only joins the `clamav` group, and the service only waits for
  clamd, with the ClamAV engine.
- **`tests/test_engines.py`**: 39 checks against built-in ICAP and HTTP test servers and the
  plugins (clean, EICAR, cache, ISTag change, engine down, slow engine, oversize file, API key
  refused, plugin errors and permissions, the Trend template against a stand-in SDK), plus 6
  more against a real ICAP service when one is given.
- `tests/test_backends.py` covers the five engine choices (20 checks).

## 3.0.1 (fixes)

- **Sentinel password (Valkey, and Redis 7 on Ubuntu 24.04).** When the package is installed it
  starts Sentinel once with its stock configuration, and Sentinel saves a
  `user default on nopass ...` line in `sentinel.conf`. That line overrides the `requirepass`
  the wizard adds, so the Sentinels ran without a password and the scanners (which send it)
  were refused with "AUTH ... called without any password configured". `setup_cache.py` now
  removes that line before restarting Sentinel, and checks that Sentinel refuses a client
  without the password. Redis 6.0 on Ubuntu 22.04 was not affected.
- **The cache password no longer appears in the scanner log.** When the shared cache was
  unreachable through Sentinel, the error redis-py returns ("No master found ...") lists each
  connection's settings, including the password, and the scanner logged that text in its
  warning and in every STATS line. `fpolicy_av_linux.py` now masks the password in all cache
  error messages (log, `--check` and the wizard's cache test). Version 3.0 and earlier have the
  issue: after updating, change the cache password if it was logged.

## 3.0 (antivirus engine choice)

The scanner wizard can install more than one antivirus engine. With ClamAV, the install is
the same as in 2.1: same steps, same files, same decisions.

- **New first question in `setup_scanner.py`: the antivirus engine.** `clamav` (default) or
  `trendmicro`. The answer is saved as `"av_backend"` in `wizard-answers.json`; answers files
  from version 2 have none and get ClamAV.
- **`av_backends/`, one module per engine.** `base.py` describes what an engine provides to the
  wizard (its questions, packages, install steps, summary lines and uninstall). `clamav.py`
  holds the ClamAV install steps, moved unchanged from `setup_scanner.py` (configure clamd,
  signatures, start and test clamd).
- **Trend Micro: placeholder only.** `av_backends/trendmicro.py` is listed in the menu.
  Choosing it shows "Trend Micro: not implemented yet", changes nothing, and offers to continue
  with ClamAV or quit. Unattended (`--non-interactive`), the wizard stops with exit code 3. The
  module's docstring lists what an implementation must provide, and the parts of the kit that
  are still ClamAV-specific (the server's scanner, `scanner.conf [clamd]`, the `clamav` group of
  the service account, the systemd unit's ordering after `clamav-daemon.socket`).
- **`tests/test_backends.py`:** offline test of the engine choice (12 checks, no root).
- `setup_cache.py` and `fpolicy_av_linux.py` are unchanged apart from the version (3.0).

## 2.1 (static-analysis review)

Changes made after a SonarQube analysis of version 2.0. The questions, the steps, the
files the wizards write and the server's decisions are the same as in 2.0.

### Security

- **No shell.** Every command the wizards run is an argument list executed without a shell
  (`shell=False`). The one pipeline in 2.0 (`dmesg | grep -i cifs | tail`, shown after a
  failed mount) is now `dmesg` filtered in Python.
- **Installed server file.** `/opt/fpolicy-av/fpolicy_av_linux.py` is installed with mode
  `0750`, owner `root:fpolicy-av` (2.0: `0755`). Set in `setup_scanner.py`
  (`SERVER_MODE`, step "Install the FPolicy server").
- **clamd test directory.** The temporary directory used for the EICAR / clean test scans
  stays private (`0700`); 2.0 opened it to `0755`. Not needed: fdpass passes the open file
  and INSTREAM sends the bytes.
- **Dry-run transcript.** `--dry-run` writes its log to a new private directory
  (`tempfile.mkdtemp`, mode `0700`) instead of a fixed file name in `/tmp`.

### Maintainability

- `fpav_common.py`: the code both wizards used to carry as an identical copy (output,
  prompts, command runner, file writes, validators, the step runner, the apt options and the
  preflight rows) now lives once. Duplicated code went from about 25% to about 1%.
- Long functions were split into smaller ones, so none exceeds a cognitive complexity of 15
  (SonarQube rule S3776), in the wizards, the server and the test.
- Repeated string literals became constants (S1192); nested conditional expressions were
  replaced (S3358); unused variables removed (S1481); `[0-9]` became `\d` (S6353).
- `sonar-project.properties`: marks `tests/` as test code for SonarQube.

### Tests

- `tests/test_server.py` is split into one function per scenario. A server under test may
  take up to 30 s (was 10 s) to start, which avoids false failures on small, busy hosts.

### Version strings

- `fpolicy_av_linux 2.1`, `setup_scanner.py 2.1`, `setup_cache.py 2.1`.
