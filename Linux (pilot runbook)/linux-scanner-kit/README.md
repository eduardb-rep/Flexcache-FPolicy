# FlexCache AV scanner kit - Linux

Everything needed to build the Linux FPolicy antivirus scanner described in
`FlexCache_AV_Linux_Pilot_Runbook.html` (next to this folder): ONTAP / FSx for NetApp ONTAP
FPolicy (synchronous) → `fpolicy_av_linux.py` → an antivirus engine (ClamAV on the scanner, or a
third-party engine over ICAP, a REST API or a vendor SDK), with an optional shared Redis/Valkey
verdict cache. Target: **Ubuntu 22.04 or 24.04**, for example on Amazon EC2.

This is a prototype for a pilot, provided as is. It is not a NetApp-supported antivirus
integration.

## Contents

| File | Purpose |
|------|---------|
| `setup_scanner.py` | Scanner wizard: the antivirus engine, read-only `scan$` mounts, configuration, the `fpolicy-av` service, self-tests, and the ONTAP commands to run |
| `setup_cache.py` | Cache wizard: Redis or Valkey as primary, replica or Sentinel-only (optional) |
| `fpolicy_av_linux.py` | The FPolicy server. `setup_scanner.py` installs it in `/opt/fpolicy-av/` |
| `fpav_common.py` | Code the two wizards share (output, prompts, command runner, file writes). Keep it next to them: the wizards stop with a clear message without it |
| `fpav_engines.py` | The server's third-party engine clients: ICAP, HTTP (REST API) and plugin. Installed next to the server when one of them is chosen |
| `engines/` | Scanning plugins: `example_eicar.py` (detects only the EICAR test string, for testing) and `trendmicro_visionone.py` (Trend Vision One File Security SDK: template, test it first) |
| `av_backends/` | The engine choices of the scanner wizard: `clamav.py`, `icap.py`, `http_api.py`, `plugin.py`, `trendmicro.py`, plus `base.py` and `third_party.py` (what they share) |
| `tests/test_server.py` | Optional end-to-end test of the server on a scanner host |
| `tests/test_backends.py` | Offline test of the engine choice in the scanner wizard (no root needed) |
| `tests/test_engines.py` | End-to-end test of the ICAP, HTTP and plugin engines, with built-in test servers; optionally also against a real ICAP service |
| `NOTICE.txt` | Where ClamAV and the other packages come from, and their licences |
| `CHANGELOG.md` | What changed in 4.0 (third-party engines), 3.0 (engine choice) and 2.1 (static-analysis review) |
| `sonar-project.properties` | SonarQube settings for re-scanning the kit |
| `SHA256SUMS.txt` | Checksums of the kit files (`sha256sum -c SHA256SUMS.txt`) |

ClamAV, cifs-utils and Redis/Valkey are not in the kit. The wizards install them from
Ubuntu's own repositories, so they keep receiving Ubuntu security updates. The hosts therefore
need access to an Ubuntu mirror (directly, through NAT or through a proxy). They need that
anyway to download the ClamAV signatures.

## Quick start

1. **Hosts:** Ubuntu 22.04 or 24.04 with 4 GB of RAM or more (the full ClamAV database needs
   about 1.5 GB), on a network that reaches the SVM.
2. **Network / security groups:**
   - scanners: inbound TCP 9898 from the SVM data LIF IPs;
   - SVM: inbound TCP 445 from the scanners;
   - cache nodes (only with a shared cache): inbound TCP 6379 and 26379 from the scanners and
     the other cache nodes.
3. **ONTAP, first:** create the `scan$` share. The scanner wizard prints the four commands in
   its summary; they are also in section 6.3 of the runbook.
4. **Copy this whole folder** to each host, for example `scp -r linux-scanner-kit ubuntu@<ip>:~/`
   (the wizards need `fpav_common.py`, `fpav_engines.py`, `av_backends/` and `engines/` next to them).
5. **Cache nodes (optional), primary first:** `sudo python3 setup_cache.py`.
6. **Scanner:** `cd linux-scanner-kit && sudo python3 setup_scanner.py`.
   Run it with `--dry-run` first to see every step and file without changing anything.
   The first question is the antivirus engine: `clamav` (the default) or a third-party engine.
   See [Antivirus engines](#antivirus-engines) below.
7. **ONTAP:** run the FPolicy commands the wizard prints (they are also saved in
   `/etc/fpolicy-av/ontap-commands.txt`), then check `vserver fpolicy show-engine`.
8. **Watch:** `sudo tail -f /var/log/fpolicy-av/fpolicy_av.log`.

Every wizard step prints:
- the command it runs, its output, its exit code and how long it took;
- every file it writes, with secrets masked.

A full transcript goes to `/var/log/fpolicy-av-setup/` (a `--dry-run` writes it to a private
directory under `/tmp` and prints its path).

## Antivirus engines

The scanner wizard starts by asking which antivirus engine decides allow or deny:

| Answer | Engine | What the wizard does |
|--------|--------|----------------------|
| `clamav` | ClamAV from the Ubuntu archive, on each scanner | Installs and configures `clamd`, signatures, AppArmor (the tested default) |
| `icap` | Any antivirus engine with an ICAP service (RFC 3507): commercial scan engines, or c-icap with ClamAV | Asks for the server, port, service name, method and TLS |
| `http` | A REST scanning API (upload the file, read the verdict from JSON) | Asks for the URL, upload format, API key and where the verdict is in the JSON |
| `plugin` | A vendor SDK, called from a Python plugin in `engines/` | Asks for the plugin file and its settings |
| `trendmicro` | Trend Vision One File Security, through the SDK plugin | Asks for the region and API key, installs the SDK in `/opt/fpolicy-av/venv` |

- The settings go to `/etc/fpolicy-av/scanner.conf` (`[engine]` plus `[icap]`, `[http]` or
  `[plugin]`, each field commented). An API key goes to `/etc/fpolicy-av/engine.secret`
  (mode 0640, root:fpolicy-av), never into the answers file.
- Any setting can be left blank and filled in later. The service is then installed but not
  started, and `/etc/fpolicy-av/ENGINE-SETUP.txt` lists what to finish, how to check it
  (`--check`) and how to start the service.
- The wizard tests the engine before going on: it connects, then scans an EICAR and a clean
  test file through it.
- A clean or infected verdict is cached as with ClamAV. The engine's version (the ICAP ISTag,
  a version URL, or the plugin's `version()`) is part of the cache key, so an engine update
  that changes it renews the verdicts.
- When the engine is down or too slow, the open is answered by the fail mode, as with clamd.
  There is no built-in EICAR fallback for third-party engines.

The ICAP client was tested against c-icap with its virus_scan module (ClamAV behind it). The
HTTP and plugin engines were tested against the test servers in `tests/test_engines.py`. The
Trend Vision One plugin follows the SDK's documentation but was not tested against Trend's
service: test it with your account before relying on it.

## Useful commands

| Command | What it does |
|---------|--------------|
| `sudo python3 setup_scanner.py --dry-run` | Ask the questions and show every step, change nothing |
| `sudo python3 setup_scanner.py --answers /etc/fpolicy-av/wizard-answers.json` | Re-run with the previous answers as defaults |
| `sudo python3 setup_scanner.py --answers wizard-answers.json --non-interactive` | Unattended install on the next scanners (secrets from environment variables, see `--help`) |
| `sudo python3 setup_scanner.py --uninstall` | Remove what the wizard installed (packages are kept) |
| `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check` | Health check: clamd, fdpass scan of a real file, mounts, cache |
| `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --selftest` | Play ONTAP against the running service |
| `python3 tests/test_backends.py` | Check the engine choice (offline, no root) |
| `python3 tests/test_engines.py ./fpolicy_av_linux.py /tmp/fpav-eng [icap-host:port/service]` | Test the third-party engines (built-in test servers; optionally a real ICAP service) |

`setup_cache.py` has the same `--dry-run`, `--answers`, `--non-interactive` and `--uninstall`
options.

## Requirements

- Python 3.8 or later. Ubuntu 22.04 ships 3.10 and 24.04 ships 3.12; nothing else is needed
  from PyPI.
- Root (sudo) and systemd.
