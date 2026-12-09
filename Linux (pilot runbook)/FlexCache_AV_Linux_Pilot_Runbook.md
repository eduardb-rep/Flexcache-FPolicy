# FlexCache Antivirus Scanning with ONTAP FPolicy - Pilot Runbook

**What this document is.** A pilot design, with installation, operating and test procedures, for scanning
files for malware when SMB clients access data through ONTAP FlexCache volumes. Linux scanner hosts receive
ONTAP FPolicy notifications, have each file scanned by an antivirus engine, and tell ONTAP to allow or deny
each open. The engine is either the open-source ClamAV, on each scanner, or a third-party engine reached
over ICAP, a REST API or a vendor SDK (for example Trend Vision One File Security). A typical pilot uses Ubuntu instances on Amazon EC2 next to an FSx for NetApp ONTAP cache SVM.

**Status: a prototype, ready for a pilot.** Two install wizards (`setup_scanner.py`, `setup_cache.py`)
build everything and print each step as they go. The scanner and the configurations the wizards generate
were tested in a lab against the Ubuntu 22.04 and 24.04 packages:

- ClamAV 1.5.4;
- Redis 6.0.16, including a Sentinel failover;
- the clamd AppArmor profile;
- the ICAP client, against c-icap 0.5 with its virus_scan module and ClamAV;
- the HTTP and plugin engines, against test servers. The Trend Vision One plugin was tested only against a
  stand-in for its SDK.

The first pilot step is an end-to-end run against your SVM.

**Kit version 4.0: third-party engines.** Besides ClamAV, the scanners can use an antivirus engine that
runs elsewhere: an ICAP service, a REST scanning API, or a vendor SDK through a small Python plugin, with a
preset for Trend Vision One File Security (section 6.4). With ClamAV, the install is the same as in earlier
versions. Version 3.0 added the engine choice to the wizard, and 3.0.1 fixed the Sentinel password and a
password shown in the scanner log.

**Kit version 2.1: static-analysis review.** The scripts were analysed with SonarQube and revised. No command goes through a shell, the installed server file is readable only by root and the service account, the two wizards share one module (`fpav_common.py`) instead of carrying the same code twice, and long functions were split. The questions, the steps, the files written and the scanner's decisions are the same as in version 2.0. `SAST_Review.html`, next to this document, lists the changes and the security findings to review as safe.

**Not a NetApp-supported antivirus integration.** NetApp's supported antivirus design for FlexCache is:

- on-access Vscan with a partner antivirus engine, for clients connected to the origin;
- scheduled on-demand scans at the origin (TR-4743).

This pilot adds screening at the cache on top of that design; it doesn't replace it.

---

## 1. Why scan at the cache

ONTAP on-access antivirus scanning (Vscan) runs in the SMB layer of the SVM a client is connected to.
Traffic between a FlexCache volume and its origin is not SMB, so:

- a file read through a cache is served without an on-access scan, even when the origin has Vscan with
  mandatory scanning turned on;
- a file written through a cache reaches the origin without an on-access scan;
- turning on Vscan on the cache SVM has no effect on FlexCache volumes.

NetApp documents this in TR-4743 ("FlexCache operations are not SMB operations, and therefore you must use
the on-demand scanning schedule") and in the KB *On-access scan does not occur when accessing FlexCache
volume*. Lab tests on ONTAP 9.19.1 confirmed it for both write-around and write-back caches.

ONTAP FPolicy, by contrast, is supported on FlexCache volumes over SMB from ONTAP 9.14.1. With a
**synchronous** external engine, ONTAP holds each monitored SMB operation until an external server answers
allow or deny. This design uses that hook to scan files at the cache.

---

## 2. How it works

1. A user opens a file on a watched share of the cache SVM. ONTAP holds the open and sends a screen
   request to one of the scanner hosts (TCP 9898, round robin across all scanners).
2. The scanner looks the file up in its verdict cache (path, size, modification time and signature
   version). A known verdict is answered at once.
3. Otherwise the scanner opens the file through a read-only CIFS mount of a hidden `scan$` share, which is
   outside the FPolicy scope. It hands the open file to ClamAV over a local socket, or sends its content to
   the configured third-party engine (section 6.4).
4. It answers allow or deny. A denied user sees "Access denied".
5. When a modified file is closed, the scanner allows the close at once and rescans the file in the
   background, so the next open of an infected file is denied.

| Topic | Behaviour |
|-------|-----------|
| Placement | Scanner hosts on the cache's LAN or VPC, so screening never crosses the WAN |
| Scale and availability | Several scanners listed in `-primary-servers`; ONTAP spreads the requests across them |
| File access | Read-only `scan$` share, dedicated domain service account, mounts readable only by the service user |
| Scanning | ClamAV `clamd` on each scanner, given an open file descriptor (fdpass): no file copies, no streaming size cap. Or a third-party engine over ICAP, a REST API or an SDK plugin |
| Response time | Files up to 100 MB (configurable) are scanned while the open waits. The scanner always answers within a deadline (default 15 s; ONTAP cancels at 20 s) |
| Large files | Allowed at once and scanned in the background; the next open is denied if the file is infected |
| Verdict cache | A local cache plus an optional shared Redis or Valkey cache with automatic failover (Sentinel): one scan serves every scanner and survives restarts |
| Failure handling | Fail-open or fail-closed, matching ONTAP's `-is-mandatory` setting |
| Operations | systemd service, log rotation, health check (`--check`), FPolicy self-test (`--selftest`), statistics every 5 minutes |

---

## 3. Prerequisites

- **ONTAP:** 9.14.1 or later on the cluster that hosts the FlexCache volumes (FPolicy on FlexCache over
  SMB). FSx for NetApp ONTAP is supported.
- **SVM:** a CIFS server on the cache SVM, joined to Active Directory.
- **Service account:** a domain account for the scanners, with read access to the files in the watched
  shares.
- **Scanner and cache hosts:**
  - Ubuntu 22.04 or 24.04 with systemd, and root access.
  - 4 GB of RAM or more on scanners with ClamAV: the full ClamAV database needs about 1.5 GB. With a
    third-party engine, 2 GB is enough.
- **Network:**
  - TCP 9898 from the SVM data LIFs to the scanners;
  - TCP 445 from the scanners to the SVM;
  - HTTPS to the ClamAV signature CDN, and HTTP/HTTPS to an Ubuntu mirror (direct, through NAT or
    through a proxy);
  - TCP 6379 and 26379 between the scanners and the cache nodes, when a shared cache is used;
  - with a third-party engine: the engine's port from the scanners (ICAP 1344 or 11344, HTTPS 443 for an
    API or Trend Vision One), instead of the ClamAV signature CDN.

---

## 4. Topology

```
            SITE A / VPC A (origin)                                SITE B / VPC B (cache, e.g. FSx for ONTAP)
  +-------------------------------+                    +---------------------------------------------------------+
  | origin cluster  (RAL monitor) | <== RAL 11104/5 ==> | cache SVM :445 + FPolicy engine av_pol                  |
  | AD / DNS                      |                    |     |  ^ 9898 (ONTAP -> scanners, round robin)            |
  +-------------------------------+                    |     v  |                                                 |
                                                        |  scanner-1..3 (EC2, Ubuntu): fpolicy-av + clamd         |
          user PCs (any site) ---- SMB 445 -----------> |      mount //svm/scan$ (ro)  <---- 445 ----             |
                                                        |      verdicts ----> cache-1 PRIMARY :6379 <- cache-2    |
                                                        |                    Sentinel :26379 x3 (optional)        |
                                                        +---------------------------------------------------------+
```

Suggested starting layout (to be validated with measured open rates during the pilot):

| Role | Count | Per host (EC2 example) |
|------|-------|----------|
| Scanner (`fpolicy_av_linux.py` + `clamd`) | 3, all listed in `-primary-servers` | 8 vCPU, 16 GB RAM (e.g. m6i.2xlarge); 4 GB is the minimum for small tests |
| Verdict cache | 1 primary + 1 replica | 2 vCPU, 4-8 GB RAM (e.g. r6i.large or t3.large) |
| Sentinel (optional) | 3: both cache nodes + one scanner (`setup_cache.py` role `sentinel`) | Negligible |

**AWS security groups**

| Group | Inbound rule | Why |
|-------|--------------|-----|
| scanner SG | TCP 9898 from the SVM's data LIF IPs (FSx console, Endpoints tab), or from the FSx file system's SG | ONTAP opens the FPolicy connection to the scanner |
| FSx / SVM SG | TCP 445 from the scanner SG | `scan$` mount |
| cache SG | TCP 6379 and 26379 from the scanner SG and from the cache SG itself | Verdicts, replication, Sentinel |
| scanner SG outbound | 445 to the SVM, 443 to `database.clamav.net`, 80/443 to the Ubuntu mirror, 6379/26379 to the cache | Default "all outbound" covers it |

---

## 5. Glossary

| Entity | What it is |
|--------|-----------|
| **`scan$` share** | A hidden SMB share on each SVM, pointing at `/` (the SVM namespace root). It has Vscan profile `no-scan`, is **not** in the FPolicy scope, and its ACL is read-only for the scanner account. It's the scanner's back door to read the bytes it screens without triggering itself. No administrator rights are needed. |
| **Kernel CIFS client** | Linux's SMB client (`cifs.ko`, mounted with `mount.cifs` from `cifs-utils`). Mounted with `cache=none,actimeo=0` so `stat()` always returns the current size and mtime; without that, stale verdicts would be reused. |
| **Credentials file** | `/etc/fpolicy-av/creds/<svm>.cred`, mode 0600 root: the service account's logon details for `mount.cifs`. The mount and `/etc/fstab` reference it, so the host can remount unattended; the secret never appears on a command line. |
| **`fpolicy-av` user** | System user the service runs as. The `scan$` mounts use `uid`/`gid=fpolicy-av` and `file_mode=0440,dir_mode=0550`, so only it (and root) can read them; it is in the `clamav` group to reach the clamd socket. |
| **`fpolicy_av_linux.py`** | The FPolicy external server. It listens on TCP 9898 and answers ONTAP's `SCREEN_REQ` with allow (1) or deny (2). It reads files from the mount, asks `clamd`, and caches verdicts. `--check` and `--selftest` are built-in diagnostics. |
| **`clamd`** | ClamAV's scanning daemon, on each scanner. On Ubuntu it is socket-activated: `clamav-daemon.socket` owns the **local UNIX socket** `/run/clamav/clamd.ctl`, generated from `LocalSocket` in `/etc/clamav/clamd.conf`. |
| **fdpass / `FILDES`** | A `clamd` command where the client sends an **open file descriptor** over the UNIX socket instead of the bytes. The command goes first; a second packet carries one dummy byte with the descriptor as `SCM_RIGHTS` ancillary data. `clamd` reads the file through that descriptor: no copying, no `StreamMaxLength` cap. Same host only. |
| **AppArmor local rule** | Ubuntu confines `clamd` with an AppArmor profile, and a passed descriptor is re-checked against it. The wizard adds `<mount point>/** r,` to `/etc/apparmor.d/local/usr.sbin.clamd`. |
| **`INSTREAM`** | The fallback `clamd` command, used when fdpass isn't available: the client streams the bytes in 64 KiB chunks. Capped by `StreamMaxLength` (100 MB here). |
| **Sync limit** | `sync_limit_mb` (1-100). Opens of files at or under it are held until the scan finishes. Larger files are **allowed immediately** and scanned in the background, so a large infected file can be opened once before its verdict exists. |
| **Sync deadline** | `sync_deadline_s` (5-19, default 15). The longest the scanner holds an open. ONTAP cancels at 20 s; at the deadline the scanner answers by fail mode and the scan continues in the background. |
| **Background scan** | Runs in its own thread pool (`bg_workers`) after a close-with-modification, an open of a large file, or a sync deadline. It's de-duplicated per file version. |
| **Verdict cache** | The memory of "this exact file version is clean or infected". The key is `path, size, mtime_ns, clamd version`, the value is `0:` or `1:<signature>` with a TTL. Two layers: a local LRU (50 000 entries) and a shared Redis/Valkey store. |
| **Redis / Valkey** | Fast in-memory key-value servers. Valkey is the BSD-licensed Linux Foundation fork of Redis; Ubuntu 24.04 packages it, 22.04 doesn't (the wizard can build it). The scanner's Python client (`redis-py`) speaks to both. |
| **Primary / replica** | The primary takes the writes. A replica (`replicaof`) keeps a live copy and is read-only. |
| **Sentinel** | A Redis/Valkey companion process (TCP 26379) that watches the primary. When a **quorum** of sentinels agrees it's down, they promote a replica, and clients that connect through Sentinel find the new primary automatically. You need at least 3 sentinels. |
| **Fail-soft cache** | The shared cache is best effort: 0.5 s timeouts, no client retries, a circuit breaker after an error, and a background reconnect every 30 s. A cache outage costs extra scans, never blocked users. |
| **Fail mode** | `open`: if the scanner can't decide (read error, `clamd` down, mount missing, deadline), allow. `closed`: deny, and skip the EICAR-only fallback. It must match ONTAP's `-is-mandatory`. |
| **Managed block** | A section the wizards own in a shared file, between `# >>> <name> (managed by fpolicy-av wizard) >>>` and `# <<< <name> <<<` markers: in `/etc/fstab`, the AppArmor local file, `redis.conf`/`valkey.conf` and `sentinel.conf`. A re-run replaces it; `--uninstall` removes it. |
| **Answers file** | `/etc/fpolicy-av/wizard-answers.json` (scanner) or `cache-wizard-answers.json`: every answer except secrets. Re-runs use it as defaults; copy it to the next scanner and run with `--answers`. |

---

## 6. What the wizards do

Both wizards run in four phases and print everything:

1. **Preflight** (read-only): root, OS, Python, systemd, EC2 metadata (IMDSv2), CPU/RAM/disk, clock, mirror and CDN reachability, existing installation.
2. **Questions**: grouped, with a short explanation above each one, and defaults from the previous answers. The scanner wizard asks for the antivirus engine first.
3. **Summary**: everything that will be configured, and for the scanner the `scan$` commands to run on ONTAP **before** the mount step. Then a confirmation.
4. **Steps**: numbered. For every command the wizard prints the command line, its output, its exit code and how long it took. For every file it prints the content or a diff (secrets masked). On a failure you choose retry, skip or abort, and a result table closes the run.

A full transcript goes to `/var/log/fpolicy-av-setup/<wizard>-<timestamp>.log` (mode 0600, secrets masked). A `--dry-run` writes it to a new private directory under `/tmp` and prints the path.

### 6.1 `setup_scanner.py` (run as root on each scanner)

| Step | What it does | Result |
|------|--------------|--------|
| 1 | Download proxy (only if one is configured) | `/etc/apt/apt.conf.d/95fpolicy-av-proxy` |
| 2 | `apt-get update` with timeouts | |
| 3 | Installs `clamav clamav-daemon clamav-freshclam clamdscan cifs-utils keyutils python3-redis ca-certificates`; waits up to 10 minutes for the dpkg lock and keeps edited config files | Packages, versions printed |
| 4 | Checks the `cifs` kernel module (installs `linux-modules-extra-<kernel>` if it's missing) | |
| 5 | Creates the system user `fpolicy-av`, adds it to group `clamav` | `/var/log/fpolicy-av` (0750) |
| 6 | ClamAV engine (see 6.4 for the others): edits `clamd.conf` (shows old → new per directive): `LocalSocket`, `LocalSocketGroup clamav`, `LocalSocketMode 660`, `StreamMaxLength 100M`, `MaxFileSize/MaxScanSize 2000M`, `MaxScanTime 600000`, `MaxThreads`, `EnableVersionCommand true`, and `ConcurrentDatabaseReload false` below 4 GB RAM. Adds systemd drop-ins that clear the "database must exist" conditions, and the AppArmor local rule | `/etc/clamav/clamd.conf`, `/etc/systemd/system/clamav-daemon.{service,socket}.d/fpolicy-av.conf`, `/etc/apparmor.d/local/usr.sbin.clamd` |
| 7 | ClamAV engine: `freshclam` (if chosen; the updater service is stopped around it) and/or the lab EICAR signature; lists the signature files | `/var/lib/clamav/*.cvd`, `lab_eicar.ndb` |
| 8 | ClamAV engine: restarts clamd, waits for `PING` (the full database takes 20-90 s), prints the version and memory, and scans an EICAR and a clean file through fdpass and INSTREAM | |
| 9 | Credentials file per SVM | `/etc/fpolicy-av/creds/<svm>.cred` (0600 root) |
| 10 | DNS and TCP 445 to each SMB endpoint | |
| 11 | Mounts each `scan$` read-only. Then it runs `findmnt` and a listing as `fpolicy-av`, checks each share's folder, and reads up to 20 files. If the mount fails, it explains the error code and prints the cifs kernel messages. | `/mnt/fpolicy-av/<svm>` |
| 12 | fstab managed block (`nofail,_netdev,x-systemd.mount-timeout=30s`), a syntax check, then unmounts and remounts from fstab | `/etc/fstab` |
| 13 | Shared cache: connects, shows the role and runs a write/read test (a warning only: the cache is fail-soft) | |
| 14 | Writes the scanner configuration | `/etc/fpolicy-av/scanner.conf` (0640 root:fpolicy-av) |
| 15 | Copies the server and runs its `--check` as `fpolicy-av` (including an fdpass scan of a real file on each share) | `/opt/fpolicy-av/fpolicy_av_linux.py` (0750 root:fpolicy-av) |
| 16 | Hardened unit, log rotation, start; waits until port 9898 listens and prints `ss` and `systemctl status` | `/etc/systemd/system/fpolicy-av.service`, `/etc/logrotate.d/fpolicy-av` |
| 17 | `--selftest`: plays ONTAP (handshake and 3 screen requests) and checks the answers | |
| 18 | ufw rules, only if ufw is already active (it is never switched on or off) | |
| 19 | Saves the ONTAP + security-group commands and the answers, and prints the commands | `/etc/fpolicy-av/ontap-commands.txt`, `wizard-answers.json` |

With a third-party engine, steps 6 to 8 are replaced by the engine's own steps: install the engine client,
store the API key, install the Vision One SDK (Trend only), and test the engine (6.4). The service account
then doesn't join the `clamav` group, and the service doesn't wait for clamd.

Questions asked:

- **Antivirus engine:** `clamav` (default), `icap`, `http`, `plugin` or `trendmicro` (6.4).
- **Download:** proxy; with ClamAV also freshclam and the lab signature.
- **Third-party engine:** its connection settings, the largest file to send, an optional version text, and an
  API key for `http` and `trendmicro`. Any of them can be left blank and finished later.
- **Per SVM:** SVM name; CIFS server name (as it appears in `\\NAME\share`); SMB endpoint; `scan$` name and path; mount point; SMB dialect; service account and its credentials.
- **Per user-facing share:** its name and namespace path.
- **Cache:** none / Valkey / Redis, direct or through Sentinel, TTL, authentication.
- **Scanner:** sync limit, sync deadline, fail mode, listen address and port, worker threads, allowed FPolicy clients.
- **This host:** the scanner IP that ONTAP connects to (defaults to the EC2 private IP), fstab, service.

Example `/etc/fpolicy-av/scanner.conf`:

```ini
[server]
bind = 0.0.0.0
port = 9898
sync_limit_mb = 100
sync_deadline_s = 15
fail_mode = open
allow_code = 1
deny_code = 2
workers = 16
bg_workers = 4
bg_timeout_s = 900
allowed_clients =
stats_interval_s = 300
sigver_refresh_s = 300
raw_dump = 10
require_cifs_mount = true
probe_codes = false
log = /var/log/fpolicy-av/fpolicy_av.log
log_level = info

[clamd]
socket = /run/clamav/clamd.ctl

[cache]
backend = valkey
sentinel = 10.0.2.10:26379,10.0.2.11:26379,10.0.1.20:26379
sentinel_master = fpolicy-cache
ttl_seconds = 86400

[shares]
# <CIFS server>/<share> = folder holding the same files under the scan$ mount
fsxsvm1/av_wa_cache = /mnt/fpolicy-av/svm1/av_wa_cache
fsxsvm1/av_wb_cache = /mnt/fpolicy-av/svm1/av_wb_cache
```

`[shares]` maps the server and share in FPolicy's `DisplayPath` (`\\FSXSVM1\av_wa_cache\...`) to the folder that
holds the same files under the `scan$` mount. If the server name doesn't match but the share name is unique, the
share name alone is used (with a one-time warning).

### 6.2 `setup_cache.py` (run as root on each cache node: primary first)

| Step | What it does | Result |
|------|--------------|--------|
| 1-2 | Proxy, `apt-get update` | |
| 3 | Installs the engine: `redis-server redis-tools` / `valkey-server valkey-tools`, plus `*-sentinel` if wanted. On 22.04 Valkey can be built from source: build tools, a GitHub tarball (downloaded to a temporary file), `make BUILD_TLS=yes`, `/usr/local/bin`, a `valkey` user and its own units. | Packages or `/usr/local/bin/valkey-*` |
| 4 | Data node (primary or replica): appends the managed block and restarts. Then it checks `PING`, `CONFIG GET bind/save/maxmemory` and `INFO replication`. Replicas wait for `master_link_status:up`; the primary gets a write/read test. | `/etc/redis/redis.conf` or `/etc/valkey/valkey.conf` |
| 5 | Sentinel: comments out the package's example `mymaster` monitor, appends the managed block, restarts, and checks `get-master-addr-by-name` and `ckquorum` | `.../sentinel.conf` |
| 6 | ufw rules for the cache ports, only if ufw is active | |
| 7 | Prints the values to give `setup_scanner.py` and the security-group rule; saves the answers | `/etc/fpolicy-av/cache-wizard-answers.json` |

Roles: **primary**, **replica** (asks for the primary's IP and port), **sentinel** (Sentinel only, no data: for
the third Sentinel on a scanner host). All nodes share one authentication secret, used by the scanners, for replication and by Sentinel,
so failover works in both directions. The command-line tools read it from the environment, never
from the command line. The IP that Sentinel monitors must be an IP address: Redis 6
Sentinel can't use names. On a re-run after a failover, the wizard reads the current primary from the running
Sentinel and offers it as the default.

### 6.3 ONTAP commands (printed by the scanner wizard, per SVM)

Run these first, before the scanner wizard mounts `scan$`:

```text
vserver cifs share create -vserver svm1 -share-name scan$ -path /
vserver cifs share access-control delete -vserver svm1 -share scan$ -user-or-group Everyone
vserver cifs share access-control create -vserver svm1 -share scan$ -user-or-group "CORP\svc_fpav" -permission Read
vserver cifs share modify -vserver svm1 -share-name scan$ -vscan-fileop-profile no-scan
```

Then the FPolicy configuration, after the scanner is up:

```text
vserver fpolicy policy external-engine create -vserver svm1 -engine-name av_engine -primary-servers 10.0.1.20 -port 9898 -extern-engine-type synchronous -ssl-option no-auth -extern-engine-format xml
vserver fpolicy policy event create -vserver svm1 -event-name av_open -protocol cifs -file-operations open -filters exclude-directory
vserver fpolicy policy event create -vserver svm1 -event-name av_close -protocol cifs -file-operations close -filters close-with-modification,exclude-directory
vserver fpolicy policy create -vserver svm1 -policy-name av_pol -events av_open,av_close -engine av_engine -is-mandatory false
vserver fpolicy policy scope create -vserver svm1 -policy-name av_pol -shares-to-include av_wa_cache,av_wb_cache
vserver fpolicy enable -vserver svm1 -policy-name av_pol -sequence-number 1
vserver fpolicy show-engine -vserver svm1
```

The service account also needs **NTFS read access** to the files: share ACLs are only the first gate. If
`av_engine` already exists, the wizard also prints the
`disable` / `external-engine modify -primary-servers <all scanner IPs>` / `enable` sequence. ONTAP connects from
the SVM's data LIFs whose service policy includes `data-fpolicy-client`. To check:
`network interface show -vserver svm1 -fields address,service-policy`. On FSx for ONTAP, run the commands as
`fsxadmin` over SSH to the management endpoint.

### 6.4 Antivirus engines

The scanner wizard's first question is the antivirus engine: the program that decides whether a file is
clean or infected. Each choice is a module in the kit's `av_backends` folder. The FPolicy server talks to
ClamAV itself, and to the other engines through `fpav_engines.py`.

| Answer | Engine | What the wizard sets up | Tested with |
|--------|--------|-------------------------|-------------|
| `clamav` (default) | ClamAV on each scanner, from the Ubuntu archive | Packages, `clamd`, signatures, AppArmor: steps 6 to 8 of 6.1 | ClamAV 1.5.4 (the lab) |
| `icap` | Any antivirus engine that offers an ICAP service (RFC 3507): commercial scan engines and gateways, or c-icap with ClamAV | The connection to the ICAP server | c-icap 0.5 with its virus_scan module and ClamAV; a test ICAP server |
| `http` | A REST scanning API: the file is uploaded, the verdict comes back as JSON | URL, upload format, API key, and where the verdict is in the JSON | A test API |
| `plugin` | A vendor SDK, called from a small Python file in `engines/` | The plugin file and its settings | The EICAR-only example plugin |
| `trendmicro` | Trend Vision One File Security, through its Python SDK (a plugin preset) | Region, API key, and the SDK in its own virtual environment | A stand-in for the SDK only: **test it with your Vision One account** |

With a third-party engine, nothing antivirus is installed on the scanner. Steps 6 to 8 of 6.1 are replaced
by:

1. **Install the engine client:** `fpav_engines.py` and the `engines/` plugins are copied next to the server.
2. **Store the engine secret** (`http`, `trendmicro`): the API key goes to `/etc/fpolicy-av/engine.secret`,
   mode 0640, root:fpolicy-av. It is never written to `scanner.conf` or to the answers file.
3. **Install the Trend Vision One SDK** (`trendmicro` only, if you agree): `pip install
   visionone-filesecurity` in `/opt/fpolicy-av/venv`.
4. **Test the scanning engine:** connect, then scan an EICAR and a clean test file through the engine. A
   failure offers retry, skip or abort, as for every step.

**Settings left blank.** Every engine setting can be left blank and filled in later. The wizard then
installs the service but doesn't start it, and writes `/etc/fpolicy-av/ENGINE-SETUP.txt`: which settings are
missing, how to check them (`--check`) and how to start the service. The file is written for every
third-party engine, as a reference.

**How the engines behave**

- **Verdicts are cached as with ClamAV.** The engine's version is part of the cache key: the ICAP service's
  ISTag, the version an HTTP `version_url` returns, or the plugin's `version()`. When the engine updates
  and its version changes, files are rescanned. Without a version, verdicts last until their TTL, or until
  you change `[engine] version`.
- **Engine down or too slow:** the open is answered by the fail mode, as when `clamd` is down. Third-party
  engines have no built-in EICAR fallback.
- **Large files:** files over `[engine] max_mb` are not sent to the engine. They are logged as an error and
  answered by the fail mode.
- **The file content leaves the scanner.** ICAP and HTTP engines receive each file over the network, and the
  Vision One SDK sends it to Trend's cloud service. Use TLS (`tls = yes` for ICAP, an `https://` URL for
  HTTP); the server certificate is always verified, and `ca_file` trusts a private CA or a self-signed
  certificate.

**`scanner.conf` reference.** The wizard writes every field with a comment above it. The sections replace
`[clamd]`:

```ini
[engine]
type = icap                 # clamav | icap | http | plugin
max_mb = 2000               # larger files are not sent to the engine
version =                   # optional text added to the verdict cache key

[icap]
host = 10.0.3.20
port = 1344                 # 11344 is the usual ICAPS (TLS) port
service = avscan            # icap://host:port/<service>: vendor-specific
method = RESPMOD            # RESPMOD (most antivirus services) or REQMOD
tls = no
ca_file =
infected_headers = X-Infection-Found, X-Violations-Found, X-Virus-ID, X-Virus-Name
```

```ini
[engine]
type = http

[http]
url = https://scanner.example.com/api/v1/scan
method = POST
upload = multipart          # multipart (form field) or raw (file as the body)
field = file
auth_header = Authorization
auth_scheme = Bearer
secret_file = /etc/fpolicy-av/engine.secret
verdict_path = result.verdict             # dotted path in the JSON reply
infected_values = infected, malicious, malware, virus, true, 1   # add nonzero for counts
signature_path = result.threat_name
version_url =                              # optional GET returning the engine version
version_path =
ca_file =
```

```ini
[engine]
type = plugin

[plugin]
module = /opt/fpolicy-av/engines/<plugin>.py   # owner root, not writable by group or others
sys_path =                                      # extra import paths (e.g. a venv's site-packages)
# any other key is passed to the plugin's setup(options)
```

After changing `scanner.conf`: `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check`,
then `sudo systemctl restart fpolicy-av`.

**ICAP engines.** A clean file must come back as `204` (or `200` unmodified). An infected one comes back with
a threat header (`X-Infection-Found`, `X-Violations-Found`, `X-Virus-ID` ...) or a block page (an HTTP 4xx
response). If your engine reports the threat in another header, add it to `infected_headers`. The service
name in the URL is vendor-specific: take it from the engine's ICAP documentation (`avscan` for c-icap).

**HTTP APIs.** Try the API by hand with one file first, for example
`curl -s -H 'Authorization: Bearer <key>' -F file=@eicar.txt <url>`. Then point `verdict_path` and
`signature_path` at the fields of that JSON reply.

**Plugins.** A plugin is a Python file with `scan(path, timeout)`, returning `(infected, signature or None)`
and raising an exception on errors. `setup(options)`, `version()` and `check()` are optional.
`engines/example_eicar.py` shows the interface; it only detects the EICAR test string, so never use it to
protect data. The server runs a stuck plugin call into the deadline (answered by the fail mode), turns its
exceptions into scan errors, and refuses a plugin file that group or others can change.

**Trend Micro.**

- **Vision One File Security:** answer `trendmicro`. The wizard asks for the region and the API key. The key
  needs the "Run file scan via SDK" permission. Current SDK releases need Python 3.11 or later, so use
  Ubuntu 24.04 (3.12) for the scanners; on 22.04 pip installs an older SDK release. The scanners need
  outbound HTTPS to the Vision One region. The plugin, `engines/trendmicro_visionone.py`, was written from
  the SDK documentation and tested only against a stand-in: test it with your account (LX-13 to LX-15).
- **A Trend Micro product that offers ICAP:** answer `icap`.
- **Trend's classic NetApp integration** (Vscan through the ONTAP AV Connector) is driven by ONTAP Vscan,
  not by this scanner. It doesn't apply at the cache (section 1).

---

## 7. Deployment order

1. EC2 instances (Ubuntu 22.04 or 24.04) and security groups (section 4).
2. A domain service account (for example `CORP\svc_fpav`) with read access to the protected data.
3. `scan$` on each SVM (first block of 6.3).
4. Optional cache:
    1. `setup_cache.py` on **cache-1** (primary), then on **cache-2** (replica);
    2. Sentinel on both;
    3. role `sentinel` on one scanner.
5. `setup_scanner.py` on **scanner-1** (try `--dry-run` first). Then on scanners 2 and 3:
   `sudo python3 setup_scanner.py --answers wizard-answers.json --non-interactive` (secrets supplied as environment variables)
   (copy the answers file from scanner-1; each host's own IP is filled in from EC2 metadata).
6. The FPolicy commands on the cluster, listing **all** scanner IPs in `-primary-servers`.
7. Verify with LX-1 to LX-3, then the remaining tests.

---

## 8. Operating

| Task | Command |
|------|---------|
| Scanner status / logs | `systemctl status fpolicy-av` - `journalctl -u fpolicy-av -f` - `sudo tail -f /var/log/fpolicy-av/fpolicy_av.log` |
| Health check | `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check` |
| Protocol self-test | `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --selftest` |
| Throughput / cache use | `grep STATS /var/log/fpolicy-av/fpolicy_av.log` (one line every 5 minutes) |
| Restart the scanner | `sudo systemctl restart fpolicy-av` (ONTAP reconnects; or `vserver fpolicy engine-connect ...`) |
| clamd status | `systemctl status clamav-daemon` - `sudo clamdscan --version` |
| Test clamd fdpass | `sudo clamdscan --fdpass --no-summary /mnt/fpolicy-av/<svm>/<share>/<file>` |
| Mounts | `findmnt -t cifs` - remount: `sudo mount -a -t cifs` |
| Rotate the service account's credentials | Update `/etc/fpolicy-av/creds/<svm>.cred`, then `umount` and `mount` the share |
| Re-run the wizard | `sudo python3 setup_scanner.py` (previous answers are the defaults) |
| Cache health | `valkey-cli info replication` (or `redis-cli`) |
| Who is the primary (Sentinel) | `valkey-cli -p 26379 sentinel get-master-addr-by-name fpolicy-cache` |
| Count / list verdicts | `valkey-cli --scan --pattern 'verdict:*'` - infected only: pipe the values through `grep '^1:'` |
| Flush all verdicts (force rescans) | `valkey-cli --scan --pattern 'verdict:*' \| xargs -r valkey-cli del` |
| ONTAP side | `vserver fpolicy show-engine -vserver <svm>` - `vserver fpolicy show` |
| Remove | `sudo python3 setup_scanner.py --uninstall` - `sudo python3 setup_cache.py --uninstall` |

The cache commands assume an authenticated CLI session.

---

## 9. Test procedures

EICAR string: `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

In the tests, `X:` is a client drive mapped to a watched share on a write-around cache, and `Y:` one on a write-back cache.

| ID | Steps | Expected |
|----|-------|----------|
| LX-1 | On the scanner: `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check` | All `[ OK ]`: PING, VERSION, fdpass EICAR `FOUND`, clean file clean, each share readable and fdpass-scanned |
| LX-2 | `ss -ltnp \| grep 9898`, `--selftest`, then on ONTAP `vserver fpolicy show-engine` | Listening; self-test OK; `connected` for each scanner |
| LX-3 | Save EICAR to `X:\eicar.txt`, close, reopen | Save OK; log `INFECTED (close)`; reopen "Access denied" |
| LX-4 | Large file over the limit with EICAR at the end (PowerShell below), then open it twice | 1st open allowed: log `ALLOW ... large ... scanning in background`. Then `INFECTED (large)`. 2nd open denied |
| LX-5 | With 2+ scanners and a shared cache: open the same infected file repeatedly | Some opens served by another scanner show `cached shared`: the verdict is shared |
| LX-6 | Stop the cache (`systemctl stop valkey-server`), then open files | Opens still scanned; log `verdict cache error ... local cache only`. Start it again: reconnects within 30 s |
| LX-7 | With Sentinel: stop the primary | After about 5 s plus the election, the replica is promoted; scanners continue (verdicts written during the gap stay local) |
| LX-8 | `fail_mode = closed`: stop `clamd`, open a clean file | Denied (`DENY ... undecided: scan error`). With `open`: allowed (EICAR still caught by the built-in matcher) |
| LX-9 | Restart `fpolicy-av` and open a known-infected file | Denied from the shared cache (survives the restart) |
| LX-10 | `sudo umount /mnt/fpolicy-av/<svm>`, then open any file on a watched share | Answered by fail mode, log `SHARE ... missing: is the scan$ share mounted?`. Remount with `sudo mount -a -t cifs` |
| LX-11 | Create `R&D test.txt` with the EICAR string on a watched share, close, reopen | Denied: `&` in names is decoded |
| LX-12 | Repeat LX-3 on `Y:` (write-back cache) | Same result at the cache. The data reaches the origin when the file is closed (write-back flush) |
| LX-13 | Third-party engine: `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check` | "scanning engine" section all `[ OK ]`: connection, version, EICAR `FOUND`, clean file clean; each share scanned through the engine |
| LX-14 | Third-party engine: repeat LX-3 and LX-4 | Same results; the log shows `via icap`, `via http` or `via plugin:<name>` and the engine's threat name |
| LX-15 | Third-party engine: block the engine (security group or stop it), open a clean file | Answered by the fail mode (`undecided: scan error`); `--check` reports the engine FAIL. Unblock: scans resume |

Large-file test file from a Windows client (150 MB of random data plus EICAR):

```powershell
$e = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$b = New-Object byte[] (150MB); (New-Object Random).NextBytes($b)
[IO.File]::WriteAllBytes('X:\big_eicar.bin', $b + [Text.Encoding]::ASCII.GetBytes($e))
```

ClamAV's **official** EICAR signature only matches the exact 68-byte file, so LX-4 needs the lab signature
(`lab_eicar.ndb`, which matches anywhere). The wizard installs it by default.

Suggested pilot success criteria:

1. EICAR written through each cache type is denied at the next open (LX-3, LX-12).
2. A large infected file is denied from its second open (LX-4).
3. Clean-file open latency stays within an agreed budget (see the `STATS` log lines).
4. Cache, clamd (or engine) and mount outages behave as configured (LX-6 to LX-8, LX-10, LX-15).
5. Open and scan rates are measured and recorded, for sizing.

---

## 10. Limitations and security notes

- **Not a NetApp-supported AV integration.** The supported path is still Vscan with a partner engine at the origin, plus on-demand scans.
- **The first open of a large infected file succeeds.** That's by design: it's allowed before the background verdict exists. The same applies to an open answered at the sync deadline with `fail_mode = open`.
- **Files over 2000 MB** (`MaxFileSize`) aren't scanned by `clamd`; it reports them clean. Raise the limit or exclude those types.
- **Renames aren't screened** (no `rename` event); the next open is.
- **The FPolicy channel is plaintext and unauthenticated** (`ssl-option no-auth`). Restrict TCP 9898 with the security group (and `allowed_clients`), or configure FPolicy TLS (`server-auth` / `mutual-auth`).
- **Secrets on disk:**
    - the credentials files are 0600 root;
    - `scanner.conf` is 0640 root:fpolicy-av;
    - the cache configuration files are 0640 and owned by the engine user;
    - the install logs mask secrets.
- **Verdicts with lab-only signatures:** without `freshclam`, the `clamd` version string doesn't change with signature updates, so cached verdicts only expire by TTL.
- **Package upgrades of `clamav-daemon`** rebuild `clamd.conf` from debconf. The values the wizard set are read back from the existing file, and apt is told to keep edited files, but after an upgrade run LX-1 to confirm `VERSION` and fdpass still work.
- **`probe_codes`** must stay `false` outside lab diagnostics: with it on, any file named `*__probeN__*` gets code N unscanned.
- **Third-party engines were tested against c-icap and test servers only.** Validate the engine you choose
  with LX-13 to LX-15. The Trend Vision One plugin is a template from the SDK documentation: test it with
  your account.
- **Third-party engines receive the file content.** ICAP and HTTP engines get each file over the network, and
  the Vision One SDK sends it to Trend's cloud. Use TLS, and check this against your data policy.
- **No EICAR fallback with a third-party engine:** when the engine is down, every open follows the fail mode.
- **Not yet run end to end against a production SVM:** see the status note at the top. Start with LX-1 to LX-3. The Valkey source build on 22.04 is untested; Redis on 22.04 or Valkey on 24.04 are the tested paths.

---

## 11. Rollback

```bash
sudo python3 setup_scanner.py --uninstall   # service, unit, mounts + fstab block, /opt, configs, creds,
                                            # clamd drop-ins, AppArmor block, lab signature, user
sudo python3 setup_cache.py --uninstall     # managed blocks out of redis/valkey/sentinel.conf, stop services
```

Both keep the packages (they print the `apt-get purge` line) and ask before each optional removal.

ONTAP: `vserver fpolicy disable -vserver <svm> -policy-name av_pol`, then delete the scope, policy, events and
engine, and `vserver cifs share delete -vserver <svm> -share-name scan$`.

---

## 12. Deliverables and installed files

The `linux-scanner-kit` folder delivered with this document holds the scripts. ClamAV, cifs-utils and Redis/Valkey are installed by the wizards from the Ubuntu repositories.

| Item | Purpose |
|------|---------|
| `setup_scanner.py` | Scanner wizard |
| `setup_cache.py` | Cache wizard |
| `fpolicy_av_linux.py` | FPolicy server (the wizard copies it to `/opt/fpolicy-av/`) |
| `fpav_common.py` | Code the two wizards share (output, prompts, command runner, file writes); keep it next to them |
| `fpav_engines.py` | The server's ICAP, HTTP and plugin clients (installed next to the server when one of them is chosen) |
| `engines/` | Scanning plugins: `example_eicar.py` (EICAR only, for tests) and `trendmicro_visionone.py` (Trend Vision One template) |
| `av_backends/` | The engine choices of the scanner wizard: `clamav.py`, `icap.py`, `http_api.py`, `plugin.py`, `trendmicro.py`, with `base.py` and `third_party.py`; keep it next to the wizards |
| `README.md` | Quick start |
| `NOTICE.txt` | Where the installed packages come from, and their licences |
| `tests/test_server.py` | Optional end-to-end test of the server on a scanner |
| `tests/test_backends.py` | Offline test of the engine choice (no root needed) |
| `tests/test_engines.py` | Test of the ICAP, HTTP and plugin engines with built-in test servers, and optionally a real ICAP service |
| `CHANGELOG.md` | What changed in versions 4.0, 3.0 and 2.1 |
| `sonar-project.properties` | SonarQube settings for re-scanning the kit (`tests/` as test code) |
| `SAST_Review.html` (next to this document) | The static-analysis review: what was fixed, and the findings to mark as safe |
| On a scanner | `/etc/fpolicy-av/` (`scanner.conf`, `creds/`, `wizard-answers.json`, `ontap-commands.txt`; with a third-party engine also `ENGINE-SETUP.txt` and `engine.secret`), `/opt/fpolicy-av/` (with `fpav_engines.py`, `engines/` and, for Trend, `venv/`), `/var/log/fpolicy-av/`, `/var/log/fpolicy-av-setup/`, `/etc/systemd/system/fpolicy-av.service`, `/etc/logrotate.d/fpolicy-av`, `/mnt/fpolicy-av/<svm>`, clamd drop-ins, `/etc/apparmor.d/local/usr.sbin.clamd` |
| On a cache node | Managed blocks in `redis.conf` / `valkey.conf` / `sentinel.conf`, `/etc/fpolicy-av/cache-wizard-answers.json`; for source builds, `/usr/local/bin/valkey-*` and `/etc/systemd/system/valkey-*.service` |

---

## 13. Detailed data-path schemas

### 13.1 Connection map
<!--SVG:linux_connection_map-->

| # | From → To | Port | Protocol | Notes |
|---|-----------|------|----------|-------|
| 1 | User PC → cache SVM | 445 | SMB 3.x | Any SMB client, any site |
| 2 | Cache SVM data LIF → each scanner | 9898 | FPolicy XML, synchronous | ONTAP opens it, one connection per node per scanner, round robin |
| 3 | Scanner → cache SVM `scan$` | 445 | SMB 3.1.1 (kernel CIFS) | Read-only service account; NTLMv2 by default |
| 4 | `fpolicy_av_linux.py` → `clamd` | – | UNIX socket, `FILDES` (fdpass) / `INSTREAM` | Never leaves the host |
| 5 | Scanner → cache | 6379 (Sentinel 26379) | RESP (Redis protocol) | 0.5 s timeouts, best effort |
| 6 | Replica → primary | 6379 | Replication | Opened by the replica |
| 7 | Cache cluster ↔ origin cluster | 11104 / 11105 | RAL over TLS | FlexCache traffic; not on the scanning path |
| 8 | Scanner / SVM → AD | 88, 389, 53, Netlogon | Kerberos, LDAP, DNS | Validates the `scan$` login |

### 13.2 Bring-up

```mermaid
sequenceDiagram
    autonumber
    actor A as Admin
    box rgb(255,240,235) Verdict cache
        participant C1 as cache-1 primary
        participant C2 as cache-2 replica
    end
    box rgb(255,244,229) Scanner host (EC2)
        participant W as setup_scanner.py
        participant K as clamd
        participant M as CIFS mount
        participant P as fpolicy_av_linux.py
    end
    participant S as cache SVM
    A->>C1: setup_cache.py - valkey, primary, authentication, persistence, Sentinel
    C1->>C1: managed block in valkey.conf, restart, PING, CONFIG GET, write/read test
    A->>C2: setup_cache.py - valkey, replica of cache-1
    C2->>C1: REPLICAOF + AUTH, full sync then stream
    A->>S: create scan$ (read-only ACL, no-scan)
    A->>W: sudo python3 setup_scanner.py
    W->>W: preflight (IMDSv2, RAM, mirror, CDN), questions, summary, confirm
    W->>W: apt install clamav-daemon cifs-utils python3-redis (timeouts, lock wait)
    W->>K: clamd.conf, systemd drop-ins, AppArmor rule, freshclam / lab signature
    W->>K: restart socket + daemon, wait PING, EICAR via fdpass and INSTREAM
    W->>M: creds 0600, TCP 445 check, mount -t cifs //svm/scan$ ro uid=fpolicy-av
    M->>S: SMB NEGOTIATE, SESSION_SETUP (service account), TREE_CONNECT scan$
    W->>W: fstab block, remount from fstab, cache test, scanner.conf
    W->>P: --check as fpolicy-av (clamd, fdpass of a real file, shares, cache)
    W->>P: systemctl enable --now fpolicy-av, wait for :9898
    W->>P: --selftest (plays ONTAP)
    P->>K: zVERSION - clamd version goes into the cache key
    P->>C1: PING (0.5 s timeout) - or ask Sentinel for the primary
    W-->>A: prints and saves the FPolicy commands + security-group rules
    A->>S: run them - engine av_engine with -primary-servers scanner-1,2,3
    S->>P: TCP connect to :9898, NEGO_REQ
    P-->>S: NEGO_RESP ProtVersion 1.2
    loop every 2 min
        S->>P: KEEP_ALIVE
    end
```

### 13.3 Open of a file at or under the limit (held, scanned synchronously)

```mermaid
sequenceDiagram
    autonumber
    actor U as User PC
    participant S as cache SVM SMB :445
    participant F as FPolicy engine
    box rgb(255,244,229) Scanner host
        participant P as fpolicy_av_linux.py
        participant L as local LRU
        participant M as CIFS mount scan$
        participant K as clamd UNIX socket
    end
    participant R as Redis/Valkey
    U->>S: SMB2 CREATE share av_wa_cache, read access
    S->>F: open event in scope
    Note over S,F: CREATE held - ONTAP cancels after 20 s
    F->>P: SCREEN_REQ SMB_OPEN, DisplayPath \\SVM\av_wa_cache\dir\file.docx
    P->>P: decode XML entities, map server/share to /mnt/fpolicy-av/svm/av_wa_cache/dir/file.docx
    P->>M: stat() - size, mtime
    M->>S: SMB2 CREATE + QUERY_INFO + CLOSE on scan$ (out of scope)
    S-->>M: attributes
    P->>L: get(path, size, mtime, clamd version)
    alt local hit
        L-->>P: verdict
    else local miss
        P->>R: GET verdict:key (0.5 s timeout)
        alt shared hit
            R-->>P: 0: or 1:signature
        else miss or cache down
            R-->>P: nil or error - circuit breaker, scan anyway
            P->>M: os.open() read-only
            M->>S: SMB2 CREATE on scan$
            P->>K: zFILDES
            P->>K: 1 dummy byte + file descriptor in SCM_RIGHTS
            K->>M: read() through the descriptor (AppArmor re-checks the path)
            M->>S: SMB2 READ(s)
            K-->>P: fd[N]: OK or fd[N]: signature FOUND
            P->>R: SET verdict:key value EX ttl
        end
    end
    alt clean
        P-->>F: SCREEN_RESP NotfResp 1
        F-->>S: continue
        S-->>U: CREATE STATUS_SUCCESS
    else infected
        P-->>F: SCREEN_RESP NotfResp 2
        S-->>U: STATUS_ACCESS_DENIED
    else undecided (read error, clamd down, scan$ not mounted, deadline 15 s reached)
        P-->>F: fail_mode open = 1, closed = 2
        P->>P: deadline case: finish the scan in the background, cache the verdict
    end
```

### 13.4 Open of a file over the limit (allowed at once, scanned in the background)

```mermaid
sequenceDiagram
    autonumber
    actor U as User PC
    participant S as cache SVM SMB :445
    participant F as FPolicy engine
    box rgb(255,244,229) Scanner host
        participant P as fpolicy_av_linux.py
        participant B as background pool (bg_workers)
        participant M as CIFS mount scan$
        participant K as clamd UNIX socket
    end
    participant R as Redis/Valkey
    U->>S: SMB2 CREATE big_eicar.bin (150 MB)
    S->>F: open event
    F->>P: SCREEN_REQ SMB_OPEN
    P->>M: stat() - 150 MB
    P->>R: GET verdict:key
    alt verdict already known
        R-->>P: 1:signature
        P-->>F: NotfResp 2 - denied even though large
    else unknown
        R-->>P: nil
        P-->>F: NotfResp 1 at once - no risk of the 20 s timeout
        F-->>S: continue
        S-->>U: CREATE STATUS_SUCCESS - user can read the file now
        P->>B: submit (de-duplicated per file version)
        B->>M: os.open()
        B->>K: zFILDES, then the descriptor - no StreamMaxLength cap
        K->>M: read the whole file (MaxFileSize 2000M, MaxScanTime 10 min)
        K-->>B: FOUND
        B->>R: SET verdict:key 1:signature EX ttl
        B->>B: log INFECTED (large) - next open denied
    end
    U->>S: second open of big_eicar.bin
    S->>F: open event
    F->>P: SCREEN_REQ
    P->>R: GET verdict:key
    R-->>P: 1:signature
    P-->>F: NotfResp 2
    S-->>U: Access denied
```

### 13.5 Write and close

```mermaid
sequenceDiagram
    autonumber
    actor U as Notepad on a PC
    participant S as cache SVM SMB :445
    participant F as FPolicy engine
    box rgb(255,244,229) Scanner host
        participant P as fpolicy_av_linux.py
        participant B as background pool
        participant K as clamd
    end
    participant R as Redis/Valkey
    participant O as origin (RAL)
    U->>S: SMB2 CREATE (save, overwrite)
    S->>F: SMB_OPEN screened - old content, allowed
    U->>S: SMB2 WRITE (not screened)
    alt write-around cache
        S->>O: RAL remote write, committed at the origin before the ack
    else write-back cache
        S->>S: commit at the cache, dirty data
    end
    S-->>U: WRITE ok
    U->>S: SMB2 CLOSE
    S->>F: close-with-modification
    F->>P: SCREEN_REQ SMB_CLOSE
    P-->>F: NotfResp 1 at once
    S-->>U: CLOSE ok
    opt write-back
        S->>O: flush dirty data on SMB CLOSE
    end
    P->>B: background scan (new size and mtime, so a new key)
    B->>K: zFILDES + descriptor
    K-->>B: OK or FOUND
    B->>R: SET verdict:new-key
    Note over U,R: The bytes are already stored - only the next open is protected
```

### 13.6 Verdict cache failover (Sentinel)

```mermaid
sequenceDiagram
    autonumber
    box rgb(255,244,229) Scanners
        participant P1 as scanner-1 + sentinel-3
        participant P2 as scanner-2
    end
    box rgb(255,240,235) Cache
        participant C1 as cache-1 primary + sentinel-1
        participant C2 as cache-2 replica + sentinel-2
    end
    P1->>C1: SENTINEL get-master-addr-by-name fpolicy-cache (26379)
    C1-->>P1: cache-1 6379
    P1->>C1: GET / SET verdict:... (6379)
    C1->>C2: replication stream
    Note over C1: cache-1 fails
    P1->>C1: GET times out after 0.5 s
    P1->>P1: circuit breaker - local LRU only, opens still scanned
    C2->>C2: sentinels see cache-1 down (5 s), quorum 2 of 3
    C2->>C2: promoted to primary (Sentinel rewrites the monitor line in place)
    P1->>C2: background reconnect after 30 s - Sentinel returns cache-2
    P2->>C2: same
    Note over P1,C2: verdicts written only locally during the gap are not shared - they get rescanned once elsewhere
```

### 13.7 Formats

**`FILDES` (fdpass) on the `clamd` UNIX socket**

| Direction | What |
|-----------|------|
| → | `zFILDES\0` (`send`) |
| → | `sendmsg()` with 1 dummy byte and ancillary `SOL_SOCKET / SCM_RIGHTS` carrying one file descriptor |
| ← | `fd[<n>]: OK\0` or `fd[<n>]: <signature> FOUND\0` |

Sending the command and the descriptor in the same message makes clamd answer
`PROTOCOL ERROR: ancillary data sent without FILDES`.

**`INSTREAM` fallback:** `zINSTREAM\0`, then for each chunk of up to 64 KiB a 4-byte big-endian length plus data, then
`00 00 00 00`. Reply: `stream: OK\0` or `stream: <sig> FOUND\0`.

**Verdict cache entry**

```text
key    verdict:/mnt/fpolicy-av/svm1/av_wa_cache/eicar.txt|70|1793258938000000000|ClamAV 1.5.4/27800
value  1:Lab.EICAR-Test-File.UNOFFICIAL        TTL 86400 s
```

**CIFS mount (`/etc/fstab` managed block)**

```text
# >>> fpolicy-av scan$ mounts (managed by fpolicy-av wizard) >>>
//10.0.1.50/scan$	/mnt/fpolicy-av/svm1	cifs	ro,vers=3.1.1,credentials=/etc/fpolicy-av/creds/svm1.cred,uid=fpolicy-av,gid=fpolicy-av,file_mode=0440,dir_mode=0550,cache=none,actimeo=0,noserverino,_netdev,nofail,x-systemd.mount-timeout=30s	0	0
# <<< fpolicy-av scan$ mounts <<<
```

**Cache managed block (primary)**

```text
# >>> fpolicy-av verdict cache (managed by fpolicy-av wizard) >>>
bind 127.0.0.1 10.0.2.10
protected-mode yes
port 6379
maxmemory 2gb
maxmemory-policy allkeys-lru
save ""
save 3600 1
save 300 100
save 60 10000
appendonly no
# <<< fpolicy-av verdict cache <<<
```

Authentication directives are also part of the block (not shown). `save ""` clears the package's save points first; one pair per line works on Redis 6 (22.04), Redis 7 and Valkey.

**Sentinel managed block**

```text
# >>> fpolicy-av sentinel (managed by fpolicy-av wizard) >>>
bind 127.0.0.1 10.0.2.10
port 26379
sentinel monitor fpolicy-cache 10.0.2.10 6379 2
sentinel down-after-milliseconds fpolicy-cache 5000
sentinel failover-timeout fpolicy-cache 60000
sentinel parallel-syncs fpolicy-cache 1
# <<< fpolicy-av sentinel <<<
```

Authentication directives are also part of this block (not shown). Sentinel rewrites this file while it runs: it updates lines in place (for example the `monitor` line after a
failover) and appends what it discovers after `# Generated by CONFIG REWRITE`. A wizard re-run replaces only the
marked block.

**`STATS` log line (every 5 minutes)**

```text
STATS   last 300 s: screens=1834 allow=1820 deny=3 undecided=0 unmapped=0 scans_sync=212 scans_bg=40 deadline=0 large=6 | bg running=1 queued=0 | cache hits local=1410 shared=190 misses=234 (valkey sentinel ..., connected) | sig=ClamAV 1.5.4/27800
```

**Timers**

| Component | Setting | Value |
|-----------|---------|-------|
| ONTAP FPolicy engine | cancel / abort request | 20 s / 40 s |
| Scanner | sync limit / sync deadline | 1-100 MB / 5-19 s (default 15) |
| Scanner | shared-cache socket / connect timeout | 0.5 s / 0.5 s, no retries |
| Scanner | cache reconnect interval | 30 s (background) |
| Scanner | clamd version re-check | 5 min (30 s while unknown) |
| Scanner | local LRU size | 50 000 verdicts |
| Scanner | background scan timeout | 900 s |
| clamd | StreamMaxLength / MaxFileSize / MaxScanSize / MaxScanTime | 100M / 2000M / 2000M / 600 s |
| Cache | verdict TTL | 86 400 s (wizard) |
| Sentinel | down-after / failover-timeout | 5 s / 60 s |
| fstab | mount timeout | 30 s (`nofail`) |

---

## 14. FAQ

Questions asked while the pilot was built, reviewed and deployed. Replace values in <angle brackets> with your own.

### 14.1 Design and components

**Q1. Does the setup install ClamAV too?**

Yes. There are two wizards. `setup_scanner.py`, for scanner hosts, installs and sets up ClamAV completely:

- **Packages:** `clamav`, `clamav-daemon`, `clamav-freshclam`, `clamdscan`, from the Ubuntu repositories.
- **clamd configuration:** local socket, file-size limits, the VERSION command, and the systemd and AppArmor settings Ubuntu needs.
- **Signatures:** the official ones with `freshclam` if you say yes, plus the EICAR test signature.
- **Test:** starts `clamd` and checks it detects an EICAR file, by fdpass and by INSTREAM.

`setup_cache.py` only installs the shared cache: Redis or Valkey, and Sentinel.

That is with the `clamav` engine, the default. With a third-party engine (6.4), nothing antivirus is installed on the scanner.

**Q2. Can I install only the scanner, without any cache or Sentinel?**

Yes. Run only `setup_scanner.py` and answer **No** to "Use a shared Redis/Valkey verdict cache?".

- **What you get:** each scanner keeps its own verdicts in memory, up to 50,000.
- **What you give up:** verdicts aren't shared between scanners (a file can be scanned once per scanner) and they're lost when the service restarts.
- With a single scanner, nothing else is lost.

**Q3. Is Sentinel the quorum keeper that passes traffic to the other cache when one goes down?**

It keeps the quorum, but it doesn't pass traffic on. It only tells clients which node is the primary.

1. The scanners ask a Sentinel which node is the primary, then connect to that node directly.
2. The Sentinels watch the primary. If enough of them (the quorum, 2 of 3) agree it has been down for more than 5 s, they promote the replica.
3. The scanners notice the failure within 0.5 s and carry on with their local memory. They ask a Sentinel again every 30 s and reconnect to the new primary.

You need 3 Sentinels, so that losing one machine still leaves a majority. With two cache nodes, the third Sentinel runs on a scanner (the cache wizard's `sentinel` role).

**Q4. Is the Sentinel the "quorum machine"?**

No: Sentinel is a small process, not a dedicated machine. The quorum is the group of Sentinels. Here there are three (one on each cache node and one on a scanner), and 2 must agree the primary is down before the replica is promoted.

**Q5. If both cache nodes go down, does the FPolicy server fall back to its log?**

It falls back to its **in-memory verdict cache**, the same as running without a shared cache. It doesn't read the log.

- Opens are never blocked or slowed down by the cache outage; files just get scanned more often.
- The scanner retries the shared cache every 30 s and reconnects by itself.

**Q6. Who is the Sentinel primary in my deployment?**

There's no Sentinel primary: the Sentinels are equals, and only pick a leader for the moment it takes to run a failover. What they track is the **data primary**, the cache node that receives the writes. To see which one it is, on any cache node:

```
export REDISCLI_AUTH='<cache password>'
valkey-cli --no-auth-warning -p 26379 sentinel get-master-addr-by-name fpolicy-cache
```

**Q7. In the scanner wizard, what does "connect directly or through Sentinel" mean?**

It's how the scanner finds the cache primary.

- **Direct:** the scanner always uses one fixed address (the primary's IP, port 6379). If that node fails and the replica is promoted, the scanner keeps using the old address. The shared cache then stops working until you change the configuration, and the scanner carries on with its own in-memory verdicts (not its log). If the old primary comes back, it rejoins as a read-only replica, so the scanner still can't write to it.
- **Through Sentinel:** the scanner asks the Sentinels for the current primary and connects to it. After a failover (5–10 s) it follows the new primary by itself. Verdicts already replicated are still there.

With a primary, a replica and Sentinels, choose **sentinel** and list all three Sentinels: `<cache1-ip>:26379,<cache2-ip>:26379,<scanner-ip>:26379`, with the monitored name `fpolicy-cache`.

**Q8. In which order do I install the cache nodes and the scanner?**

1. Cache node 1: `setup_cache.py`, role `primary`, with Sentinel.
2. Cache node 2: `setup_cache.py`, role `replica` (pointing at node 1), with Sentinel.
3. Scanner: `setup_cache.py`, role `sentinel` (the third Sentinel).
4. Scanner: `setup_scanner.py`, cache through Sentinel.

The order isn't strict. If you ran `setup_scanner.py` first:

- **The scanner's IP is already in the Sentinel list:** just install its Sentinel afterwards. The scanner picks it up by itself.
- **It isn't:** install the Sentinel, add `<scanner-ip>:26379` to the `sentinel =` line of `/etc/fpolicy-av/scanner.conf`, then run `sudo systemctl restart fpolicy-av`.

Use the same cache password everywhere.

**Q9. The first node is the primary. Should the second be the replica, with Sentinel too?**

Yes. On the second node run `sudo python3 setup_cache.py` and answer:

- **Role:** `replica`
- **Primary host:** the first node's private IP
- **Password:** the same as on the primary
- **"Also run Sentinel":** yes, monitoring the primary's IP, with name `fpolicy-cache` and quorum `2`

If you answered "no" to Sentinel on the primary, re-run the wizard there and say yes.

**Q10. What is "Configure the data node"?**

A **data node** is a cache node that stores the verdicts: the primary or the replica. A Sentinel-only host stores no data, so the wizard skips this step there. The step:

1. **Writes a managed block** at the end of `valkey.conf`:

    - `bind` (localhost plus the node's IP), `port 6379`, `protected-mode`;
    - `maxmemory` with `allkeys-lru`, so the oldest verdicts are dropped when memory is full;
    - `requirepass` and `masterauth` (the password);
    - persistence (RDB snapshots by default);
    - on the replica only, `replicaof <primary-ip> 6379`.

2. **Restarts** `valkey-server` and waits for it to answer PING.
3. **Checks the result:** on the primary, a write/read test; on the replica, it waits up to 60 s for the replication link to come up.

**Q11. Does the wizard ask whether to install ClamAV or to connect another engine, like Trend Micro?**

Yes. The first question of `setup_scanner.py` is the antivirus engine (section 6.4):

- `clamav` (the default) installs ClamAV on the scanner, as in earlier versions;
- `icap`, `http` and `plugin` connect an engine that runs elsewhere, or that a vendor SDK reaches;
- `trendmicro` is the plugin preset for Trend Vision One File Security.

Trend's classic NetApp integration (Vscan through the ONTAP AV Connector) is driven by ONTAP Vscan, not by this scanner, and doesn't apply at the cache. A Trend Micro product reached over ICAP, or Vision One through its SDK, does work with the scanner.

**Q12. What does it take to point the scanner at an ICAP server, a vendor SDK or an API instead of ClamAV?**

Kit 4.0 does it: choose `icap`, `http` or `plugin`. The wizard:

1. asks for the connection settings;
2. writes `[engine]` and the engine's section to `scanner.conf`;
3. stores an API key in `/etc/fpolicy-av/engine.secret`;
4. tests the engine with an EICAR and a clean file.

Settings can be left blank and finished later (`ENGINE-SETUP.txt`). On the server side, `fpav_engines.py` holds the ICAP, HTTP and plugin clients. Section 6.4 lists every field.

### 14.2 ONTAP and FSx for ONTAP

**Q13. Why `vserver cifs share modify -share-name scan$ -vscan-fileop-profile no-scan`?**

It makes ONTAP's built-in antivirus (Vscan) ignore every file access made through `scan$`. The scanner reads every file it checks through that share. If Vscan is on for the SVM, now or later, each of those reads would also trigger Vscan:

- **Mandatory scanning with no Vscan server connected:** ONTAP refuses the open, so the scanner can't read any file and every decision falls back to the fail mode.
- **A partner engine connected:** every file is scanned twice, which adds load and makes users' opens slower.

- `scan$` points at `/`, so it reaches every volume, including ordinary volumes where Vscan does apply.
- The setting has no effect on FPolicy. The scanner's reads don't trigger FPolicy because `scan$` isn't in the policy scope.
- A `no-scan` share bypasses Vscan, so only the scanner's service account should have access to it, read-only. The wizard prints the commands for that.

**Q14. "? scan$ share name [scan$]": is that the share at the root of the SMB server?**

Nearly. That question only asks for the share's **name**. The **path** is the next question:

```
? scan$ share name [scan$]:                          <- name of the hidden share
? scan$ share path in the SVM namespace [/]:         <- where it points (/ = namespace root)
```

Both must match what you created on ONTAP (`vserver cifs share create -vserver <svm> -share-name scan$ -path /`). With the defaults, press Enter twice. If the path isn't `/`, every watched share must sit under it; the wizard refuses any share outside it.

```
vserver cifs share show -vserver <svm> -share-name scan$ -fields path
```

**Q15. "FPolicy connects from data LIFs whose service policy includes data-fpolicy-client": on FSx I can't change service policies.**

You most likely don't need to: check it rather than change it.

- ONTAP opens the FPolicy connection to the scanner (TCP 9898), from the SVM's data LIFs, one connection per node.
- Since ONTAP 9.8, a data LIF can do this only if its service policy includes `data-fpolicy-client`.
- The connection arrives from a data LIF IP. That's the address to allow in the scanner's security group and in `allowed_clients`.

```
network interface show -vserver <svm> -fields address,service-policy
network interface service-policy show -vserver <svm> -policy <policy from above>
```

If `data-fpolicy-client` is missing, open an AWS Support case (fsxadmin can't edit LIFs). Two checks prove the connection works: `vserver fpolicy show-engine -vserver <svm>` shows `connected` for every node, and the scanner log shows `FPolicy client connected from <IP>`.

**Q16. Which ONTAP commands do I need for FPolicy?**

The scanner wizard saves the exact commands for your answers in `/etc/fpolicy-av/ontap-commands.txt` (`sudo cat` it). The general form, for SVM `<svm>` and scanner `<scanner-ip>`, run on the FSx CLI (`ssh fsxadmin@<management endpoint>`):

**1. scan$** (before the scanner's mount step):

```
vserver cifs share create -vserver <svm> -share-name scan$ -path /
vserver cifs share access-control delete -vserver <svm> -share scan$ -user-or-group Everyone
vserver cifs share access-control create -vserver <svm> -share scan$ -user-or-group "<DOMAIN>\<svc_account>" -permission Read
vserver cifs share modify -vserver <svm> -share-name scan$ -vscan-fileop-profile no-scan
```

**2. FPolicy** (after the scanner is running):

```
vserver fpolicy policy external-engine create -vserver <svm> -engine-name av_engine -primary-servers <scanner-ip> -port 9898 -extern-engine-type synchronous -ssl-option no-auth -extern-engine-format xml
vserver fpolicy policy event create -vserver <svm> -event-name av_open -protocol cifs -file-operations open -filters exclude-directory
vserver fpolicy policy event create -vserver <svm> -event-name av_close -protocol cifs -file-operations close -filters close-with-modification,exclude-directory
vserver fpolicy policy create -vserver <svm> -policy-name av_pol -events av_open,av_close -engine av_engine -is-mandatory false
vserver fpolicy policy scope create -vserver <svm> -policy-name av_pol -shares-to-include <share1>,<share2>
vserver fpolicy enable -vserver <svm> -policy-name av_pol -sequence-number 1
```

- `-shares-to-include`: the user-facing shares in the `[shares]` section of `scanner.conf`. Never `scan$`.
- `-is-mandatory false` matches fail mode "open"; use `true` for "closed".
- With several scanners, list all their IPs in `-primary-servers`.

**3. Check:**

```
vserver fpolicy show-engine -vserver <svm>          # connected
vserver fpolicy show -vserver <svm>
network interface show -vserver <svm> -fields address,service-policy
```

In AWS, the scanner's security group needs inbound TCP 9898 from the FSx data LIF IPs, or from the FSx security group.

**Q17. My shares (test, vol1) don't appear in /mnt/fpolicy-av, only one folder does.**

That's expected. The wizard mounts only `scan$`, once per SVM, at `/mnt/fpolicy-av/<svm>`. Because `scan$` points at `/`, the shares appear as folders inside it at their namespace path; for example, `vol1` at `/vol1` is read at `/mnt/fpolicy-av/<svm>/vol1`. Check with `sudo` (only root and `fpolicy-av` can read the mount):

```
findmnt -t cifs
sudo ls -la /mnt/fpolicy-av/<svm>
sudo sed -n '/^\[shares\]/,$p' /etc/fpolicy-av/scanner.conf
```

If a folder is missing, the path you gave for that share doesn't match its real path. Check it on ONTAP (`vserver cifs share show -vserver <svm> -fields path`), then fix it in one of two ways:

- re-run the wizard, which offers your previous answers as defaults;
- or edit `[shares]` in `scanner.conf` and restart the service.

Confirm with `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check`.

**Q18. Should I mount the watched shares myself under /mnt/fpolicy-av?**

No. The watched shares are in the FPolicy scope: if the scanner read files through them, each of its own reads would trigger a screen request to itself. Every open would then wait until the deadline and be answered by the fail mode. The scanner reads only through `scan$`, which is outside the scope.

If you really want one mount per volume, create extra hidden shares outside the scope (for example `scan_vol1$` with `-vscan-fileop-profile no-scan`, read-only for the service account). Mount them with the wizard's options (`ro,vers=3.1.1,credentials=/etc/fpolicy-av/creds/<svm>.cred,uid=fpolicy-av,gid=fpolicy-av,file_mode=0440,dir_mode=0550,cache=none,actimeo=0,noserverino`) and point `[shares]` at them.

**Q19. To test, do I have to emulate a client from a separate EC2 instance?**

You need an SMB client that opens files through a watched share, but it doesn't have to be a new instance. A Windows instance or your own PC is the most realistic; another Linux host, or the scanner itself with a separate client mount, also works.

**Windows:**

1. Map the share: `net use Z: \\<SVM SMB endpoint>\<share>`.
2. Open a file: the log shows `ALLOW ... clean`.
3. Save the EICAR line as `Z:\eicar.txt`: the log shows `INFECTED (close)`.
4. Open it again: "Access denied", and the log shows `DENY`.

Disable Defender real-time protection, or add an exclusion, first; otherwise it deletes the test file before it reaches the share.

**Linux:**

```
sudo mkdir -p /mnt/testclient
sudo mount -t cifs '//<SVM SMB endpoint>/<share>' /mnt/testclient -o vers=3.1.1,cache=none,username=<user>,domain=<DOMAIN>
echo hello | sudo tee /mnt/testclient/clean.txt && sudo cat /mnt/testclient/clean.txt      # allowed
printf '%s\n' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee /mnt/testclient/eicar.txt
sleep 3; sudo cat /mnt/testclient/eicar.txt                                                  # Permission denied
```

Never use `scan$` or `/mnt/fpolicy-av` as the test client. Use `cache=none`, or the reopen may never reach ONTAP.

### 14.3 Verdicts and cache behaviour

**Q20. Once a file is detected as infected, is the FPolicy server the one that blocks access?**

The FPolicy server decides; ONTAP does the blocking. On every open, ONTAP asks the server, the server answers "deny" for an infected file, and ONTAP refuses the open. The file stays on the volume: nothing is moved or deleted.

**Q21. Does the server deny because it finds the file as INFECTED in its log?**

No: the log is only a record. The deny comes from the **verdict cache**, which is the scanner's in-memory store, plus Redis/Valkey if configured. It's keyed by path, size, modification time and signature version. Without a cached verdict, the file is scanned again.

**Q22. Isn't the scanner's in-memory store the /var/log/fpolicy-av/fpolicy_av.log file?**

No. The in-memory store is RAM inside the running `fpolicy-av` process: up to 50,000 verdicts, cleared when the service restarts. The log file is written for people, and the server never reads it back.

**Q23. If there's no verdict for a file, is it scanned again?**

Yes. On a cache miss the file is scanned and the result stored.

- **Up to the sync limit (default 100 MB):** the scan happens while the open waits. If it isn't done by the deadline (default 15 s), the fail mode answers and the scan finishes in the background.
- **Over the limit:** the open is allowed at once and the file is scanned in the background.

**Q24. Large files: what if I open one twice before its scan finishes, or its verdict falls out of the cache? And how many verdicts does the cache node hold?**

- **Second open before the scan finishes:** also allowed, since there's no verdict yet. The file is still scanned only once.
- **Verdict dropped:** the process starts again, so the next open is allowed and the file rescanned. That happens when the verdict is evicted, the service restarts, or the signature version changes. With a shared cache, the scanner checks Redis/Valkey first, so dropping out of local memory alone doesn't restart it.
- **On the cache node:** no fixed count. The limit is the memory cap set in the wizard (default: a quarter of the RAM). Each verdict takes a few hundred bytes, so 1 GB holds several million. When the node is full, the least recently used verdicts are dropped, and each one also expires after its TTL (24 h by default). The 50,000 local entries still sit in front as a fast first layer.

**Q25. Is the 24-hour TTL the same behaviour as Trend Micro's?**

Not exactly. With Vscan and a partner engine, ONTAP keeps its own per-file "scanned" status. That status is reset when the file changes, when the Vscan configuration changes, or when the engine reports new definitions; there's no fixed timer. This scanner is similar for changed files and new ClamAV signatures, which both change the key. The 24 h TTL is an extra, configurable safety net on the shared cache. Check the exact Vscan behaviour in the ONTAP documentation or with the vendor.

**Q26. Why is the 24-hour TTL a safety net, if a modified file gets a new key anyway?**

A modified file doesn't need it. The TTL covers cases where the key stays the same but the verdict should change:

1. **Content changed without changing the key:** a file rewritten with the same size and its modification time reset.
2. **New signatures that don't change the version string:** for example, only the lab signature loaded.
3. **Housekeeping:** entries for deleted or renamed files expire.

> The TTL applies only to the shared Redis/Valkey cache. The local in-memory cache has no TTL. Adding one is a small change that has been noted but not made.

**Q27. If content changes without changing the key, wouldn't the atime show it?**

No, atime is the wrong signal:

- it is the last *access* time, updated on reads;
- it's often turned off for performance;
- SMB clients can set it.

The better signal is **ctime** (ChangeTime in SMB), which the file system updates on every write and metadata change.

The gap is also smaller than it looks. A write through a watched share ends with a close-with-modification, which triggers a rescan that overwrites the verdict. The remaining risk is a change made outside the FPolicy scope: on the origin, over NFS, or through an unwatched share.

**Q28. Would adding the ctime to the cache key close that gap?**

Mostly yes.

- **Why it works:** ctime moves with every change and normal file calls can't set it. Putting the modification time back is itself a change, so it moves the ctime. FlexCache serves the origin's attributes, so changes made at the origin show too. It costs nothing: the scanner reads the attributes anyway.
- **Caveat:** on Windows, low-level APIs can set ChangeTime. Whether ONTAP accepts that from an SMB client needs a lab test (compare `stat` before and after resetting the write time).
- **Side effects:** metadata-only changes also cause one rescan, and every file is rescanned once when the key format changes.
- **What it doesn't fix:** new signatures that don't change ClamAV's version string. That case needs a TTL on the local cache.

Both changes are noted; neither is in the kit yet.

### 14.4 Logs and monitoring

**Q29. Without a cache, where can I tail the SMB operations on a file and ClamAV's decisions?**

Logging is the same with or without a cache. There are three places to look.

1. **The scanner's decisions**, with the ClamAV verdict, file, client IP and timing:

```
sudo tail -f /var/log/fpolicy-av/fpolicy_av.log        # or: journalctl -u fpolicy-av -f
```

2. **ClamAV's own log**, `/var/log/clamav/clamav.log`: detections only, and no file names (with fdpass, clamd only receives a file handle).
3. **Every SMB operation:** the scanner only sees opens and closes of modified files.

    - For the full request ONTAP sent, set `raw_dump = 100000` in `scanner.conf`, restart, and tail `fpolicy_av_raw.log`.
    - For reads, writes, renames, deletes and permission changes, use ONTAP native auditing (`vserver audit create ... -events file-ops`), with SACLs on the folders you want to watch.

**Q30. How big can the log get, how many rows does it hold, and does it rotate?**

- **No row limit.** Lines are about 150–250 bytes each; about 1 million opens a day is roughly 200 MB a day.
- **Rotates automatically** (`/etc/logrotate.d/fpolicy-av`): weekly, with 8 compressed copies kept (about two months), copy-and-truncate, so no restart is needed. To also rotate by size, add `maxsize 100M` inside the braces.
- **"cached local, 2 ms"** is the verdict cache, not the log: the answer came from memory, 2 ms after ONTAP asked. That cache holds 50,000 verdicts; raise it with `local_entries = 200000` under `[cache]` in `scanner.conf`.

**Q31. Does the journal rotate as well?**

Yes, on its own, by size: by default up to 10% of the file system, capped at 4 GB, with the oldest entries deleted first and no time limit. It's shared by all services and rate-limited (10,000 lines per service per 30 s by default), so the log file, not the journal, is the complete record.

```
journalctl --disk-usage
sudo journalctl --vacuum-size=500M      # or --vacuum-time=2weeks
```

For permanent limits, set `SystemMaxUse` and `MaxRetentionSec` in `/etc/systemd/journald.conf.d/`.

**Q32. Where are the rotated logs and the history?**

Next to the current file in `/var/log/fpolicy-av/`: `.log.1`, then `.log.2.gz` to `.log.8.gz`.

```
sudo ls -la /var/log/fpolicy-av/
sudo zgrep 'DENY' /var/log/fpolicy-av/fpolicy_av.log*            # all weeks
sudo zgrep -h 'eicar.txt' /var/log/fpolicy-av/fpolicy_av.log* | sort
journalctl -u fpolicy-av --since "2026-11-01 08:00" --until "2026-11-01 18:00"
```

Other logs: `/var/log/clamav/clamav.log*` (clamd), `/var/log/clamav/freshclam.log*` (signature updates), `/var/log/fpolicy-av-setup/` (one transcript per wizard run).

**Q33. `ll` shows 1080352 for the log. How much is that?**

1,080,352 bytes is about 1 MB (1.03 MiB), roughly 4,000–7,000 log lines. Use `sudo wc -l` for the exact line count and `ls -lh` or `du -sh` for readable sizes.

**Q34. Where do I tail to see if a file gets infected?**

On every scanner (ONTAP spreads requests across them):

```
sudo tail -f /var/log/fpolicy-av/fpolicy_av.log | grep -E 'DENY|INFECTED'
```

- `DENY SMB_OPEN ... [<signature> via clamav-fdpass ...] client=<ip>`: found while the open waited.
- `DENY ... [<signature>, cached local|shared ...]`: refused from a stored verdict.
- `INFECTED (close|large|deadline) ...`: found by a background scan; the next open is denied.

`/var/log/clamav/clamav.log` also shows a `FOUND` line for each detection.

**Q35. How do I know whether the scanner is running?**

A `STATS` line every 5 minutes in `fpolicy_av.log` means the service is up. `screens=0` means ONTAP sent no requests in that window: either no file was opened on a watched share, or FPolicy isn't configured or connected yet. The `screens=3` seen right after install comes from the wizard's self-test.

```
systemctl status fpolicy-av --no-pager
sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check
sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --selftest
# ONTAP:
vserver fpolicy show-engine -vserver <svm>          # the scanner must be "connected"
```

### 14.5 Valkey / Sentinel checks

**Q36. Why do I have to export a password, when the check was supposed to answer NOAUTH?**

`NOAUTH Authentication required` is Valkey's answer to a client that connects *without* the password. Expecting NOAUTH from `valkey-cli -p 26379 ping` was a test proving the password is enforced; it isn't a "no password" setting. The cache nodes and the Sentinels all require the password, so every check has to send it.

```
export REDISCLI_AUTH='<cache password>'     # valkey-cli sends it; it stays off the command line
alias vc='valkey-cli --no-auth-warning'
# ... checks ...
unset REDISCLI_AUTH
```

> On Ubuntu 24.04 (Valkey 7.2), `valkey-cli` reads `REDISCLI_AUTH` and ignores `VALKEYCLI_AUTH`.

**Q37. What do I run in Valkey to check replication?**

On the replica:

```
vc info replication | grep -E 'role|master_host|master_link_status'
vc -h <primary-ip> -p 6379 ping          # PONG = path and password OK; timeout = security group; WRONGPASS = password
```

On the primary:

```
vc info replication | grep -E 'role|connected_slaves|slave0'
```

**Q38. How do I see that the Sentinels and the quorum are fine, and which node is the primary?**

```
vc -p 26379 sentinel ckquorum fpolicy-cache                  # OK 3 usable Sentinels ...
vc -p 26379 sentinel get-master-addr-by-name fpolicy-cache   # current primary
vc -p 26379 sentinel master fpolicy-cache   | paste - - | grep -wE '^(ip|flags|num-slaves|num-other-sentinels|quorum)'
vc -p 26379 sentinel replicas fpolicy-cache | paste - - | grep -wE '^(ip|flags|master-link-status)'
vc -p 26379 sentinel sentinels fpolicy-cache | paste - - | grep -wE '^(ip|flags)'
```

Healthy means: the primary's flags are `master`, `num-other-sentinels` is 2, and the replica shows `master-link-status ok`.

**Q39. How do I make sure verdicts are written into the cache?**

On the primary (or from the scanner with `-h <primary-ip>`):

```
vc info keyspace                                         # db0:keys=N grows as files are scanned
vc --scan --pattern 'verdict:*' | wc -l
vc --scan --pattern 'verdict:*' | head -5                # verdict:<path>|<size>|<mtime_ns>|<ClamAV version>
vc get "$(vc --scan --pattern 'verdict:*' | head -1)"    # "0:" clean, "1:<signature>" infected
vc ttl "$(vc --scan --pattern 'verdict:*' | head -1)"    # seconds left (86400 at most)
```

The replica should show the same count. To watch writes live (briefly; it slows the server), run `vc monitor | grep -E '"(SET|GET)" "verdict:'`. Each line starts with the client address, so you can see which scanner wrote it.

**Q40. Where does each scanner write its verdicts?**

All scanners write to the **current primary**, which they find through the Sentinels; the replica only gets copies.

```
# on the primary: connected clients
vc client list | grep -oE 'addr=[0-9.]+' | sort | uniq -c
# on each scanner
sudo ss -tn state established '( dport = :6379 or dport = :26379 )'
sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check
sudo grep -E 'verdict cache|cached shared' /var/log/fpolicy-av/fpolicy_av.log | tail
```

A decision marked `cached shared` came from Valkey; `cached local` came from the scanner's own memory.

**Q41. Where can I see the current cache password?**

In the configuration files, readable with `sudo`:

```
# cache nodes
sudo grep -E '^(requirepass|masterauth)' /etc/valkey/valkey.conf
sudo grep -E '^(requirepass|sentinel auth-pass)' /etc/valkey/sentinel.conf
# scanner
sudo grep '^password' /etc/fpolicy-av/scanner.conf
```

It isn't kept in `wizard-answers.json`, and it's masked in the install logs. A `user default ... #<hash>` line in `sentinel.conf` holds only a hash.

**Q42. `vc info keyspace` on the scanner says "Connection refused" on 127.0.0.1:6379.**

That's expected: the scanner runs only a Sentinel (port 26379), not a data node. Point the command at the primary:

```
P=$(vc -p 26379 sentinel get-master-addr-by-name fpolicy-cache | head -1); echo "primary: $P"
vc -h $P info keyspace
```

### 14.6 Troubleshooting the deployment

**Q43. setup_cache.py shows WARN on "Configure Sentinel" (first node) and on "Configure the data node" (second node). Is that OK?**

- **Sentinel WARN on the first node:** expected. It was the only Sentinel at the time, so there was no quorum yet.
- **Data node WARN on the replica:** the replication link wasn't up within 60 s. That's either slow first sync, or the replica can't reach the primary on TCP 6379 or log in to it. Check `master_link_status` (Q37).

**Q44. The scanner log shows "No master found for 'fpolicy-cache'", "Connection refused" and "AUTH <password> called without any password configured". (fixed in kit 3.0.1)**

The scanner couldn't use any Sentinel, so it ran on its local cache only (scanning still worked).

- **Connection refused** on an address: no Sentinel is listening there. It isn't installed yet, isn't running, or doesn't listen on that IP.
- **"AUTH ... called without any password configured"**: that Sentinel has no password, but the scanner sends one.

**Root cause** (Valkey, and Redis 7 on Ubuntu 24.04): installing the package starts Sentinel once with its stock configuration. Sentinel then saves a `user default on nopass ...` line in `sentinel.conf`, which overrides the `requirepass` the wizard adds. That's why `grep -c '^requirepass'` shows 1 and the Sentinel still has no password.

**Fix on every Sentinel host** (kit 3.0.1's `setup_cache.py` does this itself and checks the result):

```
sudo grep -n '^user default' /etc/valkey/sentinel.conf     # a "nopass" line
sudo sed -i '/^user default /d' /etc/valkey/sentinel.conf
sudo systemctl restart valkey-sentinel
valkey-cli -p 26379 ping                                    # must now answer NOAUTH
```

The scanner reconnects by itself within about 30 s (`verdict cache connected: ...` in its log).

> Kit 3.0 and earlier also wrote the cache password into this log message, in clear text. Kit 3.0.1's `fpolicy_av_linux.py` masks it. After updating, change the cache password and remove or rotate the old logs.

**Q45. I hadn't done the FPolicy configuration on ONTAP yet. What do I need?**

The commands in Q16, or the file the wizard saved: `sudo cat /etc/fpolicy-av/ontap-commands.txt`. Then check that `vserver fpolicy show-engine` shows the scanner connected, and open a file on a watched share: an `ALLOW SMB_OPEN` line appears in the log.

### 14.7 Testing

**Q46. How do I run two test scripts in parallel instead of one after the other?**

Replace `&&` with `&` and add `wait`:

```
./script.sh /mnt/testclient/ 1000 256 > run_testclient.log 2>&1 & p1=$!
./script.sh /mnt/vol1/       1000 512 > run_vol1.log       2>&1 & p2=$!
wait $p1; r1=$?; wait $p2; r2=$?
echo "testclient exit=$r1  vol1 exit=$r2"
```

`&&` runs the second command only after the first succeeds. `&` starts both, and `wait` holds the prompt until both finish.

### 14.8 Third-party engines (kit 4.0)

**Q47. Which engine should I choose?**

- **ClamAV** if you want everything on the scanners, with no other product. It is the tested default.
- **ICAP** if your antivirus vendor offers an ICAP service. It is the most common integration point for commercial scan engines and gateways.
- **HTTP** if the vendor offers a REST file-scanning API.
- **Plugin** if the vendor only offers an SDK; `trendmicro` is the preset for Trend Vision One.

Whatever you choose, the FPolicy side (scan$, the verdict cache, fail mode, deadlines) works the same way.

**Q48. How do I connect Trend Micro?**

- **Trend Vision One File Security:** answer `trendmicro`. You need the Vision One region and an API key with the "Run file scan via SDK" permission. The wizard installs the SDK in `/opt/fpolicy-av/venv` and tests a scan.
    - Use Ubuntu 24.04 for the scanners: current SDK releases need Python 3.11 or later.
    - The plugin was written from the SDK documentation: test it with your account first (LX-13 to LX-15).
- **A Trend Micro product that offers ICAP:** answer `icap`, with the address and service name from its documentation.

**Q49. What happens when the third-party engine is down or too slow?**

The open is answered by the fail mode, exactly as when `clamd` is down: with fail mode "open" it is allowed, with "closed" it is denied, and the log shows `undecided`. There's no built-in EICAR fallback for third-party engines. A slow engine is cut off at the sync deadline (default 15 s), and the scan finishes in the background. `--check` shows whether the engine answers.

**Q50. Does a third-party engine see the file contents?**

Yes. ICAP and HTTP engines receive each scanned file over the network, and the Vision One SDK sends it to Trend's cloud service. Check that this fits your data-handling policy.

- **ICAP:** use `tls = yes`.
- **HTTP:** use an `https://` URL.

The server certificate is always verified; `ca_file` trusts a private CA or a self-signed certificate. API keys are kept in `/etc/fpolicy-av/engine.secret` (root:fpolicy-av, 0640).

**Q51. I left engine settings blank. How do I finish the set-up?**

Follow `/etc/fpolicy-av/ENGINE-SETUP.txt`:

1. fill in the fields of `[engine]` and the engine's section in `/etc/fpolicy-av/scanner.conf`;
2. run `sudo -u fpolicy-av python3 /opt/fpolicy-av/fpolicy_av_linux.py --check` until it ends with "all checks passed";
3. start the service with `sudo systemctl enable --now fpolicy-av`;
4. run `--selftest`.

You can also re-run the wizard: it offers your previous answers as defaults.

**Q52. How do I see which engine a scanner uses?**

- **The startup line** in `/var/log/fpolicy-av/fpolicy_av.log` shows `clamd=<socket>` or `engine=<engine>`, with its version.
- **Each decision** says `via clamav-fdpass`, `via icap`, `via http` or `via plugin:<name>`.
- **`--check`** has a "scanning engine" section with the connection, the version and the test scans.

---

## 15. References

- TR-4743 *FlexCache in ONTAP*, section "Auditing, FPolicy and antivirus scanning", and Best Practice 7.
- KB: [On-access scan does not occur when accessing FlexCache volume](https://kb.netapp.com/on-prem/ontap/da/NAS/NAS-KBs/On-access_scan_does_not_occur_when_accessing_FlexCache_volume)
- [FlexCache auditing and FPolicy](https://docs.netapp.com/us-en/ontap/flexcache/audit-flexcache-volumes-concept.html)
- [ONTAP antivirus (Vscan) architecture](https://docs.netapp.com/us-en/ontap/antivirus/architecture-concept.html)
- [ClamAV documentation](https://docs.clamav.net/)
- [RFC 3507: Internet Content Adaptation Protocol (ICAP)](https://www.rfc-editor.org/rfc/rfc3507)
- [Trend Vision One File Security Python SDK (visionone-filesecurity)](https://pypi.org/project/visionone-filesecurity/)
