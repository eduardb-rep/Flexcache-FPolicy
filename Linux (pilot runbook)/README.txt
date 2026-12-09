FlexCache Antivirus Scanning with ONTAP FPolicy - Pilot Runbook (Linux)
=======================================================================
Documents to share with the customer: LINUX part, kit version 4.0 (third-party engines)

Contents
  FlexCache_AV_Linux_Pilot_Runbook.html   The runbook, with a FAQ (section 14). Open it in any
                                          web browser; it works offline (diagrams included).
  FlexCache_AV_Linux_Pilot_Runbook.md     The same content in Markdown (editable source).
  SAST_Review.html                        The static-analysis (SonarQube) review for kit 4.0:
                                          what was fixed, the security hotspots to mark as Safe
                                          or Acknowledged (with a comment to paste for each), and
                                          the review points of the new engine code.
  linux-scanner-kit/                      The install wizards, the FPolicy server, the engine
                                          clients (fpav_engines.py), the scanning plugins
                                          (engines/) and the tests. Start with
                                          linux-scanner-kit/README.md; changes are in
                                          linux-scanner-kit/CHANGELOG.md.

What changed from the previous delivery (kit 3.0.1)
  The scanners can use a third-party antivirus engine instead of ClamAV:
    clamav      ClamAV on each scanner (the tested default, unchanged)
    icap        any engine with an ICAP service (RFC 3507), e.g. a commercial scan engine
    http        a REST scanning API (upload the file, JSON verdict)
    plugin      a vendor SDK called from a small Python plugin
    trendmicro  Trend Vision One File Security through its SDK (a template: test it
                with your Vision One account first)
  The wizard asks for the engine's settings, stores an API key in a root-only file, and
  tests the engine. Settings can be finished later: the service then waits, and
  /etc/fpolicy-av/ENGINE-SETUP.txt explains what to do. Runbook section 6.4 has the details.
  Copy the whole linux-scanner-kit folder to each host.

What it covers
  A pilot design for scanning files when SMB clients access data through ONTAP FlexCache
  volumes: Linux scanner hosts (for example Ubuntu on Amazon EC2, next to an FSx for NetApp
  ONTAP cache SVM) receive ONTAP FPolicy notifications, have each file scanned by an
  antivirus engine and allow or deny each open. Includes prerequisites, installation,
  operation, the test plan, pilot success criteria and a FAQ.

Important
  This is a prototype, not a NetApp-supported antivirus integration. NetApp's supported
  design for FlexCache is on-access Vscan with a partner antivirus engine at the origin,
  plus scheduled on-demand scans (TR-4743). The kit contains no third-party antivirus
  software; ICAP services, scanning APIs and the Vision One SDK are your vendors' products.

Version: 9 Dec 2026 (kit 4.0)
