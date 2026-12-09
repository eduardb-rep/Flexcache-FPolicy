"""ICAP backend: any antivirus engine that offers an ICAP service (RFC 3507).

Many commercial scan engines and gateways offer ICAP, and the open-source
c-icap server does too (with ClamAV behind it). The scanner sends each file to
icap://<host>:<port>/<service> and reads the verdict from the reply; the
service's ISTag is the version in the verdict cache key.
"""

from fpav_common import v_host

from .third_party import ThirdPartyBackend


def v_service(x):
    x = x.strip().lstrip("/")
    if not x or " " in x:
        return False, "enter the service name of the ICAP URL, e.g. avscan"
    return True, x


class ICAPBackend(ThirdPartyBackend):
    key = "icap"
    name = "ICAP"
    engine_type = "icap"
    title = "ICAP antivirus service (RFC 3507)"
    description = "any engine that offers ICAP: commercial scan engines, c-icap + ClamAV"
    required = ("host",)
    fields = (
        ("host", "ICAP server address (DNS name or IP)"),
        ("port", "1344 is the usual ICAP port, 11344 the usual ICAPS (TLS) port"),
        ("service", "service name: the scanner calls icap://host:port/<service>"),
        ("method", "RESPMOD (most antivirus services) or REQMOD"),
        ("tls", "yes = ICAP over TLS (ICAPS)"),
        ("ca_file", "TLS: CA file to trust for a private CA or a self-signed certificate "
                    "(blank = system CAs); the certificate is always verified"),
        ("infected_headers", "reply headers that carry the threat name, in order"),
    )

    def ask_settings(self, ui, pe, eng):
        eng["host"] = ui.ask("ICAP server (DNS name or IP)", pe.get("host", ""), v_host,
                             allow_empty=True,
                             help="The server that runs the antivirus ICAP service. The scanners "
                                  "need TCP access to it.")
        eng["port"] = ui.ask_int("ICAP port", pe.get("port", 1344), 1, 65535)
        eng["service"] = ui.ask("ICAP service name", pe.get("service", "avscan"), v_service,
                                help="The path in icap://host:port/<service>. Vendor-specific: "
                                     "for example avscan (c-icap), or the name in your engine's "
                                     "ICAP documentation.")
        eng["method"] = ui.ask_choice("ICAP method", ["respmod", "reqmod"],
                                      pe.get("method", "RESPMOD").lower(),
                                      help="RESPMOD: the file is sent as a downloaded file "
                                           "(what antivirus services usually scan). REQMOD: as "
                                           "an upload.").upper()
        tls = ui.ask_yes("Use TLS (ICAPS)?", str(pe.get("tls", "no")) == "yes")
        eng["tls"] = "yes" if tls else "no"
        eng["ca_file"] = ""
        if tls:
            eng["ca_file"] = ui.ask("CA file to trust (private CA or self-signed certificate; "
                                    "blank = system CAs)", pe.get("ca_file", ""), allow_empty=True)
        eng["infected_headers"] = pe.get("infected_headers",
                                         "X-Infection-Found, X-Violations-Found, X-Virus-ID, "
                                         "X-Virus-Name")

    def describe(self, plan):
        e = plan["engine"]
        if not e.get("host"):
            return "ICAP (server not set yet)"
        tls = " over TLS" if e.get("tls") == "yes" else ""
        return f"icap://{e['host']}:{e['port']}/{e['service']} {e['method']}{tls}"

    def engine_notes(self):
        return ["The scanners need TCP access to the ICAP port (security group / firewall).",
                "A clean file must come back as 204 (or 200 unmodified); an infected one with a "
                "threat header (X-Infection-Found, X-Virus-ID ...) or a block page. Add your "
                "engine's header to infected_headers if it uses another one.",
                "The ISTag the service reports is part of the verdict cache key: when the "
                "engine updates its signatures and changes its ISTag, files are rescanned."]
