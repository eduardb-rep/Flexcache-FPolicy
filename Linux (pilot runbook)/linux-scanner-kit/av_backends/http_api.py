"""HTTP backend: a REST scanning API (upload the file, read the verdict from JSON).

Fits vendors whose engine offers an HTTPS API: the scanner uploads each file
(multipart form or raw body) with an API key header, and reads the verdict,
the threat name and optionally the engine version from the JSON reply, at the
paths you configure.
"""

import re

from .third_party import ThirdPartyBackend


def v_url(x):
    x = x.strip()
    if re.fullmatch(r"https?://\S+", x):
        return True, x
    return False, "enter a URL starting with https:// (or http://)"


class HTTPBackend(ThirdPartyBackend):
    key = "http"
    name = "HTTP API"
    engine_type = "http"
    title = "REST scanning API (HTTPS upload, JSON verdict)"
    description = "a vendor's file-scanning API, mapped field by field"
    required = ("url", "verdict_path")
    key_prompt = "API key (blank if none, or to keep the stored one)"
    fields = (
        ("url", "scan endpoint (https:// recommended)"),
        ("method", "POST or PUT"),
        ("upload", "multipart (a form field) or raw (the file is the request body)"),
        ("field", "multipart: name of the form field that carries the file"),
        ("auth_header", "header that carries the API key"),
        ("auth_scheme", "text before the key in that header (Bearer, ApiKey, or blank)"),
        ("secret_file", "file holding the API key (root:fpolicy-av, mode 0640)"),
        ("verdict_path", "where the verdict is in the JSON reply, e.g. result.verdict"),
        ("infected_values", "verdict values that mean infected (add nonzero for counts)"),
        ("signature_path", "where the threat name is, e.g. result.threat_name (optional)"),
        ("version_url", "optional GET returning the engine/pattern version (cache key)"),
        ("version_path", "where the version is in that reply"),
        ("ca_file", "CA file to trust for a private CA or a self-signed certificate (blank = "
                    "system CAs); the certificate is always verified"),
    )

    def ask_settings(self, ui, pe, eng):
        eng["url"] = ui.ask("Scan URL", pe.get("url", ""), v_url, allow_empty=True,
                            help="The API endpoint that receives a file and returns a JSON "
                                 "verdict, from your vendor's API documentation.")
        eng["method"] = ui.ask_choice("HTTP method", ["post", "put"],
                                      pe.get("method", "POST").lower()).upper()
        eng["upload"] = ui.ask_choice("Upload format", ["multipart", "raw"],
                                      pe.get("upload", "multipart"))
        eng["field"] = (ui.ask("Form field for the file", pe.get("field", "file"))
                        if eng["upload"] == "multipart" else pe.get("field", "file"))
        eng["auth_header"] = ui.ask("Header for the API key", pe.get("auth_header", "Authorization"))
        eng["auth_scheme"] = ui.ask("Text before the key (blank = none)",
                                    pe.get("auth_scheme", "Bearer"), allow_empty=True)
        eng["verdict_path"] = ui.ask("JSON path of the verdict", pe.get("verdict_path", ""),
                                     allow_empty=True,
                                     help="Dotted path in the reply, e.g. result.verdict or "
                                          "scanResult. Numbers count as infected when "
                                          "infected_values contains nonzero.")
        eng["infected_values"] = ui.ask("Verdict values that mean infected (comma-separated)",
                                        pe.get("infected_values",
                                               "infected, malicious, malware, virus, true, 1"))
        eng["signature_path"] = ui.ask("JSON path of the threat name (blank = none)",
                                       pe.get("signature_path", ""), allow_empty=True)
        eng["version_url"] = ui.ask("Version URL (blank = none)", pe.get("version_url", ""),
                                    allow_empty=True)
        eng["version_path"] = (ui.ask("JSON path of the version", pe.get("version_path", ""),
                                      allow_empty=True) if eng["version_url"] else "")
        eng["ca_file"] = ui.ask("CA file to trust (private CA or self-signed certificate; blank "
                                "= system CAs)", pe.get("ca_file", ""), allow_empty=True)

    def describe(self, plan):
        e = plan["engine"]
        return f"{e['method']} {e['url']}" if e.get("url") else "HTTP API (URL not set yet)"

    def engine_notes(self):
        return ["The scanners need HTTPS access to the API (security group, proxy rules).",
                "Test the mapping first with one file, e.g.: curl -s -H 'Authorization: Bearer "
                "<key>' -F file=@eicar.txt <url> ; then set verdict_path / signature_path to "
                "where the answer is in that JSON.",
                "Without version_url, verdicts stay cached until their TTL or until you change "
                "[engine] version."]
