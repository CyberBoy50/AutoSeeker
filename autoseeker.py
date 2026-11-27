#!/usr/bin/env python3
"""
AutoSeeker v1.0.0 — lightweight autonomous pentest orchestrator.

Original code, written from scratch in pure Python 3.12 (stdlib only).
Inspired by the *concept* of ARTEX by BaaRai (https://github.com/BaaRai/ARTEX):
a planner splits a goal into intents, workers run real checks, and results
land in an asset graph + an exploration graph with request/response evidence
per finding. No ARTEX code was read, copied, or reused — this is an
independent, much lighter re-implementation of that idea: no Go binary,
no Next.js, no PostgreSQL, no Docker, no paid LLM key. The "planner" here
is deterministic and keyword-driven, not an LLM.

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only test systems, code,
and data you own or have explicit written permission to test — testing
anything else may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python autoseeker.py plan --goal "assess the lab web app" --target http://127.0.0.1:8899
    python autoseeker.py run  --goal "assess the lab web app" --target http://127.0.0.1:8899 --yes
    python autoseeker.py run  --target http://127.0.0.1:8899 --yes --max-checks 5 --timeout 60 --format json
    python autoseeker.py run  --target http://127.0.0.1:8899 --yes --jwt <token> --output report.md
"""

from __future__ import annotations

import argparse
import base64
import binascii
import html as html_lib
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only test systems, code, "
    "and data you own or have explicit written permission to test — testing "
    "anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

BANNER = f"AutoSeeker v{VERSION} — lightweight autonomous pentest orchestrator\n{DISCLAIMER}\n"

# ---------------------------------------------------------------------------
# Safety gates
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT = 120          # seconds: total wall-clock budget for a run
DEFAULT_MAX_CHECKS = 20        # max intents executed per run
PER_REQUEST_TIMEOUT = 10       # seconds: cap for any single HTTP request
EVIDENCE_BODY_LIMIT = 1000     # chars of response body kept as evidence


class ScopeDenied(Exception):
    """Raised when a target fails the scope / deny gates."""


def _resolve_ip(hostname: str) -> ipaddress._BaseAddress:
    """Resolve a hostname to an IP address. 'localhost' is loopback by definition."""
    if hostname.lower() in ("localhost",):
        return ipaddress.ip_address("127.0.0.1")
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        pass  # not a literal IP — resolve via DNS
    try:
        return ipaddress.ip_address(socket.gethostbyname(hostname))
    except (socket.gaierror, OSError) as exc:
        raise ScopeDenied(f"cannot resolve host {hostname!r}: {exc}") from exc


def _allow_entry_matches(entry: str, hostname: str, ip: ipaddress._BaseAddress) -> bool:
    """True if an --allow entry (hostname, IP, or CIDR) matches this target."""
    entry = entry.strip().lower()
    if not entry:
        return False
    if entry == hostname.lower():
        return True
    try:
        network = ipaddress.ip_network(entry, strict=False)
        return ip in network
    except ValueError:
        return False


def check_scope(target: str, allow_private: bool = False,
                allow_list: list[str] | None = None) -> tuple[str, str]:
    """
    Scope / deny gate for a target URL.

    Returns (normalised_target_url, reason). Raises ScopeDenied on refusal.

    Default policy: loopback (127.0.0.0/8, ::1, localhost) ONLY.
    - Private / link-local / reserved ranges: denied unless --allow-private.
    - Public internet targets: denied unless explicitly named in --allow.
    - Unresolvable hosts: denied.
    """
    allow_list = allow_list or []
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise ScopeDenied(
            f"target {target!r} must start with http:// or https://")
    if not parsed.hostname:
        raise ScopeDenied(f"target {target!r} has no hostname")
    hostname = parsed.hostname
    ip = _resolve_ip(hostname)

    if ip.is_loopback:
        return target, f"allowed: loopback {ip}"
    if _allow_entry_matches_any(allow_list, hostname, ip):
        return target, f"allowed: explicitly allow-listed ({hostname} -> {ip})"
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast \
            or ip.is_unspecified:
        if allow_private:
            return target, f"allowed: private range {ip} (--allow-private given)"
        raise ScopeDenied(
            f"target {hostname} resolves to private/reserved address {ip}; "
            "refused by default. Re-run with --allow-private only if this is "
            "your own network and you have permission to test it.")
    # Public IP, not allow-listed.
    raise ScopeDenied(
        f"target {hostname} resolves to public address {ip}; refused by "
        "default (allowlist is localhost only). Add it explicitly with "
        f"--allow {hostname} only if you own it or have written permission.")


def _allow_entry_matches_any(allow_list, hostname, ip) -> bool:
    return any(_allow_entry_matches(e, hostname, ip) for e in allow_list)


def confirm_approval(prompt: str = "Proceed with these active probes? [y/N] ") -> bool:
    """Human-in-the-loop approval. Only an explicit 'y'/'yes' approves."""
    try:
        answer = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


# ---------------------------------------------------------------------------
# Planner — plain-English goal -> ordered intents (checks)
# ---------------------------------------------------------------------------

# intent_id -> (name, category, worker, risk, description)
INTENT_CATALOG: dict[str, tuple[str, str, str, str, str]] = {
    "recon": (
        "HTTP recon & tech fingerprint", "recon", "recon", "passive",
        "GET / and record status, Server/X-Powered-By headers, content type "
        "and links found on the page."),
    "headers": (
        "Security-header analysis", "recon", "headers", "passive",
        "Check for missing security headers: HSTS, CSP, X-Frame-Options, "
        "X-Content-Type-Options, Referrer-Policy, Permissions-Policy."),
    "tls": (
        "TLS / certificate info", "recon", "tls", "passive",
        "For https targets, read the certificate (issuer, expiry, protocol). "
        "For http targets, record that traffic is unencrypted."),
    "ssti": (
        "SSTI arithmetic probe", "vuln", "ssti", "active",
        "Send {{7*7}} to a template parameter and check whether 49 comes "
        "back (template evaluated the expression)."),
    "xss": (
        "Reflected XSS probe", "vuln", "xss", "active",
        "Send a unique marker plus <script> payload to the search parameter "
        "and check whether it is reflected unencoded."),
    "redirect": (
        "Open-redirect probe", "vuln", "redirect", "active",
        "Request the redirect endpoint with an external URL and check whether "
        "the server issues a 3xx to that external host."),
    "dirlist": (
        "Directory-listing probe", "vuln", "dirlist", "active",
        "Request /files/ and check for an 'Index of' directory listing."),
    "cookies": (
        "Cookie-flag checks", "auth", "cookies", "passive",
        "Inspect Set-Cookie headers for missing Secure, HttpOnly and "
        "SameSite flags."),
    "jwt": (
        "JWT none-algorithm check", "auth", "jwt", "passive",
        "Decode a supplied JWT header and flag alg=none (and expired tokens). "
        "Skipped when no --jwt token is supplied."),
}

# keyword -> intent ids it selects
KEYWORD_INTENTS: dict[str, list[str]] = {
    "recon": ["recon"], "fingerprint": ["recon"], "discover": ["recon"],
    "endpoint": ["recon"], "tech": ["recon"],
    "header": ["headers"],
    "tls": ["tls"], "ssl": ["tls"], "certificate": ["tls"], "https": ["tls"],
    "ssti": ["ssti"], "template": ["ssti"], "inject": ["ssti"],
    "xss": ["xss"], "cross-site": ["xss"], "script": ["xss"],
    "redirect": ["redirect"],
    "director": ["dirlist"], "listing": ["dirlist"], "files": ["dirlist"],
    "cookie": ["cookies"], "session": ["cookies"],
    "auth": ["cookies", "jwt"], "login": ["cookies", "jwt"],
    "jwt": ["jwt"], "token": ["jwt"],
}

FULL_ASSESSMENT_WORDS = {
    "assess", "audit", "pentest", "pen-test", "test", "full", "scan",
    "assessment", "check", "everything", "lab",
}

# Canonical order in which intents run (passive recon first, active last).
INTENT_ORDER = ["recon", "headers", "tls", "cookies", "jwt",
                "ssti", "xss", "redirect", "dirlist"]


def plan_intents(goal: str) -> tuple[list[dict], str]:
    """
    Split a plain-English goal into an ordered list of intents.

    Returns (intents, reason). Each intent is a dict with id, name,
    category, worker, risk, description, reason ("why this intent").
    """
    text = (goal or "").lower()
    words = set(re.findall(r"[a-z][a-z\-]+", text))
    selected: list[str] = []
    reasons: dict[str, str] = {}

    if words & FULL_ASSESSMENT_WORDS:
        selected = list(INTENT_ORDER)
        reason = ("goal asks for a full assessment "
                  f"({sorted(words & FULL_ASSESSMENT_WORDS)}), so all checks run")
        for intent_id in selected:
            reasons[intent_id] = reason
    else:
        for word in sorted(words):
            for intent_id in KEYWORD_INTENTS.get(word, []):
                if intent_id not in selected:
                    selected.append(intent_id)
                    reasons[intent_id] = f"keyword {word!r} in goal"
        if not selected:
            selected = list(INTENT_ORDER)
            reason = ("no recognised keyword in goal; running the full "
                      "default set (recon + headers + vuln probes + auth)")
            for intent_id in selected:
                reasons[intent_id] = reason
        else:
            reason = "selected by goal keywords: " + ", ".join(sorted(words))
    selected.sort(key=INTENT_ORDER.index)
    intents = []
    for order, intent_id in enumerate(selected, start=1):
        name, category, worker, risk, description = INTENT_CATALOG[intent_id]
        intents.append({
            "id": intent_id,
            "order": order,
            "name": name,
            "category": category,
            "worker": worker,
            "risk": risk,
            "description": description,
            "reason": reasons[intent_id],
        })
    return intents, reason


# ---------------------------------------------------------------------------
# HTTP helpers + evidence
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects — a 3xx must be visible to the worker."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url: str, timeout: float = PER_REQUEST_TIMEOUT,
          method: str = "GET") -> dict:
    """
    One HTTP request. Returns an evidence dict:
    method, url, status (int or None), headers, body_snippet, body_length,
    elapsed_ms, error (None or str). Redirects are NOT followed.
    """
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": f"AutoSeeker/{VERSION}"})
    started = time.monotonic()
    try:
        with opener.open(request, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return {
                "method": method, "url": url, "status": resp.status,
                "headers": dict(resp.headers.items()),
                "body_snippet": body[:EVIDENCE_BODY_LIMIT],
                "body_length": len(body),
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return {
            "method": method, "url": url, "status": exc.code,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body_snippet": body[:EVIDENCE_BODY_LIMIT],
            "body_length": len(body),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "error": None,
        }
    except Exception as exc:  # timeout, connection refused, DNS, ...
        return {
            "method": method, "url": url, "status": None,
            "headers": {}, "body_snippet": "", "body_length": 0,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "error": f"{type(exc).__name__}: {exc}",
        }


def make_finding(finding_id: str, title: str, severity: str, category: str,
                 endpoint: str, evidence: dict, recommendation: str,
                 intent_id: str) -> dict:
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,          # Critical | High | Medium | Low | Info
        "category": category,
        "endpoint": endpoint,
        "evidence": evidence,          # request/response, truncated
        "recommendation": recommendation,
        "intent": intent_id,
    }


def _finding_counter():
    n = [0]

    def next_id():
        n[0] += 1
        return f"AS-{n[0]:03d}"
    return next_id

# ---------------------------------------------------------------------------
# Workers — deterministic checks that genuinely run
# ---------------------------------------------------------------------------

def _join(base: str, path: str) -> str:
    return base.rstrip("/") + path


def worker_recon(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """GET / — status, tech fingerprint, discovered links."""
    ev = fetch(_join(base, "/"), timeout)
    findings, facts = [], []
    if ev["error"]:
        findings.append(make_finding(
            next_id(), "Target unreachable", "Info", "recon", "/",
            ev, "Check the target is running and reachable from this machine.",
            "recon"))
        return findings, facts, ev
    headers = {k.lower(): v for k, v in ev["headers"].items()}
    tech = {}
    if headers.get("server"):
        tech["server"] = headers["server"]
    if headers.get("x-powered-by"):
        tech["x-powered-by"] = headers["x-powered-by"]
    links = sorted(set(re.findall(r"""href=["']([^"'#]+)["']""",
                                  ev["body_snippet"])))
    facts.append({"type": "recon", "status": ev["status"],
                  "tech": tech, "links": links,
                  "content_type": headers.get("content-type", "")})
    return findings, facts, ev


def worker_headers(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """Missing security headers -> one finding per missing header."""
    ev = fetch(_join(base, "/"), timeout)
    findings, facts = [], []
    if ev["error"]:
        return findings, facts, ev
    present = {k.lower() for k in ev["headers"]}
    expected = {
        "strict-transport-security": ("Medium", "Missing Strict-Transport-Security",
                                      "Add e.g. Strict-Transport-Security: max-age=31536000; includeSubDomains."),
        "content-security-policy": ("Medium", "Missing Content-Security-Policy",
                                    "Add a restrictive Content-Security-Policy header."),
        "x-frame-options": ("Low", "Missing X-Frame-Options",
                            "Add X-Frame-Options: DENY (or SAMEORIGIN)."),
        "x-content-type-options": ("Low", "Missing X-Content-Type-Options",
                                   "Add X-Content-Type-Options: nosniff."),
        "referrer-policy": ("Low", "Missing Referrer-Policy",
                            "Add Referrer-Policy: no-referrer (or strict-origin-when-cross-origin)."),
        "permissions-policy": ("Low", "Missing Permissions-Policy",
                               "Add a Permissions-Policy header disabling unused features."),
    }
    missing = []
    for header, (severity, title, rec) in expected.items():
        if header not in present:
            missing.append(header)
            findings.append(make_finding(
                next_id(), title, severity, "headers", "/", ev, rec, "headers"))
    facts.append({"type": "headers", "present": sorted(present & set(expected)),
                  "missing": missing})
    return findings, facts, ev


def worker_tls(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """TLS info for https targets; 'no TLS' note for http targets."""
    parsed = urllib.parse.urlparse(base)
    findings, facts = [], []
    if parsed.scheme != "https":
        findings.append(make_finding(
            next_id(), "No TLS — traffic is plain HTTP", "Info", "tls", "/",
            {"method": "GET", "url": base, "status": None, "headers": {},
             "body_snippet": "", "body_length": 0, "elapsed_ms": 0.0,
             "error": None},
            "Serve the app over HTTPS with a valid certificate.", "tls"))
        facts.append({"type": "tls", "encrypted": False})
        return findings, facts, {}
    host, port = parsed.hostname, parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        expiry = cert.get("notAfter", "")
        facts.append({"type": "tls", "encrypted": True,
                      "protocol": version, "issuer": cert.get("issuer"),
                      "not_after": expiry})
        try:
            exp = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z")
            exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                findings.append(make_finding(
                    next_id(), "TLS certificate expired", "Critical", "tls", "/",
                    {"method": "TLS", "url": base, "status": None, "headers": {},
                     "body_snippet": f"notAfter={expiry}", "body_length": 0,
                     "elapsed_ms": 0.0, "error": None},
                    "Renew the certificate immediately.", "tls"))
        except ValueError:
            pass
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(make_finding(
                next_id(), f"Weak TLS protocol negotiated: {version}", "High",
                "tls", "/",
                {"method": "TLS", "url": base, "status": None, "headers": {},
                 "body_snippet": f"protocol={version}", "body_length": 0,
                 "elapsed_ms": 0.0, "error": None},
                "Disable TLS 1.0/1.1 and older; require TLS 1.2+.", "tls"))
    except Exception as exc:
        findings.append(make_finding(
            next_id(), "TLS handshake failed", "Medium", "tls", "/",
            {"method": "TLS", "url": base, "status": None, "headers": {},
             "body_snippet": "", "body_length": 0, "elapsed_ms": 0.0,
             "error": f"{type(exc).__name__}: {exc}"},
            "Check the certificate and TLS configuration.", "tls"))
    return findings, facts, {}


def worker_ssti(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """{{7*7}} -> 49 means the template evaluated the expression."""
    baseline = fetch(_join(base, "/vuln?name=AutoSeekerBaseline7"), timeout)
    probe = fetch(_join(base, "/vuln?name=%7B%7B7*7%7D%7D"), timeout)
    findings, facts = [], []
    if probe["error"]:
        return findings, facts, probe
    vulnerable = ("49" in probe["body_snippet"]
                  and "49" not in baseline["body_snippet"])
    facts.append({"type": "ssti", "probed": "/vuln?name={{7*7}}",
                  "vulnerable": vulnerable})
    if vulnerable:
        findings.append(make_finding(
            next_id(), "Server-Side Template Injection (SSTI) — arithmetic evaluated",
            "High", "ssti", "/vuln", probe,
            "Never render user input as template code. Pass it as a variable "
            "to the template engine instead.", "ssti"))
    return findings, facts, probe


def worker_xss(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """Unique marker + <script> reflected unencoded -> reflected XSS."""
    marker = "AutoSeekerXSS7"
    payload = f"{marker}<script>alert(1)</script>"
    url = _join(base, "/search") + "?q=" + urllib.parse.quote(payload)
    ev = fetch(url, timeout)
    findings, facts = [], []
    if ev["error"]:
        return findings, facts, ev
    reflected = marker in ev["body_snippet"]
    raw_script = "<script>alert(1)</script>" in ev["body_snippet"]
    facts.append({"type": "xss", "probed": "/search?q=...",
                  "reflected": reflected, "raw_script": raw_script})
    if reflected and raw_script:
        findings.append(make_finding(
            next_id(), "Reflected Cross-Site Scripting (XSS)",
            "High", "xss", "/search", ev,
            "HTML-escape all user input before reflecting it, and add a "
            "Content-Security-Policy header.", "xss"))
    elif reflected:
        findings.append(make_finding(
            next_id(), "Search input reflected (encoded) — verify escaping",
            "Low", "xss", "/search", ev,
            "Confirm the reflection is fully escaped in every context.",
            "xss"))
    return findings, facts, ev


def worker_redirect(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """3xx Location to an external host -> open redirect."""
    ev = fetch(_join(base, "/redirect?url=https%3A%2F%2Fexample.com%2F"), timeout)
    findings, facts = [], []
    if ev["error"]:
        return findings, facts, ev
    location = ""
    for key, value in ev["headers"].items():
        if key.lower() == "location":
            location = value
    external = location.startswith("https://example.com")
    facts.append({"type": "redirect", "probed": "/redirect?url=https://example.com/",
                  "status": ev["status"], "location": location,
                  "open_redirect": external})
    if external:
        findings.append(make_finding(
            next_id(), "Open redirect to an arbitrary external URL",
            "Medium", "redirect", "/redirect", ev,
            "Only redirect to an allowlist of internal paths; never trust a "
            "user-supplied URL.", "redirect"))
    return findings, facts, ev


def worker_dirlist(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """'Index of' body -> directory listing enabled."""
    ev = fetch(_join(base, "/files/"), timeout)
    findings, facts = [], []
    if ev["error"]:
        return findings, facts, ev
    listing = "index of" in ev["body_snippet"].lower()
    facts.append({"type": "dirlist", "probed": "/files/",
                  "status": ev["status"], "listing": listing})
    if listing and ev["status"] == 200:
        findings.append(make_finding(
            next_id(), "Directory listing enabled on /files/", "Medium",
            "dirlist", "/files/", ev,
            "Disable directory listing (e.g. Options -Indexes) or serve files "
            "through the application with access control.", "dirlist"))
    return findings, facts, ev


def worker_cookies(base: str, timeout: float, next_id) -> tuple[list, list, dict]:
    """Set-Cookie flags: Secure, HttpOnly, SameSite."""
    ev = fetch(_join(base, "/"), timeout)
    findings, facts = [], []
    if ev["error"]:
        return findings, facts, ev
    cookies = []
    for key, value in ev["headers"].items():
        if key.lower() == "set-cookie":
            cookies.append(value)
    facts.append({"type": "cookies", "cookies_seen": len(cookies)})
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite")
                   if flag not in lower]
        if missing:
            findings.append(make_finding(
                next_id(), f"Cookie {name!r} missing flags: {', '.join(missing)}",
                "Low", "cookies", "/", ev,
                "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session "
                "cookies.", "cookies"))
    if not cookies:
        facts.append({"type": "cookies", "note": "no Set-Cookie headers seen"})
    return findings, facts, ev


def _b64url_decode(segment: str) -> dict | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None


def worker_jwt(base: str, timeout: float, next_id, token: str | None = None) -> tuple[list, list, dict]:
    """Decode a supplied JWT header; alg=none is Critical. No HTTP needed."""
    findings, facts = [], []
    evidence = {"method": "JWT", "url": "(supplied token — not sent anywhere)",
                "status": None, "headers": {}, "body_snippet": "",
                "body_length": 0, "elapsed_ms": 0.0, "error": None}
    if not token:
        facts.append({"type": "jwt", "skipped": True,
                      "reason": "no --jwt token supplied"})
        return findings, facts, evidence
    parts = token.strip().split(".")
    if len(parts) != 3:
        facts.append({"type": "jwt", "error": "not a 3-part JWT"})
        return findings, facts, evidence
    header = _b64url_decode(parts[0])
    payload = _b64url_decode(parts[1])
    if header is None:
        facts.append({"type": "jwt", "error": "header is not valid base64url JSON"})
        return findings, facts, evidence
    alg = str(header.get("alg", "")).lower()
    evidence["body_snippet"] = f"header alg={header.get('alg')!r}"
    facts.append({"type": "jwt", "alg": header.get("alg"),
                  "payload_keys": sorted(payload) if isinstance(payload, dict) else []})
    if alg == "none":
        findings.append(make_finding(
            next_id(), "JWT uses alg=none — signature verification bypass",
            "Critical", "jwt", "(supplied token)", evidence,
            "Reject alg=none on the server; only accept tokens signed with a "
            "strong algorithm (e.g. RS256/HS256) and verify the signature.",
            "jwt"))
    if isinstance(payload, dict) and payload.get("exp"):
        try:
            if float(payload["exp"]) < time.time():
                findings.append(make_finding(
                    next_id(), "JWT is expired", "Low", "jwt", "(supplied token)",
                    evidence, "Issue a fresh token; do not accept expired ones.",
                    "jwt"))
        except (TypeError, ValueError):
            pass
    return findings, facts, evidence


WORKERS = {
    "recon": worker_recon,
    "headers": worker_headers,
    "tls": worker_tls,
    "ssti": worker_ssti,
    "xss": worker_xss,
    "redirect": worker_redirect,
    "dirlist": worker_dirlist,
    "cookies": worker_cookies,
    "jwt": worker_jwt,
}


# ---------------------------------------------------------------------------
# Graphs
# ---------------------------------------------------------------------------

def build_asset_graph(base: str, facts: list[dict], findings: list[dict]) -> dict:
    """Asset graph: what exists — host, service, endpoints, tech, cookies."""
    parsed = urllib.parse.urlparse(base)
    host_id = f"host:{parsed.hostname}"
    nodes = [{"id": host_id, "type": "host", "label": parsed.hostname,
              "port": parsed.port or (443 if parsed.scheme == "https" else 80),
              "scheme": parsed.scheme}]
    edges = []
    service_id = f"service:{parsed.scheme}://{parsed.hostname}"
    nodes.append({"id": service_id, "type": "service",
                  "label": f"{parsed.scheme.upper()} service"})
    edges.append({"from": host_id, "to": service_id, "relation": "runs"})

    endpoints_seen: dict[str, dict] = {}
    for fact in facts:
        if fact.get("type") == "recon":
            for link in fact.get("links", []):
                path = urllib.parse.urlparse(link).path or link
                endpoints_seen.setdefault(path, {"discovered_via": "recon"})
            for name, value in fact.get("tech", {}).items():
                tech_id = f"tech:{name}:{value}"
                nodes.append({"id": tech_id, "type": "tech",
                              "label": f"{name}: {value}"})
                edges.append({"from": service_id, "to": tech_id,
                              "relation": "fingerprinted_as"})
        if fact.get("type") == "cookies" and fact.get("cookies_seen"):
            cookie_id = "cookies:session"
            nodes.append({"id": cookie_id, "type": "cookie",
                          "label": f"{fact['cookies_seen']} cookie(s) set"})
            edges.append({"from": service_id, "to": cookie_id,
                          "relation": "sets"})
    for finding in findings:
        ep = finding.get("endpoint", "/")
        if ep.startswith("/"):
            endpoints_seen.setdefault(ep, {"discovered_via": "finding"})
    for path in sorted(endpoints_seen):
        ep_id = f"endpoint:{path}"
        nodes.append({"id": ep_id, "type": "endpoint", "label": path,
                      "discovered_via": endpoints_seen[path]["discovered_via"]})
        edges.append({"from": service_id, "to": ep_id, "relation": "serves"})
    # De-duplicate nodes by id (tech nodes may repeat).
    seen, unique = set(), []
    for node in nodes:
        if node["id"] not in seen:
            seen.add(node["id"])
            unique.append(node)
    return {"nodes": unique, "edges": edges}


def build_exploration_graph(goal: str, intents: list[dict],
                            results: list[dict]) -> dict:
    """Exploration graph: what was tried, in what order, and why."""
    nodes = [{"id": "goal", "type": "goal", "label": goal}]
    edges = []
    for intent, result in zip(intents, results):
        intent_id = f"intent:{intent['id']}"
        nodes.append({"id": intent_id, "type": "intent",
                      "label": intent["name"], "order": intent["order"],
                      "risk": intent["risk"], "status": result["status"],
                      "reason": intent["reason"]})
        edges.append({"from": "goal", "to": intent_id, "relation": "spawns"})
        for i, fact in enumerate(result.get("facts", [])):
            fact_id = f"fact:{intent['id']}:{i}"
            nodes.append({"id": fact_id, "type": "fact",
                          "label": fact.get("type", "fact"),
                          "detail": {k: v for k, v in fact.items()
                                     if k != "type"}})
            edges.append({"from": intent_id, "to": fact_id,
                          "relation": "yields"})
        for finding in result.get("findings", []):
            finding_id = f"finding:{finding['id']}"
            nodes.append({"id": finding_id, "type": "finding",
                          "label": finding["title"],
                          "severity": finding["severity"]})
            edges.append({"from": intent_id, "to": finding_id,
                          "relation": "proves"})
    return {"nodes": nodes, "edges": edges}


# ---------------------------------------------------------------------------
# Run — execute the plan under the gates and budgets
# ---------------------------------------------------------------------------

def run_assessment(goal: str, target: str, intents: list[dict],
                   max_checks: int = DEFAULT_MAX_CHECKS,
                   timeout: int = DEFAULT_TIMEOUT,
                   jwt_token: str | None = None) -> dict:
    """Execute intents in order. Enforces --max-checks and --timeout."""
    started = time.monotonic()
    deadline = started + max(timeout, 0)
    next_id = _finding_counter()
    per_request = min(PER_REQUEST_TIMEOUT, timeout) if timeout > 0 else 0.1
    results, findings, facts = [], [], []
    budget_note = None

    for intent in intents:
        if len(results) >= max_checks:
            results.append({"intent": intent["id"], "status": "skipped",
                            "reason": f"max-checks budget reached ({max_checks})",
                            "findings": [], "facts": []})
            budget_note = f"max-checks budget ({max_checks}) reached"
            continue
        if time.monotonic() >= deadline:
            results.append({"intent": intent["id"], "status": "skipped",
                            "reason": f"time budget exceeded ({timeout}s)",
                            "findings": [], "facts": []})
            budget_note = f"time budget ({timeout}s) exceeded"
            continue
        worker = WORKERS[intent["worker"]]
        try:
            if intent["worker"] == "jwt":
                f, fa, _ev = worker(target, per_request, next_id,
                                    token=jwt_token)
            else:
                f, fa, _ev = worker(target, per_request, next_id)
            status = "done"
        except Exception as exc:  # a worker must never kill the whole run
            f, fa = [], []
            status = f"error: {type(exc).__name__}: {exc}"
        results.append({"intent": intent["id"], "status": status,
                        "reason": intent["reason"], "findings": f, "facts": fa})
        findings.extend(f)
        facts.extend(fa)

    asset_graph = build_asset_graph(target, facts, findings)
    exploration_graph = build_exploration_graph(goal, intents, results)
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 5))
    return {
        "tool": f"AutoSeeker/{VERSION}",
        "goal": goal,
        "target": target,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "duration_s": round(time.monotonic() - started, 2),
        "budgets": {"max_checks": max_checks, "timeout_s": timeout,
                    "budget_note": budget_note},
        "intents_planned": len(intents),
        "intents_executed": sum(1 for r in results if r["status"] == "done"),
        "intents_skipped": sum(1 for r in results if r["status"] == "skipped"),
        "findings": findings,
        "summary": {sev: sum(1 for f in findings if f["severity"] == sev)
                    for sev in ("Critical", "High", "Medium", "Low", "Info")},
        "asset_graph": asset_graph,
        "exploration_graph": exploration_graph,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_markdown(result: dict) -> str:
    lines = [f"# AutoSeeker report — {result['target']}",
             "",
             f"Goal: {result['goal']}",
             f"Run: {result['started_at']} (UTC) — {result['duration_s']}s",
             f"Intents: {result['intents_executed']} executed, "
             f"{result['intents_skipped']} skipped, "
             f"{result['intents_planned']} planned",
             ""]
    if result["budgets"]["budget_note"]:
        lines.append(f"> Budget note: {result['budgets']['budget_note']}")
        lines.append("")
    lines.append("## Summary")
    lines.append("")
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        lines.append(f"- {sev}: {result['summary'][sev]}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not result["findings"]:
        lines.append("No findings.")
    for f in result["findings"]:
        lines.append(f"### {f['id']} — {f['title']} [{f['severity']}]")
        lines.append("")
        lines.append(f"- Category: {f['category']} | Endpoint: `{f['endpoint']}`")
        ev = f["evidence"]
        lines.append(f"- Evidence: {ev['method']} {ev['url']} → "
                     f"status {ev['status']}"
                     + (f" (error: {ev['error']})" if ev.get("error") else ""))
        if ev.get("body_snippet"):
            snippet = ev["body_snippet"].replace("\n", " ")[:300]
            lines.append(f"- Response snippet: `{snippet}`")
        lines.append(f"- Fix: {f['recommendation']}")
        lines.append("")
    lines.append("## Asset graph")
    lines.append("")
    for node in result["asset_graph"]["nodes"]:
        lines.append(f"- `{node['id']}` ({node['type']}): {node['label']}")
    for edge in result["asset_graph"]["edges"]:
        lines.append(f"- {edge['from']} —{edge['relation']}→ {edge['to']}")
    lines.append("")
    lines.append("## Exploration graph")
    lines.append("")
    for node in result["exploration_graph"]["nodes"]:
        if node["type"] == "intent":
            lines.append(f"- {node['order']}. intent `{node['id']}` "
                         f"[{node['status']}] — {node['label']} "
                         f"(why: {node['reason']})")
        elif node["type"] == "finding":
            lines.append(f"- finding `{node['id']}` [{node['severity']}] — "
                         f"{node['label']}")
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def render_json(result: dict) -> str:
    return json.dumps(result, indent=2)


def format_plan(intents: list[dict], goal: str, target: str, fmt: str) -> str:
    if fmt == "json":
        return json.dumps({"goal": goal, "target": target,
                           "intents": intents}, indent=2)
    lines = [f"Plan for goal: {goal}", f"Target: {target}", "",
             f"{len(intents)} intent(s):"]
    for intent in intents:
        lines.append(f"  {intent['order']}. [{intent['risk']:7s}] "
                     f"{intent['name']} ({intent['category']})")
        lines.append(f"       why: {intent['reason']}")
        lines.append(f"       how: {intent['description']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _common_args(parser):
    parser.add_argument("--goal", default="assess the target",
                        help="plain-English goal, e.g. 'assess the lab web app'")
    parser.add_argument("--target", required=True,
                        help="target base URL, e.g. http://127.0.0.1:8899")
    parser.add_argument("--max-checks", type=int, default=DEFAULT_MAX_CHECKS,
                        help="max intents executed per run (default 20)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="total seconds allowed for the run (default 120); "
                             "each request is capped at 10s")
    parser.add_argument("--format", choices=["json", "markdown"],
                        default="markdown", help="report format")
    parser.add_argument("--output",
                        help="write the report to this file as well")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow private/LAN targets (only your own network, "
                             "with permission)")
    parser.add_argument("--allow", action="append", default=[],
                        help="explicitly allow a host, IP or CIDR "
                             "(repeatable)")
    parser.add_argument("--jwt",
                        help="JWT to check for alg=none (never sent anywhere)")


def main(argv: list[str] | None = None) -> int:
    print(BANNER)
    parser = argparse.ArgumentParser(
        prog="autoseeker",
        description="Lightweight autonomous pentest orchestrator "
                    "(original, stdlib-only).")
    parser.add_argument("--version", action="version",
                        version=f"AutoSeeker {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    plan_parser = sub.add_parser("plan", help="print the plan and ask approval")
    _common_args(plan_parser)

    run_parser = sub.add_parser("run", help="execute the plan")
    _common_args(run_parser)
    run_parser.add_argument("--yes", action="store_true",
                            help="approve the printed plan without prompting")

    args = parser.parse_args(argv)

    if args.max_checks < 1:
        print("error: --max-checks must be at least 1", file=sys.stderr)
        return 1
    if args.timeout < 0:
        print("error: --timeout must be >= 0", file=sys.stderr)
        return 1

    # Safety gate 1: scope / deny.
    try:
        target, scope_reason = check_scope(
            args.target, allow_private=args.allow_private,
            allow_list=args.allow)
    except ScopeDenied as exc:
        print(f"SCOPE DENIED: {exc}", file=sys.stderr)
        return 2
    print(f"Scope: {scope_reason}\n")

    # Planner.
    intents, _reason = plan_intents(args.goal)
    print(format_plan(intents, args.goal, target, args.format))
    print("")

    # Safety gate 2: human-in-the-loop approval before ANY active probe.
    if args.command == "run" and args.yes:
        approved = True
        print("Approved via --yes (plan was printed above).\n")
    else:
        approved = confirm_approval(
            "Approve this plan and run the probes? [y/N] ")
    if not approved:
        print("Not approved — no probes were run.")
        return 3

    result = run_assessment(args.goal, target, intents,
                            max_checks=args.max_checks,
                            timeout=args.timeout, jwt_token=args.jwt)
    report = render_json(result) if args.format == "json" \
        else render_markdown(result)
    print(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"\nReport written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
