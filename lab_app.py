#!/usr/bin/env python3
"""
AutoSeeker lab app — a deliberately vulnerable local web app, stdlib only.

Run:  python lab_app.py            (listens on http://127.0.0.1:8899)
Then: python autoseeker.py run --target http://127.0.0.1:8899 --yes

Endpoints (ALL VULNERABLE ON PURPOSE, lab only, localhost only):
    /           home page with links + a deliberately bad session cookie
    /vuln       SSTI: {{7*7}} inside the name is EVALUATED to 49
                (arithmetic-only evaluator, mimics a Jinja2 template)
    /search     reflected XSS: q is echoed into the HTML unescaped
    /redirect   open redirect: 302 to any ?url= value
    /files/     directory listing ("Index of /files/")
    /safe       clean: name is HTML-escaped, never evaluated
    /slow       sleeps ?delay= seconds (for testing --timeout)

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only test systems, code,
and data you own or have explicit written permission to test — testing
anything else may be illegal (for example, PECA 2016 in Pakistan).

Never expose this app to a network: it binds 127.0.0.1 only.
"""

from __future__ import annotations

import ast
import html as html_lib
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8899

# ---------------------------------------------------------------------------
# Tiny arithmetic-only template evaluator (mimics {{7*7}} -> 49).
# Only numbers and + - * / % ** // ( ) are allowed — no names, no calls,
# no attribute access. Anything else is left untouched.
# ---------------------------------------------------------------------------

_ALLOWED_NODES = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant,
                  ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.Pow,
                  ast.FloorDiv, ast.USub, ast.UAdd, ast.Load)


def _eval_arith(expr: str):
    tree = ast.parse(expr, mode="eval")
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            raise ValueError("not arithmetic")
        if isinstance(node, ast.Constant) and not isinstance(
                node.value, (int, float)):
            raise ValueError("not a number")
    return eval(compile(tree, "<lab>", "eval"), {"__builtins__": {}}, {})


def render_template(text: str) -> str:
    """Replace {{ expr }} with the arithmetic result; leave the rest alone."""
    def _replace(match):
        expr = match.group(1).strip()
        try:
            return str(_eval_arith(expr))
        except Exception:
            return match.group(0)
    return re.sub(r"\{\{\s*(.+?)\s*\}\}", _replace, text)


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class LabHandler(BaseHTTPRequestHandler):
    server_version = "AutoSeekerLab/1.0"
    sys_version = ""

    def version_string(self):
        return self.server_version  # no trailing " " + sys_version

    def log_message(self, fmt, *args):  # keep test output clean
        pass

    def _send(self, status: int, body: str, extra_headers: dict | None = None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "Python/3.12")
        # NOTE: deliberately NO security headers and a cookie with NO flags —
        # the header and cookie workers are supposed to catch exactly that.
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _params(self) -> dict:
        return dict(urllib.parse.parse_qsl(
            urllib.parse.urlparse(self.path).query))

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        params = self._params()

        if path == "/":
            self._send(200, """<h1>AutoSeeker Lab (local only)</h1>
<p>Try: <a href='/vuln?name=Cyber'>/vuln?name=Cyber</a> (SSTI),
<a href='/search?q=hello'>/search?q=hello</a> (XSS),
<a href='/redirect?url=https://example.com/'>/redirect</a>,
<a href='/files/'>/files/</a>,
<a href='/safe?name=Cyber'>/safe?name=Cyber</a> (clean).</p>
<form action='/vuln' method='get'>Name: <input name='name' value='Cyber'>
<input type='submit' value='Say hello'></form>""",
                       {"Set-Cookie": "sessionid=lab123; Path=/"})
        elif path == "/vuln":
            # VULNERABLE ON PURPOSE: input is rendered as template code.
            name = params.get("name", "Guest")
            self._send(200, f"<p>Hello {render_template(name)}!</p>")
        elif path == "/safe":
            # SAFE: input is escaped, never evaluated.
            name = params.get("name", "Guest")
            self._send(200,
                       f"<p>Hello {html_lib.escape(name)}!</p>")
        elif path == "/search":
            # VULNERABLE ON PURPOSE: reflected unescaped.
            q = params.get("q", "")
            self._send(200, f"<p>Results for: {q}</p>")
        elif path == "/redirect":
            # VULNERABLE ON PURPOSE: redirects to any supplied URL.
            url = params.get("url", "/")
            self.send_response(302)
            self.send_header("Location", url)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/files/":
            # VULNERABLE ON PURPOSE: directory listing.
            self._send(200, """<h1>Index of /files/</h1><ul>
<li><a href='/files/notes.txt'>notes.txt</a></li>
<li><a href='/files/backup.zip'>backup.zip</a></li>
<li><a href='/files/config.bak'>config.bak</a></li>
</ul>""")
        elif path == "/slow":
            delay = min(float(params.get("delay", "1")), 5.0)
            time.sleep(delay)
            self._send(200, f"<p>Slept {delay}s.</p>")
        else:
            self._send(404, "<p>Not found.</p>")


def main():
    server = ThreadingHTTPServer((HOST, PORT), LabHandler)
    print(f"AutoSeeker lab running on http://{HOST}:{PORT} (localhost only)")
    print("Press Ctrl+C to stop. Do NOT expose this to a network.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLab stopped.")


if __name__ == "__main__":
    main()
