# AutoSeeker

**A lightweight autonomous pentest orchestrator — pure Python 3.12, stdlib only, no server, no database, no LLM key.**

Give it a goal in plain English and a target, and it plans the test, asks you to approve the plan, runs real deterministic checks, and writes a report with findings, severity, request/response evidence, and two graphs: an **asset graph** (what exists) and an **exploration graph** (what was tried, in what order, and why).

## Inspired by

**Inspired by ARTEX by BaaRai — https://github.com/BaaRai/ARTEX** (AGPL-3.0): a self-hosted autonomous AI pentesting system where a planner splits a goal into intents, workers run real checks, and results land in an asset graph + exploration graph with request/response evidence per finding.

AutoSeeker is an **original implementation** of that *concept*, written from scratch for this project. **No ARTEX code was read, copied, or reused** — only the public README was read to understand the idea at a high level. AutoSeeker is the lighter alternative: no Go binary, no Next.js UI, no PostgreSQL, no Docker, no paid LLM key. The "planner" here is deterministic and keyword-driven, not an LLM — which makes it free, offline, and fully predictable, at the cost of not being able to reason about novel attack chains the way an LLM planner can.

## What it does

| Part | Detail |
|---|---|
| **Planner** | Splits a plain-English goal into intents: recon, headers, TLS, SSTI, XSS, open redirect, directory listing, cookie flags, JWT check. Keywords select checks ("check for ssti and xss"); "assess the lab web app" runs the full set. |
| **Workers** | Deterministic checks that genuinely run: HTTP recon (endpoints, tech fingerprint via `Server` / `X-Powered-By`), security-header analysis, TLS info (certificate issuer/expiry/protocol), SSTI arithmetic probe (`{{7*7}}` → `49`), reflected XSS probe, open-redirect probe, directory-listing probe, cookie-flag checks, JWT `alg=none` check on a supplied token. Every worker records its request/response as **evidence**. |
| **Graphs** | Asset graph (hosts, services, endpoints, tech, cookies) and exploration graph (goal → intent → fact/finding, with order and reason) — both emitted as JSON. |
| **Safety gates** | Scope/deny gates: targets must be on an explicit allowlist — **localhost / 127.0.0.1 only by default**; private ranges denied unless `--allow-private`; public targets denied unless named with `--allow`. Human-in-the-loop approval before ANY active probe (interactive confirm, or `--yes` to approve a printed plan). Budgets `--max-checks` and `--timeout` are enforced. |
| **Reports** | JSON + Markdown, with findings, severity, evidence, and the graphs. |

## Install

No dependencies. Python 3.12+ only:

```bash
git clone https://github.com/CyberBoy50/AutoSeeker.git
cd AutoSeeker
python --version   # 3.12+
```

## Usage

Start the vulnerable lab app first (localhost only, deliberately vulnerable — never expose it to a network):

```bash
python lab_app.py
# AutoSeeker lab running on http://127.0.0.1:8899 (localhost only)
```

In a second terminal, print the plan and approve it interactively:

```bash
python autoseeker.py plan --goal "assess the lab web app" --target http://127.0.0.1:8899
# Approve this plan and run the probes? [y/N] y
```

Or run it directly with the plan printed first and approved via `--yes`:

```bash
python autoseeker.py run --goal "assess the lab web app" --target http://127.0.0.1:8899 --yes
```

More examples:

```bash
# Only the checks the goal asks for
python autoseeker.py run --goal "check for ssti and xss" --target http://127.0.0.1:8899 --yes

# JSON report, written to a file, with a check budget
python autoseeker.py run --goal "assess the lab web app" --target http://127.0.0.1:8899 \
  --yes --max-checks 5 --timeout 60 --format json --output report.json

# Check a supplied JWT for alg=none (the token is decoded locally, never sent anywhere)
python autoseeker.py run --goal "check the jwt token" --target http://127.0.0.1:8899 \
  --yes --jwt eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.

# Private LAN target — only your own network, only with permission
python autoseeker.py run --goal "assess the lab web app" --target http://192.168.1.10:8899 \
  --yes --allow-private

# Explicitly allow one public host you own (denied by default)
python autoseeker.py run --goal "assess the site" --target https://example.com \
  --yes --allow example.com
```

A denied target exits with code 2 and runs nothing; a declined plan exits with code 3.

## Example result (lab app)

```
Summary
- Critical: 0
- High: 2      (SSTI on /vuln, reflected XSS on /search)
- Medium: 4    (open redirect, directory listing, missing HSTS, missing CSP)
- Low: 5       (missing X-Frame-Options, X-Content-Type-Options,
                Referrer-Policy, Permissions-Policy, cookie flags)
- Info: 1      (plain HTTP, no TLS)
```

## Tests

Stdlib `unittest` only — no extra packages:

```bash
python -m unittest test_autoseeker -v
# Ran 43 tests — OK
```

The suite covers planner intent splitting, scope/deny gates (private target denied, localhost allowed, explicit allow flag), all workers against the live lab app, graph building, budget enforcement, both report formats, JWT checks, the disclaimer banner, and the approval gate.

## Project layout

```
autoseeker.py       CLI: planner, workers, safety gates, graphs, reporting
lab_app.py          deliberately vulnerable lab app (stdlib http.server, :8899)
test_autoseeker.py  43-test unittest suite
README.md           this file
LICENSE             MIT
.gitignore
```

## Remaining limits (honest)

- **Deterministic, not intelligent.** The planner matches keywords; it cannot reason like an LLM, invent novel attack chains, or adapt mid-run when a check returns something unexpected. There is no chaining (e.g. use a found credential in the next step).
- **Web-only, and a fixed check set.** Nine checks for HTTP(S) web apps. No network/port scanning, no Active Directory / internal-network testing, no authenticated crawling, no form discovery, no blind/time-based detection, no brute-forcing.
- **SSTI detection is arithmetic-only** (`{{7*7}}` → `49`), like SSTIProbe's core check. It does not fingerprint engines beyond that, and it only probes the known lab parameter paths (`/vuln`, `/search`, `/redirect`, `/files/`). Against a real app you must point it at real endpoints — it does not crawl and discover parameters by itself (recon only collects links from the home page).
- **TLS check is shallow.** It reads the certificate and negotiated protocol; it does not test cipher suites, HSTS preload, or revocation (OCSP).
- **JWT check needs a token you supply** (`--jwt`). It never logs in or steals one.
- **Scope gate resolves DNS once.** A target whose DNS answer changes mid-run is not re-checked per request, and the gate trusts the local resolver.
- **Evidence is truncated** to 1,000 characters of response body per request.
- **No persistence.** Graphs and reports are files you generate per run; there is no database, no history, and no web UI (unlike ARTEX).
- **Lab app is intentionally vulnerable.** Run it on 127.0.0.1 only, and never on a shared or public machine.

## License

MIT — see `LICENSE`. Original code by Jahanzaib Yousaf (CyberBoy50).

## Disclaimer

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).
