# Mini WAF

A Web Application Firewall and reverse proxy written in C. It sits in front of a web application, parses every HTTP request itself, normalizes it to defeat encoding tricks, runs it through a rule engine with purpose-built detectors for SQL injection, XSS, path traversal/LFI/RFI, command injection, SSRF and request smuggling, and then either blocks the request or forwards it upstream. It also inspects the response for information leaks. Every decision is logged as a structured security event and shown in a real-time dashboard served by the WAF's own admin API.

```
client ──► Mini WAF :8080 ──► protected app :8000
               │
               └── admin API + dashboard :9090 (loopback)
```

**Highlights**

- **C core, no frameworks.** HTTP parsing, normalization, detection, rule engine, IP filtering, rate limiting, proxying, TLS termination, logging, statistics, correlation and the admin REST API are all C11 (POSIX threads, OpenSSL optional). About 10,700 lines of C, plus 2,200 lines of C unit tests and fuzzer.
- **Real detection engine, not regex soup.** The SQL injection detector tokenizes input with a SQL lexer and evaluates it in three quoting contexts. The XSS detector walks tags and attributes like a browser tokenizer. The SSRF detector resolves decimal, octal and hex IP notations with `inet_aton`. The command-injection detector tells `; cat /etc/passwd` apart from "my cat; cat food".
- **Anomaly scoring** with four sensitivity levels, per-rule enable/disable, custom rules, scoped false-positive exclusions and detect-only mode.
- **Protocol hardening.** Smuggling indicators (CL+TE, obfuscated TE, duplicate or conflicting Content-Length, obs-fold, whitespace before colon), size limits, method policy and de-chunking before forwarding.
- **Operations.** Per-IP token-bucket rate limiting, CIDR allow/deny lists, expiring temporary blocks, multi-vector attack correlation, JSON-lines logs with secret redaction.
- **Tested hard.** 73 C unit tests (691 checks) under AddressSanitizer and UndefinedBehaviorSanitizer, a mutation fuzzer (1.3M+ iterations clean), and 47 end-to-end tests that send real traffic. Those include a Playwright test that clicks every dashboard control. CI runs everything with gcc and clang.

---

## Contents

1. [Architecture](#architecture)
2. [Technology stack and language split](#technology-stack-and-language-split)
3. [Features](#features)
4. [Installation](#installation)
5. [Running the WAF](#running-the-waf)
6. [Configuration](#configuration)
7. [Dashboard](#dashboard)
8. [Admin API](#admin-api)
9. [Rules](#rules)
10. [Testing](#testing)
11. [Example detection scenarios](#example-detection-scenarios)
12. [Project structure](#project-structure)
13. [Known limitations](#known-limitations)

---

## Architecture

```mermaid
flowchart LR
    C[Client] -->|HTTP / HTTPS| L[Listener + worker pool<br/>server.c, conn.c]
    L --> P[HTTP parser<br/>http_parser.c]
    P -->|unparseable / smuggling| E1[400/4xx + protocol event]
    P --> IP{IP filter<br/>allow / deny / temp}
    IP -->|denied| B1[403 + event]
    IP --> RL{Rate limiter<br/>token bucket}
    RL -->|limited| B2[429, escalate to temp block]
    RL --> BODY[Body reader<br/>Content-Length / de-chunk]
    BODY --> COL[Value collection<br/>path, args, JSON, multipart,<br/>cookies, headers]
    COL --> N[Normalizer<br/>multi-pass URL, %u, overlong UTF-8,<br/>fullwidth, HTML entities, dot segments]
    N --> ENG[Rule engine<br/>detectors + builtins + signatures<br/>anomaly scoring + exclusions]
    ENG --> COR[Correlator]
    ENG -->|BLOCK| B3[Generic block page + event]
    ENG -->|ALLOW / DETECT| UP[Upstream request<br/>origin-form, Content-Length,<br/>X-Forwarded-*, no hop-by-hop]
    UP --> APP[(Protected app)]
    APP --> RESP[Response inspection<br/>leak rules, header hardening]
    RESP --> C
    ENG & B1 & B2 & B3 & RESP --> EV[Event store + JSON log<br/>redaction]
    EV --> ADM[Admin API + dashboard]
    ST[Stats + timeline] --> ADM
```

**Request pipeline** (`src/proxy/proxy.c`):

1. **Accept.** An accept thread hands connections to a fixed worker pool through a bounded queue, and answers `503` when the queue is full. Each connection has socket timeouts, and TLS is terminated here when configured.
2. **Parse.** `http_parser.c` parses the request line and headers under strict limits (`414`, `431`, `505`, `501`). Ambiguous framing is not silently repaired. It is recorded as anomaly flags (CL+TE, obfuscated/duplicate TE, conflicting Content-Length, obs-fold, bare LF, NUL bytes, multiple Host...) so the engine can classify it as smuggling.
3. **IP gate, then rate gate.** The allowlist means trusted and skips inspection; the denylist and temporary blocks return `403`. Then the per-IP token bucket applies: repeated violations escalate to a temporary block.
4. **Body.** The body is read by Content-Length or de-chunked, with `Expect: 100-continue` handled.
5. **Collect and normalize.** Every inspectable value is extracted (canonical path, raw URI, query, urlencoded/JSON/multipart arguments and names, upload filenames, cookies, headers) and normalized once.
6. **Rules.** Each enabled rule whose level is at or below the configured sensitivity runs against its targets. Matches pass through exclusions, and severities add up into an anomaly score.
7. **Verdict.** `BLOCK` (score ≥ threshold or a `deny` rule) returns a generic page with only a request ID. `DETECT` is logged and forwarded. `ALLOW` is forwarded.
8. **Forward.** The request is rewritten to origin-form with an explicit `Content-Length`. Hop-by-hop and client-supplied `X-Forwarded-*` headers are dropped, and `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and `X-Request-ID` are added. `Connection: close` on both sides removes the pipelining and desync surface.
9. **Response.** The first bytes of the response (64 KB by default) are inspected for leaks (SQL errors, stack traces, `/etc/passwd`, private keys). `Server`/`X-Powered-By` are stripped and security headers are added; the rest is streamed.
10. **Record.** Statistics, a correlation update, and an event in the ring buffer and JSON-lines log.

**Concurrency model.** There are worker threads with blocking I/O, and shared state guarded per subsystem: a read-write lock for rules and exclusions, lock striping (64 stripes) for rate-limit buckets, atomics for counters, and mutexes for the event ring, timeline and correlator. A maintenance thread expires temporary blocks, purges idle buckets and probes upstream health every 5 seconds.

## Technology stack and language split

| Component | Language | Files |
|---|---|---|
| HTTP request/response parsing, chunked decoding | **C** | `src/http/http_parser.c` |
| Input normalization | **C** | `src/http/normalize.c` |
| SQLi, XSS, traversal/LFI/RFI, CMDi, SSRF detectors | **C** | `src/detect/*.c` |
| Rule model, rules file, value collection, scoring, exclusions | **C** | `src/engine/*.c` |
| IP filtering (CIDR, IPv4/IPv6), rate limiting | **C** | `src/net/ipfilter.c`, `src/net/ratelimit.c` |
| Reverse proxy core, TLS termination, worker-pool server | **C** | `src/proxy/proxy.c`, `src/net/conn.c`, `src/net/server.c` |
| Security events, JSON logging, statistics, correlation | **C** | `src/monitor/*.c`, `src/core/json.c` |
| Admin REST API and static file server | **C** | `src/admin/admin.c` |
| Configuration, logging, string buffers | **C** | `src/core/*.c` |
| C unit tests and fuzzer | **C** | `tests/unit`, `tests/fuzz` |
| Dashboard UI | JavaScript, HTML, CSS (no framework, no build step) | `dashboard/` |
| Demo backend application | Python (stdlib) | `testapp/app.py` |
| Integration and browser tests, traffic simulator | Python (stdlib; Playwright optional) | `tests/integration`, `tools/` |

Every byte of client traffic is handled by C. Python only acts as the demo upstream and as the test client, and the dashboard is a static page that talks to the C admin API.

**Dependencies:** a C11 compiler (gcc or clang), GNU make, POSIX threads, and optionally OpenSSL (`libssl-dev`) for HTTPS. Tests need Python 3.9+. Playwright and Chrome are optional, for the browser tests.

## Features

**Web attack detection**

| Class | How it is detected | Example |
|---|---|---|
| SQL injection | SQL lexer + structural analysis in raw, `'…'` and `"…"` contexts: UNION SELECT, tautologies, always-true comparisons, stacked queries, comment truncation, time/error-based functions, subqueries, ORDER BY enumeration, catalog access, `INTO OUTFILE`, versioned comments | `1' AND extractvalue(1,concat(0x7e,version()))--` |
| XSS | HTML tag/attribute scanner: script-capable tags, `on*=` handlers on any tag, `javascript:`/`data:text/html` URLs (tolerating `java\tscript:`), `srcdoc`, CSS `expression()`, meta refresh, attribute break-outs, JS-context break-outs, template injection | `" onmouseover="alert(1)` |
| Path traversal | `../` and `..\` counting after decoding, `....//`, `..;/`, path escaping the web root | `..%c0%af..%c0%afetc/passwd` |
| LFI | Sensitive files as path components, stream wrappers (`php://filter`, `expect://`, `zip://`, `file://`) | `php://filter/convert.base64-encode/resource=index.php` |
| RFI | Remote URLs in include-style parameters, query-truncated script URLs, UNC paths | `page=http://evil/shell.txt?` |
| Command injection | Separator/substitution followed by a command; English-word commands need argument-like context; `$IFS`, `/dev/tcp`, `nc -e`, Shellshock | `a;/bin/cat${IFS}/etc/passwd` |
| SSRF | Host extraction (user-info aware), metadata endpoints, loopback/private/link-local/CGNAT, IPv6 local and IPv4-mapped, decimal/octal/hex IPs, rebinding domains, gopher/dict/file/ldap | `http://trusted@2130706433/` |
| Smuggling | Parser anomaly flags, enforced by rule 1002 | `Content-Length` + `Transfer-Encoding` |
| Other | XXE, Log4Shell/Spring4Shell, SSTI, NoSQL operators, prototype pollution, CRLF injection, executable uploads, scanner user agents | `${jndi:ldap://x/a}` |

**HTTP security:** method allowlist (`405`), Host validation, request size limits (URI, header count/bytes, body, argument count and length), malformed-request detection, encoding-evasion detection (double encoding, overlong UTF-8, `%u`, fullwidth, NUL), suspicious parameters, rate limiting, IP reputation via deny lists and temporary blocks.

**Advanced:** custom rules from the dashboard, rule enable/disable, four sensitivity levels and a custom threshold, detect-only mode, allow/deny lists (IPv4/IPv6 CIDR), temporary blocks, severity classification, false-positive management (scoped exclusions, one click from an event), correlation of multi-vector and sustained attacks, detection statistics, response leak detection, security response headers.

## Installation

```sh
# Debian/Ubuntu
sudo apt-get install -y build-essential libssl-dev python3

git clone https://github.com/chichakabdullayeva/MINI-WAF.git
cd MINI-WAF
make                    # -> build/miniwaf (TLS enabled when OpenSSL is found)
make test               # C unit tests under ASan + UBSan
./build/miniwaf -t      # validate configuration and rules
```

Build variants: `make asan` (sanitizer build), `make TLS=0` (no OpenSSL), `make CC=clang`.

## Running the WAF

**Quick demo** (builds, starts the demo shop on `:8000`, the WAF on `:8080`, the dashboard on `:9090`, and prints an admin token):

```sh
scripts/run_demo.sh              # add --simulate to generate 60 s of mixed traffic
```

**Manually:**

```sh
cp .env.example .env              # set WAF_ADMIN_TOKEN (openssl rand -hex 24)
set -a; . ./.env; set +a
python3 testapp/app.py --port 8000 &          # or point upstream_* at your own app
./build/miniwaf -c config/miniwaf.conf
```

```sh
curl -i 'http://127.0.0.1:8080/search?q=boots'                      # 200, forwarded
curl -i "http://127.0.0.1:8080/search?q=%27%20OR%20%271%27=%271"     # 403, blocked
python3 tools/simulate_traffic.py --duration 30 --burst              # demo traffic
```

`SIGINT`/`SIGTERM` trigger a graceful shutdown. If no admin token is configured, a random one is generated and written to `data/admin.token` (mode `0600`).

**HTTPS:** set `tls_cert` and `tls_key` (PEM). The WAF terminates TLS 1.2+ and forwards plain HTTP to the upstream with `X-Forwarded-Proto: https`, and adds HSTS.

## Configuration

Settings are layered: built-in defaults → config file (`-c`, default `config/miniwaf.conf`) → `data/settings.conf` (changes saved from the dashboard) → `WAF_<KEY>` environment variables. Every value is type- and range-checked, and errors report `file:line`.

| Setting | Default | Live | Meaning |
|---|---|---|---|
| `listen_addr`, `listen_port` | `0.0.0.0`, `8080` | | Client-facing listener |
| `upstream_host`, `upstream_port` | `127.0.0.1`, `8000` | | Protected application |
| `admin_addr`, `admin_port` | `127.0.0.1`, `9090` | | Admin API + dashboard (`admin_port = 0` disables it) |
| `admin_token` | (env `WAF_ADMIN_TOKEN`) | | Bearer token, at least 16 characters |
| `tls_cert`, `tls_key` | empty | | Enable HTTPS termination |
| `workers`, `admin_workers` | `32`, `4` | | Worker threads |
| `client_timeout_ms`, `upstream_timeout_ms` | `10000`, `15000` | | Socket timeouts |
| `max_uri_length`, `max_header_count`, `max_header_bytes` | `4096`, `64`, `16384` | | Request head limits |
| `max_body_bytes`, `max_args`, `max_arg_length` | `1048576`, `256`, `8192` | ✓ | Body and argument limits |
| `allowed_methods` | `GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS` | ✓ | Method allowlist |
| `mode` | `block` | ✓ | `off`, `detect` (monitor only) or `block` |
| `sensitivity` | `2` | ✓ | 1 low, 2 balanced, 3 high, 4 paranoid |
| `block_threshold` | `0` | ✓ | Anomaly score to block; `0` = 10/5/4/3 by sensitivity |
| `rate_limit_enabled`, `rate_limit_rps`, `rate_limit_burst` | `on`, `20`, `40` | ✓ | Token bucket per client IP |
| `rate_limit_block_after`, `temp_block_seconds` | `20`, `300` | ✓ | Escalation to a temporary block |
| `correlation_enabled`, `correlation_window_seconds` | `on`, `300` | ✓ | Attack correlation |
| `correlation_min_categories`, `correlation_min_blocks` | `3`, `10` | ✓ | Correlation thresholds |
| `response_inspection`, `response_inspect_bytes` | `on`, `65536` | ✓ / | Leak detection in responses |
| `security_headers`, `strip_server_headers` | `on`, `on` | ✓ | Response hardening |
| `rules_file`, `data_dir`, `event_log`, `dashboard_dir` | see file | | Paths |
| `log_allowed`, `event_buffer`, `log_level` | `off`, `5000`, `info` | ✓ / / | Logging |

**Sensitivity and scoring.** Severities weigh `low 2`, `medium 3`, `high 4`, `critical 5`. A rule runs only when `sensitivity ≥ level`, and detector findings count only above a minimum confidence (60/45/35/30 for sensitivity 1–4). A request is blocked when the summed score reaches the threshold or a `deny` rule matches. At the default (sensitivity 2, threshold 5) a single critical finding blocks, while a lone high-severity finding (for example a scanner user agent) is logged as `DETECT`.

## Dashboard

Open `http://127.0.0.1:9090/` and sign in with the admin token (kept in `sessionStorage` only). All data comes from the live admin API, and every control performs a real action.

- **Overview:** KPIs (inspected, allowed, blocked, detected, rate limited, latency), a per-minute activity chart for the last hour, attack distribution (click a bar to filter events), recent events, top attacking IPs with one-click blocking, most triggered rules, and system health.
- **Events:** filter by action, category, severity, source, IP and free text (path, rule, reason, evidence, request ID), with pagination. The detail drawer shows every match with location, reason and evidence. From there you can mark a false positive (scope: path, path + parameter, or whole site), block the IP for an hour, or denylist it.
- **Rules:** search and filter, enable or disable any rule live, and create or delete custom rules.
- **IP Access:** deny/allow lists (CIDR), temporary blocks with countdown, unblock.
- **Exclusions:** manage false-positive exclusions.
- **Playground:** dry-run any crafted request against the live rules. Presets cover SQLi, XSS, traversal, CMDi, SSRF, Log4Shell and scanners. Nothing is forwarded or counted.
- **Settings:** change mode, sensitivity, thresholds, rate limiting, correlation and response options; reset statistics.

Security of the console: the admin API listens on loopback by default, uses a constant-time bearer check, requires JSON bodies on mutations, and sends a strict CSP (`default-src 'self'`, no inline script, no eval, `frame-ancestors 'none'`). The UI renders data with `textContent` only, so logged payloads cannot execute.

## Admin API

All endpoints are under `http://<admin_addr>:<admin_port>/api/`. Everything except `GET /api/health` needs `Authorization: Bearer <token>`. `POST`/`PATCH` bodies must be `application/json`. Errors are returned as `{"error": "...", "status": N}`.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Status, version, uptime, mode, upstream reachability and latency, connections |
| GET | `/api/stats` | Counters, per-category totals, 60-minute timeline, top attackers, top rules, list sizes |
| POST | `/api/stats/reset` | Reset counters and charts |
| GET | `/api/events` | Search events: `action`, `category`, `severity` (minimum), `source`, `ip`, `q`, `since`, `limit` (≤500), `offset` |
| GET | `/api/events/{id}` | Event detail |
| POST | `/api/events/{id}/false-positive` | `{"scope": "path"\|"parameter"\|"rule", "note"}`: creates exclusions, marks the event |
| GET / POST | `/api/rules` | List rules (+ builtin check names) / create a custom rule |
| PATCH / DELETE | `/api/rules/{id}` | `{"enabled": bool}` / delete a custom rule |
| GET / PATCH | `/api/config` | Read / change live settings (validated as a whole, all-or-nothing) |
| GET / POST / DELETE | `/api/ip` | Lists / add `{"list": "allow"\|"deny", "cidr", "note"}` / remove `?list=&cidr=` |
| POST | `/api/ip/temp` | Temporary block `{"ip", "seconds", "reason"}` (remove via `DELETE /api/ip?list=temp&cidr=`) |
| GET / POST | `/api/exclusions` | List / add `{"rule_id", "path_prefix", "param", "note"}` |
| DELETE | `/api/exclusions/{id}` | Remove an exclusion |
| POST | `/api/test` | Dry-run inspection of `{"method", "path", "headers": {}, "body"}` |

See [docs/API.md](docs/API.md) for request and response examples.

## Rules

Rules live in [`rules/default.rules`](rules/default.rules), one per line:

```
id | category | severity | level | action | targets | operator | argument | message
2001 | sqli | auto | 1 | score | ARGS,COOKIES,BODY,ARGS_NAMES | detect | sqli | SQL injection
1106 | policy | medium | 1 | score | PATH | regex | /\.(git|svn)(/|$)|\.(bak|sql|env)$ | Access to sensitive or backup file
8001 | cmdi | critical | 1 | score | ARGS,BODY,HEADERS | regex | \$\{jndi:(ldap|rmi|dns)s?: | Log4Shell JNDI lookup
```

- **Operators:** `detect` (C detectors, severity `auto` from confidence), `builtin` (14 protocol/policy checks), `regex` (POSIX ERE, case-insensitive), `contains`, `pm` (phrase list).
- **Targets:** `PATH`, `URI`, `ARGS`, `QUERY_ARGS`, `BODY_ARGS`, `ARGS_NAMES`, `BODY`, `COOKIES`, `HEADERS`, `HEADER:<name>`, `FILES`, `RESPONSE_BODY`, `RESPONSE_HEADERS`, `REQUEST`.
- **Actions:** `score` (anomaly scoring), `deny` (block on match), `log` (record only).

The default set ships 43 rules. Custom rules (ids ≥ 100000) are created from the dashboard or API and persisted in `data/custom.rules`; enable/disable state lives in `data/rule_state.conf`. See [docs/RULES.md](docs/RULES.md) for writing rules and tuning false positives.

## Testing

```sh
make test               # 73 C unit tests / 691 checks, ASan + UBSan
make fuzz               # mutation fuzzer (FUZZ_ITERATIONS=200000 by default), ASan + UBSan
make integration        # 47 end-to-end tests against build/miniwaf
make integration-asan   # same, against the sanitizer build (fails on any sanitizer report)
make check              # unit + fuzz + integration-asan
```

- **Unit tests** (`tests/unit`): string buffer, config layering, JSON, the HTTP parser (smuggling flags, chunked decoding), normalization, every detector against attack *and* benign lists, rules parsing and persistence, engine verdicts and exclusions, IP filter, a multi-threaded rate limiter test, events and redaction, stats, correlation, and the socket server.
- **Fuzzer** (`tests/fuzz`): mutates hostile seed requests and drives the parser, decoder, engine, normalizer, detectors and JSON parser with exact-size buffers, so any over-read trips ASan.
- **Integration** (`tests/integration`): real traffic through the binary to the demo backend from a distinct loopback address per request. It covers legitimate traffic, a 62-entry benign corpus, about 100 attack payloads (blocked and correctly categorized), smuggling, size limits, header rewriting, de-chunking, rate limiting, allow/deny lists, correlation, detect mode, sensitivity, custom rules, the false-positive workflow, log redaction, concurrency, upstream failure, TLS, the admin API, and a Playwright test that operates every dashboard control (skipped when Playwright/Chrome is absent).
- All security tests run only against local, authorized targets that the harness starts itself.

## Example detection scenarios

**Legitimate request, forwarded and hardened**

```
$ curl -i 'http://127.0.0.1:8080/search?q=hiking%20boots'
HTTP/1.1 200 OK
Content-Type: application/json
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Referrer-Policy: strict-origin-when-cross-origin
X-Request-ID: 0a7c8253525b3c68
Connection: close

{"query": "hiking boots", "results": [{"id": 2, "name": "Waterproof Hiking Boots", ...}]}
```

(The backend's `Server` and `X-Powered-By` headers were removed.)

**SQL injection, blocked with a generic response**

```
$ curl -i -H 'Accept: application/json' \
  "http://127.0.0.1:8080/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
HTTP/1.1 403 Forbidden
X-Request-ID: 68e6ebb466d25e03

{"error":"Request blocked","status":403,"request_id":"68e6ebb466d25e03"}
```

**SSRF with an obfuscated IP: the event as logged (note the redacted token)**

```json
{
  "id": 42293, "timestamp": "2026-12-12T20:21:07.570Z", "client_ip": "127.30.0.3",
  "method": "GET", "path": "/fetch", "query": "url=http://2130706433/admin&token=[REDACTED]",
  "action": "BLOCK", "status": 403, "anomaly_score": 5, "threshold": 5, "severity": "critical",
  "categories": ["ssrf"],
  "matches": [{
    "rule_id": 6001, "category": "ssrf", "severity": "critical", "confidence": 90,
    "message": "Server-side request forgery", "location": "ARGS:url",
    "reason": "SSRF to loopback address 2130706433 (obfuscated IP notation)",
    "evidence": "http://2130706433/admin"
  }]
}
```

**More examples (all verified by the integration suite)**

| Request | Result | Recorded finding |
|---|---|---|
| `POST /login` form `username=admin'--` | 403 | string terminated and query truncated by comment |
| JSON `{"profile":{"bio":"<img src=x onerror=alert(1)>"}}` | 403 | event handler attribute onerror= in <img> at `BODY_ARGS:profile.bio` |
| `GET /files?name=..%252f..%252fetc%252fpasswd` | 403 | directory traversal + multiple URL encoding |
| Header `X-Api-Version: ${jndi:ldap://x/a}` | 403 | Log4Shell JNDI lookup |
| `Content-Length` + `Transfer-Encoding: chunked` | 403 | both Content-Length and Transfer-Encoding |
| `Transfer-Encoding: xchunked` | 400 | obfuscated Transfer-Encoding |
| `TRACE /` | 405 | method TRACE is not in the allowed list |
| `User-Agent: sqlmap/1.7` | 200 + DETECT | contains "sqlmap" (high, below threshold) |
| SQLi, then XSS, then traversal from one IP | then 403 for everything | multi-vector attack: 3+ attack classes; client temporarily blocked |
| 15 rapid requests (rps 2, burst 5) | 200×5 → 429 → 403 | rate limit exceeded; temporarily blocked |
| `GET /debug/error` (app leaks a SQL error) | 500 + DETECT | Database error message leaked in response |
| `q=O'Brien`, `fish & chips`, `select your size`, `my cat; cat food` | 200 | (allowed: no false positive) |

## Project structure

```
├── src/
│   ├── main.c                 entry point, config layering, signal handling
│   ├── core/                  strbuf, util, log, config, json
│   ├── http/                  http_parser.c (requests, responses, chunked), normalize.c
│   ├── detect/                detect_sqli.c, detect_xss.c, detect_file.c (traversal/LFI/RFI),
│   │                          detect_cmdi.c, detect_ssrf.c, detect_common.c
│   ├── engine/                rules.c (model, file format, persistence), collect.c, engine.c
│   ├── net/                   conn.c (TCP/TLS), server.c (worker pool), ipfilter.c, ratelimit.c
│   ├── monitor/               events.c (store, JSON log, redaction), stats.c, correlate.c
│   ├── proxy/                 proxy.c (request pipeline), app.c (lifecycle, live settings)
│   └── admin/                 admin.c (REST API, dashboard file server)
├── include/                   public headers for every module
├── rules/default.rules        built-in rule set
├── config/miniwaf.conf        documented default configuration
├── dashboard/                 index.html, app.js, style.css (static, served by the C admin API)
├── testapp/app.py             demo backend (safe; nothing is executed or fetched)
├── tests/
│   ├── unit/                  C unit tests + harness
│   ├── fuzz/                  mutation fuzzer
│   ├── integration/           end-to-end, admin API and browser tests (Python)
│   └── corpus/                attack payloads per category + benign inputs
├── tools/simulate_traffic.py  demo traffic generator
├── scripts/run_demo.sh        one-command demo
├── docs/                      API.md, RULES.md
├── .github/workflows/ci.yml   gcc + clang CI
├── Makefile, .env.example, .gitignore, LICENSE
```

Runtime state is written to `data/` (rule state, custom rules, exclusions, IP lists, live settings, generated admin token) and `logs/events.jsonl`. Both are git-ignored.

## Known limitations

This is a learning and demonstration project, not a replacement for a production WAF.

- **One request per connection.** Client keep-alive and pipelining are not supported (`Connection: close`). This keeps framing unambiguous but costs throughput. HTTP/2 and WebSockets (`Upgrade`) are not supported.
- **Blocking I/O worker pool.** Concurrency is bounded by `workers`; slow clients occupy a worker until `client_timeout_ms`. An event-driven design (epoll) would scale further.
- **Plain-HTTP upstream.** TLS is terminated at the WAF, and connections to the upstream are not encrypted. Compressed request bodies (`Content-Encoding`) are not decompressed for inspection. Responses are requested with `Accept-Encoding: identity` when response inspection is on.
- **Client identity is the TCP peer.** `X-Forwarded-For` from clients is never trusted. Running behind another proxy or load balancer would need a trusted-proxy setting (not implemented), otherwise every client appears as the balancer.
- **Heuristic detection.** The detectors are context-aware heuristics with confidence scores. They can be evaded by sufficiently novel encodings and can produce false positives on unusual content (code snippets in forms, for example). The tuning tools are sensitivity, exclusions and rule toggles. Only the first 64 KB of a response and a bounded number of values per request (1024) are inspected.
- **Single node, in-memory state.** Events (ring buffer), statistics, rate-limit buckets and correlation are per process and reset on restart. IP lists, rules, exclusions and live settings are persisted to files.
- **Linux-focused.** Uses `accept4`, `getrandom`, `SOCK_CLOEXEC`; other Unix systems would need small changes.

## License and author

MIT License, © 2026 Chichak Abdullayeva. See [LICENSE](LICENSE).
