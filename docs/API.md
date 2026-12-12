# Admin API reference

Base URL: `http://<admin_addr>:<admin_port>` (default `http://127.0.0.1:9090`).

- Authentication: `Authorization: Bearer <admin token>` on every `/api/*` endpoint except `GET /api/health`. Wrong or missing tokens get `401` with `WWW-Authenticate: Bearer realm="miniwaf"`.
- `POST` and `PATCH` bodies must be JSON objects sent with `Content-Type: application/json` (`415` otherwise).
- Errors: `{"error": "<message>", "status": <code>}`.
- Responses carry `Cache-Control: no-store` and a strict Content-Security-Policy.

```sh
export T="Authorization: Bearer $WAF_ADMIN_TOKEN"
```

## Health

`GET /api/health` (no authentication)

```json
{"status":"ok","version":"0.1.0","uptime_s":42,"mode":"block",
 "upstream":{"host":"127.0.0.1","port":8000,"reachable":true,"latency_ms":0,"checked_ms":1797105889704},
 "proxy":{"active_connections":0,"rejected_connections":0,"workers":32,"tls":false}}
```

`status` is `degraded` when the last upstream probe failed.

## Statistics

`GET /api/stats`. Counters since start (or since the last reset):

| Field | Meaning |
|---|---|
| `total`, `allowed`, `detected`, `blocked` | Requests by verdict |
| `rate_limited`, `ip_blocked`, `protocol_errors`, `upstream_errors`, `response_leaks` | Specific outcomes |
| `bytes_in`, `bytes_out`, `avg_latency_ms`, `uptime_s` | Traffic |
| `categories` | `{"sqli": n, "xss": n, ...}` requests per attack category |
| `timeline` | 60 per-minute buckets `{t, total, allowed, detected, blocked}`, oldest first |
| `top_attackers` | Up to 10 `{ip, requests, detected, blocked, last_seen_ms, categories}` |
| `top_rules` | Up to 10 `{id, message, category, hits}` |
| `rules_total`, `rules_enabled`, `allowlist_size`, `denylist_size`, `temp_blocks`, `rate_limited_clients` | State sizes |
| `mode`, `sensitivity`, `threshold`, `upstream_up` | Current posture |

`POST /api/stats/reset` with body `{}` clears counters, timeline and top-attacker data.

## Events

`GET /api/events`. Query parameters (all optional):

| Parameter | Values |
|---|---|
| `action` | `ALLOW`, `DETECT`, `BLOCK` |
| `category` | `sqli`, `xss`, `traversal`, `lfi`, `rfi`, `cmdi`, `ssrf`, `smuggling`, `protocol`, `evasion`, `scanner`, `xxe`, `policy`, `ratelimit`, `ipblock`, `infoleak`, `correlation`, `custom` |
| `severity` | Minimum: `low`, `medium`, `high`, `critical` |
| `source` | `request`, `response`, `protocol`, `ratelimit`, `ipfilter`, `correlation` |
| `ip` | Exact client IP |
| `q` | Case-insensitive search in path, query, user agent, note, request ID, rule message/reason/evidence/location, or an exact rule ID |
| `since` | Epoch milliseconds |
| `limit`, `offset` | Paging (`limit` 1–500, default 50); newest first |

Response: `{"total": N, "offset": 0, "limit": 50, "events": [ ... ]}`. An event:

```json
{"id":12,"timestamp":"2026-12-12T20:21:07.570Z","ts_ms":1797106867570,"request_id":"c528c561c112cb3a",
 "client_ip":"203.0.113.9","method":"GET","host":"shop.example","path":"/fetch",
 "query":"url=http://2130706433/admin&token=[REDACTED]","user_agent":"curl/8.5.0",
 "action":"BLOCK","source":"request","status":403,"upstream_status":0,
 "anomaly_score":5,"threshold":5,"severity":"critical","categories":["ssrf"],
 "matches":[{"rule_id":6001,"category":"ssrf","severity":"critical","action":"score","confidence":90,
             "message":"Server-side request forgery","location":"ARGS:url",
             "reason":"SSRF to loopback address 2130706433 (obfuscated IP notation)",
             "evidence":"http://2130706433/admin"}],
 "duration_ms":0,"note":"","false_positive":false}
```

`GET /api/events/{id}` returns one event (`404` once it has left the in-memory ring buffer; the JSON log keeps it).

`POST /api/events/{id}/false-positive` with `{"scope": "path" | "parameter" | "rule", "note": "..."}` creates one exclusion per matched rule:

- `path`: the rule is skipped on paths starting with the event path
- `parameter`: as above, and only for the matched parameter/header/cookie
- `rule`: the rule is skipped site-wide (path prefix `/`)

The event is then flagged `false_positive: true`. Response `201`: `{"exclusions":[{"id":3,"rule_id":3001}],"ok":true}`.

## Rules

`GET /api/rules` → `{"rules":[{"id":2001,"category":"sqli","severity":"auto","level":1,"action":"score","targets":"ARGS,BODY,ARGS_NAMES,COOKIES","operator":"detect","argument":"sqli","message":"SQL injection","enabled":true,"custom":false,"hits":12}, ...],"builtins":["method_allowed", ...]}`

`POST /api/rules` creates a custom rule (id assigned from 100000 up):

```sh
curl -X POST -H "$T" -H 'Content-Type: application/json' http://127.0.0.1:9090/api/rules -d '{
  "category": "custom", "severity": "critical", "level": 1, "action": "deny",
  "targets": "ARGS,HEADER:X-Debug", "operator": "pm",
  "argument": "debug=true,internal-only", "message": "Block debug switches"}'
```

Validation errors (unknown target, invalid regex, `builtin` operator, `|` in fields...) return `400` with the reason.

`PATCH /api/rules/{id}` with `{"enabled": false}` disables any rule. `DELETE /api/rules/{id}` deletes a custom rule (built-in rules can only be disabled).

## Configuration

`GET /api/config` returns the live settings plus a `static` object (listen address, upstream, TLS, workers, paths, head limits), which needs a restart to change.

`PATCH /api/config` with any subset of live settings:

```sh
curl -X PATCH -H "$T" -H 'Content-Type: application/json' http://127.0.0.1:9090/api/config \
  -d '{"mode":"detect","sensitivity":3,"rate_limit_rps":10,"correlation_enabled":true}'
```

The whole patch is validated first; if any key is unknown, read-only or out of range, nothing is applied (`400`). Applied settings are persisted to `data/settings.conf`.

Live keys: `mode`, `sensitivity`, `block_threshold`, `rate_limit_enabled`, `rate_limit_rps`, `rate_limit_burst`, `rate_limit_block_after`, `temp_block_seconds`, `correlation_enabled`, `correlation_window_seconds`, `correlation_min_categories`, `correlation_min_blocks`, `response_inspection`, `security_headers`, `strip_server_headers`, `log_allowed`, `allowed_methods`, `max_body_bytes`, `max_args`, `max_arg_length`.

## IP access control

- `GET /api/ip` → `{"allow":[...],"deny":[...],"temp":[...]}`. Each entry is `{cidr, note, created_ms, expires_ms, remaining_s, hits}`.
- `POST /api/ip` with `{"list":"deny","cidr":"203.0.113.0/24","note":"abuse"}`. IPv4 and IPv6 CIDR; host bits are normalised (`192.168.5.77/24` → `192.168.5.0/24`).
- `DELETE /api/ip?list=deny&cidr=203.0.113.0/24`. Use `list=temp` to lift a temporary block (also resets the client's rate-limit bucket).
- `POST /api/ip/temp` with `{"ip":"198.51.100.23","seconds":900,"reason":"manual"}`. Single address, 1 s to 30 days; re-blocking extends the expiry.

Precedence: allowlist (trusted, not inspected) > denylist > temporary block.

## Exclusions

- `GET /api/exclusions` → `{"exclusions":[{"id":1,"rule_id":3001,"path_prefix":"/cms/","param":"content","note":"...","created_ms":...}]}`
- `POST /api/exclusions` with `{"rule_id": 3001, "path_prefix": "/cms/", "param": "content", "note": "editor posts HTML"}`. `rule_id: 0` means all rules, but then a path or parameter is required (a global "disable everything" exclusion is refused).
- `DELETE /api/exclusions/{id}`

## Dry-run inspection

`POST /api/test` inspects a crafted request with the live rules. Nothing is forwarded, logged or counted.

```sh
curl -X POST -H "$T" -H 'Content-Type: application/json' http://127.0.0.1:9090/api/test -d '{
  "method": "POST", "path": "/login",
  "headers": {"Content-Type": "application/x-www-form-urlencoded"},
  "body": "user=admin%27%20or%201%3D1--"}'
```

```json
{"verdict":"BLOCK","anomaly_score":5,"threshold":5,"denied":false,"status":403,"severity":"critical",
 "values_inspected":5,"canonical_path":"/login",
 "matches":[{"rule_id":2001,"category":"sqli","severity":"critical","action":"score","confidence":90,
             "message":"SQL injection","location":"BODY_ARGS:user","reason":"boolean tautology (or 1 = 1)",
             "evidence":"admin' or 1=1--"}]}
```

The path must be in origin form (`/...`) and already URL-encoded; requests the HTTP parser rejects return `422`.
