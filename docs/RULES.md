# Writing rules and tuning detection

## Rule format

```
id | category | severity | level | action | targets | operator | argument | message
```

| Field | Values |
|---|---|
| `id` | Built-in rules < 100000; custom rules ≥ 100000 |
| `category` | `sqli`, `xss`, `traversal`, `lfi`, `rfi`, `cmdi`, `ssrf`, `smuggling`, `protocol`, `evasion`, `scanner`, `xxe`, `policy`, `ratelimit`, `ipblock`, `infoleak`, `correlation`, `custom` |
| `severity` | `low` (2 points), `medium` (3), `high` (4), `critical` (5), `auto` (detectors only) |
| `level` | 1–4: the rule runs when the configured `sensitivity` is at least this value |
| `action` | `score` adds to the anomaly score; `deny` blocks on its own (in block mode); `log` records an event without scoring |
| `targets` | Comma list (below) |
| `operator` | `detect`, `builtin`, `regex`, `contains`, `pm` |
| `argument` | Detector name, builtin check name, pattern, substring or comma-separated phrases |
| `message` | Human-readable name shown in events and the dashboard |

Fields are separated by `|`. Only `regex` arguments may contain `|` (alternation); the message is taken from after the last `|`.

## Targets

| Target | Values inspected |
|---|---|
| `PATH` | Canonical path: decoded, dot segments resolved, lower-cased |
| `URI` | Full request target, decoded but not resolved (keeps `../`) |
| `QUERY_ARGS` / `BODY_ARGS` / `ARGS` | Query arguments / urlencoded, JSON and multipart field values / both |
| `ARGS_NAMES` | Argument names, including JSON key paths such as `user.address.city` |
| `BODY` | Raw body when it is neither form, JSON nor multipart (XML, text...) |
| `COOKIES` | Each cookie value |
| `HEADERS` | Every header except credentials and framing headers (`Authorization`, `Cookie`, `Content-Length`, ...) |
| `HEADER:<name>` | One named header; repeat for several (`HEADER:Referer,HEADER:User-Agent`) |
| `FILES` | Upload file names (multipart). File contents are not inspected as parameters |
| `REQUEST` | Whole-request builtin checks |
| `RESPONSE_BODY`, `RESPONSE_HEADERS` | First `response_inspect_bytes` of the response and its headers |

All values are normalized before matching: URL-decoded repeatedly (multiple encoding is itself flagged), `%uXXXX`, overlong UTF-8 and fullwidth characters folded, HTML entities decoded, NUL bytes removed, lower-cased. Write patterns in lower case. Regexes are POSIX extended and case-insensitive anyway; use `[[:space:]]` rather than `\s`.

## Operators

- `detect`: one of the C detectors: `sqli`, `xss`, `traversal`, `lfi`, `rfi`, `cmdi`, `ssrf`. Each returns a confidence 0–100 and a reason. With `severity auto` the confidence maps to severity (≥80 critical, ≥60 high, ≥45 medium, ≥30 low). Findings below the sensitivity's minimum confidence (60/45/35/30) are ignored.
- `builtin`: `method_allowed`, `smuggling`, `malformed`, `missing_host`, `encoding_evasion`, `arg_limits`, `path_escape`, `prototype_pollution`, `param_pollution`, `missing_user_agent`, `absolute_uri`, `xxe`, `crlf_injection`, `bad_host`. Not available to custom rules.
- `regex`, `contains`, `pm` (phrase match: any of the comma-separated phrases).

## Examples

```
# block access to an internal endpoint unless an exclusion allows it
100000 | policy | critical | 1 | deny  | PATH | contains | /internal/ | Internal endpoint
# flag a leaked internal hostname in responses
100001 | infoleak | medium | 1 | log  | RESPONSE_BODY | pm | db01.corp.local,10.20.30.40 | Internal host leaked
# virtual patch for a vulnerable parameter
100002 | custom | high | 1 | score | QUERY_ARGS | regex | ^[^0-9] | Non-numeric product id
```

## Tuning false positives

1. Reproduce the request in the dashboard **Playground** to see which rules fire and why.
2. Prefer the narrowest fix. Open the event and use **Mark as false positive** with scope *path + parameter*. The rule then stops applying only to that parameter on that path.
3. If an application area legitimately accepts markup or code (a CMS editor, a code paste box), add an exclusion for the relevant rule (for example 3001 XSS) on that path prefix.
4. Disable a rule globally only when it does not fit the application at all.
5. Use `mode = detect` when deploying in front of a new application, and review DETECT events before switching to `block`.
