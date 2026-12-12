/*
 * Admin REST API and dashboard file server.
 *
 * Listens on its own address (default 127.0.0.1:9090). Everything under
 * /api/ except /api/health requires "Authorization: Bearer <admin token>",
 * compared in constant time. State-changing requests must carry a JSON
 * body (Content-Type: application/json), which together with the bearer
 * token rules out cross-site request forgery from a browser.
 */
#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "app.h"
#include "http.h"
#include "json.h"
#include "log.h"
#include "normalize.h"
#include "util.h"
#include "version.h"

#define ADMIN_MAX_BODY (64 * 1024)

struct admin_req {
    struct app *app;
    struct conn *c;
    struct http_request req;
    const char *method;
    char path[256];
    const char *query;
    const struct json_value *json; /* parsed body for POST/PATCH/PUT */
};

/* ------------------------------------------------------------ responses */

static const char security_headers[] =
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Cross-Origin-Opener-Policy: same-origin\r\n"
    "Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n";

static void respond(struct admin_req *r, int status, const char *ctype, const char *body, size_t len,
                    const char *extra)
{
    strbuf sb;
    sb_init(&sb, 0);
    sb_printf(&sb, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n"
                   "Cache-Control: no-store\r\n%s%s\r\n",
              status, http_status_text(status), ctype, len, security_headers, extra ? extra : "");
    conn_write_all(r->c, sb_str(&sb), sb.len);
    if (len && strcmp(r->method ? r->method : "", "HEAD") != 0)
        conn_write_all(r->c, body, len);
    sb_free(&sb);
}

static void respond_json(struct admin_req *r, int status, const strbuf *body)
{
    respond(r, status, "application/json", sb_str(body), body->len, NULL);
}

static void respond_error(struct admin_req *r, int status, const char *msg)
{
    strbuf sb;
    sb_init(&sb, 0);
    sb_putc(&sb, '{');
    json_kv_str(&sb, "error", msg, false);
    json_kv_int(&sb, "status", status, true);
    sb_putc(&sb, '}');
    respond_json(r, status, &sb);
    sb_free(&sb);
}

static void respond_ok(struct admin_req *r, const char *msg)
{
    strbuf sb;
    sb_init(&sb, 0);
    sb_putc(&sb, '{');
    json_kv_bool(&sb, "ok", true, false);
    json_kv_str(&sb, "message", msg, true);
    sb_putc(&sb, '}');
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

/* ------------------------------------------------------------ helpers */

static bool token_ok(const struct app *a, const char *auth)
{
    if (!auth || strncasecmp(auth, "Bearer ", 7) != 0)
        return false;
    const char *given = auth + 7;
    size_t gl = strlen(given), tl = strlen(a->admin_token);
    /* constant-time comparison over the expected token length */
    unsigned char diff = (unsigned char)(gl != tl);
    for (size_t i = 0; i < tl; i++)
        diff |= (unsigned char)(a->admin_token[i] ^ (i < gl ? given[i] : 0));
    return diff == 0;
}

static bool query_param(const char *query, const char *name, char *out, size_t outsz)
{
    out[0] = '\0';
    if (!query)
        return false;
    size_t nl = strlen(name);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (len > nl && strncmp(p, name, nl) == 0 && p[nl] == '=') {
            size_t vl = len - nl - 1;
            char *tmp = malloc(vl + 1);
            if (!tmp)
                return false;
            unsigned f = 0;
            size_t dl = norm_url_decode(p + nl + 1, vl, tmp, true, &f);
            str_ncopy(out, outsz, tmp, dl);
            free(tmp);
            return true;
        }
        p += len;
        if (*p == '&')
            p++;
    }
    return false;
}

/* Parses the trailing integer of "/api/rules/123" style paths. */
static bool path_id(const char *path, const char *prefix, long *id, const char **rest)
{
    size_t pl = strlen(prefix);
    if (strncmp(path, prefix, pl) != 0)
        return false;
    const char *p = path + pl;
    char *end = NULL;
    if (!isdigit((unsigned char)*p))
        return false;
    long v = strtol(p, &end, 10);
    if (v <= 0)
        return false;
    *id = v;
    if (rest)
        *rest = end;
    else if (*end)
        return false;
    return true;
}

static const char *jstr(const struct admin_req *r, const char *key, const char *dflt)
{
    const char *s = json_get_string(r->json, key);
    return s ? s : dflt;
}

/* Accepts JSON strings, numbers and booleans as setting values. */
static bool jvalue_text(const struct json_value *v, char *out, size_t outsz)
{
    switch (v->type) {
    case JSON_STRING: return str_copy(out, outsz, v->string);
    case JSON_BOOL: return str_copy(out, outsz, v->boolean ? "on" : "off");
    case JSON_NUMBER:
        if (v->number == (double)(long long)v->number)
            snprintf(out, outsz, "%lld", (long long)v->number);
        else
            snprintf(out, outsz, "%g", v->number);
        return true;
    default: return false;
    }
}

/* ------------------------------------------------------------ JSON views */

static void rule_to_json(const struct waf_rule *rule, strbuf *sb)
{
    strbuf t;
    sb_init(&t, 0);
    rule_targets_format(rule->targets, rule->header, &t);
    sb_putc(sb, '{');
    json_kv_int(sb, "id", rule->id, false);
    json_kv_str(sb, "category", category_name(rule->category), true);
    json_kv_str(sb, "severity", severity_name(rule->severity), true);
    json_kv_int(sb, "level", rule->level, true);
    json_kv_str(sb, "action", action_name(rule->action), true);
    json_kv_str(sb, "targets", sb_str(&t), true);
    json_kv_str(sb, "operator", op_name(rule->op), true);
    json_kv_str(sb, "argument", rule->arg, true);
    json_kv_str(sb, "message", rule->message, true);
    json_kv_bool(sb, "enabled", rule->enabled, true);
    json_kv_bool(sb, "custom", rule->custom, true);
    json_kv_int(sb, "hits", (long long)atomic_load(&rule->hits), true);
    sb_putc(sb, '}');
    sb_free(&t);
}

static void inspection_to_json(const struct inspection *in, strbuf *sb)
{
    sb_putc(sb, '{');
    json_kv_str(sb, "verdict", verdict_name(in->verdict), false);
    json_kv_int(sb, "anomaly_score", in->anomaly_score, true);
    json_kv_int(sb, "threshold", in->threshold, true);
    json_kv_bool(sb, "denied", in->denied, true);
    json_kv_int(sb, "status", in->status, true);
    json_kv_str(sb, "severity", severity_name(in->max_severity), true);
    json_kv_int(sb, "values_inspected", (long long)in->values_inspected, true);
    json_kv_str(sb, "canonical_path", in->canonical_path, true);
    sb_puts(sb, ",\"matches\":[");
    for (size_t i = 0; i < in->nmatches; i++) {
        const struct match *m = &in->matches[i];
        if (i)
            sb_putc(sb, ',');
        sb_putc(sb, '{');
        json_kv_int(sb, "rule_id", m->rule_id, false);
        json_kv_str(sb, "category", category_name(m->category), true);
        json_kv_str(sb, "severity", severity_name(m->severity), true);
        json_kv_str(sb, "action", action_name(m->action), true);
        json_kv_int(sb, "confidence", m->confidence, true);
        json_kv_str(sb, "message", m->message, true);
        json_kv_str(sb, "location", m->location, true);
        json_kv_str(sb, "reason", m->reason, true);
        json_kv_str(sb, "evidence", m->evidence, true);
        sb_putc(sb, '}');
    }
    sb_puts(sb, "]}");
}

static void config_to_json(const struct waf_config *c, strbuf *sb)
{
    sb_putc(sb, '{');
    json_kv_str(sb, "mode", config_mode_name(c->mode), false);
    json_kv_int(sb, "sensitivity", c->sensitivity, true);
    json_kv_int(sb, "block_threshold", c->block_threshold, true);
    json_kv_int(sb, "effective_threshold", config_effective_threshold(c), true);
    json_kv_bool(sb, "rate_limit_enabled", c->rate_limit_enabled, true);
    json_kv_double(sb, "rate_limit_rps", c->rate_limit_rps, true);
    json_kv_int(sb, "rate_limit_burst", c->rate_limit_burst, true);
    json_kv_int(sb, "rate_limit_block_after", c->rate_limit_block_after, true);
    json_kv_int(sb, "temp_block_seconds", c->temp_block_seconds, true);
    json_kv_bool(sb, "correlation_enabled", c->correlation_enabled, true);
    json_kv_int(sb, "correlation_window_seconds", c->correlation_window_seconds, true);
    json_kv_int(sb, "correlation_min_categories", c->correlation_min_categories, true);
    json_kv_int(sb, "correlation_min_blocks", c->correlation_min_blocks, true);
    json_kv_bool(sb, "response_inspection", c->response_inspection, true);
    json_kv_bool(sb, "security_headers", c->security_headers, true);
    json_kv_bool(sb, "strip_server_headers", c->strip_server_headers, true);
    json_kv_bool(sb, "log_allowed", c->log_allowed, true);
    json_kv_str(sb, "allowed_methods", c->allowed_methods, true);
    json_kv_int(sb, "max_body_bytes", (long long)c->max_body_bytes, true);
    json_kv_int(sb, "max_args", (long long)c->max_args, true);
    json_kv_int(sb, "max_arg_length", (long long)c->max_arg_length, true);
    /* read-only settings (restart required) */
    sb_puts(sb, ",\"static\":{");
    json_kv_str(sb, "listen", c->listen_addr, false);
    json_kv_int(sb, "listen_port", c->listen_port, true);
    json_kv_str(sb, "upstream_host", c->upstream_host, true);
    json_kv_int(sb, "upstream_port", c->upstream_port, true);
    json_kv_bool(sb, "tls", c->tls_cert[0] != '\0', true);
    json_kv_int(sb, "workers", c->workers, true);
    json_kv_str(sb, "rules_file", c->rules_file, true);
    json_kv_str(sb, "event_log", c->event_log, true);
    json_kv_int(sb, "max_uri_length", (long long)c->max_uri_length, true);
    json_kv_int(sb, "max_header_bytes", (long long)c->max_header_bytes, true);
    sb_puts(sb, "}}");
}

/* ------------------------------------------------------------ handlers */

static void h_health(struct admin_req *r)
{
    struct app *a = r->app;
    struct waf_config c;
    app_config_get(a, &c);
    int64_t now = time_now_ms();
    bool up = atomic_load(&a->stats.upstream_up);
    long long checked = atomic_load(&a->stats.upstream_checked_ms);
    strbuf sb;
    sb_init(&sb, 0);
    sb_putc(&sb, '{');
    json_kv_str(&sb, "status", up || checked == 0 ? "ok" : "degraded", false);
    json_kv_str(&sb, "version", MINIWAF_VERSION, true);
    json_kv_int(&sb, "uptime_s", (now - a->stats.start_ms) / 1000, true);
    json_kv_str(&sb, "mode", config_mode_name(c.mode), true);
    sb_puts(&sb, ",\"upstream\":{");
    json_kv_str(&sb, "host", c.upstream_host, false);
    json_kv_int(&sb, "port", c.upstream_port, true);
    json_kv_bool(&sb, "reachable", up, true);
    json_kv_int(&sb, "latency_ms", atomic_load(&a->stats.upstream_latency_ms), true);
    json_kv_int(&sb, "checked_ms", checked, true);
    sb_puts(&sb, "},\"proxy\":{");
    json_kv_int(&sb, "active_connections", atomic_load(&a->proxy.active), false);
    json_kv_int(&sb, "rejected_connections", (long long)atomic_load(&a->proxy.rejected), true);
    json_kv_int(&sb, "workers", a->proxy.nworkers, true);
    json_kv_bool(&sb, "tls", a->tls != NULL, true);
    sb_puts(&sb, "}}");
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_stats(struct admin_req *r)
{
    struct app *a = r->app;
    int64_t now = time_now_ms();
    struct waf_config c;
    app_config_get(a, &c);
    strbuf body;
    sb_init(&body, 0);
    stats_to_json(&a->stats, &a->engine.rules, now, 10, &body);
    /* append extra fields before the closing brace */
    if (body.len && body.data[body.len - 1] == '}') {
        body.len--;
        pthread_rwlock_rdlock(&a->engine.rules.lock);
        size_t nrules = a->engine.rules.count, enabled = 0;
        for (size_t i = 0; i < nrules; i++)
            enabled += a->engine.rules.rules[i]->enabled;
        pthread_rwlock_unlock(&a->engine.rules.lock);
        json_kv_int(&body, "rules_total", (long long)nrules, true);
        json_kv_int(&body, "rules_enabled", (long long)enabled, true);
        json_kv_int(&body, "allowlist_size", (long long)ipf_count(&a->ipf, IPL_ALLOW), true);
        json_kv_int(&body, "denylist_size", (long long)ipf_count(&a->ipf, IPL_DENY), true);
        json_kv_int(&body, "temp_blocks", (long long)ipf_count(&a->ipf, IPL_TEMP), true);
        json_kv_int(&body, "rate_limited_clients", (long long)rl_active(&a->rl), true);
        json_kv_str(&body, "mode", config_mode_name(c.mode), true);
        json_kv_int(&body, "sensitivity", c.sensitivity, true);
        json_kv_int(&body, "threshold", config_effective_threshold(&c), true);
        json_kv_bool(&body, "upstream_up", atomic_load(&a->stats.upstream_up), true);
        sb_putc(&body, '}');
    }
    respond_json(r, 200, &body);
    sb_free(&body);
}

static void h_events_list(struct admin_req *r)
{
    struct event_filter f;
    ev_filter_init(&f);
    char v[160];
    if (query_param(r->query, "action", v, sizeof v) && v[0]) {
        if (str_ieq(v, "ALLOW")) f.action = VERDICT_ALLOW;
        else if (str_ieq(v, "DETECT")) f.action = VERDICT_DETECT;
        else if (str_ieq(v, "BLOCK")) f.action = VERDICT_BLOCK;
        else { respond_error(r, 400, "action must be ALLOW, DETECT or BLOCK"); return; }
    }
    if (query_param(r->query, "category", v, sizeof v) && v[0]) {
        enum category cat;
        if (!category_parse(v, &cat))
            { respond_error(r, 400, "unknown category"); return; }
        f.category = cat;
    }
    if (query_param(r->query, "severity", v, sizeof v) && v[0]) {
        enum severity s;
        if (!severity_parse(v, &s) || s == SEV_AUTO)
            { respond_error(r, 400, "unknown severity"); return; }
        f.min_severity = s;
    }
    if (query_param(r->query, "source", v, sizeof v) && v[0]) {
        bool found = false;
        for (int s = SRC_REQUEST; s <= SRC_CORRELATION; s++)
            if (str_ieq(v, ev_source_name((enum event_source)s))) {
                f.source = s;
                found = true;
            }
        if (!found)
            { respond_error(r, 400, "unknown source"); return; }
    }
    query_param(r->query, "ip", f.ip, sizeof f.ip);
    query_param(r->query, "q", f.q, sizeof f.q);
    long n;
    if (query_param(r->query, "limit", v, sizeof v) && v[0]) {
        if (!parse_long(v, 1, 500, &n))
            { respond_error(r, 400, "limit must be 1-500"); return; }
        f.limit = (size_t)n;
    }
    if (query_param(r->query, "offset", v, sizeof v) && v[0]) {
        if (!parse_long(v, 0, 10000000, &n))
            { respond_error(r, 400, "invalid offset"); return; }
        f.offset = (size_t)n;
    }
    if (query_param(r->query, "since", v, sizeof v) && v[0]) {
        long long s = atoll(v);
        if (s <= 0)
            { respond_error(r, 400, "since must be epoch milliseconds"); return; }
        f.since_ms = s;
    }
    strbuf sb;
    sb_init(&sb, 0);
    ev_query_json(&r->app->events, &f, &sb);
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_event_get(struct admin_req *r, long id)
{
    struct waf_event *e = malloc(sizeof *e);
    if (!e)
        { respond_error(r, 500, "out of memory"); return; }
    if (!ev_get(&r->app->events, (uint64_t)id, e)) {
        free(e);
        { respond_error(r, 404, "event not found (it may have been evicted from the buffer)"); return; }
    }
    strbuf sb;
    sb_init(&sb, 0);
    ev_to_json(e, &sb);
    respond_json(r, 200, &sb);
    sb_free(&sb);
    free(e);
}

/*
 * Marks an event as a false positive and creates exclusions for the rules
 * that matched it, scoped to the event path (and parameter when requested).
 */
static void h_event_false_positive(struct admin_req *r, long id)
{
    struct app *a = r->app;
    struct waf_event *e = malloc(sizeof *e);
    if (!e)
        { respond_error(r, 500, "out of memory"); return; }
    if (!ev_get(&a->events, (uint64_t)id, e)) {
        free(e);
        { respond_error(r, 404, "event not found"); return; }
    }
    const char *scope = jstr(r, "scope", "path");
    bool per_param = strcmp(scope, "parameter") == 0;
    bool global_path = strcmp(scope, "rule") == 0;
    if (!per_param && !global_path && strcmp(scope, "path") != 0) {
        free(e);
        { respond_error(r, 400, "scope must be path, parameter or rule"); return; }
    }
    char note[160];
    snprintf(note, sizeof note, "false positive from event %ld%s%.100s", id,
             jstr(r, "note", "")[0] ? ": " : "", jstr(r, "note", ""));

    strbuf sb;
    sb_init(&sb, 0);
    sb_puts(&sb, "{\"exclusions\":[");
    size_t created = 0;
    char err[200] = "";
    for (size_t i = 0; i < e->nmatches; i++) {
        const struct match *m = &e->matches[i];
        if (m->rule_id <= 0)
            continue; /* synthetic matches (IP/rate limit) have nothing to exclude */
        char param[128] = "";
        const char *colon = strchr(m->location, ':');
        if (per_param && colon)
            str_copy(param, sizeof param, colon + 1);
        int xid = engine_add_exclusion(&a->engine, m->rule_id, global_path ? "/" : e->path, param, note, err,
                                       sizeof err);
        if (xid > 0) {
            if (created++)
                sb_putc(&sb, ',');
            sb_printf(&sb, "{\"id\":%d,\"rule_id\":%d}", xid, m->rule_id);
        }
    }
    sb_puts(&sb, "]");
    if (created == 0) {
        sb_free(&sb);
        free(e);
        { respond_error(r, 400, err[0] ? err : "this event has no rule matches that can be excluded"); return; }
    }
    ev_mark_false_positive(&a->events, (uint64_t)id);
    json_kv_bool(&sb, "ok", true, true);
    sb_putc(&sb, '}');
    log_info("event %ld marked as false positive (%zu exclusion(s), scope %s)", id, created, scope);
    respond_json(r, 201, &sb);
    sb_free(&sb);
    free(e);
}

static void h_rules_list(struct admin_req *r)
{
    struct ruleset *rs = &r->app->engine.rules;
    strbuf sb;
    sb_init(&sb, 0);
    sb_puts(&sb, "{\"rules\":[");
    pthread_rwlock_rdlock(&rs->lock);
    for (size_t i = 0; i < rs->count; i++) {
        if (i)
            sb_putc(&sb, ',');
        rule_to_json(rs->rules[i], &sb);
    }
    pthread_rwlock_unlock(&rs->lock);
    sb_puts(&sb, "],\"builtins\":[");
    for (size_t i = 0; i < builtin_count(); i++) {
        if (i)
            sb_putc(&sb, ',');
        json_str(&sb, builtin_name((int)i));
    }
    sb_puts(&sb, "]}");
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_rules_create(struct admin_req *r)
{
    struct ruleset *rs = &r->app->engine.rules;
    double level = 1;
    if (json_get(r->json, "level") && !json_get_number(r->json, "level", &level))
        { respond_error(r, 400, "level must be a number"); return; }
    char err[256] = "";
    int id = ruleset_next_custom_id(rs);
    struct waf_rule *rule =
        rule_create(id, jstr(r, "category", "custom"), jstr(r, "severity", "high"), (int)level,
                    jstr(r, "action", "score"), jstr(r, "targets", "ARGS"), jstr(r, "operator", "contains"),
                    jstr(r, "argument", ""), jstr(r, "message", ""), err, sizeof err);
    if (!rule)
        { respond_error(r, 400, err); return; }
    if (rule->op == OP_BUILTIN) {
        rule_free(rule);
        { respond_error(r, 400, "custom rules cannot use builtin checks"); return; }
    }
    if (!ruleset_add_custom(rs, rule, err, sizeof err)) {
        rule_free(rule);
        { respond_error(r, 400, err); return; }
    }
    strbuf sb;
    sb_init(&sb, 0);
    pthread_rwlock_rdlock(&rs->lock);
    struct waf_rule *stored = ruleset_find(rs, id);
    if (stored)
        rule_to_json(stored, &sb);
    pthread_rwlock_unlock(&rs->lock);
    log_info("custom rule %d created", id);
    respond_json(r, 201, &sb);
    sb_free(&sb);
}

static void h_rule_patch(struct admin_req *r, long id)
{
    bool enabled;
    if (!json_get_bool(r->json, "enabled", &enabled))
        { respond_error(r, 400, "body must contain {\"enabled\": true|false}"); return; }
    if (!ruleset_set_enabled(&r->app->engine.rules, (int)id, enabled))
        { respond_error(r, 404, "rule not found"); return; }
    log_info("rule %ld %s", id, enabled ? "enabled" : "disabled");
    respond_ok(r, enabled ? "rule enabled" : "rule disabled");
}

static void h_rule_delete(struct admin_req *r, long id)
{
    char err[200];
    if (!ruleset_remove_custom(&r->app->engine.rules, (int)id, err, sizeof err))
        { respond_error(r, strstr(err, "not found") ? 404 : 400, err); return; }
    log_info("custom rule %ld deleted", id);
    respond_ok(r, "rule deleted");
}

static void h_config_get(struct admin_req *r)
{
    struct waf_config c;
    app_config_get(r->app, &c);
    strbuf sb;
    sb_init(&sb, 0);
    config_to_json(&c, &sb);
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_config_patch(struct admin_req *r)
{
    if (!r->json || r->json->type != JSON_OBJECT || r->json->count == 0)
        { respond_error(r, 400, "body must be a non-empty JSON object of settings"); return; }
    /* validate everything first against a scratch copy, then apply */
    struct waf_config scratch;
    app_config_get(r->app, &scratch);
    char err[256], val[256];
    for (size_t i = 0; i < r->json->count; i++) {
        if (!jvalue_text(r->json->items[i], val, sizeof val)) {
            snprintf(err, sizeof err, "invalid value type for '%s'", r->json->keys[i]);
            { respond_error(r, 400, err); return; }
        }
        if (!config_set(&scratch, r->json->keys[i], val, err, sizeof err))
            { respond_error(r, 400, err); return; }
    }
    if (!config_validate(&scratch, err, sizeof err))
        { respond_error(r, 400, err); return; }
    for (size_t i = 0; i < r->json->count; i++) {
        jvalue_text(r->json->items[i], val, sizeof val);
        if (!app_config_set(r->app, r->json->keys[i], val, err, sizeof err))
            { respond_error(r, 400, err); return; }
    }
    h_config_get(r);
}

static void h_ip_get(struct admin_req *r)
{
    strbuf sb;
    sb_init(&sb, 0);
    ipf_to_json(&r->app->ipf, time_now_ms(), &sb);
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_ip_add(struct admin_req *r)
{
    enum ip_list l;
    if (!ipf_list_parse(jstr(r, "list", ""), &l) || l == IPL_TEMP)
        { respond_error(r, 400, "list must be 'allow' or 'deny'"); return; }
    char err[200];
    if (!ipf_add(&r->app->ipf, l, jstr(r, "cidr", ""), jstr(r, "note", ""), err, sizeof err))
        { respond_error(r, 400, err); return; }
    log_info("%s list: added %s", ipf_list_name(l), jstr(r, "cidr", ""));
    respond_ok(r, "address added");
}

static void h_ip_delete(struct admin_req *r)
{
    char list[16], cidr[64];
    enum ip_list l;
    if (!query_param(r->query, "list", list, sizeof list) || !ipf_list_parse(list, &l))
        { respond_error(r, 400, "query parameter list must be allow, deny or temp"); return; }
    if (!query_param(r->query, "cidr", cidr, sizeof cidr) || !cidr[0])
        { respond_error(r, 400, "query parameter cidr is required"); return; }
    if (!ipf_remove(&r->app->ipf, l, cidr))
        { respond_error(r, 404, "entry not found"); return; }
    if (l == IPL_TEMP) {
        struct ip_addr ip;
        if (ip_parse(cidr, &ip))
            rl_forget(&r->app->rl, &ip);
    }
    log_info("%s list: removed %s", ipf_list_name(l), cidr);
    respond_ok(r, "address removed");
}

static void h_ip_temp(struct admin_req *r)
{
    struct ip_addr ip;
    if (!ip_parse(jstr(r, "ip", ""), &ip))
        { respond_error(r, 400, "ip must be a single IPv4 or IPv6 address"); return; }
    double secs = 0;
    struct waf_config c;
    app_config_get(r->app, &c);
    if (!json_get_number(r->json, "seconds", &secs))
        secs = c.temp_block_seconds;
    if (secs < 1 || secs > 86400 * 30)
        { respond_error(r, 400, "seconds must be between 1 and 2592000"); return; }
    const char *reason = jstr(r, "reason", "manual block from dashboard");
    if (!ipf_temp_block(&r->app->ipf, &ip, (int)secs, reason, time_now_ms()))
        { respond_error(r, 500, "could not add temporary block"); return; }
    log_info("temporary block for %s (%d s): %s", jstr(r, "ip", ""), (int)secs, reason);
    respond_ok(r, "address temporarily blocked");
}

static void h_exclusions_get(struct admin_req *r)
{
    struct exclusion *list = NULL;
    size_t n = engine_list_exclusions(&r->app->engine, &list);
    strbuf sb;
    sb_init(&sb, 0);
    sb_puts(&sb, "{\"exclusions\":[");
    for (size_t i = 0; i < n; i++) {
        if (i)
            sb_putc(&sb, ',');
        sb_putc(&sb, '{');
        json_kv_int(&sb, "id", list[i].id, false);
        json_kv_int(&sb, "rule_id", list[i].rule_id, true);
        json_kv_str(&sb, "path_prefix", list[i].path_prefix, true);
        json_kv_str(&sb, "param", list[i].param, true);
        json_kv_str(&sb, "note", list[i].note, true);
        json_kv_int(&sb, "created_ms", list[i].created_ms, true);
        sb_putc(&sb, '}');
    }
    sb_puts(&sb, "]}");
    free(list);
    respond_json(r, 200, &sb);
    sb_free(&sb);
}

static void h_exclusions_add(struct admin_req *r)
{
    double rule_id = 0;
    if (json_get(r->json, "rule_id") && !json_get_number(r->json, "rule_id", &rule_id))
        { respond_error(r, 400, "rule_id must be a number (0 = all rules)"); return; }
    char err[200];
    int id = engine_add_exclusion(&r->app->engine, (int)rule_id, jstr(r, "path_prefix", ""), jstr(r, "param", ""),
                                  jstr(r, "note", ""), err, sizeof err);
    if (id < 0)
        { respond_error(r, 400, err); return; }
    strbuf sb;
    sb_init(&sb, 0);
    sb_printf(&sb, "{\"id\":%d}", id);
    respond_json(r, 201, &sb);
    sb_free(&sb);
}

static void h_exclusion_delete(struct admin_req *r, long id)
{
    if (!engine_remove_exclusion(&r->app->engine, (int)id))
        { respond_error(r, 404, "exclusion not found"); return; }
    respond_ok(r, "exclusion removed");
}

/*
 * Dry-run inspection of a crafted request (the dashboard "playground").
 * Nothing is forwarded, logged or counted.
 */
static void h_test(struct admin_req *r)
{
    const char *method = jstr(r, "method", "GET");
    const char *path = jstr(r, "path", "/");
    const char *body = jstr(r, "body", "");
    strbuf raw;
    sb_init(&raw, ADMIN_MAX_BODY * 2);
    sb_printf(&raw, "%s %s HTTP/1.1\r\n", method, path);
    bool has_host = false, has_ua = false;
    const struct json_value *hdrs = json_get(r->json, "headers");
    if (hdrs && hdrs->type == JSON_OBJECT) {
        for (size_t i = 0; i < hdrs->count; i++) {
            if (hdrs->items[i]->type != JSON_STRING)
                continue;
            const char *k = hdrs->keys[i], *v = hdrs->items[i]->string;
            if (strpbrk(k, "\r\n:") || strpbrk(v, "\r\n")) {
                sb_free(&raw);
                { respond_error(r, 400, "header names/values must not contain line breaks"); return; }
            }
            if (strcasecmp(k, "Content-Length") == 0 || strcasecmp(k, "Transfer-Encoding") == 0)
                continue;
            has_host |= strcasecmp(k, "Host") == 0;
            has_ua |= strcasecmp(k, "User-Agent") == 0;
            sb_printf(&raw, "%s: %s\r\n", k, v);
        }
    }
    if (!has_host)
        sb_puts(&raw, "Host: playground.local\r\n");
    if (!has_ua)
        sb_puts(&raw, "User-Agent: Mozilla/5.0 (playground)\r\n");
    size_t blen = strlen(body);
    if (blen)
        sb_printf(&raw, "Content-Length: %zu\r\n", blen);
    sb_puts(&raw, "\r\n");

    struct waf_config c;
    app_config_get(r->app, &c);
    struct http_limits lim = {c.max_uri_length, c.max_header_count, c.max_header_bytes, c.max_body_bytes};
    struct http_request req;
    http_request_init(&req);
    int status = 400;
    const char *reason = "";
    enum http_result rc = http_parse_request_head(sb_str(&raw), raw.len, &lim, &req, &status, &reason);
    sb_free(&raw);
    if (rc != HTTP_OK) {
        http_request_free(&req);
        char msg[200];
        snprintf(msg, sizeof msg, "request rejected by the HTTP parser: %d %s", status, reason);
        { respond_error(r, 422, msg); return; }
    }
    if (blen) {
        req.body = str_ndup(body, blen);
        req.body_len = req.body ? blen : 0;
    }
    if (c.mode == WAF_MODE_OFF)
        c.mode = WAF_MODE_BLOCK; /* show what would happen */
    struct inspection *in = malloc(sizeof *in);
    if (!in) {
        http_request_free(&req);
        { respond_error(r, 500, "out of memory"); return; }
    }
    engine_inspect_request(&r->app->engine, &req, &c, in);
    strbuf sb;
    sb_init(&sb, 0);
    inspection_to_json(in, &sb);
    respond_json(r, 200, &sb);
    sb_free(&sb);
    free(in);
    http_request_free(&req);
}

/* ------------------------------------------------------------ static files */

static const char *mime_type(const char *path)
{
    const char *dot = strrchr(path, '.');
    if (!dot) return NULL;
    if (!strcmp(dot, ".html")) return "text/html; charset=utf-8";
    if (!strcmp(dot, ".js")) return "text/javascript; charset=utf-8";
    if (!strcmp(dot, ".css")) return "text/css; charset=utf-8";
    if (!strcmp(dot, ".svg")) return "image/svg+xml";
    if (!strcmp(dot, ".png")) return "image/png";
    if (!strcmp(dot, ".ico")) return "image/x-icon";
    if (!strcmp(dot, ".json")) return "application/json";
    if (!strcmp(dot, ".woff2")) return "font/woff2";
    return NULL;
}

static void serve_static(struct admin_req *r)
{
    struct waf_config c;
    app_config_get(r->app, &c);
    const char *rel = strcmp(r->path, "/") == 0 ? "/index.html" : r->path;
    /* only simple relative names: letters, digits, '-', '_', '.', '/'; no dot segments */
    for (const char *p = rel; *p; p++)
        if (!isalnum((unsigned char)*p) && !strchr("-_./", *p))
            { respond_error(r, 404, "not found"); return; }
    if (strstr(rel, "..") || strstr(rel, "//"))
        { respond_error(r, 404, "not found"); return; }
    const char *ctype = mime_type(rel);
    if (!ctype)
        { respond_error(r, 404, "not found"); return; }

    char full[1024];
    snprintf(full, sizeof full, "%s%s", c.dashboard_dir, rel);
    int fd = open(full, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 8 * 1024 * 1024) {
        if (fd >= 0)
            close(fd);
        { respond_error(r, 404, "not found"); return; }
    }
    char *buf = malloc((size_t)st.st_size + 1);
    ssize_t got = buf ? read(fd, buf, (size_t)st.st_size) : -1;
    close(fd);
    if (got != st.st_size) {
        free(buf);
        { respond_error(r, 500, "read error"); return; }
    }
    respond(r, 200, ctype, buf, (size_t)got, NULL);
    free(buf);
}

/* ------------------------------------------------------------ dispatch */

static bool method_is(const struct admin_req *r, const char *m)
{
    return strcmp(r->method, m) == 0;
}

static void route(struct admin_req *r)
{
    const char *p = r->path;
    long id;
    const char *rest = NULL;

    if (strncmp(p, "/api/", 5) != 0) {
        if (method_is(r, "GET") || method_is(r, "HEAD"))
            { serve_static(r); return; }
        { respond_error(r, 405, "method not allowed"); return; }
    }
    if (strcmp(p, "/api/health") == 0 && method_is(r, "GET"))
        { h_health(r); return; }

    if (!token_ok(r->app, http_get_header(&r->req, "Authorization"))) {
        log_warn("admin API: rejected unauthenticated request from %s to %s", r->c->peer_ip, p);
        { respond(r, 401, "application/json", "{\"error\":\"authentication required\",\"status\":401}", 47,
                       "WWW-Authenticate: Bearer realm=\"miniwaf\"\r\n"); return; }
    }

    if (strcmp(p, "/api/stats") == 0 && method_is(r, "GET")) { h_stats(r); return; }
    if (strcmp(p, "/api/stats/reset") == 0 && method_is(r, "POST")) {
        stats_reset(&r->app->stats);
        { respond_ok(r, "statistics reset"); return; }
    }
    if (strcmp(p, "/api/events") == 0 && method_is(r, "GET")) { h_events_list(r); return; }
    if (path_id(p, "/api/events/", &id, &rest)) {
        if (*rest == '\0' && method_is(r, "GET")) { h_event_get(r, id); return; }
        if (strcmp(rest, "/false-positive") == 0 && method_is(r, "POST")) { h_event_false_positive(r, id); return; }
    }
    if (strcmp(p, "/api/rules") == 0) {
        if (method_is(r, "GET")) { h_rules_list(r); return; }
        if (method_is(r, "POST")) { h_rules_create(r); return; }
    }
    if (path_id(p, "/api/rules/", &id, NULL)) {
        if (method_is(r, "PATCH")) { h_rule_patch(r, id); return; }
        if (method_is(r, "DELETE")) { h_rule_delete(r, id); return; }
    }
    if (strcmp(p, "/api/config") == 0) {
        if (method_is(r, "GET")) { h_config_get(r); return; }
        if (method_is(r, "PATCH")) { h_config_patch(r); return; }
    }
    if (strcmp(p, "/api/ip") == 0) {
        if (method_is(r, "GET")) { h_ip_get(r); return; }
        if (method_is(r, "POST")) { h_ip_add(r); return; }
        if (method_is(r, "DELETE")) { h_ip_delete(r); return; }
    }
    if (strcmp(p, "/api/ip/temp") == 0 && method_is(r, "POST")) { h_ip_temp(r); return; }
    if (strcmp(p, "/api/exclusions") == 0) {
        if (method_is(r, "GET")) { h_exclusions_get(r); return; }
        if (method_is(r, "POST")) { h_exclusions_add(r); return; }
    }
    if (path_id(p, "/api/exclusions/", &id, NULL) && method_is(r, "DELETE")) { h_exclusion_delete(r, id); return; }
    if (strcmp(p, "/api/test") == 0 && method_is(r, "POST")) { h_test(r); return; }

    respond_error(r, 404, "no such endpoint or method");
}

void admin_handle(struct conn *c, void *ctx)
{
    struct admin_req r;
    memset(&r, 0, sizeof r);
    r.app = ctx;
    r.c = c;
    r.method = "GET";
    http_request_init(&r.req);

    strbuf in;
    sb_init(&in, 16384 + ADMIN_MAX_BODY);
    struct http_limits lim = {2048, 64, 16384, ADMIN_MAX_BODY};
    char buf[8192];
    enum http_result rc = HTTP_INCOMPLETE;
    int status = 400;
    const char *reason = "bad request";
    while (rc == HTTP_INCOMPLETE) {
        ssize_t n = conn_read(c, buf, sizeof buf);
        if (n <= 0 || !sb_append(&in, buf, (size_t)n))
            goto out;
        http_request_free(&r.req);
        http_request_init(&r.req);
        rc = http_parse_request_head(sb_str(&in), in.len, &lim, &r.req, &status, &reason);
    }
    if (rc != HTTP_OK) {
        respond_error(&r, status, reason);
        goto out;
    }
    r.method = r.req.method;
    if (r.req.chunked) {
        respond_error(&r, 411, "chunked bodies are not accepted; send Content-Length");
        goto out;
    }
    size_t need = r.req.content_length > 0 ? (size_t)r.req.content_length : 0;
    while (in.len - r.req.head_len < need) {
        ssize_t n = conn_read(c, buf, sizeof buf);
        if (n <= 0 || !sb_append(&in, buf, (size_t)n))
            goto out;
    }
    /* decoded, canonical path for routing */
    {
        strbuf canon;
        sb_init(&canon, 0);
        unsigned f = 0;
        char *dec = str_dup(r.req.path);
        if (dec) {
            norm_url_decode(dec, strlen(dec), dec, false, &f);
            norm_path(dec, &canon, &f);
            free(dec);
        }
        str_copy(r.path, sizeof r.path, sb_str(&canon));
        sb_free(&canon);
        if (f & (NF_PATH_ESCAPE | NF_NUL_BYTE)) {
            respond_error(&r, 400, "invalid path");
            goto out;
        }
    }
    r.query = r.req.query;

    struct json_value *body = NULL;
    bool mutating = method_is(&r, "POST") || method_is(&r, "PATCH") || method_is(&r, "PUT");
    if (mutating && strncmp(r.path, "/api/", 5) == 0) {
        const char *ct = http_get_header(&r.req, "Content-Type");
        if (!ct || !str_istarts_with(ct, "application/json")) {
            respond_error(&r, 415, "Content-Type must be application/json");
            goto out;
        }
        char err[128];
        const char *bp = need ? sb_str(&in) + r.req.head_len : "{}";
        body = json_parse(bp, need ? need : 2, err, sizeof err);
        if (!body || body->type != JSON_OBJECT) {
            json_free(body);
            char msg[200];
            snprintf(msg, sizeof msg, "invalid JSON body: %s", body ? "expected an object" : err);
            respond_error(&r, 400, msg);
            goto out;
        }
        r.json = body;
    }
    route(&r);
    json_free(body);
out:
    http_request_free(&r.req);
    sb_free(&in);
}
