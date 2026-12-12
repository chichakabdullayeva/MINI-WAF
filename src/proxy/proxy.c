/*
 * Reverse proxy request pipeline.
 *
 *   client -> [parse head] -> [IP allow/deny/temp] -> [rate limit]
 *          -> [read body] -> [inspect] -> [correlate]
 *          -> block page                      (verdict BLOCK)
 *          -> upstream -> [inspect response] -> client   (ALLOW / DETECT)
 *
 * One request per connection: responses carry "Connection: close", which
 * keeps framing unambiguous between client, WAF and upstream (no
 * pipelining means no desynchronisation surface).
 */
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "app.h"
#include "http.h"
#include "json.h"
#include "log.h"
#include "util.h"

#define IO_CHUNK 16384

struct ctx {
    struct app *app;
    struct conn *client;
    struct waf_config cfg;
    char rid[20];
    int64_t t0_mono;
    int64_t now_ms;
    strbuf in;
    struct http_request req;
    bool have_req;
    struct inspection insp;
    int status_sent;
    int upstream_status;
};

static void gen_request_id(char out[20])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char b[8];
    if (!random_bytes(b, sizeof b))
        memset(b, 0, sizeof b);
    for (int i = 0; i < 8; i++) {
        out[i * 2] = hex[b[i] >> 4];
        out[i * 2 + 1] = hex[b[i] & 15];
    }
    out[16] = '\0';
}

static bool wants_json(const struct ctx *x)
{
    const char *acc = x->have_req ? http_get_header(&x->req, "Accept") : NULL;
    return acc && strstr(acc, "json") && !strstr(acc, "text/html");
}

static void send_response(struct ctx *x, int status, const char *ctype, const char *body, const char *extra)
{
    strbuf sb;
    sb_init(&sb, 0);
    size_t blen = body ? strlen(body) : 0;
    sb_printf(&sb,
              "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n"
              "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-ID: %s\r\n%s\r\n",
              status, http_status_text(status), ctype, blen, x->rid, extra ? extra : "");
    if (body)
        sb_append(&sb, body, blen);
    conn_write_all(x->client, sb_str(&sb), sb.len);
    atomic_fetch_add(&x->app->stats.bytes_out, sb.len);
    x->status_sent = status;
    sb_free(&sb);
}

/* Deliberately generic: the client learns nothing about which rule fired. */
static void send_block(struct ctx *x, int status, const char *title, const char *extra)
{
    char body[1024];
    if (wants_json(x)) {
        snprintf(body, sizeof body,
                 "{\"error\":\"%s\",\"status\":%d,\"request_id\":\"%s\"}\n", title, status, x->rid);
        send_response(x, status, "application/json", body, extra);
    } else {
        snprintf(body, sizeof body,
                 "<!doctype html><html><head><meta charset=\"utf-8\"><title>%d %s</title>"
                 "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;"
                 "align-items:center;justify-content:center;height:100vh;margin:0}main{max-width:32rem;padding:2rem;"
                 "border:1px solid #334155;border-radius:12px;background:#111827}h1{margin-top:0;font-size:1.4rem}"
                 "code{color:#f87171}</style></head><body><main><h1>%s</h1>"
                 "<p>This request was stopped by the web application firewall.</p>"
                 "<p>If you believe this is a mistake, contact the site administrator and quote request ID "
                 "<code>%s</code>.</p></main></body></html>\n",
                 status, http_status_text(status), title, x->rid);
        send_response(x, status, "text/html; charset=utf-8", body, extra);
    }
}

static void base_event(struct ctx *x, struct waf_event *e, enum event_source src)
{
    memset(e, 0, sizeof *e);
    e->ts_ms = x->now_ms;
    e->source = src;
    str_copy(e->request_id, sizeof e->request_id, x->rid);
    ev_fill_from_request(e, x->have_req ? &x->req : NULL, x->client->peer_ip);
    e->duration_ms = time_mono_ms() - x->t0_mono;
}

static void add_synthetic_match(struct waf_event *e, int rule_id, enum category cat, enum severity sev,
                                const char *message, const char *location, const char *reason)
{
    if (e->nmatches >= EVENT_MATCHES)
        return;
    struct match *m = &e->matches[e->nmatches++];
    memset(m, 0, sizeof *m);
    m->rule_id = rule_id;
    m->category = cat;
    m->severity = sev;
    m->action = ACT_DENY;
    m->confidence = 100;
    str_copy(m->message, sizeof m->message, message);
    str_copy(m->location, sizeof m->location, location);
    str_copy(m->reason, sizeof m->reason, reason);
    e->categories |= 1u << cat;
    if (sev > e->severity)
        e->severity = sev;
}

/* ------------------------------------------------------------ reading */

/* Reads more client data; returns bytes read, 0 on EOF, -1 on error/timeout/limit. */
static ssize_t read_more(struct ctx *x)
{
    char buf[IO_CHUNK];
    ssize_t n = conn_read(x->client, buf, sizeof buf);
    if (n > 0) {
        atomic_fetch_add(&x->app->stats.bytes_in, (unsigned long long)n);
        if (!sb_append(&x->in, buf, (size_t)n))
            return -2; /* exceeds the buffer limit */
    }
    return n;
}

static void protocol_error(struct ctx *x, int status, const char *reason)
{
    struct app *a = x->app;
    atomic_fetch_add(&a->stats.protocol_errors, 1);
    send_block(x, status, http_status_text(status), NULL);

    struct waf_event e;
    base_event(x, &e, SRC_PROTOCOL);
    e.action = VERDICT_BLOCK;
    e.status = status;
    uint32_t smuggle = HA_CL_AND_TE | HA_DUP_TE | HA_TE_HTTP10 | HA_CL_CONFLICT | HA_TE_OBFUSCATED | HA_BAD_CHUNK;
    bool is_smuggling = x->req.anomalies & smuggle;
    char why[160];
    snprintf(why, sizeof why, "%s", reason);
    if (is_smuggling)
        add_synthetic_match(&e, 1002, CAT_SMUGGLING, SEV_CRITICAL, "HTTP request smuggling indicator", "REQUEST",
                            why);
    else
        add_synthetic_match(&e, 1003, CAT_PROTOCOL, status >= 500 ? SEV_MEDIUM : SEV_HIGH,
                            "Malformed HTTP request", "REQUEST", why);
    str_copy(e.note, sizeof e.note, reason);
    ev_record(&a->events, &e);
    stats_record(&a->stats, &x->client->peer, VERDICT_BLOCK, e.categories, x->now_ms,
                 time_mono_ms() - x->t0_mono);
}

static bool read_head(struct ctx *x)
{
    struct http_limits lim = {x->cfg.max_uri_length, x->cfg.max_header_count, x->cfg.max_header_bytes,
                              x->cfg.max_body_bytes};
    for (;;) {
        if (x->in.len > 0) {
            int status = 400;
            const char *reason = "bad request";
            http_request_free(&x->req);
            http_request_init(&x->req);
            enum http_result rc = http_parse_request_head(sb_str(&x->in), x->in.len, &lim, &x->req, &status, &reason);
            if (rc == HTTP_OK) {
                x->have_req = true;
                return true;
            }
            if (rc == HTTP_ERROR) {
                x->have_req = x->req.method != NULL;
                protocol_error(x, status, reason);
                return false;
            }
        }
        ssize_t n = read_more(x);
        if (n == -2) {
            protocol_error(x, 431, "request header fields too large");
            return false;
        }
        if (n <= 0) {
            if (x->in.len > 0) /* started a request but never finished it */
                protocol_error(x, 408, "incomplete request head (timeout or disconnect)");
            return false;
        }
    }
}

static bool read_body(struct ctx *x)
{
    size_t start = x->req.head_len;
    const char *expect = http_get_header(&x->req, "Expect");
    bool has_body = x->req.chunked || x->req.content_length > 0;
    if (has_body && expect && strcasecmp(expect, "100-continue") == 0 && x->in.len == start) {
        static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
        conn_write_all(x->client, cont, sizeof cont - 1);
    }

    if (x->req.chunked) {
        strbuf body;
        sb_init(&body, x->cfg.max_body_bytes + 1);
        for (;;) {
            size_t used = 0;
            int st = 400;
            enum http_result rc = http_decode_chunked(sb_str(&x->in) + start, x->in.len - start,
                                                      x->cfg.max_body_bytes, &body, &used, &x->req.anomalies, &st);
            if (rc == HTTP_OK)
                break;
            if (rc == HTTP_ERROR) {
                sb_free(&body);
                protocol_error(x, st, st == 413 ? "request body too large" : "malformed chunked body");
                return false;
            }
            ssize_t n = read_more(x);
            if (n <= 0) {
                sb_free(&body);
                protocol_error(x, n == -2 ? 413 : 408, "incomplete chunked body");
                return false;
            }
        }
        x->req.body = sb_detach(&body, &x->req.body_len);
        return true;
    }

    if (x->req.content_length > 0) {
        size_t need = (size_t)x->req.content_length;
        while (x->in.len - start < need) {
            ssize_t n = read_more(x);
            if (n <= 0) {
                protocol_error(x, n == -2 ? 413 : 408, "request body shorter than Content-Length");
                return false;
            }
        }
        x->req.body = str_ndup(sb_str(&x->in) + start, need);
        if (!x->req.body) {
            protocol_error(x, 500, "out of memory");
            return false;
        }
        x->req.body_len = need;
    }
    return true;
}

/* ------------------------------------------------------------ policy gates */

/*
 * Requests from an already-blocked client are counted but only logged as an
 * event once per client per 10 s window (with the number suppressed), so a
 * flooding client cannot flush the event buffer or bloat the log.
 */
#define BLOCK_LOG_SLOTS 1024
#define BLOCK_LOG_INTERVAL_MS 10000

struct block_log_slot {
    struct ip_addr ip;
    int64_t last_ms;
    unsigned long suppressed;
};

static struct block_log_slot block_log[BLOCK_LOG_SLOTS];
static pthread_mutex_t block_log_lock = PTHREAD_MUTEX_INITIALIZER;

/* Returns true when an event should be written; *suppressed = events skipped since the last one. */
static bool block_log_should_record(const struct ip_addr *ip, int64_t now_ms, unsigned long *suppressed)
{
    struct block_log_slot *s = &block_log[ip_hash(ip) % BLOCK_LOG_SLOTS];
    bool record;
    pthread_mutex_lock(&block_log_lock);
    if (!ip_equal(&s->ip, ip) || now_ms - s->last_ms >= BLOCK_LOG_INTERVAL_MS) {
        *suppressed = ip_equal(&s->ip, ip) ? s->suppressed : 0;
        s->ip = *ip;
        s->last_ms = now_ms;
        s->suppressed = 0;
        record = true;
    } else {
        s->suppressed++;
        record = false;
    }
    pthread_mutex_unlock(&block_log_lock);
    return record;
}

static bool ip_gate(struct ctx *x, bool *trusted)
{
    struct app *a = x->app;
    char matched[200] = "";
    enum ip_decision d = ipf_check(&a->ipf, &x->client->peer, x->now_ms, matched, sizeof matched);
    *trusted = d == IPD_ALLOW;
    if (d != IPD_DENY && d != IPD_TEMP_BLOCK)
        return true;

    atomic_fetch_add(&a->stats.ip_blocked, 1);
    send_block(x, 403, "Access denied", NULL);
    stats_record(&a->stats, &x->client->peer, VERDICT_BLOCK, 1u << CAT_IPBLOCK, x->now_ms,
                 time_mono_ms() - x->t0_mono);
    unsigned long suppressed = 0;
    if (!block_log_should_record(&x->client->peer, x->now_ms, &suppressed))
        return false;
    struct waf_event e;
    base_event(x, &e, SRC_IPFILTER);
    e.action = VERDICT_BLOCK;
    e.status = 403;
    char reason[200];
    snprintf(reason, sizeof reason, "%s (%.150s)", d == IPD_DENY ? "IP on deny list" : "IP temporarily blocked",
             matched);
    add_synthetic_match(&e, 0, CAT_IPBLOCK, SEV_HIGH, d == IPD_DENY ? "Denylisted IP" : "Temporarily blocked IP",
                        "CLIENT_IP", reason);
    if (suppressed)
        snprintf(e.note, sizeof e.note, "%.120s; %lu similar requests not logged", reason, suppressed);
    else
        str_copy(e.note, sizeof e.note, reason);
    ev_record(&a->events, &e);
    return false;
}

static bool rate_gate(struct ctx *x)
{
    struct app *a = x->app;
    const struct waf_config *cfg = &x->cfg;
    if (!cfg->rate_limit_enabled || cfg->rate_limit_rps <= 0)
        return true;
    int viol = 0;
    enum rl_result r = rl_check(&a->rl, &x->client->peer, cfg->rate_limit_rps, cfg->rate_limit_burst, x->now_ms, &viol);
    if (r != RL_LIMITED)
        return true;

    atomic_fetch_add(&a->stats.rate_limited, 1);
    send_block(x, 429, "Too many requests", "Retry-After: 1\r\n");

    bool escalate = cfg->rate_limit_block_after > 0 && viol >= cfg->rate_limit_block_after;
    if (viol == 1 || viol % 25 == 0 || escalate) {
        struct waf_event e;
        base_event(x, &e, SRC_RATELIMIT);
        e.action = VERDICT_BLOCK;
        e.status = 429;
        char reason[160];
        snprintf(reason, sizeof reason, "exceeded %.1f req/s (burst %d); %d limited requests this minute",
                 cfg->rate_limit_rps, cfg->rate_limit_burst, viol);
        add_synthetic_match(&e, 0, CAT_RATELIMIT, escalate ? SEV_HIGH : SEV_MEDIUM, "Rate limit exceeded",
                            "CLIENT_IP", reason);
        if (escalate) {
            ipf_temp_block(&a->ipf, &x->client->peer, cfg->temp_block_seconds, "rate limit abuse", x->now_ms);
            rl_forget(&a->rl, &x->client->peer);
            snprintf(e.note, sizeof e.note, "client temporarily blocked for %ds after %d violations",
                     cfg->temp_block_seconds, viol);
            log_warn("temporarily blocked %s for %ds (rate limit abuse)", x->client->peer_ip, cfg->temp_block_seconds);
        } else {
            str_copy(e.note, sizeof e.note, reason);
        }
        ev_record(&a->events, &e);
    }
    stats_record(&a->stats, &x->client->peer, VERDICT_BLOCK, 1u << CAT_RATELIMIT, x->now_ms,
                 time_mono_ms() - x->t0_mono);
    return false;
}

static void correlate(struct ctx *x)
{
    struct app *a = x->app;
    if (!x->cfg.correlation_enabled || x->insp.nmatches == 0)
        return;
    struct corr_settings cs = {x->cfg.correlation_window_seconds, x->cfg.correlation_min_categories,
                               x->cfg.correlation_min_blocks};
    struct corr_alert al;
    if (!corr_observe(&a->corr, &x->client->peer, x->insp.categories, x->insp.verdict == VERDICT_BLOCK, x->now_ms,
                      &cs, &al))
        return;
    bool blocking = x->cfg.mode == WAF_MODE_BLOCK;
    if (blocking)
        ipf_temp_block(&a->ipf, &x->client->peer, x->cfg.temp_block_seconds, "correlated attack", x->now_ms);

    struct waf_event e;
    base_event(x, &e, SRC_CORRELATION);
    e.action = blocking ? VERDICT_BLOCK : VERDICT_DETECT;
    e.status = 0;
    e.categories = al.categories | (1u << CAT_CORRELATION);
    add_synthetic_match(&e, 0, CAT_CORRELATION, SEV_CRITICAL, "Correlated attack campaign", "CLIENT_IP", al.reason);
    snprintf(e.note, sizeof e.note, "%.150s%s", al.reason,
             blocking ? "; client temporarily blocked" : " (detect mode: not blocked)");
    ev_record(&a->events, &e);
    log_warn("correlation: %s from %s", al.reason, x->client->peer_ip);
}

/* ------------------------------------------------------------ upstream */

static bool hop_by_hop(const char *name, const char *connection_tokens)
{
    static const char *const skip[] = {"Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer",
                                       "Transfer-Encoding", "Upgrade", "Expect", "Content-Length",
                                       "X-Forwarded-For", "X-Real-IP", "X-Forwarded-Proto", "X-Request-ID",
                                       "Proxy-Authorization"};
    for (size_t i = 0; i < ARRAY_LEN(skip); i++)
        if (strcasecmp(name, skip[i]) == 0)
            return true;
    /* headers nominated by the Connection header are hop-by-hop too */
    if (connection_tokens) {
        const char *p = connection_tokens;
        size_t nl = strlen(name);
        while (*p) {
            while (*p == ' ' || *p == ',')
                p++;
            const char *s = p;
            while (*p && *p != ',' && *p != ' ')
                p++;
            if ((size_t)(p - s) == nl && strncasecmp(s, name, nl) == 0)
                return true;
        }
    }
    return false;
}

static void build_upstream_request(struct ctx *x, strbuf *out)
{
    const struct http_request *r = &x->req;
    /* origin-form target: absolute-form is rewritten to path + query */
    sb_printf(out, "%s %s%s%s HTTP/1.1\r\n", r->method, r->path ? r->path : "/", r->query ? "?" : "",
              r->query ? r->query : "");
    const char *conn_tokens = http_get_header(r, "Connection");
    for (size_t i = 0; i < r->nheaders; i++) {
        const struct http_header *h = &r->headers[i];
        if (hop_by_hop(h->name, conn_tokens))
            continue;
        if (x->cfg.response_inspection && strcasecmp(h->name, "Accept-Encoding") == 0)
            continue; /* ask for an uncompressed body so it can be inspected */
        sb_printf(out, "%s: %s\r\n", h->name, h->value);
    }
    if (x->cfg.response_inspection)
        sb_puts(out, "Accept-Encoding: identity\r\n");
    sb_printf(out, "X-Forwarded-For: %s\r\nX-Real-IP: %s\r\nX-Forwarded-Proto: %s\r\nX-Request-ID: %s\r\n",
              x->client->peer_ip, x->client->peer_ip, x->client->tls ? "https" : "http", x->rid);
    if (r->body_len > 0 || strcmp(r->method, "POST") == 0 || strcmp(r->method, "PUT") == 0 ||
        strcmp(r->method, "PATCH") == 0)
        sb_printf(out, "Content-Length: %zu\r\n", r->body_len);
    sb_puts(out, "Connection: close\r\n\r\n");
}

static bool textual(const char *ctype)
{
    if (!ctype)
        return true;
    return str_istarts_with(ctype, "text/") || mem_icase_find(ctype, strlen(ctype), "json") ||
           mem_icase_find(ctype, strlen(ctype), "xml") || mem_icase_find(ctype, strlen(ctype), "javascript");
}

static bool response_header_dropped(const char *name, bool strip_server)
{
    static const char *const hop[] = {"Connection", "Keep-Alive", "Proxy-Connection"};
    static const char *const leaky[] = {"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                                        "X-Runtime", "X-Generator"};
    for (size_t i = 0; i < ARRAY_LEN(hop); i++)
        if (strcasecmp(name, hop[i]) == 0)
            return true;
    if (strip_server)
        for (size_t i = 0; i < ARRAY_LEN(leaky); i++)
            if (strcasecmp(name, leaky[i]) == 0)
                return true;
    return false;
}

static void write_response_head(struct ctx *x, const struct http_response *res, strbuf *out)
{
    sb_printf(out, "HTTP/1.1 %d %s\r\n", res->status, res->reason ? res->reason : http_status_text(res->status));
    for (size_t i = 0; i < res->nheaders; i++) {
        const struct http_header *h = &res->headers[i];
        if (response_header_dropped(h->name, x->cfg.strip_server_headers))
            continue;
        sb_printf(out, "%s: %s\r\n", h->name, h->value);
    }
    if (x->cfg.security_headers) {
        if (!http_response_header(res, "X-Content-Type-Options"))
            sb_puts(out, "X-Content-Type-Options: nosniff\r\n");
        if (!http_response_header(res, "X-Frame-Options"))
            sb_puts(out, "X-Frame-Options: SAMEORIGIN\r\n");
        if (!http_response_header(res, "Referrer-Policy"))
            sb_puts(out, "Referrer-Policy: strict-origin-when-cross-origin\r\n");
        if (x->client->tls && !http_response_header(res, "Strict-Transport-Security"))
            sb_puts(out, "Strict-Transport-Security: max-age=31536000\r\n");
    }
    sb_printf(out, "X-Request-ID: %s\r\nConnection: close\r\n\r\n", x->rid);
}

static void record_response_leak(struct ctx *x, const struct inspection *ri, int status)
{
    struct app *a = x->app;
    atomic_fetch_add(&a->stats.response_leaks, 1);
    struct waf_event e;
    base_event(x, &e, SRC_RESPONSE);
    ev_fill_from_inspection(&e, ri);
    e.status = status;
    e.upstream_status = x->upstream_status;
    str_copy(e.note, sizeof e.note,
             ri->verdict == VERDICT_BLOCK ? "response replaced: sensitive data leak" : "information leak in response");
    ev_record(&a->events, &e);
}

/* Returns the status delivered to the client, or 0 if nothing could be sent. */
static int forward(struct ctx *x)
{
    struct app *a = x->app;
    char err[256];
    int ufd = tcp_connect(x->cfg.upstream_host, x->cfg.upstream_port, x->cfg.upstream_timeout_ms, err, sizeof err);
    if (ufd < 0) {
        atomic_fetch_add(&a->stats.upstream_errors, 1);
        log_warn("upstream unavailable: %s", err);
        send_block(x, 502, "Bad gateway", NULL);
        return 502;
    }
    struct conn up;
    memset(&up, 0, sizeof up);
    up.fd = ufd;

    strbuf out;
    sb_init(&out, 0);
    build_upstream_request(x, &out);
    bool ok = conn_write_all(&up, sb_str(&out), out.len) &&
              (x->req.body_len == 0 || conn_write_all(&up, x->req.body, x->req.body_len));
    sb_free(&out);
    if (!ok) {
        conn_close(&up);
        atomic_fetch_add(&a->stats.upstream_errors, 1);
        send_block(x, 502, "Bad gateway", NULL);
        return 502;
    }

    /* response head */
    strbuf resp;
    sb_init(&resp, 65536 + x->cfg.response_inspect_bytes + IO_CHUNK);
    struct http_response res;
    http_response_init(&res);
    char buf[IO_CHUNK];
    enum http_result rc = HTTP_INCOMPLETE;
    while (rc == HTTP_INCOMPLETE) {
        ssize_t n = conn_read(&up, buf, sizeof buf);
        if (n <= 0 || !sb_append(&resp, buf, (size_t)n)) {
            rc = HTTP_ERROR;
            break;
        }
        http_response_free(&res);
        http_response_init(&res);
        rc = http_parse_response_head(sb_str(&resp), resp.len, 65536, &res);
    }
    if (rc != HTTP_OK) {
        http_response_free(&res);
        sb_free(&resp);
        conn_close(&up);
        atomic_fetch_add(&a->stats.upstream_errors, 1);
        send_block(x, 502, "Bad gateway", NULL);
        return 502;
    }
    x->upstream_status = res.status;

    const char *cl_hdr = http_response_header(&res, "Content-Length");
    long long content_length = cl_hdr ? atoll(cl_hdr) : -1;
    bool no_body = strcmp(x->req.method, "HEAD") == 0 || res.status == 204 || res.status == 304 ||
                   (res.status >= 100 && res.status < 200);
    bool inspect = x->cfg.response_inspection && x->cfg.mode != WAF_MODE_OFF && !no_body &&
                   textual(http_response_header(&res, "Content-Type"));

    size_t have = resp.len - res.head_len;
    bool upstream_eof = false;
    if (inspect) {
        size_t want = x->cfg.response_inspect_bytes;
        if (content_length >= 0 && (size_t)content_length < want)
            want = (size_t)content_length;
        while (have < want) {
            ssize_t n = conn_read(&up, buf, sizeof buf);
            if (n <= 0) {
                upstream_eof = true;
                break;
            }
            if (!sb_append(&resp, buf, (size_t)n))
                break;
            have += (size_t)n;
        }
        size_t ilen = have < x->cfg.response_inspect_bytes ? have : x->cfg.response_inspect_bytes;
        struct inspection ri;
        engine_inspect_response(&a->engine, x->insp.canonical_path[0] ? x->insp.canonical_path : x->req.path,
                                &res, sb_str(&resp) + res.head_len, ilen, &x->cfg, &ri);
        if (ri.nmatches > 0) {
            bool replace = ri.verdict == VERDICT_BLOCK;
            record_response_leak(x, &ri, replace ? 502 : res.status);
            if (replace) {
                http_response_free(&res);
                sb_free(&resp);
                conn_close(&up);
                send_block(x, 502, "Response blocked", NULL);
                return 502;
            }
        }
    }

    strbuf head;
    sb_init(&head, 0);
    write_response_head(x, &res, &head);
    bool client_ok = conn_write_all(x->client, sb_str(&head), head.len);
    unsigned long long sent = head.len;
    sb_free(&head);
    if (client_ok && have > 0 && !no_body) {
        client_ok = conn_write_all(x->client, sb_str(&resp) + res.head_len, have);
        sent += have;
    }
    size_t body_sent = have;
    int status = res.status;
    http_response_free(&res);
    sb_free(&resp);

    /* stream the rest until upstream closes or Content-Length is satisfied */
    while (client_ok && !upstream_eof && !no_body &&
           (content_length < 0 || body_sent < (size_t)content_length)) {
        ssize_t n = conn_read(&up, buf, sizeof buf);
        if (n <= 0)
            break;
        client_ok = conn_write_all(x->client, buf, (size_t)n);
        body_sent += (size_t)n;
        sent += (unsigned long long)n;
    }
    conn_close(&up);
    atomic_fetch_add(&a->stats.bytes_out, sent);
    x->status_sent = status;
    return status;
}

/* ------------------------------------------------------------ entry point */

void proxy_handle(struct conn *c, void *arg)
{
    struct ctx x;
    memset(&x, 0, sizeof x);
    x.app = arg;
    x.client = c;
    x.t0_mono = time_mono_ms();
    x.now_ms = time_now_ms();
    app_config_get(x.app, &x.cfg);
    gen_request_id(x.rid);
    sb_init(&x.in, x.cfg.max_header_bytes + x.cfg.max_body_bytes * 2 + 65536);
    http_request_init(&x.req);

    if (!read_head(&x))
        goto done;

    bool trusted = false;
    if (!ip_gate(&x, &trusted))
        goto done;
    if (!trusted && x.cfg.mode != WAF_MODE_OFF && !rate_gate(&x))
        goto done;
    if (!read_body(&x))
        goto done;

    if (!trusted)
        engine_inspect_request(&x.app->engine, &x.req, &x.cfg, &x.insp);
    correlate(&x);

    struct waf_event e;
    if (x.insp.verdict == VERDICT_BLOCK) {
        send_block(&x, x.insp.status ? x.insp.status : 403, x.insp.status == 405 ? "Method not allowed" : "Request blocked",
                   x.insp.status == 405 ? "Allow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\n" : NULL);
        base_event(&x, &e, SRC_REQUEST);
        ev_fill_from_inspection(&e, &x.insp);
        e.status = x.status_sent;
        ev_record(&x.app->events, &e);
        stats_record(&x.app->stats, &c->peer, VERDICT_BLOCK, x.insp.categories, x.now_ms, time_mono_ms() - x.t0_mono);
        goto done;
    }

    int status = forward(&x);
    stats_record(&x.app->stats, &c->peer, x.insp.verdict, x.insp.categories, x.now_ms, time_mono_ms() - x.t0_mono);
    if (x.insp.verdict == VERDICT_DETECT || (x.cfg.log_allowed && x.insp.verdict == VERDICT_ALLOW)) {
        base_event(&x, &e, SRC_REQUEST);
        ev_fill_from_inspection(&e, &x.insp);
        e.status = status;
        e.upstream_status = x.upstream_status;
        if (trusted)
            str_copy(e.note, sizeof e.note, "trusted client (allowlist): not inspected");
        else if (x.insp.verdict == VERDICT_DETECT && x.cfg.mode == WAF_MODE_DETECT && x.insp.anomaly_score >= x.insp.threshold)
            str_copy(e.note, sizeof e.note, "would have been blocked (detect mode)");
        ev_record(&x.app->events, &e);
    }

done:
    http_request_free(&x.req);
    sb_free(&x.in);
}
