#include "events.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "json.h"
#include "log.h"
#include "normalize.h"
#include "util.h"

#define REDACTED "[REDACTED]"

const char *ev_source_name(enum event_source s)
{
    switch (s) {
    case SRC_REQUEST: return "request";
    case SRC_RESPONSE: return "response";
    case SRC_PROTOCOL: return "protocol";
    case SRC_RATELIMIT: return "ratelimit";
    case SRC_IPFILTER: return "ipfilter";
    case SRC_CORRELATION: return "correlation";
    }
    return "request";
}

/* ---------------------------------------------------------------- redaction */

bool ev_sensitive_name(const char *name)
{
    static const char *const contains[] = {"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
                                           "api-key", "auth", "session", "jwt", "credit", "card", "cvv",
                                           "ssn", "otp", "private_key", "signature", "csrf", "xsrf"};
    static const char *const exact[] = {"pass", "pin", "sid", "key", "cc", "code", "sig"};
    char low[128];
    str_copy(low, sizeof low, name);
    str_lower(low);
    for (size_t i = 0; i < ARRAY_LEN(contains); i++)
        if (strstr(low, contains[i]))
            return true;
    for (size_t i = 0; i < ARRAY_LEN(exact); i++)
        if (strcmp(low, exact[i]) == 0)
            return true;
    return false;
}

void ev_redact_query(const char *query, char *out, size_t outsz)
{
    strbuf sb;
    sb_init(&sb, outsz > 1 ? outsz - 1 : 1);
    sb_append(&sb, "", 0);
    const char *p = query;
    bool first = true;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t plen = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', plen);
        if (!first)
            sb_putc(&sb, '&');
        first = false;
        if (eq) {
            char name[128];
            char *dec = str_ndup(p, (size_t)(eq - p));
            unsigned fl = 0;
            if (dec) {
                size_t dl = norm_url_decode(dec, strlen(dec), dec, true, &fl);
                str_ncopy(name, sizeof name, dec, dl);
                free(dec);
            } else {
                name[0] = '\0';
            }
            sb_append(&sb, p, (size_t)(eq - p) + 1);
            if (ev_sensitive_name(name))
                sb_puts(&sb, REDACTED);
            else
                sb_append(&sb, eq + 1, plen - (size_t)(eq - p) - 1);
        } else {
            sb_append(&sb, p, plen);
        }
        p += plen;
        if (*p == '&')
            p++;
    }
    if (!sb_ok(&sb)) {
        /* truncated: keep a valid prefix */
        str_ncopy(out, outsz, sb_str(&sb), sb.len);
    } else {
        str_copy(out, outsz, sb_str(&sb));
    }
    sb_free(&sb);
}

static bool looks_like_secret(const char *s)
{
    /* JWTs, bearer tokens and long opaque credentials */
    if (strstr(s, "eyj") || strstr(s, "eyJ") || mem_icase_find(s, strlen(s), "bearer "))
        return true;
    size_t run = 0;
    for (const char *p = s; *p; p++) {
        if (isalnum((unsigned char)*p) || *p == '-' || *p == '_') {
            if (++run >= 40)
                return true;
        } else {
            run = 0;
        }
    }
    return false;
}

void ev_redact_evidence(const char *location, char *evidence, size_t size)
{
    const char *colon = strchr(location, ':');
    const char *name = colon ? colon + 1 : location;
    /* nested JSON paths: check the last component too */
    const char *leaf = strrchr(name, '.');
    if (ev_sensitive_name(name) || (leaf && ev_sensitive_name(leaf + 1)) || looks_like_secret(evidence))
        str_copy(evidence, size, REDACTED);
}

/* ---------------------------------------------------------------- filling */

void ev_fill_from_request(struct waf_event *e, const struct http_request *req, const char *client_ip)
{
    str_copy(e->client_ip, sizeof e->client_ip, client_ip);
    if (!req)
        return;
    str_copy(e->method, sizeof e->method, req->method ? req->method : "");
    const char *host = http_get_header(req, "Host");
    str_copy(e->host, sizeof e->host, host ? host : "");
    str_copy(e->path, sizeof e->path, req->path ? req->path : "");
    if (req->query)
        ev_redact_query(req->query, e->query, sizeof e->query);
    const char *ua = http_get_header(req, "User-Agent");
    str_copy(e->user_agent, sizeof e->user_agent, ua ? ua : "");
}

void ev_fill_from_inspection(struct waf_event *e, const struct inspection *in)
{
    e->action = in->verdict;
    e->anomaly_score = in->anomaly_score;
    e->threshold = in->threshold;
    e->severity = in->max_severity;
    e->categories = in->categories;
    e->nmatches = in->nmatches < EVENT_MATCHES ? in->nmatches : EVENT_MATCHES;
    for (size_t i = 0; i < e->nmatches; i++) {
        e->matches[i] = in->matches[i];
        ev_redact_evidence(e->matches[i].location, e->matches[i].evidence, sizeof e->matches[i].evidence);
    }
}

/* ---------------------------------------------------------------- JSON */

void ev_to_json(const struct waf_event *e, strbuf *out)
{
    char ts[40];
    time_format_iso(e->ts_ms, ts, sizeof ts);
    sb_putc(out, '{');
    json_kv_int(out, "id", (long long)e->id, false);
    json_kv_str(out, "timestamp", ts, true);
    json_kv_int(out, "ts_ms", e->ts_ms, true);
    json_kv_str(out, "request_id", e->request_id, true);
    json_kv_str(out, "client_ip", e->client_ip, true);
    json_kv_str(out, "method", e->method, true);
    json_kv_str(out, "host", e->host, true);
    json_kv_str(out, "path", e->path, true);
    json_kv_str(out, "query", e->query, true);
    json_kv_str(out, "user_agent", e->user_agent, true);
    json_kv_str(out, "action", verdict_name(e->action), true);
    json_kv_str(out, "source", ev_source_name(e->source), true);
    json_kv_int(out, "status", e->status, true);
    json_kv_int(out, "upstream_status", e->upstream_status, true);
    json_kv_int(out, "anomaly_score", e->anomaly_score, true);
    json_kv_int(out, "threshold", e->threshold, true);
    json_kv_str(out, "severity", severity_name(e->severity), true);
    sb_puts(out, ",\"categories\":[");
    bool first = true;
    for (int c = 0; c < CAT__COUNT; c++) {
        if (!(e->categories & (1u << c)))
            continue;
        if (!first)
            sb_putc(out, ',');
        json_str(out, category_name((enum category)c));
        first = false;
    }
    sb_puts(out, "],\"matches\":[");
    for (size_t i = 0; i < e->nmatches; i++) {
        const struct match *m = &e->matches[i];
        if (i)
            sb_putc(out, ',');
        sb_putc(out, '{');
        json_kv_int(out, "rule_id", m->rule_id, false);
        json_kv_str(out, "category", category_name(m->category), true);
        json_kv_str(out, "severity", severity_name(m->severity), true);
        json_kv_str(out, "action", action_name(m->action), true);
        json_kv_int(out, "confidence", m->confidence, true);
        json_kv_str(out, "message", m->message, true);
        json_kv_str(out, "location", m->location, true);
        json_kv_str(out, "reason", m->reason, true);
        json_kv_str(out, "evidence", m->evidence, true);
        sb_putc(out, '}');
    }
    sb_putc(out, ']');
    json_kv_int(out, "duration_ms", e->duration_ms, true);
    json_kv_str(out, "note", e->note, true);
    json_kv_bool(out, "false_positive", e->false_positive, true);
    sb_putc(out, '}');
}

/* ---------------------------------------------------------------- store */

static FILE *open_log(const char *path, size_t *bytes)
{
    FILE *f = fopen(path, "a");
    if (!f)
        return NULL;
    struct stat st;
    *bytes = fstat(fileno(f), &st) == 0 ? (size_t)st.st_size : 0;
    return f;
}

bool ev_init(struct event_store *s, size_t capacity, const char *log_path)
{
    memset(s, 0, sizeof *s);
    pthread_mutex_init(&s->lock, NULL);
    s->cap = capacity ? capacity : 1000;
    s->ring = calloc(s->cap, sizeof *s->ring);
    if (!s->ring)
        return false;
    s->next_id = 1;
    s->rotate_bytes = 50u * 1024 * 1024;
    if (log_path && log_path[0]) {
        str_copy(s->log_path, sizeof s->log_path, log_path);
        s->log = open_log(log_path, &s->log_bytes);
        if (!s->log) {
            log_error("cannot open event log %s: %s", log_path, strerror(errno));
            return false;
        }
    }
    return true;
}

void ev_destroy(struct event_store *s)
{
    if (s->log)
        fclose(s->log);
    free(s->ring);
    pthread_mutex_destroy(&s->lock);
    s->ring = NULL;
}

static void rotate_locked(struct event_store *s)
{
    char old[700];
    snprintf(old, sizeof old, "%s.1", s->log_path);
    fclose(s->log);
    rename(s->log_path, old);
    s->log = open_log(s->log_path, &s->log_bytes);
    if (!s->log)
        log_error("event log rotation failed: %s", strerror(errno));
}

uint64_t ev_record(struct event_store *s, struct waf_event *e)
{
    strbuf line;
    sb_init(&line, 0);

    pthread_mutex_lock(&s->lock);
    e->id = s->next_id++;
    if (e->ts_ms == 0)
        e->ts_ms = time_now_ms();
    s->ring[s->head] = *e;
    s->head = (s->head + 1) % s->cap;
    if (s->count < s->cap)
        s->count++;
    uint64_t id = e->id;
    pthread_mutex_unlock(&s->lock);

    if (s->log) {
        ev_to_json(e, &line);
        sb_putc(&line, '\n');
        pthread_mutex_lock(&s->lock);
        if (s->log) {
            fwrite(sb_str(&line), 1, line.len, s->log);
            fflush(s->log);
            s->log_bytes += line.len;
            if (s->log_bytes > s->rotate_bytes)
                rotate_locked(s);
        }
        pthread_mutex_unlock(&s->lock);
    }
    sb_free(&line);
    return id;
}

/* i-th newest event (0 = newest); caller holds the lock. */
static struct waf_event *nth_newest(struct event_store *s, size_t i)
{
    size_t idx = (s->head + s->cap - 1 - i) % s->cap;
    return &s->ring[idx];
}

bool ev_get(struct event_store *s, uint64_t id, struct waf_event *out)
{
    bool found = false;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < s->count; i++) {
        struct waf_event *e = nth_newest(s, i);
        if (e->id == id) {
            *out = *e;
            found = true;
            break;
        }
        if (e->id < id)
            break; /* ids are monotonic */
    }
    pthread_mutex_unlock(&s->lock);
    return found;
}

bool ev_mark_false_positive(struct event_store *s, uint64_t id)
{
    bool found = false;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < s->count; i++) {
        struct waf_event *e = nth_newest(s, i);
        if (e->id == id) {
            e->false_positive = true;
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&s->lock);
    return found;
}

void ev_filter_init(struct event_filter *f)
{
    memset(f, 0, sizeof *f);
    f->action = -1;
    f->category = -1;
    f->source = -1;
    f->limit = 50;
}

static bool event_matches(const struct waf_event *e, const struct event_filter *f)
{
    if (f->action >= 0 && (int)e->action != f->action)
        return false;
    if (f->category >= 0 && !(e->categories & (1u << f->category)))
        return false;
    if (f->min_severity > 0 && (int)e->severity < f->min_severity)
        return false;
    if (f->source >= 0 && (int)e->source != f->source)
        return false;
    if (f->ip[0] && strcmp(e->client_ip, f->ip) != 0)
        return false;
    if (f->since_ms && e->ts_ms < f->since_ms)
        return false;
    if (f->q[0]) {
        size_t ql = strlen(f->q);
        (void)ql;
        if (mem_icase_find(e->path, strlen(e->path), f->q) || mem_icase_find(e->query, strlen(e->query), f->q) ||
            mem_icase_find(e->user_agent, strlen(e->user_agent), f->q) ||
            mem_icase_find(e->note, strlen(e->note), f->q) || strcmp(e->client_ip, f->q) == 0 ||
            mem_icase_find(e->request_id, strlen(e->request_id), f->q))
            return true;
        for (size_t i = 0; i < e->nmatches; i++) {
            const struct match *m = &e->matches[i];
            if (mem_icase_find(m->message, strlen(m->message), f->q) ||
                mem_icase_find(m->reason, strlen(m->reason), f->q) ||
                mem_icase_find(m->evidence, strlen(m->evidence), f->q) ||
                mem_icase_find(m->location, strlen(m->location), f->q))
                return true;
            char idbuf[16];
            snprintf(idbuf, sizeof idbuf, "%d", m->rule_id);
            if (strcmp(idbuf, f->q) == 0)
                return true;
        }
        return false;
    }
    return true;
}

void ev_query_json(struct event_store *s, const struct event_filter *f, strbuf *out)
{
    size_t limit = f->limit ? f->limit : 50;
    if (limit > 500)
        limit = 500;
    size_t matched = 0, written = 0;

    /* copy matching events under the lock, serialise outside of it */
    struct waf_event *buf = malloc(limit * sizeof *buf);
    if (!buf) {
        sb_puts(out, "{\"total\":0,\"events\":[]}");
        return;
    }
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < s->count; i++) {
        const struct waf_event *e = nth_newest(s, i);
        if (!event_matches(e, f))
            continue;
        if (matched >= f->offset && written < limit)
            buf[written++] = *e;
        matched++;
    }
    pthread_mutex_unlock(&s->lock);

    sb_printf(out, "{\"total\":%zu,\"offset\":%zu,\"limit\":%zu,\"events\":[", matched, f->offset, limit);
    for (size_t i = 0; i < written; i++) {
        if (i)
            sb_putc(out, ',');
        ev_to_json(&buf[i], out);
    }
    sb_puts(out, "]}");
    free(buf);
}
