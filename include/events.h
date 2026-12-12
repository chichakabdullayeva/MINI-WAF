/*
 * Security events.
 *
 * Every non-allowed request (and optionally every allowed one) becomes an
 * event. Events are kept in an in-memory ring buffer for the dashboard and
 * appended to a JSON-lines log file. Sensitive data never reaches either:
 * credentials and session headers are not recorded, sensitive query
 * parameters are redacted, and evidence taken from sensitive parameters or
 * that looks like a token is replaced with [REDACTED].
 */
#ifndef MINIWAF_EVENTS_H
#define MINIWAF_EVENTS_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "engine.h"
#include "strbuf.h"

#define EVENT_MATCHES 8

enum event_source {
    SRC_REQUEST = 0,   /* request inspection           */
    SRC_RESPONSE,      /* response inspection          */
    SRC_PROTOCOL,      /* unparseable request          */
    SRC_RATELIMIT,     /* rate limit exceeded          */
    SRC_IPFILTER,      /* deny list / temporary block  */
    SRC_CORRELATION    /* correlated attack campaign   */
};

struct waf_event {
    uint64_t id;
    int64_t ts_ms;
    char request_id[20];
    char client_ip[48];
    char method[16];
    char host[128];
    char path[256];
    char query[512];          /* redacted */
    char user_agent[160];
    enum verdict action;
    enum event_source source;
    int status;               /* status returned to the client */
    int upstream_status;      /* 0 when not forwarded         */
    int anomaly_score;
    int threshold;
    enum severity severity;
    uint32_t categories;
    struct match matches[EVENT_MATCHES];
    size_t nmatches;
    int64_t duration_ms;
    char note[200];
    bool false_positive;
};

struct event_filter {
    int action;               /* -1 = any, else enum verdict */
    int category;             /* -1 = any */
    int min_severity;         /* 0 = any */
    int source;               /* -1 = any */
    char ip[48];
    char q[128];              /* substring in path, reason, rule message, evidence */
    int64_t since_ms;
    size_t limit;
    size_t offset;
};

struct event_store {
    pthread_mutex_t lock;
    struct waf_event *ring;
    size_t cap;
    size_t count;
    size_t head;              /* index of the next slot to write */
    uint64_t next_id;
    FILE *log;
    char log_path[600];
    size_t log_bytes;
    size_t rotate_bytes;
};

bool ev_init(struct event_store *s, size_t capacity, const char *log_path);
void ev_destroy(struct event_store *s);

/* Assigns id, stores the event and appends it to the log. Returns the id. */
uint64_t ev_record(struct event_store *s, struct waf_event *e);

bool ev_get(struct event_store *s, uint64_t id, struct waf_event *out);
bool ev_mark_false_positive(struct event_store *s, uint64_t id);
/* Writes {"total":N,"events":[...]} for the filter, newest first. */
void ev_query_json(struct event_store *s, const struct event_filter *f, strbuf *out);
void ev_filter_init(struct event_filter *f);

void ev_to_json(const struct waf_event *e, strbuf *out);
const char *ev_source_name(enum event_source s);

/* Redaction helpers (exposed for tests). */
bool ev_sensitive_name(const char *name);
void ev_redact_query(const char *query, char *out, size_t outsz);
void ev_redact_evidence(const char *location, char *evidence, size_t size);

/* Fills request fields of an event from a parsed request. */
void ev_fill_from_request(struct waf_event *e, const struct http_request *req, const char *client_ip);
/* Copies matches and verdict data from an inspection. */
void ev_fill_from_inspection(struct waf_event *e, const struct inspection *in);

#endif
