#include "stats.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "util.h"

bool stats_init(struct stats *s)
{
    memset(s, 0, sizeof *s);
    s->start_ms = time_now_ms();
    pthread_mutex_init(&s->lock, NULL);
    s->clients = calloc(STATS_MAX_CLIENTS, sizeof *s->clients);
    return s->clients != NULL;
}

void stats_destroy(struct stats *s)
{
    free(s->clients);
    s->clients = NULL;
    pthread_mutex_destroy(&s->lock);
}

void stats_reset(struct stats *s)
{
    atomic_store(&s->total, 0);
    atomic_store(&s->allowed, 0);
    atomic_store(&s->detected, 0);
    atomic_store(&s->blocked, 0);
    atomic_store(&s->rate_limited, 0);
    atomic_store(&s->ip_blocked, 0);
    atomic_store(&s->protocol_errors, 0);
    atomic_store(&s->upstream_errors, 0);
    atomic_store(&s->response_leaks, 0);
    atomic_store(&s->bytes_in, 0);
    atomic_store(&s->bytes_out, 0);
    atomic_store(&s->latency_ms_sum, 0);
    atomic_store(&s->latency_count, 0);
    for (int c = 0; c < CAT__COUNT; c++)
        atomic_store(&s->categories[c], 0);
    pthread_mutex_lock(&s->lock);
    memset(s->minutes, 0, sizeof s->minutes);
    memset(s->clients, 0, STATS_MAX_CLIENTS * sizeof *s->clients);
    s->nclients = 0;
    pthread_mutex_unlock(&s->lock);
}

static struct client_stat *client_slot(struct stats *s, const struct ip_addr *ip)
{
    size_t start = ip_hash(ip) % STATS_MAX_CLIENTS;
    for (size_t k = 0; k < STATS_MAX_CLIENTS; k++) {
        struct client_stat *c = &s->clients[(start + k) % STATS_MAX_CLIENTS];
        if (c->used && ip_equal(&c->ip, ip))
            return c;
        if (!c->used) {
            if (s->nclients >= STATS_MAX_CLIENTS * 3 / 4)
                return NULL; /* keep the table sparse; new clients are not tracked */
            c->used = true;
            c->ip = *ip;
            s->nclients++;
            return c;
        }
    }
    return NULL;
}

void stats_record(struct stats *s, const struct ip_addr *ip, enum verdict v, uint32_t categories,
                  int64_t now_ms, int64_t latency_ms)
{
    atomic_fetch_add(&s->total, 1);
    switch (v) {
    case VERDICT_ALLOW: atomic_fetch_add(&s->allowed, 1); break;
    case VERDICT_DETECT: atomic_fetch_add(&s->detected, 1); break;
    case VERDICT_BLOCK: atomic_fetch_add(&s->blocked, 1); break;
    }
    for (int c = 0; c < CAT__COUNT; c++)
        if (categories & (1u << c))
            atomic_fetch_add(&s->categories[c], 1);
    if (latency_ms >= 0) {
        atomic_fetch_add(&s->latency_ms_sum, (unsigned long long)latency_ms);
        atomic_fetch_add(&s->latency_count, 1);
    }

    int64_t minute = now_ms / 60000;
    pthread_mutex_lock(&s->lock);
    struct minute_bucket *b = &s->minutes[minute % STATS_MINUTES];
    if (b->minute != minute) {
        memset(b, 0, sizeof *b);
        b->minute = minute;
    }
    b->total++;
    if (v == VERDICT_ALLOW) b->allowed++;
    else if (v == VERDICT_DETECT) b->detected++;
    else b->blocked++;

    if (ip) {
        struct client_stat *c = client_slot(s, ip);
        if (c) {
            c->requests++;
            if (v == VERDICT_DETECT) c->detected++;
            if (v == VERDICT_BLOCK) c->blocked++;
            c->categories |= categories;
            c->last_seen_ms = now_ms;
        }
    }
    pthread_mutex_unlock(&s->lock);
}

static int cmp_clients(const void *a, const void *b)
{
    const struct client_stat *x = a, *y = b;
    uint64_t sx = x->blocked * 2 + x->detected, sy = y->blocked * 2 + y->detected;
    if (sx != sy)
        return sx < sy ? 1 : -1;
    return x->requests < y->requests ? 1 : x->requests > y->requests ? -1 : 0;
}

void stats_to_json(struct stats *s, struct ruleset *rules, int64_t now_ms, size_t top_n, strbuf *out)
{
    unsigned long long total = atomic_load(&s->total);
    unsigned long long lat_n = atomic_load(&s->latency_count);
    sb_putc(out, '{');
    json_kv_int(out, "uptime_s", (now_ms - s->start_ms) / 1000, false);
    json_kv_int(out, "total", (long long)total, true);
    json_kv_int(out, "allowed", (long long)atomic_load(&s->allowed), true);
    json_kv_int(out, "detected", (long long)atomic_load(&s->detected), true);
    json_kv_int(out, "blocked", (long long)atomic_load(&s->blocked), true);
    json_kv_int(out, "rate_limited", (long long)atomic_load(&s->rate_limited), true);
    json_kv_int(out, "ip_blocked", (long long)atomic_load(&s->ip_blocked), true);
    json_kv_int(out, "protocol_errors", (long long)atomic_load(&s->protocol_errors), true);
    json_kv_int(out, "upstream_errors", (long long)atomic_load(&s->upstream_errors), true);
    json_kv_int(out, "response_leaks", (long long)atomic_load(&s->response_leaks), true);
    json_kv_int(out, "bytes_in", (long long)atomic_load(&s->bytes_in), true);
    json_kv_int(out, "bytes_out", (long long)atomic_load(&s->bytes_out), true);
    json_kv_double(out, "avg_latency_ms",
                   lat_n ? (double)atomic_load(&s->latency_ms_sum) / (double)lat_n : 0.0, true);

    sb_puts(out, ",\"categories\":{");
    for (int c = 0; c < CAT__COUNT; c++)
        json_kv_int(out, category_name((enum category)c), (long long)atomic_load(&s->categories[c]), c > 0);
    sb_putc(out, '}');

    /* last 60 minutes, oldest first, gaps filled with zeros */
    int64_t now_min = now_ms / 60000;
    sb_puts(out, ",\"timeline\":[");
    pthread_mutex_lock(&s->lock);
    for (int64_t m = now_min - STATS_MINUTES + 1; m <= now_min; m++) {
        const struct minute_bucket *b = &s->minutes[m % STATS_MINUTES];
        bool valid = b->minute == m;
        if (m != now_min - STATS_MINUTES + 1)
            sb_putc(out, ',');
        sb_printf(out, "{\"t\":%lld,\"total\":%llu,\"allowed\":%llu,\"detected\":%llu,\"blocked\":%llu}",
                  (long long)(m * 60000), valid ? (unsigned long long)b->total : 0ULL,
                  valid ? (unsigned long long)b->allowed : 0ULL, valid ? (unsigned long long)b->detected : 0ULL,
                  valid ? (unsigned long long)b->blocked : 0ULL);
    }
    sb_putc(out, ']');

    /* top attacking clients */
    struct client_stat *top = NULL;
    size_t nt = 0;
    if (s->nclients) {
        top = malloc(s->nclients * sizeof *top);
        if (top) {
            for (size_t i = 0; i < STATS_MAX_CLIENTS && nt < s->nclients; i++)
                if (s->clients[i].used && (s->clients[i].blocked || s->clients[i].detected))
                    top[nt++] = s->clients[i];
        }
    }
    size_t tracked = s->nclients;
    pthread_mutex_unlock(&s->lock);

    if (top)
        qsort(top, nt, sizeof *top, cmp_clients);
    sb_puts(out, ",\"top_attackers\":[");
    for (size_t i = 0; i < nt && i < top_n; i++) {
        char ip[64];
        ip_format(&top[i].ip, ip, sizeof ip);
        if (i)
            sb_putc(out, ',');
        sb_putc(out, '{');
        json_kv_str(out, "ip", ip, false);
        json_kv_int(out, "requests", (long long)top[i].requests, true);
        json_kv_int(out, "detected", (long long)top[i].detected, true);
        json_kv_int(out, "blocked", (long long)top[i].blocked, true);
        json_kv_int(out, "last_seen_ms", top[i].last_seen_ms, true);
        sb_puts(out, ",\"categories\":[");
        bool first = true;
        for (int c = 0; c < CAT__COUNT; c++) {
            if (!(top[i].categories & (1u << c)))
                continue;
            if (!first)
                sb_putc(out, ',');
            json_str(out, category_name((enum category)c));
            first = false;
        }
        sb_puts(out, "]}");
    }
    sb_putc(out, ']');
    free(top);
    json_kv_int(out, "clients_tracked", (long long)tracked, true);

    /* rules that fired, most hits first */
    sb_puts(out, ",\"top_rules\":[");
    if (rules) {
        pthread_rwlock_rdlock(&rules->lock);
        size_t n = rules->count;
        int *idx = malloc((n ? n : 1) * sizeof *idx);
        size_t k = 0;
        for (size_t i = 0; idx && i < n; i++)
            if (atomic_load(&rules->rules[i]->hits) > 0)
                idx[k++] = (int)i;
        /* simple selection of the top 10 */
        for (size_t a = 0; idx && a < k && a < 10; a++) {
            size_t best = a;
            for (size_t b = a + 1; b < k; b++)
                if (atomic_load(&rules->rules[idx[b]]->hits) > atomic_load(&rules->rules[idx[best]]->hits))
                    best = b;
            int tmp = idx[a];
            idx[a] = idx[best];
            idx[best] = tmp;
            const struct waf_rule *r = rules->rules[idx[a]];
            if (a)
                sb_putc(out, ',');
            sb_putc(out, '{');
            json_kv_int(out, "id", r->id, false);
            json_kv_str(out, "message", r->message, true);
            json_kv_str(out, "category", category_name(r->category), true);
            json_kv_int(out, "hits", (long long)atomic_load(&r->hits), true);
            sb_putc(out, '}');
        }
        free(idx);
        pthread_rwlock_unlock(&rules->lock);
    }
    sb_putc(out, ']');
    sb_putc(out, '}');
}
