/*
 * Traffic statistics for the dashboard: global counters, per-category and
 * per-rule hit counts, a per-minute time series for the last hour and a
 * bounded table of client addresses for "top attackers".
 */
#ifndef MINIWAF_STATS_H
#define MINIWAF_STATS_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "engine.h"
#include "ipfilter.h"
#include "strbuf.h"

#define STATS_MINUTES 60
#define STATS_MAX_CLIENTS 10000

struct minute_bucket {
    int64_t minute;          /* epoch minute */
    uint64_t total;
    uint64_t allowed;
    uint64_t detected;
    uint64_t blocked;
};

struct client_stat {
    struct ip_addr ip;
    uint64_t requests;
    uint64_t detected;
    uint64_t blocked;
    uint32_t categories;
    int64_t last_seen_ms;
    bool used;
};

struct stats {
    int64_t start_ms;
    atomic_ullong total;
    atomic_ullong allowed;
    atomic_ullong detected;
    atomic_ullong blocked;
    atomic_ullong rate_limited;
    atomic_ullong ip_blocked;
    atomic_ullong protocol_errors;
    atomic_ullong upstream_errors;
    atomic_ullong response_leaks;
    atomic_ullong bytes_in;
    atomic_ullong bytes_out;
    atomic_ullong latency_ms_sum;
    atomic_ullong latency_count;
    atomic_ullong categories[CAT__COUNT];

    pthread_mutex_t lock;    /* guards minutes[] and clients[] */
    struct minute_bucket minutes[STATS_MINUTES];
    struct client_stat *clients; /* open addressing, STATS_MAX_CLIENTS slots */
    size_t nclients;

    atomic_bool upstream_up;
    atomic_llong upstream_checked_ms;
    atomic_llong upstream_latency_ms;
};

bool stats_init(struct stats *s);
void stats_destroy(struct stats *s);

/* Records a finished request. */
void stats_record(struct stats *s, const struct ip_addr *ip, enum verdict v, uint32_t categories,
                  int64_t now_ms, int64_t latency_ms);
void stats_reset(struct stats *s);

/* Full dashboard snapshot as JSON (rules for per-rule hits). */
void stats_to_json(struct stats *s, struct ruleset *rules, int64_t now_ms, size_t top_n, strbuf *out);

#endif
