/*
 * Security event correlation.
 *
 * Individual detections are often low-signal; a client that tries SQL
 * injection, then XSS, then path traversal within a few minutes is running
 * a scanner or a manual attack. The correlator tracks, per client IP and
 * per time window, the attack categories seen and the number of blocked
 * requests. When either crosses its threshold a single correlated event is
 * raised (once per window) and the caller can temporarily block the client.
 */
#ifndef MINIWAF_CORRELATE_H
#define MINIWAF_CORRELATE_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include "ipfilter.h"

#define CORR_SLOTS 4096

struct corr_entry {
    struct ip_addr ip;
    int64_t window_start_ms;
    uint32_t categories;
    int detections;
    int blocks;
    bool alerted;
    bool used;
};

struct correlator {
    pthread_mutex_t lock;
    struct corr_entry *slots;
    size_t used;
};

struct corr_settings {
    int window_seconds;
    int min_categories;
    int min_blocks;
};

struct corr_alert {
    uint32_t categories;
    int detections;
    int blocks;
    char reason[200];
};

bool corr_init(struct correlator *c);
void corr_destroy(struct correlator *c);

/*
 * Feeds one inspected request (categories = attack categories found).
 * Returns true exactly once per window when a threshold is crossed.
 */
bool corr_observe(struct correlator *c, const struct ip_addr *ip, uint32_t categories, bool blocked,
                  int64_t now_ms, const struct corr_settings *cfg, struct corr_alert *alert);

/* Drops entries whose window has ended. */
size_t corr_expire(struct correlator *c, int64_t now_ms, int window_seconds);

#endif
