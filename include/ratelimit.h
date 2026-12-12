/*
 * Per-client rate limiting with token buckets.
 *
 * Each client IP owns a bucket that refills at `rps` tokens per second up to
 * `burst`. A request consumes one token; an empty bucket means 429. Limited
 * requests are counted as violations within a rolling minute so repeat
 * offenders can be escalated to a temporary block.
 *
 * Buckets live in a fixed-size hash table with lock striping so that worker
 * threads rarely contend; idle buckets are purged by the maintenance thread.
 */
#ifndef MINIWAF_RATELIMIT_H
#define MINIWAF_RATELIMIT_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ipfilter.h"

#define RL_BUCKETS 4096
#define RL_STRIPES 64

struct rl_entry {
    struct ip_addr ip;
    double tokens;
    int64_t last_ms;
    int64_t window_start_ms;
    int violations;           /* limited requests in the current minute */
    struct rl_entry *next;
};

struct ratelimiter {
    struct rl_entry *buckets[RL_BUCKETS];
    pthread_mutex_t locks[RL_STRIPES];
    size_t max_entries;
    size_t entries;           /* approximate, guarded by stripe locks */
    pthread_mutex_t count_lock;
};

enum rl_result { RL_OK = 0, RL_LIMITED, RL_FULL };

void rl_init(struct ratelimiter *rl, size_t max_entries);
void rl_destroy(struct ratelimiter *rl);

/*
 * Consumes a token for ip. *violations receives the number of limited
 * requests by this client in the current minute (including this one).
 */
enum rl_result rl_check(struct ratelimiter *rl, const struct ip_addr *ip, double rps, int burst, int64_t now_ms,
                        int *violations);

/* Removes buckets idle for longer than idle_ms; returns the number removed. */
size_t rl_purge(struct ratelimiter *rl, int64_t now_ms, int64_t idle_ms);
size_t rl_active(struct ratelimiter *rl);
/* Forgets a client (used when an operator unblocks an address). */
void rl_forget(struct ratelimiter *rl, const struct ip_addr *ip);

#endif
