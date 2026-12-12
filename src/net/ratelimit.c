#include "ratelimit.h"

#include <stdlib.h>
#include <string.h>

void rl_init(struct ratelimiter *rl, size_t max_entries)
{
    memset(rl->buckets, 0, sizeof rl->buckets);
    for (int i = 0; i < RL_STRIPES; i++)
        pthread_mutex_init(&rl->locks[i], NULL);
    pthread_mutex_init(&rl->count_lock, NULL);
    rl->max_entries = max_entries ? max_entries : 100000;
    rl->entries = 0;
}

void rl_destroy(struct ratelimiter *rl)
{
    for (size_t b = 0; b < RL_BUCKETS; b++) {
        struct rl_entry *e = rl->buckets[b];
        while (e) {
            struct rl_entry *n = e->next;
            free(e);
            e = n;
        }
        rl->buckets[b] = NULL;
    }
    for (int i = 0; i < RL_STRIPES; i++)
        pthread_mutex_destroy(&rl->locks[i]);
    pthread_mutex_destroy(&rl->count_lock);
}

static bool reserve_slot(struct ratelimiter *rl)
{
    pthread_mutex_lock(&rl->count_lock);
    bool ok = rl->entries < rl->max_entries;
    if (ok)
        rl->entries++;
    pthread_mutex_unlock(&rl->count_lock);
    return ok;
}

static void release_slots(struct ratelimiter *rl, size_t n)
{
    pthread_mutex_lock(&rl->count_lock);
    rl->entries = rl->entries >= n ? rl->entries - n : 0;
    pthread_mutex_unlock(&rl->count_lock);
}

enum rl_result rl_check(struct ratelimiter *rl, const struct ip_addr *ip, double rps, int burst, int64_t now_ms,
                        int *violations)
{
    uint32_t h = ip_hash(ip);
    size_t b = h % RL_BUCKETS;
    pthread_mutex_t *lock = &rl->locks[b % RL_STRIPES];
    *violations = 0;

    pthread_mutex_lock(lock);
    struct rl_entry *e = rl->buckets[b];
    while (e && !ip_equal(&e->ip, ip))
        e = e->next;
    if (!e) {
        if (!reserve_slot(rl)) {
            pthread_mutex_unlock(lock);
            return RL_FULL; /* table full: fail open, caller decides */
        }
        e = calloc(1, sizeof *e);
        if (!e) {
            release_slots(rl, 1);
            pthread_mutex_unlock(lock);
            return RL_FULL;
        }
        e->ip = *ip;
        e->tokens = burst;
        e->last_ms = now_ms;
        e->window_start_ms = now_ms;
        e->next = rl->buckets[b];
        rl->buckets[b] = e;
    }

    /* refill */
    if (now_ms > e->last_ms) {
        e->tokens += (double)(now_ms - e->last_ms) / 1000.0 * rps;
        if (e->tokens > burst)
            e->tokens = burst;
        e->last_ms = now_ms;
    }
    if (now_ms - e->window_start_ms >= 60000) {
        e->window_start_ms = now_ms;
        e->violations = 0;
    }

    enum rl_result res;
    if (e->tokens >= 1.0) {
        e->tokens -= 1.0;
        res = RL_OK;
    } else {
        e->violations++;
        res = RL_LIMITED;
    }
    *violations = e->violations;
    pthread_mutex_unlock(lock);
    return res;
}

size_t rl_purge(struct ratelimiter *rl, int64_t now_ms, int64_t idle_ms)
{
    size_t removed = 0;
    for (size_t b = 0; b < RL_BUCKETS; b++) {
        pthread_mutex_t *lock = &rl->locks[b % RL_STRIPES];
        pthread_mutex_lock(lock);
        struct rl_entry **pp = &rl->buckets[b];
        while (*pp) {
            struct rl_entry *e = *pp;
            if (now_ms - e->last_ms > idle_ms) {
                *pp = e->next;
                free(e);
                removed++;
            } else {
                pp = &e->next;
            }
        }
        pthread_mutex_unlock(lock);
    }
    release_slots(rl, removed);
    return removed;
}

size_t rl_active(struct ratelimiter *rl)
{
    pthread_mutex_lock(&rl->count_lock);
    size_t n = rl->entries;
    pthread_mutex_unlock(&rl->count_lock);
    return n;
}

void rl_forget(struct ratelimiter *rl, const struct ip_addr *ip)
{
    size_t b = ip_hash(ip) % RL_BUCKETS;
    pthread_mutex_t *lock = &rl->locks[b % RL_STRIPES];
    pthread_mutex_lock(lock);
    struct rl_entry **pp = &rl->buckets[b];
    bool removed = false;
    while (*pp) {
        if (ip_equal(&(*pp)->ip, ip)) {
            struct rl_entry *e = *pp;
            *pp = e->next;
            free(e);
            removed = true;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(lock);
    if (removed)
        release_slots(rl, 1);
}
