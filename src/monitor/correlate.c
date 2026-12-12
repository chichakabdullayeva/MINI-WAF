#include "correlate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rules.h"

bool corr_init(struct correlator *c)
{
    memset(c, 0, sizeof *c);
    pthread_mutex_init(&c->lock, NULL);
    c->slots = calloc(CORR_SLOTS, sizeof *c->slots);
    return c->slots != NULL;
}

void corr_destroy(struct correlator *c)
{
    free(c->slots);
    c->slots = NULL;
    pthread_mutex_destroy(&c->lock);
}

static struct corr_entry *slot_for(struct correlator *c, const struct ip_addr *ip, int64_t now_ms,
                                   int64_t window_ms)
{
    size_t start = ip_hash(ip) % CORR_SLOTS;
    struct corr_entry *reuse = NULL;
    for (size_t k = 0; k < CORR_SLOTS; k++) {
        struct corr_entry *e = &c->slots[(start + k) % CORR_SLOTS];
        if (e->used && ip_equal(&e->ip, ip))
            return e;
        if (e->used && now_ms - e->window_start_ms > window_ms && !reuse)
            reuse = e; /* stale entry we can recycle */
        if (!e->used) {
            if (reuse)
                break;
            e->used = true;
            e->ip = *ip;
            c->used++;
            return e;
        }
    }
    if (reuse) {
        memset(reuse, 0, sizeof *reuse);
        reuse->used = true;
        reuse->ip = *ip;
        return reuse;
    }
    return NULL; /* table full of active attackers; skip correlation */
}

static int popcount32(uint32_t v)
{
    int n = 0;
    while (v) {
        v &= v - 1;
        n++;
    }
    return n;
}

/* Categories that represent attacks (not policy noise like missing UA). */
#define ATTACK_MASK ((1u << CAT_SQLI) | (1u << CAT_XSS) | (1u << CAT_TRAVERSAL) | (1u << CAT_LFI) | \
                     (1u << CAT_RFI) | (1u << CAT_CMDI) | (1u << CAT_SSRF) | (1u << CAT_SMUGGLING) | \
                     (1u << CAT_XXE) | (1u << CAT_SCANNER) | (1u << CAT_EVASION))

bool corr_observe(struct correlator *c, const struct ip_addr *ip, uint32_t categories, bool blocked,
                  int64_t now_ms, const struct corr_settings *cfg, struct corr_alert *alert)
{
    uint32_t attacks = categories & ATTACK_MASK;
    if (!attacks && !blocked)
        return false;
    int64_t window_ms = (int64_t)cfg->window_seconds * 1000;
    bool fire = false;

    pthread_mutex_lock(&c->lock);
    struct corr_entry *e = slot_for(c, ip, now_ms, window_ms);
    if (e) {
        if (e->window_start_ms == 0 || now_ms - e->window_start_ms > window_ms) {
            e->window_start_ms = now_ms;
            e->categories = 0;
            e->detections = 0;
            e->blocks = 0;
            e->alerted = false;
        }
        e->categories |= attacks;
        e->detections++;
        if (blocked)
            e->blocks++;
        int ncat = popcount32(e->categories);
        if (!e->alerted && (ncat >= cfg->min_categories || e->blocks >= cfg->min_blocks)) {
            e->alerted = true;
            fire = true;
            alert->categories = e->categories;
            alert->detections = e->detections;
            alert->blocks = e->blocks;
            int64_t secs = (now_ms - e->window_start_ms) / 1000;
            if (ncat >= cfg->min_categories) {
                char cats[120] = "";
                size_t used = 0;
                for (int k = 0; k < CAT__COUNT; k++) {
                    if (!(e->categories & (1u << k)))
                        continue;
                    int n = snprintf(cats + used, sizeof cats - used, "%s%s", used ? ", " : "",
                                     category_name((enum category)k));
                    if (n < 0 || (size_t)n >= sizeof cats - used)
                        break;
                    used += (size_t)n;
                }
                snprintf(alert->reason, sizeof alert->reason,
                         "multi-vector attack: %d attack classes (%s) in %llds", ncat, cats, (long long)secs);
            } else {
                snprintf(alert->reason, sizeof alert->reason,
                         "sustained attack: %d blocked requests in %llds", e->blocks, (long long)secs);
            }
        }
    }
    pthread_mutex_unlock(&c->lock);
    return fire;
}

size_t corr_expire(struct correlator *c, int64_t now_ms, int window_seconds)
{
    int64_t window_ms = (int64_t)window_seconds * 1000;
    size_t removed = 0;
    pthread_mutex_lock(&c->lock);
    /*
     * Clearing slots in an open-addressed table would break probe chains, so
     * stale entries are only reset in place (and recycled by slot_for).
     */
    for (size_t i = 0; i < CORR_SLOTS; i++) {
        struct corr_entry *e = &c->slots[i];
        if (e->used && e->window_start_ms && now_ms - e->window_start_ms > window_ms && e->detections) {
            e->categories = 0;
            e->detections = 0;
            e->blocks = 0;
            e->alerted = false;
            e->window_start_ms = 0;
            removed++;
        }
    }
    pthread_mutex_unlock(&c->lock);
    return removed;
}
