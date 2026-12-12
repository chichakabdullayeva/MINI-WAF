/*
 * Application context shared by the proxy, the admin API and the
 * maintenance thread.
 */
#ifndef MINIWAF_APP_H
#define MINIWAF_APP_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "config.h"
#include "conn.h"
#include "correlate.h"
#include "engine.h"
#include "events.h"
#include "ipfilter.h"
#include "ratelimit.h"
#include "server.h"
#include "stats.h"

struct app {
    struct waf_config cfg;      /* guarded by cfg_lock; read via app_config_get */
    pthread_mutex_t cfg_lock;
    char settings_path[600];    /* live settings persisted by the admin API */

    struct engine engine;
    struct ipfilter ipf;
    struct ratelimiter rl;
    struct event_store events;
    struct stats stats;
    struct correlator corr;

    struct tls_server *tls;
    struct server proxy;
    struct server admin;
    char admin_token[160];

    atomic_bool running;
    pthread_t maint_thread;
    bool maint_started;
    pthread_mutex_t maint_lock;
    pthread_cond_t maint_cond;
};

bool app_init(struct app *a, const struct waf_config *cfg, char *err, size_t errlen);
bool app_start(struct app *a, char *err, size_t errlen);
void app_stop(struct app *a);
void app_destroy(struct app *a);

/* Thread-safe snapshot of the live configuration. */
void app_config_get(struct app *a, struct waf_config *out);
/* Applies a live setting (validated) and persists live settings. */
bool app_config_set(struct app *a, const char *key, const char *value, char *err, size_t errlen);

/* Connection handlers (proxy.c / admin.c). */
void proxy_handle(struct conn *c, void *ctx);
void admin_handle(struct conn *c, void *ctx);

/* Upstream reachability probe used by health checks. */
bool app_probe_upstream(struct app *a, int64_t *latency_ms);

#endif
