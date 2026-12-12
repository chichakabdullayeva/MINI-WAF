#include "app.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

/* Settings that may be changed at run time through the admin API. */
static const char *const live_keys[] = {
    "mode", "sensitivity", "block_threshold", "rate_limit_enabled", "rate_limit_rps", "rate_limit_burst",
    "rate_limit_block_after", "temp_block_seconds", "correlation_enabled", "correlation_window_seconds",
    "correlation_min_categories", "correlation_min_blocks", "response_inspection", "security_headers",
    "strip_server_headers", "log_allowed", "allowed_methods", "max_body_bytes", "max_args", "max_arg_length",
};

static bool is_live_key(const char *k)
{
    for (size_t i = 0; i < ARRAY_LEN(live_keys); i++)
        if (strcmp(k, live_keys[i]) == 0)
            return true;
    return false;
}

void app_config_get(struct app *a, struct waf_config *out)
{
    pthread_mutex_lock(&a->cfg_lock);
    *out = a->cfg;
    pthread_mutex_unlock(&a->cfg_lock);
}

static void format_live(const struct waf_config *c, strbuf *sb)
{
    sb_puts(sb, "# Live settings saved by the admin API (applied after the config file).\n");
    sb_printf(sb, "mode = %s\nsensitivity = %d\nblock_threshold = %d\n", config_mode_name(c->mode), c->sensitivity,
              c->block_threshold);
    sb_printf(sb, "rate_limit_enabled = %s\nrate_limit_rps = %g\nrate_limit_burst = %d\n",
              c->rate_limit_enabled ? "on" : "off", c->rate_limit_rps, c->rate_limit_burst);
    sb_printf(sb, "rate_limit_block_after = %d\ntemp_block_seconds = %d\n", c->rate_limit_block_after,
              c->temp_block_seconds);
    sb_printf(sb, "correlation_enabled = %s\ncorrelation_window_seconds = %d\n",
              c->correlation_enabled ? "on" : "off", c->correlation_window_seconds);
    sb_printf(sb, "correlation_min_categories = %d\ncorrelation_min_blocks = %d\n", c->correlation_min_categories,
              c->correlation_min_blocks);
    sb_printf(sb, "response_inspection = %s\nsecurity_headers = %s\nstrip_server_headers = %s\nlog_allowed = %s\n",
              c->response_inspection ? "on" : "off", c->security_headers ? "on" : "off",
              c->strip_server_headers ? "on" : "off", c->log_allowed ? "on" : "off");
    sb_printf(sb, "allowed_methods = %s\nmax_body_bytes = %zu\nmax_args = %zu\nmax_arg_length = %zu\n",
              c->allowed_methods, c->max_body_bytes, c->max_args, c->max_arg_length);
}

static bool persist_live(struct app *a, const struct waf_config *c)
{
    strbuf sb;
    sb_init(&sb, 0);
    format_live(c, &sb);
    char tmp[700];
    snprintf(tmp, sizeof tmp, "%s.tmp", a->settings_path);
    FILE *f = fopen(tmp, "w");
    bool ok = f && fwrite(sb_str(&sb), 1, sb.len, f) == sb.len;
    if (f)
        ok = fclose(f) == 0 && ok;
    if (ok)
        ok = rename(tmp, a->settings_path) == 0;
    if (!ok) {
        log_error("cannot persist live settings to %s", a->settings_path);
        unlink(tmp);
    }
    sb_free(&sb);
    return ok;
}

bool app_config_set(struct app *a, const char *key, const char *value, char *err, size_t errlen)
{
    if (!is_live_key(key)) {
        snprintf(err, errlen, "'%s' cannot be changed at run time", key);
        return false;
    }
    pthread_mutex_lock(&a->cfg_lock);
    struct waf_config next = a->cfg;
    bool ok = config_set(&next, key, value, err, errlen) && config_validate(&next, err, errlen);
    if (ok) {
        a->cfg = next;
        persist_live(a, &next);
    }
    pthread_mutex_unlock(&a->cfg_lock);
    if (ok)
        log_info("setting changed: %s = %s", key, value);
    return ok;
}

static bool ensure_dir(const char *path, char *err, size_t errlen)
{
    if (mkdir(path, 0750) != 0 && errno != EEXIST) {
        snprintf(err, errlen, "cannot create directory %s: %s", path, strerror(errno));
        return false;
    }
    return true;
}

static bool ensure_parent_dir(const char *file, char *err, size_t errlen)
{
    char dir[600];
    str_copy(dir, sizeof dir, file);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir)
        return true;
    *slash = '\0';
    return ensure_dir(dir, err, errlen);
}

/* Admin token: configured value, else data/admin.token, else a new random one. */
static bool load_admin_token(struct app *a, char *err, size_t errlen)
{
    if (a->cfg.admin_token[0]) {
        if (strlen(a->cfg.admin_token) < 16) {
            snprintf(err, errlen, "admin_token must be at least 16 characters");
            return false;
        }
        str_copy(a->admin_token, sizeof a->admin_token, a->cfg.admin_token);
        memset(a->cfg.admin_token, 0, sizeof a->cfg.admin_token); /* keep it out of config snapshots */
        return true;
    }
    char path[700];
    snprintf(path, sizeof path, "%s/admin.token", a->cfg.data_dir);
    FILE *f = fopen(path, "r");
    if (f) {
        char buf[160] = "";
        if (fgets(buf, sizeof buf, f))
            str_copy(a->admin_token, sizeof a->admin_token, str_trim(buf));
        fclose(f);
        if (strlen(a->admin_token) >= 16)
            return true;
    }
    unsigned char rnd[24];
    if (!random_bytes(rnd, sizeof rnd)) {
        snprintf(err, errlen, "cannot generate admin token");
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof rnd; i++) {
        a->admin_token[i * 2] = hex[rnd[i] >> 4];
        a->admin_token[i * 2 + 1] = hex[rnd[i] & 15];
    }
    a->admin_token[sizeof rnd * 2] = '\0';
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, a->admin_token, strlen(a->admin_token)) < 0) {
        if (fd >= 0)
            close(fd);
        snprintf(err, errlen, "cannot write %s: %s", path, strerror(errno));
        return false;
    }
    close(fd);
    log_warn("no admin_token configured: generated one and stored it in %s (mode 0600)", path);
    return true;
}

bool app_init(struct app *a, const struct waf_config *cfg, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->cfg = *cfg;
    pthread_mutex_init(&a->cfg_lock, NULL);
    pthread_mutex_init(&a->maint_lock, NULL);
    pthread_cond_init(&a->maint_cond, NULL);

    if (!ensure_dir(a->cfg.data_dir, err, errlen) || !ensure_parent_dir(a->cfg.event_log, err, errlen))
        return false;
    snprintf(a->settings_path, sizeof a->settings_path, "%s/settings.conf", a->cfg.data_dir);
    if (!load_admin_token(a, err, errlen))
        return false;

    if (!engine_init(&a->engine, &a->cfg, err, errlen))
        return false;
    if (!ipf_init(&a->ipf, a->cfg.data_dir)) {
        snprintf(err, errlen, "cannot initialise IP filter");
        return false;
    }
    rl_init(&a->rl, 100000);
    if (!ev_init(&a->events, a->cfg.event_buffer, a->cfg.event_log)) {
        snprintf(err, errlen, "cannot initialise event store (log %s)", a->cfg.event_log);
        return false;
    }
    if (!stats_init(&a->stats) || !corr_init(&a->corr)) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    if (a->cfg.tls_cert[0]) {
        a->tls = tls_server_create(a->cfg.tls_cert, a->cfg.tls_key, err, errlen);
        if (!a->tls)
            return false;
    }
    return true;
}

bool app_probe_upstream(struct app *a, int64_t *latency_ms)
{
    struct waf_config c;
    app_config_get(a, &c);
    char err[256];
    int64_t t0 = time_mono_ms();
    int fd = tcp_connect(c.upstream_host, c.upstream_port, 2000, err, sizeof err);
    *latency_ms = time_mono_ms() - t0;
    if (fd < 0)
        return false;
    close(fd);
    return true;
}

static void *maintenance(void *arg)
{
    struct app *a = arg;
    bool was_up = true;
    while (atomic_load(&a->running)) {
        int64_t now = time_now_ms();
        struct waf_config c;
        app_config_get(a, &c);

        size_t expired = ipf_expire(&a->ipf, now);
        if (expired)
            log_info("%zu temporary block(s) expired", expired);
        rl_purge(&a->rl, now, 10 * 60 * 1000);
        corr_expire(&a->corr, now, c.correlation_window_seconds);

        int64_t lat = 0;
        bool up = app_probe_upstream(a, &lat);
        atomic_store(&a->stats.upstream_up, up);
        atomic_store(&a->stats.upstream_latency_ms, lat);
        atomic_store(&a->stats.upstream_checked_ms, now);
        if (up != was_up)
            log_msg(up ? LOG_INFO : LOG_WARN, "upstream %s:%d is %s", c.upstream_host, c.upstream_port,
                    up ? "reachable again" : "unreachable");
        was_up = up;

        /* sleep 5 s, waking early on shutdown */
        pthread_mutex_lock(&a->maint_lock);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 5;
        while (atomic_load(&a->running)) {
            if (pthread_cond_timedwait(&a->maint_cond, &a->maint_lock, &ts) == ETIMEDOUT)
                break;
        }
        pthread_mutex_unlock(&a->maint_lock);
    }
    return NULL;
}

bool app_start(struct app *a, char *err, size_t errlen)
{
    atomic_store(&a->running, true);
    struct waf_config c;
    app_config_get(a, &c);

    if (!server_start(&a->proxy, "proxy", c.listen_addr, c.listen_port, c.workers, c.client_timeout_ms,
                      proxy_handle, a, a->tls, err, errlen))
        return false;
    if (c.admin_port > 0 &&
        !server_start(&a->admin, "admin", c.admin_addr, c.admin_port, c.admin_workers, c.client_timeout_ms,
                      admin_handle, a, NULL, err, errlen)) {
        server_stop(&a->proxy);
        return false;
    }
    if (pthread_create(&a->maint_thread, NULL, maintenance, a) == 0)
        a->maint_started = true;
    log_info("protecting upstream %s:%d in %s mode (sensitivity %d, threshold %d)", c.upstream_host,
             c.upstream_port, config_mode_name(c.mode), c.sensitivity, config_effective_threshold(&c));
    return true;
}

void app_stop(struct app *a)
{
    atomic_store(&a->running, false);
    pthread_mutex_lock(&a->maint_lock);
    pthread_cond_broadcast(&a->maint_cond);
    pthread_mutex_unlock(&a->maint_lock);
    if (a->maint_started)
        pthread_join(a->maint_thread, NULL);
    a->maint_started = false;
    server_stop(&a->proxy);
    server_stop(&a->admin);
}

void app_destroy(struct app *a)
{
    corr_destroy(&a->corr);
    stats_destroy(&a->stats);
    ev_destroy(&a->events);
    rl_destroy(&a->rl);
    ipf_destroy(&a->ipf);
    engine_destroy(&a->engine);
    tls_server_free(a->tls);
    pthread_cond_destroy(&a->maint_cond);
    pthread_mutex_destroy(&a->maint_lock);
    pthread_mutex_destroy(&a->cfg_lock);
    memset(a->admin_token, 0, sizeof a->admin_token);
}
