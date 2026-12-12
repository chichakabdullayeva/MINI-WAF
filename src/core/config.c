#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

enum opt_type { OPT_STR, OPT_INT, OPT_SIZE, OPT_BOOL, OPT_DOUBLE, OPT_MODE };

struct opt {
    const char *key;
    enum opt_type type;
    size_t offset;
    size_t size; /* buffer size for strings */
    long min;
    long max;
};

#define O_STR(k, f)            {k, OPT_STR, offsetof(struct waf_config, f), sizeof(((struct waf_config *)0)->f), 0, 0}
#define O_INT(k, f, lo, hi)    {k, OPT_INT, offsetof(struct waf_config, f), 0, lo, hi}
#define O_SIZE(k, f, lo, hi)   {k, OPT_SIZE, offsetof(struct waf_config, f), 0, lo, hi}
#define O_BOOL(k, f)           {k, OPT_BOOL, offsetof(struct waf_config, f), 0, 0, 0}
#define O_DBL(k, f, lo, hi)    {k, OPT_DOUBLE, offsetof(struct waf_config, f), 0, lo, hi}
#define O_MODE(k, f)           {k, OPT_MODE, offsetof(struct waf_config, f), 0, 0, 0}

static const struct opt options[] = {
    O_STR("listen_addr", listen_addr),
    O_INT("listen_port", listen_port, 1, 65535),
    O_STR("upstream_host", upstream_host),
    O_INT("upstream_port", upstream_port, 1, 65535),
    O_STR("admin_addr", admin_addr),
    O_INT("admin_port", admin_port, 0, 65535),
    O_STR("admin_token", admin_token),
    O_STR("tls_cert", tls_cert),
    O_STR("tls_key", tls_key),
    O_INT("workers", workers, 1, 512),
    O_INT("admin_workers", admin_workers, 1, 32),
    O_INT("client_timeout_ms", client_timeout_ms, 100, 600000),
    O_INT("upstream_timeout_ms", upstream_timeout_ms, 100, 600000),

    O_SIZE("max_uri_length", max_uri_length, 64, 1L << 20),
    O_SIZE("max_header_count", max_header_count, 8, 1000),
    O_SIZE("max_header_bytes", max_header_bytes, 1024, 1L << 20),
    O_SIZE("max_body_bytes", max_body_bytes, 0, 1L << 30),
    O_SIZE("max_args", max_args, 1, 100000),
    O_SIZE("max_arg_length", max_arg_length, 16, 1L << 24),
    O_STR("allowed_methods", allowed_methods),

    O_MODE("mode", mode),
    O_INT("sensitivity", sensitivity, 1, 4),
    O_INT("block_threshold", block_threshold, 0, 1000),

    O_BOOL("rate_limit_enabled", rate_limit_enabled),
    O_DBL("rate_limit_rps", rate_limit_rps, 0, 1000000),
    O_INT("rate_limit_burst", rate_limit_burst, 1, 1000000),
    O_INT("rate_limit_block_after", rate_limit_block_after, 0, 1000000),
    O_INT("temp_block_seconds", temp_block_seconds, 1, 86400 * 30),

    O_BOOL("correlation_enabled", correlation_enabled),
    O_INT("correlation_window_seconds", correlation_window_seconds, 5, 86400),
    O_INT("correlation_min_categories", correlation_min_categories, 2, 32),
    O_INT("correlation_min_blocks", correlation_min_blocks, 1, 100000),

    O_BOOL("response_inspection", response_inspection),
    O_SIZE("response_inspect_bytes", response_inspect_bytes, 0, 1L << 24),
    O_BOOL("security_headers", security_headers),
    O_BOOL("strip_server_headers", strip_server_headers),

    O_STR("rules_file", rules_file),
    O_STR("data_dir", data_dir),
    O_STR("event_log", event_log),
    O_STR("dashboard_dir", dashboard_dir),
    O_BOOL("log_allowed", log_allowed),
    O_SIZE("event_buffer", event_buffer, 16, 1000000),
    O_STR("log_level", log_level),
};

void config_defaults(struct waf_config *c)
{
    memset(c, 0, sizeof *c);
    str_copy(c->listen_addr, sizeof c->listen_addr, "0.0.0.0");
    c->listen_port = 8080;
    str_copy(c->upstream_host, sizeof c->upstream_host, "127.0.0.1");
    c->upstream_port = 8000;
    str_copy(c->admin_addr, sizeof c->admin_addr, "127.0.0.1");
    c->admin_port = 9090;
    c->workers = 32;
    c->admin_workers = 4;
    c->client_timeout_ms = 10000;
    c->upstream_timeout_ms = 15000;

    c->max_uri_length = 4096;
    c->max_header_count = 64;
    c->max_header_bytes = 16384;
    c->max_body_bytes = 1048576;
    c->max_args = 256;
    c->max_arg_length = 8192;
    str_copy(c->allowed_methods, sizeof c->allowed_methods,
             "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS");

    c->mode = WAF_MODE_BLOCK;
    c->sensitivity = 2;
    c->block_threshold = 0;

    c->rate_limit_enabled = true;
    c->rate_limit_rps = 20.0;
    c->rate_limit_burst = 40;
    c->rate_limit_block_after = 20;
    c->temp_block_seconds = 300;

    c->correlation_enabled = true;
    c->correlation_window_seconds = 300;
    c->correlation_min_categories = 3;
    c->correlation_min_blocks = 10;

    c->response_inspection = true;
    c->response_inspect_bytes = 65536;
    c->security_headers = true;
    c->strip_server_headers = true;

    str_copy(c->rules_file, sizeof c->rules_file, "rules/default.rules");
    str_copy(c->data_dir, sizeof c->data_dir, "data");
    str_copy(c->event_log, sizeof c->event_log, "logs/events.jsonl");
    str_copy(c->dashboard_dir, sizeof c->dashboard_dir, "dashboard");
    c->log_allowed = false;
    c->event_buffer = 5000;
    str_copy(c->log_level, sizeof c->log_level, "info");
}

static const struct opt *find_opt(const char *key)
{
    for (size_t i = 0; i < ARRAY_LEN(options); i++)
        if (strcmp(options[i].key, key) == 0)
            return &options[i];
    return NULL;
}

const char *config_mode_name(enum waf_mode mode)
{
    switch (mode) {
    case WAF_MODE_OFF: return "off";
    case WAF_MODE_DETECT: return "detect";
    case WAF_MODE_BLOCK: return "block";
    }
    return "unknown";
}

bool config_parse_mode(const char *s, enum waf_mode *out)
{
    if (str_ieq(s, "off")) *out = WAF_MODE_OFF;
    else if (str_ieq(s, "detect") || str_ieq(s, "monitor")) *out = WAF_MODE_DETECT;
    else if (str_ieq(s, "block")) *out = WAF_MODE_BLOCK;
    else return false;
    return true;
}

bool config_set(struct waf_config *cfg, const char *key, const char *value, char *err, size_t errlen)
{
    const struct opt *o = find_opt(key);
    if (!o) {
        snprintf(err, errlen, "unknown setting '%s'", key);
        return false;
    }
    char *base = (char *)cfg + o->offset;
    long lv = 0;
    switch (o->type) {
    case OPT_STR:
        if (!str_copy(base, o->size, value)) {
            snprintf(err, errlen, "value for '%s' is too long (max %zu)", key, o->size - 1);
            return false;
        }
        return true;
    case OPT_INT:
        if (!parse_long(value, o->min, o->max, &lv)) {
            snprintf(err, errlen, "'%s' must be an integer in [%ld, %ld]", key, o->min, o->max);
            return false;
        }
        *(int *)(void *)base = (int)lv;
        return true;
    case OPT_SIZE:
        if (!parse_long(value, o->min, o->max, &lv)) {
            snprintf(err, errlen, "'%s' must be an integer in [%ld, %ld]", key, o->min, o->max);
            return false;
        }
        *(size_t *)(void *)base = (size_t)lv;
        return true;
    case OPT_BOOL: {
        bool b;
        if (!parse_bool(value, &b)) {
            snprintf(err, errlen, "'%s' must be a boolean (on/off)", key);
            return false;
        }
        *(bool *)(void *)base = b;
        return true;
    }
    case OPT_DOUBLE: {
        errno = 0;
        char *end = NULL;
        double d = strtod(value, &end);
        if (errno || end == value || *end != '\0' || !isfinite(d) || d < (double)o->min ||
            d > (double)o->max) {
            snprintf(err, errlen, "'%s' must be a number in [%ld, %ld]", key, o->min, o->max);
            return false;
        }
        *(double *)(void *)base = d;
        return true;
    }
    case OPT_MODE: {
        enum waf_mode m;
        if (!config_parse_mode(value, &m)) {
            snprintf(err, errlen, "'%s' must be one of off, detect, block", key);
            return false;
        }
        *(enum waf_mode *)(void *)base = m;
        return true;
    }
    }
    return false;
}

bool config_load_file(struct waf_config *cfg, const char *path, char *err, size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(err, errlen, "cannot open config '%s': %s", path, strerror(errno));
        return false;
    }
    char line[1024];
    int lineno = 0;
    bool ok = true;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(f)) {
            snprintf(err, errlen, "%s:%d: line too long", path, lineno);
            ok = false;
            break;
        }
        char *s = str_trim(line);
        if (*s == '\0' || *s == '#' || *s == ';')
            continue;
        char *eq = strchr(s, '=');
        if (!eq) {
            snprintf(err, errlen, "%s:%d: expected 'key = value'", path, lineno);
            ok = false;
            break;
        }
        *eq = '\0';
        char *key = str_trim(s);
        char *val = str_trim(eq + 1);
        /* allow optional surrounding quotes */
        size_t vl = strlen(val);
        if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') || (val[0] == '\'' && val[vl - 1] == '\''))) {
            val[vl - 1] = '\0';
            val++;
        }
        char e2[256];
        if (!config_set(cfg, key, val, e2, sizeof e2)) {
            snprintf(err, errlen, "%s:%d: %s", path, lineno, e2);
            ok = false;
            break;
        }
    }
    fclose(f);
    return ok;
}

bool config_load_env(struct waf_config *cfg, char *err, size_t errlen)
{
    for (size_t i = 0; i < ARRAY_LEN(options); i++) {
        char name[96] = "WAF_";
        size_t n = 4;
        for (const char *k = options[i].key; *k && n + 1 < sizeof name; k++)
            name[n++] = (char)toupper((unsigned char)*k);
        name[n] = '\0';
        const char *v = getenv(name);
        if (!v)
            continue;
        char e2[256];
        if (!config_set(cfg, options[i].key, v, e2, sizeof e2)) {
            snprintf(err, errlen, "environment %s: %s", name, e2);
            return false;
        }
    }
    return true;
}

bool config_validate(const struct waf_config *cfg, char *err, size_t errlen)
{
    if ((cfg->tls_cert[0] == '\0') != (cfg->tls_key[0] == '\0')) {
        snprintf(err, errlen, "tls_cert and tls_key must be set together");
        return false;
    }
#ifndef WAF_HAVE_TLS
    if (cfg->tls_cert[0]) {
        snprintf(err, errlen, "TLS requested but this build has no OpenSSL support");
        return false;
    }
#endif
    if (cfg->admin_port != 0 && cfg->admin_port == cfg->listen_port &&
        strcmp(cfg->admin_addr, cfg->listen_addr) == 0) {
        snprintf(err, errlen, "admin_port must differ from listen_port");
        return false;
    }
    if (cfg->allowed_methods[0] == '\0') {
        snprintf(err, errlen, "allowed_methods must not be empty");
        return false;
    }
    if (cfg->upstream_host[0] == '\0') {
        snprintf(err, errlen, "upstream_host must be set");
        return false;
    }
    return true;
}

int config_effective_threshold(const struct waf_config *cfg)
{
    if (cfg->block_threshold > 0)
        return cfg->block_threshold;
    static const int by_sensitivity[] = {0, 10, 5, 4, 3};
    int s = cfg->sensitivity < 1 ? 1 : cfg->sensitivity > 4 ? 4 : cfg->sensitivity;
    return by_sensitivity[s];
}

bool config_method_allowed(const struct waf_config *cfg, const char *method)
{
    size_t mlen = strlen(method);
    const char *p = cfg->allowed_methods;
    while (*p) {
        while (*p == ',' || *p == ' ')
            p++;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ')
            p++;
        if ((size_t)(p - start) == mlen && strncmp(start, method, mlen) == 0)
            return true;
    }
    return false;
}
