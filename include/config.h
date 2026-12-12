/*
 * Runtime configuration.
 *
 * Load order: built-in defaults -> config file (key = value) -> environment
 * variables named WAF_<KEY in upper case> (e.g. WAF_UPSTREAM_PORT=8000).
 * Settings marked "live" can be changed at run time through the admin API.
 */
#ifndef MINIWAF_CONFIG_H
#define MINIWAF_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

enum waf_mode {
    WAF_MODE_OFF = 0,  /* pass everything, no inspection           */
    WAF_MODE_DETECT,   /* inspect and log, never block (monitor)    */
    WAF_MODE_BLOCK     /* inspect, log and block above threshold    */
};

#define CFG_PATH_MAX 512

struct waf_config {
    /* network */
    char listen_addr[64];
    int listen_port;
    char upstream_host[256];
    int upstream_port;
    char admin_addr[64];
    int admin_port;
    char admin_token[160];
    char tls_cert[CFG_PATH_MAX];
    char tls_key[CFG_PATH_MAX];
    int workers;
    int admin_workers;
    int client_timeout_ms;
    int upstream_timeout_ms;

    /* request limits */
    size_t max_uri_length;
    size_t max_header_count;
    size_t max_header_bytes;
    size_t max_body_bytes;
    size_t max_args;
    size_t max_arg_length;
    char allowed_methods[256];

    /* detection (live) */
    enum waf_mode mode;
    int sensitivity;      /* 1 = low .. 4 = paranoid                  */
    int block_threshold;  /* anomaly score needed to block (0 = auto) */

    /* rate limiting (live) */
    bool rate_limit_enabled;
    double rate_limit_rps;
    int rate_limit_burst;
    int rate_limit_block_after; /* violations before a temporary block */
    int temp_block_seconds;

    /* correlation (live) */
    bool correlation_enabled;
    int correlation_window_seconds;
    int correlation_min_categories;
    int correlation_min_blocks;

    /* response inspection */
    bool response_inspection;
    size_t response_inspect_bytes;
    bool security_headers;
    bool strip_server_headers;

    /* storage */
    char rules_file[CFG_PATH_MAX];
    char data_dir[CFG_PATH_MAX];
    char event_log[CFG_PATH_MAX];
    char dashboard_dir[CFG_PATH_MAX];
    bool log_allowed;
    size_t event_buffer;
    char log_level[16];
};

void config_defaults(struct waf_config *cfg);

/* Applies a single key/value pair. Returns false and fills err on failure. */
bool config_set(struct waf_config *cfg, const char *key, const char *value, char *err, size_t errlen);

/* Loads a file on top of the current values. */
bool config_load_file(struct waf_config *cfg, const char *path, char *err, size_t errlen);

/* Applies WAF_* environment variables. */
bool config_load_env(struct waf_config *cfg, char *err, size_t errlen);

/* Cross-field validation after loading. */
bool config_validate(const struct waf_config *cfg, char *err, size_t errlen);

/* Effective anomaly threshold for the configured sensitivity. */
int config_effective_threshold(const struct waf_config *cfg);

const char *config_mode_name(enum waf_mode mode);
bool config_parse_mode(const char *s, enum waf_mode *out);

/* Is `method` in the comma-separated allowed_methods list? */
bool config_method_allowed(const struct waf_config *cfg, const char *method);

#endif
