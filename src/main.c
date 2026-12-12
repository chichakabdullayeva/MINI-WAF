/*
 * Mini WAF - entry point.
 *
 * Configuration layers (later wins):
 *   built-in defaults -> config file (-c) -> data/settings.conf (changes made
 *   in the dashboard) -> WAF_* environment variables
 */
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "app.h"
#include "config.h"
#include "log.h"
#include "util.h"
#include "version.h"

static void usage(FILE *out)
{
    fprintf(out,
            "Usage: %s [-c config] [-t] [-v] [-h]\n\n"
            "  -c FILE   configuration file (default: config/miniwaf.conf if present)\n"
            "  -t        validate configuration and rules, then exit\n"
            "  -v        print version and exit\n"
            "  -h        show this help\n\n"
            "Every setting can be overridden with an environment variable named\n"
            "WAF_<SETTING> (for example WAF_UPSTREAM_PORT=8000, WAF_ADMIN_TOKEN=...).\n",
            MINIWAF_NAME);
}

static bool load_configuration(const char *path, bool explicit_path, struct waf_config *cfg, char *err,
                               size_t errlen)
{
    config_defaults(cfg);
    if (path && (explicit_path || access(path, R_OK) == 0)) {
        if (!config_load_file(cfg, path, err, errlen))
            return false;
    }
    /* settings saved from the dashboard, if any */
    char settings[700];
    snprintf(settings, sizeof settings, "%s/settings.conf", cfg->data_dir);
    if (access(settings, R_OK) == 0 && !config_load_file(cfg, settings, err, errlen))
        return false;
    if (!config_load_env(cfg, err, errlen))
        return false;
    return config_validate(cfg, err, errlen);
}

int main(int argc, char **argv)
{
    const char *config_path = "config/miniwaf.conf";
    bool explicit_path = false;
    bool test_only = false;
    int opt;
    while ((opt = getopt(argc, argv, "c:tvh")) != -1) {
        switch (opt) {
        case 'c':
            config_path = optarg;
            explicit_path = true;
            break;
        case 't':
            test_only = true;
            break;
        case 'v':
            printf("%s %s (TLS %s)\n", MINIWAF_NAME, MINIWAF_VERSION, tls_available() ? "enabled" : "disabled");
            return EXIT_SUCCESS;
        case 'h':
            usage(stdout);
            return EXIT_SUCCESS;
        default:
            usage(stderr);
            return 2;
        }
    }

    struct waf_config cfg;
    char err[512] = "";
    if (!load_configuration(config_path, explicit_path, &cfg, err, sizeof err)) {
        fprintf(stderr, "configuration error: %s\n", err);
        return EXIT_FAILURE;
    }
    int lvl = log_level_from_string(cfg.log_level);
    if (lvl >= 0)
        log_set_level((enum log_level)lvl);

    if (test_only) {
        struct engine e;
        if (!engine_init(&e, &cfg, err, sizeof err)) {
            fprintf(stderr, "rules error: %s\n", err);
            return EXIT_FAILURE;
        }
        printf("configuration OK: %zu rules loaded from %s\n", e.rules.count, cfg.rules_file);
        engine_destroy(&e);
        return EXIT_SUCCESS;
    }

    /*
     * Block termination signals in every thread; the main thread receives
     * them synchronously with sigwait() and performs an orderly shutdown.
     */
    signal(SIGPIPE, SIG_IGN);
    sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    sigaddset(&sigs, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &sigs, NULL);

    static struct app app; /* large; keep it off the stack */
    if (!app_init(&app, &cfg, err, sizeof err)) {
        log_error("startup failed: %s", err);
        app_destroy(&app);
        return EXIT_FAILURE;
    }
    log_info("%s %s starting: %zu rules, data dir %s, event log %s", MINIWAF_NAME, MINIWAF_VERSION,
             app.engine.rules.count, cfg.data_dir, cfg.event_log);
    if (!app_start(&app, err, sizeof err)) {
        log_error("startup failed: %s", err);
        app_destroy(&app);
        return EXIT_FAILURE;
    }
    if (cfg.admin_port > 0)
        log_info("dashboard: http://%s:%d/", strcmp(cfg.admin_addr, "0.0.0.0") == 0 ? "127.0.0.1" : cfg.admin_addr,
                 cfg.admin_port);

    for (;;) {
        int sig = 0;
        if (sigwait(&sigs, &sig) != 0)
            continue;
        if (sig == SIGHUP) {
            log_info("SIGHUP received (live settings are managed through the admin API)");
            continue;
        }
        log_info("received %s, shutting down", sig == SIGINT ? "SIGINT" : "SIGTERM");
        break;
    }
    app_stop(&app);
    app_destroy(&app);
    log_info("stopped");
    return EXIT_SUCCESS;
}
