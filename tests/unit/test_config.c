#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "config.h"

TEST(config_defaults_are_valid)
{
    struct waf_config c;
    config_defaults(&c);
    char err[256];
    CHECK(config_validate(&c, err, sizeof err));
    CHECK_INT(c.mode, WAF_MODE_BLOCK);
    CHECK_INT(config_effective_threshold(&c), 5);
    CHECK(config_method_allowed(&c, "GET"));
    CHECK(config_method_allowed(&c, "OPTIONS"));
    CHECK(!config_method_allowed(&c, "TRACE"));
    CHECK(!config_method_allowed(&c, "GE"));
}

TEST(config_set_validates_types)
{
    struct waf_config c;
    config_defaults(&c);
    char err[256];
    CHECK(config_set(&c, "listen_port", "8443", err, sizeof err));
    CHECK_INT(c.listen_port, 8443);
    CHECK(!config_set(&c, "listen_port", "99999", err, sizeof err));
    CHECK(!config_set(&c, "listen_port", "abc", err, sizeof err));
    CHECK(config_set(&c, "mode", "detect", err, sizeof err));
    CHECK_INT(c.mode, WAF_MODE_DETECT);
    CHECK(!config_set(&c, "mode", "panic", err, sizeof err));
    CHECK(config_set(&c, "rate_limit_rps", "2.5", err, sizeof err));
    CHECK(c.rate_limit_rps > 2.4 && c.rate_limit_rps < 2.6);
    CHECK(!config_set(&c, "no_such_key", "1", err, sizeof err));
    CHECK(config_set(&c, "sensitivity", "4", err, sizeof err));
    CHECK_INT(config_effective_threshold(&c), 3);
    CHECK(config_set(&c, "block_threshold", "7", err, sizeof err));
    CHECK_INT(config_effective_threshold(&c), 7);
}

TEST(config_file_and_env)
{
    char path[] = "/tmp/miniwaf_cfg_XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    FILE *f = fdopen(fd, "w");
    fputs("# comment\n\nlisten_port = 9999\nupstream_host = \"backend.local\"\n"
          "security_headers = off\n", f);
    fclose(f);

    struct waf_config c;
    config_defaults(&c);
    char err[256] = "";
    CHECK(config_load_file(&c, path, err, sizeof err));
    CHECK_INT(c.listen_port, 9999);
    CHECK_STR(c.upstream_host, "backend.local");
    CHECK(!c.security_headers);

    setenv("WAF_UPSTREAM_PORT", "7000", 1);
    CHECK(config_load_env(&c, err, sizeof err));
    CHECK_INT(c.upstream_port, 7000);
    setenv("WAF_UPSTREAM_PORT", "bad", 1);
    CHECK(!config_load_env(&c, err, sizeof err));
    unsetenv("WAF_UPSTREAM_PORT");
    unlink(path);
}

TEST(config_file_reports_line_errors)
{
    char path[] = "/tmp/miniwaf_cfg_XXXXXX";
    int fd = mkstemp(path);
    FILE *f = fdopen(fd, "w");
    fputs("listen_port = 80\nthis line is wrong\n", f);
    fclose(f);
    struct waf_config c;
    config_defaults(&c);
    char err[256] = "";
    CHECK(!config_load_file(&c, path, err, sizeof err));
    CHECK(strstr(err, ":2:") != NULL);
    unlink(path);
}

TEST(config_tls_requires_pair)
{
    struct waf_config c;
    config_defaults(&c);
    char err[256];
    CHECK(config_set(&c, "tls_cert", "cert.pem", err, sizeof err));
    CHECK(!config_validate(&c, err, sizeof err));
}
