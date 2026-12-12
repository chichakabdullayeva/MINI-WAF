/*
 * File-system attacks: path traversal, local file inclusion (sensitive files
 * and stream wrappers) and remote file inclusion.
 */
#include <ctype.h>
#include <string.h>

#include "detect.h"
#include "util.h"

int det_traversal(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    det_result_clear(r);
    int ups = 0;
    size_t first = 0;
    for (size_t i = 0; i + 1 < len; i++) {
        if (s[i] != '.' || s[i + 1] != '.')
            continue;
        bool left = i == 0 || s[i - 1] == '/' || s[i - 1] == '\\' || s[i - 1] == '=' || s[i - 1] == ';';
        bool right = i + 2 >= len || s[i + 2] == '/' || s[i + 2] == '\\' || s[i + 2] == ';';
        if (left && right) {
            if (ups == 0)
                first = i;
            ups++;
            i++;
        }
    }
    /* filter-bypass forms: "....//" and "..;/" (Tomcat path parameter) */
    const char *bypass = mem_icase_find(s, len, "....//");
    if (!bypass)
        bypass = mem_icase_find(s, len, "....\\\\");
    if (bypass)
        det_result_set(r, 80, s, len, (size_t)(bypass - s), "traversal filter bypass (....//)");
    const char *semi = mem_icase_find(s, len, "..;/");
    if (semi)
        det_result_set(r, 75, s, len, (size_t)(semi - s), "traversal using path parameter (..;/)");

    if (ups >= 3)
        det_result_set(r, 85, s, len, first, "directory traversal (%d levels)", ups);
    else if (ups == 2)
        det_result_set(r, 75, s, len, first, "directory traversal (2 levels)");
    else if (ups == 1)
        det_result_set(r, ctx && ctx->is_path ? 60 : 40, s, len, first, "parent directory reference");
    return r->score;
}

static const char *const sensitive_files[] = {
    "etc/passwd", "etc/shadow", "etc/group", "etc/hosts", "etc/issue", "etc/sudoers",
    "etc/crontab", "etc/hostname", "proc/self/environ", "proc/self/cmdline", "proc/self/fd",
    "proc/version", "proc/self/maps", "var/log/apache", "var/log/nginx", "var/log/auth.log",
    "boot.ini", "win.ini", "system.ini", "windows/system32", "winnt/system32", "web.config",
    ".htaccess", ".htpasswd", "wp-config.php", "id_rsa", "id_ed25519", ".ssh/authorized_keys",
    ".bash_history", ".git/config", ".git/head", ".svn/entries", ".aws/credentials",
    ".docker/config.json", "config/database.yml", "localsettings.php", "sam", "ntds.dit",
};

static const char *const wrappers[] = {
    "php://filter", "php://input", "php://fd", "php://memory", "expect://", "zip://", "phar://",
    "glob://", "data://", "compress.zlib://", "zlib:", "file://", "jar:file:",
};

int det_lfi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    (void)ctx;
    det_result_clear(r);
    bool has_up = mem_icase_find(s, len, "../") || mem_icase_find(s, len, "..\\");

    for (size_t k = 0; k < ARRAY_LEN(wrappers); k++) {
        const char *hit = mem_icase_find(s, len, wrappers[k]);
        if (hit)
            det_result_set(r, 85, s, len, (size_t)(hit - s), "stream wrapper %s", wrappers[k]);
    }

    for (size_t k = 0; k < ARRAY_LEN(sensitive_files); k++) {
        const char *f = sensitive_files[k];
        size_t fl = strlen(f);
        const char *p = s;
        size_t remaining = len;
        const char *hit;
        while ((hit = mem_icase_find(p, remaining, f)) != NULL) {
            size_t at = (size_t)(hit - s);
            /* the name must be a path component: preceded by a separator or the start */
            bool left = at == 0 || s[at - 1] == '/' || s[at - 1] == '\\' || s[at - 1] == '=' ||
                        s[at - 1] == ':' || s[at - 1] == ' ';
            bool right = at + fl >= len || !det_is_word_char((unsigned char)s[at + fl]) ||
                         f[fl - 1] == '/';
            /* "sam" is only interesting as a Windows path component */
            bool special = strcmp(f, "sam") == 0;
            if (left && right && (!special || (at > 0 && (s[at - 1] == '/' || s[at - 1] == '\\') &&
                                               mem_icase_find(s, len, "config")))) {
                bool sep = at > 0 && (s[at - 1] == '/' || s[at - 1] == '\\');
                det_result_set(r, has_up ? 95 : (sep ? 80 : 60), s, len, at,
                               "access to sensitive file %s%s", f, has_up ? " via traversal" : "");
                break;
            }
            size_t adv = at + 1;
            if (adv >= len)
                break;
            p = s + adv;
            remaining = len - adv;
        }
    }
    return r->score;
}

static const char *const include_params[] = {
    "file", "page", "include", "inc", "template", "tpl", "path", "doc", "document", "folder",
    "root", "dir", "pg", "style", "lang", "module", "mod", "load", "read", "view", "content",
    "layout", "show", "conf", "config", "site", "cat", "action", "board", "date", "detail",
    "download", "prefix", "type", "nav", "main",
};

int det_rfi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    det_result_clear(r);
    size_t i = 0;
    while (i < len && isspace((unsigned char)s[i]))
        i++;
    const char *v = s + i;
    size_t vl = len - i;
    size_t skip = 0;
    if (str_istarts_with(v, "http://")) skip = 7;
    else if (str_istarts_with(v, "https://")) skip = 8;
    else if (str_istarts_with(v, "ftp://")) skip = 6;
    else if (str_istarts_with(v, "ftps://")) skip = 7;
    else if (str_istarts_with(v, "\\\\")) skip = 2; /* UNC path */
    if (skip == 0 || vl <= skip)
        return 0;

    bool include_name = false;
    if (ctx && ctx->name) {
        for (size_t k = 0; k < ARRAY_LEN(include_params) && !include_name; k++)
            include_name = str_ieq(ctx->name, include_params[k]);
    }
    bool trailing_q = v[vl - 1] == '?' || v[vl - 1] == '%';
    static const char *const script_ext[] = {".php", ".txt", ".jsp", ".asp", ".aspx", ".pl", ".cgi", ".inc"};
    bool script = false;
    for (size_t k = 0; k < ARRAY_LEN(script_ext) && !script; k++)
        script = mem_icase_find(v, vl, script_ext[k]) != NULL;
    bool ip_host = isdigit((unsigned char)v[skip]);

    if (skip == 2)
        det_result_set(r, 70, s, len, i, "UNC path inclusion");
    else if (include_name && (trailing_q || script))
        det_result_set(r, 85, s, len, i, "remote file inclusion via '%s' parameter", ctx->name);
    else if (trailing_q && script)
        det_result_set(r, 80, s, len, i, "remote script URL with query truncation");
    else if (include_name)
        det_result_set(r, 55, s, len, i, "URL passed to include-style parameter '%s'", ctx->name);
    else if (ip_host && script)
        det_result_set(r, 60, s, len, i, "remote script on raw IP address");
    return r->score;
}
