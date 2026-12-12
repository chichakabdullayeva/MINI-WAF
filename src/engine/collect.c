/*
 * Builds the list of values the engine inspects from a parsed request.
 */
#include "collect.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "util.h"

#define MAX_VALUES 1024

static struct ivalue *add_value(struct collection *c, unsigned target, const char *name, size_t name_len,
                                const char *raw, size_t raw_len, bool plus_as_space)
{
    if (c->n >= MAX_VALUES) {
        c->truncated = true;
        return NULL;
    }
    if (c->n == c->alloc) {
        size_t na = c->alloc ? c->alloc * 2 : 32;
        struct ivalue *nv = realloc(c->v, na * sizeof *nv);
        if (!nv)
            return NULL;
        c->v = nv;
        c->alloc = na;
    }
    struct ivalue *v = &c->v[c->n];
    memset(v, 0, sizeof *v);
    v->target = target;
    size_t nl = name_len < sizeof v->name - 1 ? name_len : sizeof v->name - 1;
    if (name)
        memcpy(v->name, name, nl);
    v->name[nl] = '\0';
    v->raw_len = raw_len;
    sb_init(&v->norm, 0);
    norm_for_inspection(raw, raw_len, plus_as_space, &v->norm, &v->nflags);
    c->nflags |= v->nflags;
    c->n++;
    return v;
}

/* Parses a=b&c=d style data (query strings and urlencoded bodies). */
static void collect_urlencoded(struct collection *c, const char *data, size_t len, unsigned target,
                               const struct waf_config *cfg)
{
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && data[i] != '&')
            i++;
        size_t plen = i - start;
        i++; /* skip '&' */
        if (plen == 0)
            continue;
        const char *pair = data + start;
        const char *eq = memchr(pair, '=', plen);
        size_t klen = eq ? (size_t)(eq - pair) : plen;
        const char *val = eq ? eq + 1 : pair + plen;
        size_t vlen = eq ? plen - klen - 1 : 0;

        /* decoded parameter name */
        char name[128];
        char *kbuf = malloc(klen + 1);
        if (!kbuf)
            return;
        unsigned kflags = 0;
        size_t kdl = norm_url_decode(pair, klen, kbuf, true, &kflags);
        str_ncopy(name, sizeof name, kbuf, kdl);
        free(kbuf);

        c->nargs++;
        if (vlen > c->longest_arg)
            c->longest_arg = vlen;
        if (vlen > cfg->max_arg_length)
            vlen = cfg->max_arg_length; /* inspect the prefix; arg_limits reports the size */

        /* duplicate detection for parameter pollution (ignore array syntax) */
        size_t nml = strlen(name);
        if (target == TGT_QUERY_ARGS && !(nml >= 2 && strcmp(name + nml - 2, "[]") == 0)) {
            for (size_t k = 0; k < c->n; k++)
                if (c->v[k].target == TGT_ARGS_NAMES && c->v[k].from_query && strcmp(c->v[k].name, name) == 0)
                    c->duplicate_param = true;
        }
        struct ivalue *nv = add_value(c, TGT_ARGS_NAMES, name, strlen(name), pair, klen, true);
        if (nv)
            nv->from_query = target == TGT_QUERY_ARGS;
        add_value(c, target, name, strlen(name), val, vlen, true);
    }
}

static void collect_json_keys(struct collection *c, const struct json_value *v, strbuf *path, int depth)
{
    if (!v || depth > JSON_MAX_DEPTH)
        return;
    size_t mark = path->len;
    if (v->type == JSON_OBJECT) {
        for (size_t i = 0; i < v->count; i++) {
            if (path->len)
                sb_putc(path, '.');
            sb_puts(path, v->keys[i]);
            add_value(c, TGT_ARGS_NAMES, sb_str(path), path->len, v->keys[i], strlen(v->keys[i]), false);
            collect_json_keys(c, v->items[i], path, depth + 1);
            path->len = mark;
            if (path->data)
                path->data[mark] = '\0';
        }
    } else if (v->type == JSON_ARRAY) {
        for (size_t i = 0; i < v->count; i++) {
            sb_printf(path, "[%zu]", i);
            collect_json_keys(c, v->items[i], path, depth + 1);
            path->len = mark;
            if (path->data)
                path->data[mark] = '\0';
        }
    }
}

static void collect_json_values(struct collection *c, const struct json_value *v, strbuf *path,
                                const struct waf_config *cfg, int depth)
{
    if (!v || depth > JSON_MAX_DEPTH)
        return;
    size_t mark = path->len;
    switch (v->type) {
    case JSON_STRING: {
        size_t len = v->string_len;
        c->nargs++;
        if (len > c->longest_arg)
            c->longest_arg = len;
        if (len > cfg->max_arg_length)
            len = cfg->max_arg_length;
        add_value(c, TGT_BODY_ARGS, sb_str(path), path->len, v->string, len, false);
        break;
    }
    case JSON_OBJECT:
        for (size_t i = 0; i < v->count; i++) {
            if (path->len)
                sb_putc(path, '.');
            sb_puts(path, v->keys[i]);
            collect_json_values(c, v->items[i], path, cfg, depth + 1);
            path->len = mark;
            if (path->data)
                path->data[mark] = '\0';
        }
        break;
    case JSON_ARRAY:
        for (size_t i = 0; i < v->count; i++) {
            sb_printf(path, "[%zu]", i);
            collect_json_values(c, v->items[i], path, cfg, depth + 1);
            path->len = mark;
            if (path->data)
                path->data[mark] = '\0';
        }
        break;
    default:
        break;
    }
}

static bool collect_json(struct collection *c, const char *body, size_t len, const struct waf_config *cfg)
{
    struct json_value *root = json_parse(body, len, NULL, 0);
    if (!root)
        return false;
    strbuf path;
    sb_init(&path, 8192);
    sb_append(&path, "", 0);
    collect_json_keys(c, root, &path, 0);
    sb_reset(&path);
    sb_append(&path, "", 0);
    collect_json_values(c, root, &path, cfg, 0);
    sb_free(&path);
    json_free(root);
    return true;
}

/* Extracts a parameter (name="value" or name=value) from a header value. */
static bool header_param(const char *hv, const char *param, char *out, size_t outsz)
{
    size_t pl = strlen(param);
    const char *p = hv;
    while ((p = mem_icase_find(p, strlen(p), param)) != NULL) {
        bool left = p == hv || p[-1] == ';' || p[-1] == ' ' || p[-1] == '\t';
        const char *q = p + pl;
        while (*q == ' ')
            q++;
        if (left && *q == '=') {
            q++;
            while (*q == ' ')
                q++;
            if (*q == '"') {
                q++;
                const char *e = strchr(q, '"');
                size_t n = e ? (size_t)(e - q) : strlen(q);
                str_ncopy(out, outsz, q, n);
            } else {
                size_t n = strcspn(q, "; \t");
                str_ncopy(out, outsz, q, n);
            }
            return out[0] != '\0';
        }
        p += pl;
    }
    return false;
}

static bool mostly_text(const char *s, size_t len)
{
    size_t bin = 0, n = len < 512 ? len : 512;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == 0 || (ch < 0x09) || (ch > 0x0D && ch < 0x20))
            bin++;
    }
    return bin * 10 < n + 1;
}

static void collect_multipart(struct collection *c, const char *body, size_t len, const char *ctype,
                              const struct waf_config *cfg)
{
    char boundary[128];
    if (!header_param(ctype, "boundary", boundary, sizeof boundary)) {
        c->bad_multipart = true;
        return;
    }
    char delim[136];
    snprintf(delim, sizeof delim, "--%s", boundary);
    size_t dl = strlen(delim);

    const char *p = memmem(body, len, delim, dl);
    if (!p) {
        c->bad_multipart = true;
        return;
    }
    int parts = 0;
    while (p && parts < 256) {
        p += dl;
        size_t remaining = len - (size_t)(p - body);
        if (remaining >= 2 && p[0] == '-' && p[1] == '-')
            break; /* closing delimiter */
        if (remaining >= 2 && p[0] == '\r' && p[1] == '\n')
            p += 2;
        else if (remaining >= 1 && p[0] == '\n')
            p += 1;
        remaining = len - (size_t)(p - body);
        const char *hend = memmem(p, remaining, "\r\n\r\n", 4);
        size_t hsep = 4;
        if (!hend) {
            hend = memmem(p, remaining, "\n\n", 2);
            hsep = 2;
        }
        if (!hend) {
            c->bad_multipart = true;
            break;
        }
        char headers[1024];
        str_ncopy(headers, sizeof headers, p, (size_t)(hend - p));
        const char *content = hend + hsep;
        size_t crem = len - (size_t)(content - body);
        const char *next = memmem(content, crem, delim, dl);
        size_t clen = next ? (size_t)(next - content) : crem;
        if (clen >= 2 && content[clen - 2] == '\r' && content[clen - 1] == '\n')
            clen -= 2;
        else if (clen >= 1 && content[clen - 1] == '\n')
            clen -= 1;

        char name[128] = "", filename[256] = "";
        const char *cd = mem_icase_find(headers, strlen(headers), "content-disposition:");
        if (cd) {
            header_param(cd, "name", name, sizeof name);
            header_param(cd, "filename", filename, sizeof filename);
        }
        c->nargs++;
        if (clen > c->longest_arg && !filename[0])
            c->longest_arg = clen;
        if (filename[0]) {
            add_value(c, TGT_FILES, name, strlen(name), filename, strlen(filename), false);
            add_value(c, TGT_BODY_ARGS, "filename", 8, filename, strlen(filename), false);
            c->files++;
        }
        if (name[0])
            add_value(c, TGT_ARGS_NAMES, name, strlen(name), name, strlen(name), false);
        /*
         * File contents are data, not parameters: running injection detectors
         * over uploaded documents or source files produces false positives.
         * Only the file name is inspected (traversal, dangerous extensions).
         */
        if (!filename[0] && clen > 0 && mostly_text(content, clen)) {
            size_t ilen = clen > cfg->max_arg_length ? cfg->max_arg_length : clen;
            add_value(c, TGT_BODY_ARGS, name, strlen(name), content, ilen, false);
        }
        parts++;
        p = next;
    }
}

static void collect_cookies(struct collection *c, const char *hv)
{
    const char *p = hv;
    while (*p) {
        while (*p == ' ' || *p == ';')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ';')
            p++;
        const char *eq = memchr(start, '=', (size_t)(p - start));
        if (eq) {
            const char *val = eq + 1;
            add_value(c, TGT_COOKIES, start, (size_t)(eq - start), val, (size_t)(p - val), false);
        }
    }
}

/* Headers never inspected: framing headers and credentials (kept out of logs). */
static bool skip_header(const char *name)
{
    static const char *const skip[] = {"Cookie", "Authorization", "Proxy-Authorization", "Content-Length",
                                       "Transfer-Encoding", "Host", "Connection", "Accept",
                                       "Accept-Encoding", "Accept-Language", "Content-Type",
                                       "X-Api-Key", "X-Auth-Token", "X-CSRF-Token", "X-XSRF-Token"};
    for (size_t i = 0; i < ARRAY_LEN(skip); i++)
        if (strcasecmp(name, skip[i]) == 0)
            return true;
    return false;
}

void collection_build(struct collection *c, const struct http_request *req, const struct waf_config *cfg)
{
    memset(c, 0, sizeof *c);

    /* canonical path: decode once, resolve dot segments */
    const char *rawpath = req->path ? req->path : "/";
    size_t rpl = strlen(rawpath);
    char *dec = malloc(rpl + 1);
    if (dec) {
        unsigned f = 0;
        norm_url_decode(rawpath, rpl, dec, false, &f);
        strbuf canon;
        sb_init(&canon, 0);
        norm_path(dec, &canon, &c->path_flags);
        str_copy(c->canonical_path, sizeof c->canonical_path, sb_str(&canon));
        add_value(c, TGT_PATH, "path", 4, sb_str(&canon), canon.len, false);
        sb_free(&canon);
        free(dec);
    }
    /* full target, decoded but not resolved (traversal detection needs the ../) */
    if (req->target)
        add_value(c, TGT_URI, "uri", 3, req->target, strlen(req->target), false);

    if (req->query)
        collect_urlencoded(c, req->query, strlen(req->query), TGT_QUERY_ARGS, cfg);

    if (req->body && req->body_len > 0) {
        const char *ct = http_get_header(req, "Content-Type");
        ct = ct ? ct : "";
        if (str_istarts_with(ct, "application/x-www-form-urlencoded")) {
            collect_urlencoded(c, req->body, req->body_len, TGT_BODY_ARGS, cfg);
        } else if (str_istarts_with(ct, "multipart/form-data")) {
            collect_multipart(c, req->body, req->body_len, ct, cfg);
        } else if (mem_icase_find(ct, strlen(ct), "json") && collect_json(c, req->body, req->body_len, cfg)) {
            /* parsed */
        } else if (mostly_text(req->body, req->body_len)) {
            size_t n = req->body_len > cfg->max_arg_length * 8 ? cfg->max_arg_length * 8 : req->body_len;
            add_value(c, TGT_BODY, "body", 4, req->body, n, false);
        }
    }

    for (size_t i = 0; i < req->nheaders; i++) {
        const struct http_header *h = &req->headers[i];
        if (strcasecmp(h->name, "Cookie") == 0) {
            collect_cookies(c, h->value);
            continue;
        }
        if (skip_header(h->name))
            continue;
        add_value(c, TGT_HEADERS, h->name, strlen(h->name), h->value, strlen(h->value), false);
    }
}

void collection_free(struct collection *c)
{
    for (size_t i = 0; i < c->n; i++)
        sb_free(&c->v[i].norm);
    free(c->v);
    memset(c, 0, sizeof *c);
}
