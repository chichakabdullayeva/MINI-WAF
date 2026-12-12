#include "json.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

/* ------------------------------------------------------------------ writer */

/* Length of a valid UTF-8 sequence starting at s (max n bytes), 0 if invalid. */
static size_t utf8_valid_len(const unsigned char *s, size_t n)
{
    unsigned char c = s[0];
    size_t need;
    uint32_t cp;
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) { need = 2; cp = c & 0x1F; }
    else if (c >= 0xE0 && c <= 0xEF) { need = 3; cp = c & 0x0F; }
    else if (c >= 0xF0 && c <= 0xF4) { need = 4; cp = c & 0x07; }
    else return 0;
    if (n < need) return 0;
    for (size_t i = 1; i < need; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if ((need == 3 && cp < 0x800) || (need == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
        return 0; /* overlong / out of range */
    if (cp >= 0xD800 && cp <= 0xDFFF)
        return 0; /* surrogates are not valid in UTF-8 */
    return need;
}

void json_strn(strbuf *sb, const char *s, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *p = (const unsigned char *)s;
    sb_putc(sb, '"');
    size_t i = 0;
    while (i < n) {
        unsigned char c = p[i];
        switch (c) {
        case '"': sb_puts(sb, "\\\""); i++; continue;
        case '\\': sb_puts(sb, "\\\\"); i++; continue;
        case '\n': sb_puts(sb, "\\n"); i++; continue;
        case '\r': sb_puts(sb, "\\r"); i++; continue;
        case '\t': sb_puts(sb, "\\t"); i++; continue;
        case '<': sb_puts(sb, "\\u003c"); i++; continue;
        case '>': sb_puts(sb, "\\u003e"); i++; continue;
        case '&': sb_puts(sb, "\\u0026"); i++; continue;
        default: break;
        }
        if (c < 0x20 || c == 0x7F) {
            char esc[7] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15], 0};
            sb_puts(sb, esc);
            i++;
            continue;
        }
        size_t l = utf8_valid_len(p + i, n - i);
        if (l == 0) {
            sb_puts(sb, "\\ufffd");
            i++;
            continue;
        }
        sb_append(sb, p + i, l);
        i += l;
    }
    sb_putc(sb, '"');
}

void json_str(strbuf *sb, const char *s)
{
    if (!s) {
        sb_puts(sb, "null");
        return;
    }
    json_strn(sb, s, strlen(s));
}

void json_kv_str(strbuf *sb, const char *key, const char *val, bool comma)
{
    if (comma) sb_putc(sb, ',');
    json_str(sb, key);
    sb_putc(sb, ':');
    json_str(sb, val);
}

void json_kv_int(strbuf *sb, const char *key, long long val, bool comma)
{
    if (comma) sb_putc(sb, ',');
    json_str(sb, key);
    sb_printf(sb, ":%lld", val);
}

void json_kv_bool(strbuf *sb, const char *key, bool val, bool comma)
{
    if (comma) sb_putc(sb, ',');
    json_str(sb, key);
    sb_puts(sb, val ? ":true" : ":false");
}

void json_kv_double(strbuf *sb, const char *key, double val, bool comma)
{
    if (comma) sb_putc(sb, ',');
    json_str(sb, key);
    if (!isfinite(val))
        sb_puts(sb, ":null");
    else
        sb_printf(sb, ":%.6g", val);
}

/* ------------------------------------------------------------------ parser */

struct parser {
    const char *s;
    size_t len;
    size_t pos;
    int depth;
    char *err;
    size_t errlen;
};

static void perr(struct parser *p, const char *msg)
{
    if (p->err && p->err[0] == '\0')
        snprintf(p->err, p->errlen, "%s at offset %zu", msg, p->pos);
}

static void skip_ws(struct parser *p)
{
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        p->pos++;
    }
}

static struct json_value *new_value(enum json_type t)
{
    struct json_value *v = calloc(1, sizeof *v);
    if (v)
        v->type = t;
    return v;
}

void json_free(struct json_value *v)
{
    if (!v)
        return;
    free(v->string);
    for (size_t i = 0; i < v->count; i++) {
        if (v->keys)
            free(v->keys[i]);
        if (v->items)
            json_free(v->items[i]);
    }
    free(v->keys);
    free(v->items);
    free(v);
}

static struct json_value *parse_value(struct parser *p);

static void put_utf8(strbuf *sb, uint32_t cp)
{
    char b[4];
    if (cp < 0x80) {
        b[0] = (char)cp;
        sb_append(sb, b, 1);
    } else if (cp < 0x800) {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 2);
    } else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 3);
    } else {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 4);
    }
}

static bool read_hex4(struct parser *p, uint32_t *out)
{
    if (p->len - p->pos < 4)
        return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_value((unsigned char)p->s[p->pos + (size_t)i]);
        if (h < 0)
            return false;
        v = (v << 4) | (uint32_t)h;
    }
    p->pos += 4;
    *out = v;
    return true;
}

static char *parse_string_raw(struct parser *p, size_t *out_len)
{
    if (p->pos >= p->len || p->s[p->pos] != '"') {
        perr(p, "expected string");
        return NULL;
    }
    p->pos++;
    strbuf sb;
    sb_init(&sb, p->len + 1);
    sb_append(&sb, "", 0);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            if (!sb_ok(&sb)) {
                sb_free(&sb);
                perr(p, "out of memory");
                return NULL;
            }
            return sb_detach(&sb, out_len);
        }
        if (c < 0x20) {
            perr(p, "control character in string");
            break;
        }
        if (c != '\\') {
            sb_putc(&sb, (char)c);
            continue;
        }
        if (p->pos >= p->len)
            break;
        char e = p->s[p->pos++];
        switch (e) {
        case '"': sb_putc(&sb, '"'); break;
        case '\\': sb_putc(&sb, '\\'); break;
        case '/': sb_putc(&sb, '/'); break;
        case 'b': sb_putc(&sb, '\b'); break;
        case 'f': sb_putc(&sb, '\f'); break;
        case 'n': sb_putc(&sb, '\n'); break;
        case 'r': sb_putc(&sb, '\r'); break;
        case 't': sb_putc(&sb, '\t'); break;
        case 'u': {
            uint32_t cp;
            if (!read_hex4(p, &cp)) {
                perr(p, "bad \\u escape");
                sb_free(&sb);
                return NULL;
            }
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                uint32_t lo;
                if (p->len - p->pos >= 6 && p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                    p->pos += 2;
                    if (read_hex4(p, &lo) && lo >= 0xDC00 && lo <= 0xDFFF)
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    else
                        cp = 0xFFFD;
                } else {
                    cp = 0xFFFD;
                }
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                cp = 0xFFFD;
            }
            put_utf8(&sb, cp);
            break;
        }
        default:
            perr(p, "bad escape");
            sb_free(&sb);
            return NULL;
        }
    }
    perr(p, "unterminated string");
    sb_free(&sb);
    return NULL;
}

static bool push_item(struct json_value *v, char *key, struct json_value *item)
{
    struct json_value **items = realloc(v->items, (v->count + 1) * sizeof *items);
    if (!items)
        return false;
    v->items = items;
    if (v->type == JSON_OBJECT) {
        char **keys = realloc(v->keys, (v->count + 1) * sizeof *keys);
        if (!keys)
            return false;
        v->keys = keys;
        v->keys[v->count] = key;
    }
    v->items[v->count] = item;
    v->count++;
    return true;
}

static struct json_value *parse_container(struct parser *p, bool object)
{
    if (++p->depth > JSON_MAX_DEPTH) {
        perr(p, "nesting too deep");
        return NULL;
    }
    char close = object ? '}' : ']';
    struct json_value *v = new_value(object ? JSON_OBJECT : JSON_ARRAY);
    if (!v)
        return NULL;
    p->pos++; /* opening bracket */
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == close) {
        p->pos++;
        p->depth--;
        return v;
    }
    for (;;) {
        char *key = NULL;
        skip_ws(p);
        if (object) {
            size_t kl;
            key = parse_string_raw(p, &kl);
            if (!key)
                goto fail;
            skip_ws(p);
            if (p->pos >= p->len || p->s[p->pos] != ':') {
                free(key);
                perr(p, "expected ':'");
                goto fail;
            }
            p->pos++;
        }
        struct json_value *item = parse_value(p);
        if (!item || !push_item(v, key, item)) {
            free(key);
            json_free(item);
            goto fail;
        }
        skip_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->s[p->pos] == close) {
            p->pos++;
            p->depth--;
            return v;
        }
        perr(p, object ? "expected ',' or '}'" : "expected ',' or ']'");
        goto fail;
    }
fail:
    json_free(v);
    return NULL;
}

static struct json_value *parse_number(struct parser *p)
{
    size_t start = p->pos;
    if (p->pos < p->len && p->s[p->pos] == '-')
        p->pos++;
    if (p->pos >= p->len) {
        perr(p, "bad number");
        return NULL;
    }
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
            p->pos++;
    } else {
        perr(p, "bad number");
        return NULL;
    }
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        size_t d = p->pos;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
            p->pos++;
        if (d == p->pos) {
            perr(p, "bad fraction");
            return NULL;
        }
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-'))
            p->pos++;
        size_t d = p->pos;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
            p->pos++;
        if (d == p->pos) {
            perr(p, "bad exponent");
            return NULL;
        }
    }
    char buf[64];
    size_t n = p->pos - start;
    if (n >= sizeof buf) {
        perr(p, "number too long");
        return NULL;
    }
    memcpy(buf, p->s + start, n);
    buf[n] = '\0';
    struct json_value *v = new_value(JSON_NUMBER);
    if (v)
        v->number = strtod(buf, NULL);
    return v;
}

static bool match_lit(struct parser *p, const char *lit)
{
    size_t n = strlen(lit);
    if (p->len - p->pos >= n && memcmp(p->s + p->pos, lit, n) == 0) {
        p->pos += n;
        return true;
    }
    return false;
}

static struct json_value *parse_value(struct parser *p)
{
    skip_ws(p);
    if (p->pos >= p->len) {
        perr(p, "unexpected end of input");
        return NULL;
    }
    char c = p->s[p->pos];
    struct json_value *v;
    switch (c) {
    case '{': return parse_container(p, true);
    case '[': return parse_container(p, false);
    case '"': {
        size_t n;
        char *s = parse_string_raw(p, &n);
        if (!s)
            return NULL;
        v = new_value(JSON_STRING);
        if (!v) {
            free(s);
            return NULL;
        }
        v->string = s;
        v->string_len = n;
        return v;
    }
    case 't':
        if (match_lit(p, "true")) {
            v = new_value(JSON_BOOL);
            if (v) v->boolean = true;
            return v;
        }
        break;
    case 'f':
        if (match_lit(p, "false"))
            return new_value(JSON_BOOL);
        break;
    case 'n':
        if (match_lit(p, "null"))
            return new_value(JSON_NULL);
        break;
    default:
        if (c == '-' || (c >= '0' && c <= '9'))
            return parse_number(p);
    }
    perr(p, "unexpected character");
    return NULL;
}

struct json_value *json_parse(const char *text, size_t len, char *err, size_t errlen)
{
    char dummy[1];
    struct parser p = {text, len, 0, 0, err ? err : dummy, err ? errlen : sizeof dummy};
    p.err[0] = '\0';
    struct json_value *v = parse_value(&p);
    if (!v)
        return NULL;
    skip_ws(&p);
    if (p.pos != p.len) {
        perr(&p, "trailing data");
        json_free(v);
        return NULL;
    }
    return v;
}

const struct json_value *json_get(const struct json_value *obj, const char *key)
{
    if (!obj || obj->type != JSON_OBJECT)
        return NULL;
    for (size_t i = 0; i < obj->count; i++)
        if (strcmp(obj->keys[i], key) == 0)
            return obj->items[i];
    return NULL;
}

const char *json_get_string(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_STRING ? v->string : NULL;
}

bool json_get_number(const struct json_value *obj, const char *key, double *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_NUMBER)
        return false;
    *out = v->number;
    return true;
}

bool json_get_bool(const struct json_value *obj, const char *key, bool *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_BOOL)
        return false;
    *out = v->boolean;
    return true;
}

static void walk(const struct json_value *v, strbuf *path, json_string_cb fn, void *ctx)
{
    size_t mark = path->len;
    switch (v->type) {
    case JSON_STRING:
        fn(sb_str(path), v->string, v->string_len, ctx);
        break;
    case JSON_OBJECT:
        for (size_t i = 0; i < v->count; i++) {
            fn(sb_str(path), v->keys[i], strlen(v->keys[i]), ctx); /* keys can carry payloads too */
            if (path->len) sb_putc(path, '.');
            sb_puts(path, v->keys[i]);
            walk(v->items[i], path, fn, ctx);
            path->len = mark;
            if (path->data) path->data[mark] = '\0';
        }
        break;
    case JSON_ARRAY:
        for (size_t i = 0; i < v->count; i++) {
            sb_printf(path, "[%zu]", i);
            walk(v->items[i], path, fn, ctx);
            path->len = mark;
            if (path->data) path->data[mark] = '\0';
        }
        break;
    default:
        break;
    }
}

void json_walk_strings(const struct json_value *v, json_string_cb fn, void *ctx)
{
    if (!v)
        return;
    strbuf path;
    sb_init(&path, 4096);
    sb_append(&path, "", 0);
    walk(v, &path, fn, ctx);
    sb_free(&path);
}
