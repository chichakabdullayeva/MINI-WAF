/*
 * Minimal JSON support.
 *
 * Writer: json_str() emits a quoted, escaped string. Invalid UTF-8 is replaced
 * with U+FFFD and <, >, & are escaped so attacker-controlled bytes can never
 * break a log line or be interpreted as markup by a consumer.
 *
 * Parser: strict RFC 8259 recursive descent with depth and size limits.
 */
#ifndef MINIWAF_JSON_H
#define MINIWAF_JSON_H

#include <stdbool.h>
#include <stddef.h>

#include "strbuf.h"

enum json_type { JSON_NULL, JSON_BOOL, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT };

struct json_value {
    enum json_type type;
    bool boolean;
    double number;
    char *string;        /* JSON_STRING (decoded UTF-8, NUL-terminated) */
    size_t string_len;
    size_t count;        /* ARRAY / OBJECT element count */
    char **keys;         /* OBJECT keys */
    struct json_value **items;
};

#define JSON_MAX_DEPTH 32

struct json_value *json_parse(const char *text, size_t len, char *err, size_t errlen);
void json_free(struct json_value *v);

const struct json_value *json_get(const struct json_value *obj, const char *key);
const char *json_get_string(const struct json_value *obj, const char *key);
bool json_get_number(const struct json_value *obj, const char *key, double *out);
bool json_get_bool(const struct json_value *obj, const char *key, bool *out);

/* Writer helpers */
void json_str(strbuf *sb, const char *s);
void json_strn(strbuf *sb, const char *s, size_t n);
void json_kv_str(strbuf *sb, const char *key, const char *val, bool comma);
void json_kv_int(strbuf *sb, const char *key, long long val, bool comma);
void json_kv_bool(strbuf *sb, const char *key, bool val, bool comma);
void json_kv_double(strbuf *sb, const char *key, double val, bool comma);

/* Calls fn for every string (keys included) in the document; used to inspect JSON bodies. */
typedef void (*json_string_cb)(const char *path, const char *value, size_t len, void *ctx);
void json_walk_strings(const struct json_value *v, json_string_cb fn, void *ctx);

#endif
