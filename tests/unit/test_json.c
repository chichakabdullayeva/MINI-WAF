#include "test.h"

#include "json.h"

static struct json_value *parse(const char *s)
{
    char err[128];
    return json_parse(s, strlen(s), err, sizeof err);
}

TEST(json_parse_object)
{
    struct json_value *v = parse("{\"name\":\"waf\",\"on\":true,\"n\":-12.5e1,\"a\":[1,2,{\"x\":null}]}");
    CHECK(v != NULL);
    CHECK_STR(json_get_string(v, "name"), "waf");
    bool b = false;
    CHECK(json_get_bool(v, "on", &b) && b);
    double d = 0;
    CHECK(json_get_number(v, "n", &d) && d == -125.0);
    const struct json_value *a = json_get(v, "a");
    CHECK(a && a->type == JSON_ARRAY && a->count == 3);
    CHECK(json_get(v, "missing") == NULL);
    json_free(v);
}

TEST(json_parse_escapes)
{
    struct json_value *v = parse("\"a\\n\\u00e9\\ud83d\\ude00\\\"\"");
    CHECK(v && v->type == JSON_STRING);
    CHECK_STR(v->string, "a\n\xc3\xa9\xf0\x9f\x98\x80\"");
    json_free(v);
}

TEST(json_empty_strings)
{
    struct json_value *v = parse("{\"a\":\"\",\"\":\"b\"}");
    CHECK(v != NULL);
    CHECK_STR(json_get_string(v, "a"), "");
    CHECK_INT(strlen(json_get_string(v, "a")), 0);
    CHECK_STR(json_get_string(v, ""), "b");
    json_free(v);
}

TEST(json_rejects_invalid)
{
    CHECK(parse("{") == NULL);
    CHECK(parse("{\"a\":}") == NULL);
    CHECK(parse("[1,]") == NULL);
    CHECK(parse("01") == NULL);
    CHECK(parse("\"tab\there\"") == NULL);
    CHECK(parse("{} x") == NULL);
    CHECK(parse("tru") == NULL);
    /* depth limit */
    char deep[200];
    memset(deep, '[', 100);
    memset(deep + 100, ']', 99);
    deep[199] = '\0';
    CHECK(parse(deep) == NULL);
}

TEST(json_writer_escapes_and_sanitizes)
{
    strbuf sb;
    sb_init(&sb, 0);
    json_str(&sb, "<script>\"x\"\x01");
    CHECK_STR(sb_str(&sb), "\"\\u003cscript\\u003e\\\"x\\\"\\u0001\"");
    sb_reset(&sb);
    /* invalid UTF-8 (overlong slash) must not leak raw bytes */
    json_strn(&sb, "a\xc0\xaf" "b", 4);
    CHECK_STR(sb_str(&sb), "\"a\\ufffd\\ufffdb\"");
    sb_reset(&sb);
    sb_putc(&sb, '{');
    json_kv_str(&sb, "k", "v", false);
    json_kv_int(&sb, "n", 7, true);
    json_kv_bool(&sb, "b", true, true);
    sb_putc(&sb, '}');
    CHECK_STR(sb_str(&sb), "{\"k\":\"v\",\"n\":7,\"b\":true}");
    sb_free(&sb);
}

struct walk_ctx {
    int count;
    int saw_payload;
};

static void on_string(const char *path, const char *value, size_t len, void *ctx)
{
    struct walk_ctx *w = ctx;
    (void)len;
    w->count++;
    if (strcmp(path, "user.tags[1]") == 0 && strcmp(value, "' or 1=1--") == 0)
        w->saw_payload = 1;
}

TEST(json_walk_visits_nested_strings)
{
    struct json_value *v = parse("{\"user\":{\"name\":\"bob\",\"tags\":[\"a\",\"' or 1=1--\"]}}");
    struct walk_ctx w = {0, 0};
    json_walk_strings(v, on_string, &w);
    CHECK(w.saw_payload);
    CHECK_INT(w.count, 6); /* keys user,name,tags + values bob,a,payload */
    json_free(v);
}
