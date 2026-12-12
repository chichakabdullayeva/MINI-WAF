#include "test.h"

#include "json.h"
#include "stats.h"

TEST(stats_counters_timeline_and_top_attackers)
{
    struct stats s;
    CHECK(stats_init(&s));
    struct ip_addr a, b;
    ip_parse("10.1.1.1", &a);
    ip_parse("10.2.2.2", &b);
    int64_t now = 1700000000000LL;
    stats_record(&s, &a, VERDICT_BLOCK, 1u << CAT_SQLI, now, 3);
    stats_record(&s, &a, VERDICT_BLOCK, 1u << CAT_XSS, now, 5);
    stats_record(&s, &b, VERDICT_DETECT, 1u << CAT_SCANNER, now - 120000, 1);
    stats_record(&s, &b, VERDICT_ALLOW, 0, now, 1);

    strbuf sb;
    sb_init(&sb, 0);
    stats_to_json(&s, NULL, now, 10, &sb);
    struct json_value *v = json_parse(sb_str(&sb), sb.len, NULL, 0);
    CHECK(v != NULL);
    double d;
    CHECK(json_get_number(v, "total", &d) && d == 4);
    CHECK(json_get_number(v, "blocked", &d) && d == 2);
    CHECK(json_get_number(v, "avg_latency_ms", &d) && d == 2.5);
    const struct json_value *cats = json_get(v, "categories");
    CHECK(json_get_number(cats, "sqli", &d) && d == 1);
    const struct json_value *tl = json_get(v, "timeline");
    CHECK(tl && tl->count == STATS_MINUTES);
    CHECK(json_get_number(tl->items[STATS_MINUTES - 1], "total", &d) && d == 3);
    CHECK(json_get_number(tl->items[STATS_MINUTES - 3], "detected", &d) && d == 1);
    const struct json_value *top = json_get(v, "top_attackers");
    CHECK(top && top->count == 2);
    CHECK_STR(json_get_string(top->items[0], "ip"), "10.1.1.1");
    json_free(v);

    stats_reset(&s);
    sb_reset(&sb);
    stats_to_json(&s, NULL, now, 10, &sb);
    CHECK(strstr(sb_str(&sb), "\"total\":0") != NULL);
    sb_free(&sb);
    stats_destroy(&s);
}
