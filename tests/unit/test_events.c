#include "test.h"

#include <stdlib.h>
#include <unistd.h>

#include "events.h"
#include "json.h"
#include "util.h"

TEST(events_redact_sensitive_query_values)
{
    char out[256];
    ev_redact_query("user=bob&password=hunter2&q=shoes&api_key=abc&Session%49d=zz", out, sizeof out);
    CHECK_STR(out, "user=bob&password=[REDACTED]&q=shoes&api_key=[REDACTED]&Session%49d=[REDACTED]");
    ev_redact_query("flag&x=1", out, sizeof out);
    CHECK_STR(out, "flag&x=1");
    CHECK(ev_sensitive_name("access_token"));
    CHECK(ev_sensitive_name("PIN"));
    CHECK(!ev_sensitive_name("q"));
    CHECK(!ev_sensitive_name("category"));
}

TEST(events_redact_evidence)
{
    char ev[96];
    str_copy(ev, sizeof ev, "' or 1=1--");
    ev_redact_evidence("BODY_ARGS:password", ev, sizeof ev);
    CHECK_STR(ev, "[REDACTED]");
    str_copy(ev, sizeof ev, "' or 1=1--");
    ev_redact_evidence("BODY_ARGS:user.credentials.password", ev, sizeof ev);
    CHECK_STR(ev, "[REDACTED]");
    str_copy(ev, sizeof ev, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig");
    ev_redact_evidence("ARGS:q", ev, sizeof ev);
    CHECK_STR(ev, "[REDACTED]");
    str_copy(ev, sizeof ev, "<script>alert(1)</script>");
    ev_redact_evidence("ARGS:comment", ev, sizeof ev);
    CHECK_STR(ev, "<script>alert(1)</script>");
}

static struct waf_event make_event(const char *ip, enum verdict v, enum category c, const char *path)
{
    struct waf_event e;
    memset(&e, 0, sizeof e);
    str_copy(e.client_ip, sizeof e.client_ip, ip);
    str_copy(e.path, sizeof e.path, path);
    str_copy(e.method, sizeof e.method, "GET");
    e.action = v;
    e.categories = 1u << c;
    e.severity = SEV_HIGH;
    e.nmatches = 1;
    e.matches[0].rule_id = 2001;
    e.matches[0].category = c;
    str_copy(e.matches[0].message, sizeof e.matches[0].message, "SQL injection");
    str_copy(e.matches[0].reason, sizeof e.matches[0].reason, "UNION SELECT query injection");
    return e;
}

TEST(events_ring_query_and_log)
{
    char path[] = "/tmp/miniwaf_events_XXXXXX";
    int fd = mkstemp(path);
    close(fd);
    struct event_store s;
    CHECK(ev_init(&s, 4, path));

    for (int i = 0; i < 6; i++) {
        struct waf_event e = make_event(i % 2 ? "10.0.0.1" : "10.0.0.2", i % 3 == 0 ? VERDICT_BLOCK : VERDICT_DETECT,
                                        i % 2 ? CAT_SQLI : CAT_XSS, i == 5 ? "/admin/login" : "/search");
        CHECK_INT(ev_record(&s, &e), i + 1);
    }
    CHECK_INT(s.count, 4); /* ring keeps the newest 4 */

    struct waf_event got;
    CHECK(!ev_get(&s, 1, &got)); /* evicted */
    CHECK(ev_get(&s, 6, &got));
    CHECK_STR(got.path, "/admin/login");
    CHECK(ev_mark_false_positive(&s, 6));
    CHECK(ev_get(&s, 6, &got) && got.false_positive);

    struct event_filter f;
    ev_filter_init(&f);
    strbuf sb;
    sb_init(&sb, 0);
    ev_query_json(&s, &f, &sb);
    struct json_value *v = json_parse(sb_str(&sb), sb.len, NULL, 0);
    CHECK(v != NULL);
    double total = 0;
    CHECK(json_get_number(v, "total", &total) && total == 4);
    const struct json_value *evs = json_get(v, "events");
    CHECK(evs && evs->count == 4);
    double first_id = 0;
    CHECK(json_get_number(evs->items[0], "id", &first_id) && first_id == 6); /* newest first */
    json_free(v);

    sb_reset(&sb);
    ev_filter_init(&f);
    f.action = VERDICT_BLOCK;
    ev_query_json(&s, &f, &sb);
    CHECK(strstr(sb_str(&sb), "\"total\":1") != NULL); /* only id 4 */

    sb_reset(&sb);
    ev_filter_init(&f);
    str_copy(f.ip, sizeof f.ip, "10.0.0.1");
    f.category = CAT_SQLI;
    ev_query_json(&s, &f, &sb);
    CHECK(strstr(sb_str(&sb), "\"total\":2") != NULL);

    sb_reset(&sb);
    ev_filter_init(&f);
    str_copy(f.q, sizeof f.q, "admin");
    ev_query_json(&s, &f, &sb);
    CHECK(strstr(sb_str(&sb), "\"total\":1") != NULL);
    sb_free(&sb);
    ev_destroy(&s);

    /* every log line is valid JSON */
    FILE *fp = fopen(path, "r");
    char line[8192];
    int lines = 0, valid = 0;
    while (fp && fgets(line, sizeof line, fp)) {
        lines++;
        struct json_value *lv = json_parse(line, strlen(line) - 1, NULL, 0);
        if (lv)
            valid++;
        json_free(lv);
    }
    if (fp)
        fclose(fp);
    CHECK_INT(lines, 6);
    CHECK_INT(valid, 6);
    unlink(path);
}
