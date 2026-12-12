#include "test.h"

#include <stdlib.h>

#include "strbuf.h"
#include "util.h"

TEST(strbuf_append_and_printf)
{
    strbuf sb;
    sb_init(&sb, 0);
    CHECK_STR(sb_str(&sb), "");
    sb_puts(&sb, "hello");
    sb_putc(&sb, ' ');
    sb_printf(&sb, "%s #%d", "world", 42);
    CHECK_STR(sb_str(&sb), "hello world #42");
    CHECK_INT(sb.len, 15);
    CHECK(sb_ok(&sb));
    sb_free(&sb);
}

TEST(strbuf_empty_append_is_terminated)
{
    strbuf sb;
    sb_init(&sb, 0);
    CHECK(sb_append(&sb, "", 0));
    CHECK(sb.data != NULL);
    CHECK_INT(strlen(sb.data), 0);
    sb_free(&sb);
}

TEST(strbuf_respects_cap)
{
    strbuf sb;
    sb_init(&sb, 8);
    CHECK(sb_puts(&sb, "12345678"));
    CHECK(!sb_puts(&sb, "9"));
    CHECK(!sb_ok(&sb));
    /* sticky failure: later appends are rejected */
    CHECK(!sb_puts(&sb, ""));
    CHECK_STR(sb_str(&sb), "12345678");
    sb_free(&sb);
}

TEST(strbuf_consume_and_detach)
{
    strbuf sb;
    sb_init(&sb, 0);
    sb_puts(&sb, "GET / HTTP/1.1\r\n");
    sb_consume(&sb, 4);
    CHECK_STR(sb_str(&sb), "/ HTTP/1.1\r\n");
    size_t n = 0;
    char *p = sb_detach(&sb, &n);
    CHECK_INT(n, 12);
    CHECK_STR(p, "/ HTTP/1.1\r\n");
    CHECK(sb.data == NULL);
    free(p);
}

TEST(strbuf_grows_large)
{
    strbuf sb;
    sb_init(&sb, 0);
    for (int i = 0; i < 10000; i++)
        sb_putc(&sb, 'a');
    CHECK_INT(sb.len, 10000);
    CHECK(sb_ok(&sb));
    sb_free(&sb);
}

TEST(util_string_helpers)
{
    char buf[6];
    CHECK(str_copy(buf, sizeof buf, "abc"));
    CHECK_STR(buf, "abc");
    CHECK(!str_copy(buf, sizeof buf, "abcdefgh"));
    CHECK_STR(buf, "abcde");

    char t[] = "  \t trim me \n";
    CHECK_STR(str_trim(t), "trim me");

    CHECK(str_ieq("Content-Length", "content-length"));
    CHECK(str_istarts_with("Bearer abc", "bearer "));
    const char *hay = "xxUnIoN SELECT";
    CHECK(mem_icase_find(hay, strlen(hay), "union") == hay + 2);
    CHECK(mem_icase_find(hay, 4, "union") == NULL);
}

TEST(util_parse_numbers)
{
    long v = 0;
    CHECK(parse_long("8080", 1, 65535, &v));
    CHECK_INT(v, 8080);
    CHECK(!parse_long("80x", 1, 65535, &v));
    CHECK(!parse_long("70000", 1, 65535, &v));
    CHECK(!parse_long("", 0, 10, &v));
    bool b = false;
    CHECK(parse_bool("on", &b) && b);
    CHECK(parse_bool("False", &b) && !b);
    CHECK(!parse_bool("maybe", &b));
}

TEST(util_time_format)
{
    char buf[40];
    time_format_iso(1700000000123LL, buf, sizeof buf);
    CHECK_STR(buf, "2023-11-14T22:13:20.123Z");
}
