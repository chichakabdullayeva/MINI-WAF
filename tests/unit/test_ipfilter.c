#include "test.h"

#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#include "ipfilter.h"

TEST(ip_parse_and_format)
{
    struct ip_addr a;
    char buf[64];
    CHECK(ip_parse("192.168.1.10", &a));
    CHECK(ip_is_v4(&a));
    ip_format(&a, buf, sizeof buf);
    CHECK_STR(buf, "192.168.1.10");
    CHECK(ip_parse("2001:db8::1", &a));
    CHECK(!ip_is_v4(&a));
    ip_format(&a, buf, sizeof buf);
    CHECK_STR(buf, "2001:db8::1");
    CHECK(!ip_parse("300.1.1.1", &a));
    CHECK(!ip_parse("not-an-ip", &a));
}

TEST(cidr_matching)
{
    struct ip_entry e;
    char err[128];
    struct ip_addr ip;
    CHECK(cidr_parse("10.0.0.0/8", &e, err, sizeof err));
    CHECK_STR(e.text, "10.0.0.0/8");
    ip_parse("10.200.3.4", &ip);
    CHECK(cidr_contains(&e, &ip));
    ip_parse("11.0.0.1", &ip);
    CHECK(!cidr_contains(&e, &ip));

    CHECK(cidr_parse("192.168.5.77/24", &e, err, sizeof err));
    CHECK_STR(e.text, "192.168.5.0/24"); /* host bits cleared */
    ip_parse("192.168.5.1", &ip);
    CHECK(cidr_contains(&e, &ip));

    CHECK(cidr_parse("172.16.0.0/12", &e, err, sizeof err));
    ip_parse("172.31.255.255", &ip);
    CHECK(cidr_contains(&e, &ip));
    ip_parse("172.32.0.0", &ip);
    CHECK(!cidr_contains(&e, &ip));

    CHECK(cidr_parse("2001:db8::/32", &e, err, sizeof err));
    ip_parse("2001:db8:ffff::1", &ip);
    CHECK(cidr_contains(&e, &ip));
    ip_parse("10.0.0.1", &ip);
    CHECK(!cidr_contains(&e, &ip));

    CHECK(!cidr_parse("10.0.0.0/33", &e, err, sizeof err));
    CHECK(!cidr_parse("10.0.0.0/abc", &e, err, sizeof err));
}

TEST(ipfilter_precedence_and_persistence)
{
    char dir[] = "/tmp/miniwaf_ipf_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    struct ipfilter f;
    CHECK(ipf_init(&f, dir));
    char err[128];
    struct ip_addr ip;
    ip_parse("203.0.113.9", &ip);
    int64_t now = 1000000;

    CHECK_INT(ipf_check(&f, &ip, now, NULL, 0), IPD_NONE);
    CHECK(ipf_add(&f, IPL_DENY, "203.0.113.0/24", "abusive range", err, sizeof err));
    CHECK(!ipf_add(&f, IPL_DENY, "203.0.113.0/24", "dup", err, sizeof err));
    char matched[200];
    CHECK_INT(ipf_check(&f, &ip, now, matched, sizeof matched), IPD_DENY);
    CHECK(strstr(matched, "abusive range") != NULL);

    CHECK(ipf_add(&f, IPL_ALLOW, "203.0.113.9", "office", err, sizeof err));
    CHECK_INT(ipf_check(&f, &ip, now, NULL, 0), IPD_ALLOW); /* allow wins */
    CHECK(ipf_remove(&f, IPL_ALLOW, "203.0.113.9"));
    CHECK(ipf_remove(&f, IPL_DENY, "203.0.113.0/24"));
    CHECK(!ipf_remove(&f, IPL_DENY, "203.0.113.0/24"));

    CHECK(ipf_temp_block(&f, &ip, 60, "rate limit", now));
    CHECK_INT(ipf_check(&f, &ip, now + 1000, NULL, 0), IPD_TEMP_BLOCK);
    CHECK_INT(ipf_check(&f, &ip, now + 61000, NULL, 0), IPD_NONE); /* expired */

    CHECK(ipf_add(&f, IPL_DENY, "198.51.100.1", "persisted", err, sizeof err));
    ipf_destroy(&f);

    struct ipfilter g;
    CHECK(ipf_init(&g, dir));
    CHECK_INT(ipf_count(&g, IPL_DENY), 1);
    CHECK_INT(ipf_count(&g, IPL_TEMP), 1);
    CHECK_INT(ipf_expire(&g, now + 61000), 1);
    CHECK_INT(ipf_count(&g, IPL_TEMP), 0);

    strbuf sb;
    sb_init(&sb, 0);
    ipf_to_json(&g, now, &sb);
    CHECK(strstr(sb_str(&sb), "\"198.51.100.1\"") != NULL);
    sb_free(&sb);
    ipf_destroy(&g);

    char p[700];
    const char *files[] = {"ip_allow.list", "ip_deny.list", "ip_temp.list"};
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, files[i]);
        unlink(p);
    }
    rmdir(dir);
}

