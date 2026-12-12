#include "test.h"

#include "correlate.h"
#include "rules.h"

TEST(correlation_multi_vector_and_sustained)
{
    struct correlator c;
    CHECK(corr_init(&c));
    struct corr_settings cfg = {300, 3, 5};
    struct corr_alert al;
    struct ip_addr ip;
    ip_parse("203.0.113.50", &ip);
    int64_t t = 1000000;

    CHECK(!corr_observe(&c, &ip, 1u << CAT_SQLI, true, t, &cfg, &al));
    CHECK(!corr_observe(&c, &ip, 1u << CAT_SQLI, false, t + 1000, &cfg, &al));
    CHECK(!corr_observe(&c, &ip, 1u << CAT_XSS, true, t + 2000, &cfg, &al));
    CHECK(corr_observe(&c, &ip, 1u << CAT_TRAVERSAL, true, t + 3000, &cfg, &al));
    CHECK(strstr(al.reason, "multi-vector") != NULL);
    CHECK(strstr(al.reason, "sqli") != NULL);
    /* fires only once per window */
    CHECK(!corr_observe(&c, &ip, 1u << CAT_CMDI, true, t + 4000, &cfg, &al));

    /* a new window starts fresh */
    struct ip_addr ip2;
    ip_parse("203.0.113.51", &ip2);
    bool fired = false;
    for (int i = 0; i < 5; i++)
        fired = corr_observe(&c, &ip2, 1u << CAT_SQLI, true, t + i, &cfg, &al) || fired;
    CHECK(fired);
    CHECK(strstr(al.reason, "sustained") != NULL);

    /* policy-only findings (no attack class, not blocked) are ignored */
    struct ip_addr ip3;
    ip_parse("203.0.113.52", &ip3);
    for (int i = 0; i < 20; i++)
        CHECK(!corr_observe(&c, &ip3, 1u << CAT_POLICY, false, t + i, &cfg, &al));

    CHECK(corr_expire(&c, t + 400000, 300) >= 2);
    corr_destroy(&c);
}
