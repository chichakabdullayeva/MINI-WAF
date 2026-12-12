#include "test.h"

#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#include "ratelimit.h"

TEST(ratelimit_token_bucket)
{
    struct ratelimiter rl;
    rl_init(&rl, 100);
    struct ip_addr a, b;
    ip_parse("192.0.2.1", &a);
    ip_parse("192.0.2.2", &b);
    int v = 0;
    int64_t t = 50000;
    /* burst of 5 allowed, 6th limited */
    for (int i = 0; i < 5; i++)
        CHECK_INT(rl_check(&rl, &a, 1.0, 5, t, &v), RL_OK);
    CHECK_INT(rl_check(&rl, &a, 1.0, 5, t, &v), RL_LIMITED);
    CHECK_INT(v, 1);
    CHECK_INT(rl_check(&rl, &a, 1.0, 5, t, &v), RL_LIMITED);
    CHECK_INT(v, 2);
    /* other clients are independent */
    CHECK_INT(rl_check(&rl, &b, 1.0, 5, t, &v), RL_OK);
    /* refill at 1 token/s */
    CHECK_INT(rl_check(&rl, &a, 1.0, 5, t + 1000, &v), RL_OK);
    CHECK_INT(rl_check(&rl, &a, 1.0, 5, t + 1000, &v), RL_LIMITED);
    /* violations reset after a minute */
    CHECK_INT(rl_check(&rl, &a, 1.0, 5, t + 61000, &v), RL_OK);
    CHECK_INT(v, 0);
    CHECK_INT(rl_active(&rl), 2);
    CHECK_INT(rl_purge(&rl, t + 61000 + 600001, 600000), 2);
    CHECK_INT(rl_active(&rl), 0);
    rl_destroy(&rl);
}

TEST(ratelimit_table_limit_fails_open)
{
    struct ratelimiter rl;
    rl_init(&rl, 2);
    struct ip_addr ip;
    int v;
    ip_parse("10.0.0.1", &ip);
    CHECK_INT(rl_check(&rl, &ip, 1, 1, 0, &v), RL_OK);
    ip_parse("10.0.0.2", &ip);
    CHECK_INT(rl_check(&rl, &ip, 1, 1, 0, &v), RL_OK);
    ip_parse("10.0.0.3", &ip);
    CHECK_INT(rl_check(&rl, &ip, 1, 1, 0, &v), RL_FULL);
    rl_forget(&rl, &ip);
    ip_parse("10.0.0.1", &ip);
    rl_forget(&rl, &ip);
    CHECK_INT(rl_active(&rl), 1);
    rl_destroy(&rl);
}

struct rl_thread_arg {
    struct ratelimiter *rl;
    int ok;
};

static void *hammer(void *p)
{
    struct rl_thread_arg *a = p;
    struct ip_addr ip;
    ip_parse("198.51.100.7", &ip);
    int v;
    for (int i = 0; i < 1000; i++)
        if (rl_check(a->rl, &ip, 0.0, 100, 1000, &v) == RL_OK)
            a->ok++;
    return NULL;
}

TEST(ratelimit_is_thread_safe)
{
    struct ratelimiter rl;
    rl_init(&rl, 100);
    pthread_t th[4];
    struct rl_thread_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].rl = &rl;
        args[i].ok = 0;
        pthread_create(&th[i], NULL, hammer, &args[i]);
    }
    int total = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        total += args[i].ok;
    }
    CHECK_INT(total, 100); /* exactly the burst, no matter how threads interleave */
    rl_destroy(&rl);
}
