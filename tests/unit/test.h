/*
 * Minimal unit-test harness for the Mini WAF C modules.
 *
 * Each test file defines test functions with TEST(name); they register
 * themselves at load time, so adding a new tests/unit/test_*.c file is enough
 * for it to be built and run by `make test`.
 */
#ifndef MINIWAF_TEST_H
#define MINIWAF_TEST_H

#include <stdio.h>
#include <string.h>

typedef void (*test_fn)(void);

void test_register(const char *name, const char *file, test_fn fn);
void test_fail(const char *file, int line, const char *expr, const char *detail);
void test_pass(void);

#define TEST(name)                                                          \
    static void name(void);                                                 \
    __attribute__((constructor)) static void name##_register(void)          \
    {                                                                       \
        test_register(#name, __FILE__, name);                               \
    }                                                                       \
    static void name(void)

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (cond) test_pass();                                              \
        else test_fail(__FILE__, __LINE__, #cond, NULL);                    \
    } while (0)

#define CHECK_STR(actual, expected)                                         \
    do {                                                                    \
        const char *a_ = (actual), *e_ = (expected);                        \
        if (a_ && e_ && strcmp(a_, e_) == 0) test_pass();                   \
        else {                                                              \
            char d_[512];                                                   \
            snprintf(d_, sizeof d_, "got \"%.200s\", expected \"%.200s\"",          \
                     a_ ? a_ : "(null)", e_ ? e_ : "(null)");               \
            test_fail(__FILE__, __LINE__, #actual, d_);                     \
        }                                                                   \
    } while (0)

#define CHECK_INT(actual, expected)                                         \
    do {                                                                    \
        long long a_ = (long long)(actual), e_ = (long long)(expected);     \
        if (a_ == e_) test_pass();                                          \
        else {                                                              \
            char d_[128];                                                   \
            snprintf(d_, sizeof d_, "got %lld, expected %lld", a_, e_);     \
            test_fail(__FILE__, __LINE__, #actual, d_);                     \
        }                                                                   \
    } while (0)

#endif
