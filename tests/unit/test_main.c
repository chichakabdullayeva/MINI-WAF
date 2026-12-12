#include "test.h"

#include <stdlib.h>

#define MAX_TESTS 512

struct test_case {
    const char *name;
    const char *file;
    test_fn fn;
};

static struct test_case g_tests[MAX_TESTS];
static size_t g_count;
static unsigned long g_checks;
static unsigned long g_failures;
static const char *g_current;

void test_register(const char *name, const char *file, test_fn fn)
{
    if (g_count < MAX_TESTS) {
        g_tests[g_count].name = name;
        g_tests[g_count].file = file;
        g_tests[g_count].fn = fn;
        g_count++;
    }
}

void test_pass(void)
{
    g_checks++;
}

void test_fail(const char *file, int line, const char *expr, const char *detail)
{
    g_checks++;
    g_failures++;
    fprintf(stderr, "  FAIL %s (%s:%d): %s%s%s\n", g_current ? g_current : "?",
            file, line, expr, detail ? " -- " : "", detail ? detail : "");
}

int main(int argc, char **argv)
{
    const char *filter = argc > 1 ? argv[1] : NULL;
    size_t ran = 0;

    for (size_t i = 0; i < g_count; i++) {
        if (filter && !strstr(g_tests[i].name, filter) && !strstr(g_tests[i].file, filter))
            continue;
        unsigned long before = g_failures;
        g_current = g_tests[i].name;
        g_tests[i].fn();
        ran++;
        printf("%s %-48s %s\n", g_failures == before ? "[ ok ]" : "[FAIL]",
               g_tests[i].name, g_tests[i].file);
    }
    printf("\n%zu tests, %lu checks, %lu failures\n", ran, g_checks, g_failures);
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
