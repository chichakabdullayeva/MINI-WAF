/* Shared helpers for detector tests: normalize, then run a detector. */
#ifndef MINIWAF_DETECT_HELPERS_H
#define MINIWAF_DETECT_HELPERS_H

#include <stdio.h>

#include "detect.h"
#include "normalize.h"
#include "test.h"

typedef int (*detector_fn)(const char *, size_t, const struct det_ctx *, struct det_result *);

static inline int run_detector(detector_fn fn, const char *raw, const char *param, struct det_result *r)
{
    strbuf sb;
    sb_init(&sb, 0);
    unsigned flags = 0;
    norm_for_inspection(raw, strlen(raw), true, &sb, &flags);
    struct det_ctx ctx = {param, false};
    int s = fn(sb_str(&sb), sb.len, &ctx, r);
    sb_free(&sb);
    return s;
}

/* Every attack must score at least `min`; every benign value must stay below `max`. */
static inline void expect_scores(detector_fn fn, const char *const *attacks, size_t na, int min,
                                 const char *const *benign, size_t nb, int max, const char *param)
{
    struct det_result r;
    char detail[400];
    for (size_t i = 0; i < na; i++) {
        int s = run_detector(fn, attacks[i], param, &r);
        if (s >= min) {
            test_pass();
        } else {
            snprintf(detail, sizeof detail, "attack scored %d (< %d): %s", s, min, attacks[i]);
            test_fail(__FILE__, __LINE__, "attack detected", detail);
        }
    }
    for (size_t i = 0; i < nb; i++) {
        int s = run_detector(fn, benign[i], param, &r);
        if (s < max) {
            test_pass();
        } else {
            snprintf(detail, sizeof detail, "benign scored %d (>= %d, %s): %s", s, max, r.reason, benign[i]);
            test_fail(__FILE__, __LINE__, "benign allowed", detail);
        }
    }
}

#endif
