/*
 * Attack detectors.
 *
 * Each detector analyses one already-normalized value (see normalize.h) and
 * returns a confidence score in [0, 100] with a human readable reason and the
 * fragment that triggered it. The rule engine maps scores to severities.
 */
#ifndef MINIWAF_DETECT_H
#define MINIWAF_DETECT_H

#include <stdbool.h>
#include <stddef.h>

struct det_result {
    int score;            /* 0 = nothing found, 100 = certain */
    char reason[160];
    char evidence[96];    /* fragment of the inspected value  */
};

/* Context passed to detectors that care where a value came from. */
struct det_ctx {
    const char *name;     /* parameter / header name, may be NULL */
    bool is_path;         /* value is the request path            */
};

void det_result_clear(struct det_result *r);
/* Records a finding if it is stronger than the current one. */
void det_result_set(struct det_result *r, int score, const char *s, size_t len, size_t at,
                    const char *fmt, ...) __attribute__((format(printf, 6, 7)));

int det_sqli(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_xss(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_traversal(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_lfi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_rfi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_cmdi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);
int det_ssrf(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r);

/* Helpers shared by detectors */
bool det_is_word_char(unsigned char c);
/* Finds `word` at a word boundary (case-insensitive) starting at or after `from`. */
const char *det_find_word(const char *s, size_t len, const char *word);

#endif
