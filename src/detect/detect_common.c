#include "detect.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

void det_result_clear(struct det_result *r)
{
    r->score = 0;
    r->reason[0] = '\0';
    r->evidence[0] = '\0';
}

void det_result_set(struct det_result *r, int score, const char *s, size_t len, size_t at,
                    const char *fmt, ...)
{
    if (score <= r->score)
        return;
    if (score > 100)
        score = 100;
    r->score = score;

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(r->reason, sizeof r->reason, fmt, ap);
    va_end(ap);

    /* evidence: a window starting a little before the match */
    size_t start = at > 16 ? at - 16 : 0;
    if (start > len)
        start = len;
    size_t n = len - start;
    if (n > sizeof r->evidence - 1)
        n = sizeof r->evidence - 1;
    memcpy(r->evidence, s + start, n);
    r->evidence[n] = '\0';
    /* keep the evidence printable for logs and the dashboard */
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)r->evidence[i];
        if (c < 0x20 || c == 0x7F)
            r->evidence[i] = ' ';
    }
}

bool det_is_word_char(unsigned char c)
{
    return isalnum(c) || c == '_';
}

const char *det_find_word(const char *s, size_t len, const char *word)
{
    size_t wl = strlen(word);
    const char *p = s;
    size_t remaining = len;
    while (remaining >= wl) {
        const char *hit = mem_icase_find(p, remaining, word);
        if (!hit)
            return NULL;
        bool left = hit == s || !det_is_word_char((unsigned char)hit[-1]);
        bool right = (size_t)(hit - s) + wl >= len || !det_is_word_char((unsigned char)hit[wl]);
        if (left && right)
            return hit;
        remaining = len - (size_t)(hit - s) - 1;
        p = hit + 1;
    }
    return NULL;
}
