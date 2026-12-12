/*
 * strbuf: growable, always NUL-terminated byte buffer with a hard size cap.
 *
 * Every append is bounds-checked; when growth would exceed `cap` or memory
 * runs out the buffer enters a sticky error state and further appends are
 * ignored. Callers check sb_ok() once at the end instead of after every call.
 */
#ifndef MINIWAF_STRBUF_H
#define MINIWAF_STRBUF_H

#include <stdbool.h>
#include <stddef.h>

typedef struct strbuf {
    char *data;     /* always NUL-terminated when non-NULL */
    size_t len;     /* bytes used, excluding the terminator */
    size_t alloc;   /* bytes allocated */
    size_t cap;     /* maximum allowed len (0 = SB_DEFAULT_CAP) */
    bool failed;    /* sticky error flag */
} strbuf;

#define SB_DEFAULT_CAP ((size_t)64 * 1024 * 1024)

void sb_init(strbuf *sb, size_t cap);
void sb_free(strbuf *sb);
void sb_reset(strbuf *sb);
bool sb_ok(const strbuf *sb);

bool sb_append(strbuf *sb, const void *data, size_t len);
bool sb_puts(strbuf *sb, const char *s);
bool sb_putc(strbuf *sb, char c);
bool sb_printf(strbuf *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
bool sb_reserve(strbuf *sb, size_t extra);

/* Returns a C string view; never NULL ("" for an empty buffer). */
const char *sb_str(const strbuf *sb);

/* Transfers ownership of the heap buffer to the caller and resets sb. */
char *sb_detach(strbuf *sb, size_t *len_out);

/* Removes the first n bytes (used for streaming parsers). */
void sb_consume(strbuf *sb, size_t n);

#endif
