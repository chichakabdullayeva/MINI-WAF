#include "strbuf.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void sb_init(strbuf *sb, size_t cap)
{
    sb->data = NULL;
    sb->len = 0;
    sb->alloc = 0;
    sb->cap = cap ? cap : SB_DEFAULT_CAP;
    sb->failed = false;
}

void sb_free(strbuf *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->alloc = 0;
    sb->failed = false;
}

void sb_reset(strbuf *sb)
{
    sb->len = 0;
    sb->failed = false;
    if (sb->data)
        sb->data[0] = '\0';
}

bool sb_ok(const strbuf *sb)
{
    return !sb->failed;
}

bool sb_reserve(strbuf *sb, size_t extra)
{
    if (sb->failed)
        return false;
    if (extra > sb->cap || sb->len > sb->cap - extra) {
        sb->failed = true;
        return false;
    }
    size_t need = sb->len + extra + 1;
    if (need <= sb->alloc)
        return true;

    size_t n = sb->alloc ? sb->alloc : 64;
    while (n < need) {
        if (n > ((size_t)-1) / 2) {
            n = need;
            break;
        }
        n *= 2;
    }
    if (n > sb->cap + 1)
        n = sb->cap + 1;

    char *p = realloc(sb->data, n);
    if (!p) {
        sb->failed = true;
        return false;
    }
    sb->data = p;
    sb->alloc = n;
    sb->data[sb->len] = '\0'; /* the buffer is a valid C string from its first allocation */
    return true;
}

bool sb_append(strbuf *sb, const void *data, size_t len)
{
    if (len == 0) {
        /* still guarantee a valid terminated buffer */
        if (!sb->data && !sb_reserve(sb, 0))
            return false;
        return !sb->failed;
    }
    if (!sb_reserve(sb, len))
        return false;
    memcpy(sb->data + sb->len, data, len);
    sb->len += len;
    sb->data[sb->len] = '\0';
    return true;
}

bool sb_puts(strbuf *sb, const char *s)
{
    return sb_append(sb, s, strlen(s));
}

bool sb_putc(strbuf *sb, char c)
{
    return sb_append(sb, &c, 1);
}

bool sb_printf(strbuf *sb, const char *fmt, ...)
{
    if (sb->failed)
        return false;

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        sb->failed = true;
        return false;
    }
    if (!sb_reserve(sb, (size_t)n))
        return false;

    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb->len += (size_t)n;
    return true;
}

const char *sb_str(const strbuf *sb)
{
    return sb->data ? sb->data : "";
}

char *sb_detach(strbuf *sb, size_t *len_out)
{
    char *p = sb->data;
    if (!p) {
        p = calloc(1, 1);
    }
    if (len_out)
        *len_out = sb->data ? sb->len : 0;
    sb->data = NULL;
    sb->len = 0;
    sb->alloc = 0;
    sb->failed = false;
    return p;
}

void sb_consume(strbuf *sb, size_t n)
{
    if (!sb->data)
        return;
    if (n >= sb->len) {
        sb->len = 0;
        sb->data[0] = '\0';
        return;
    }
    memmove(sb->data, sb->data + n, sb->len - n);
    sb->len -= n;
    sb->data[sb->len] = '\0';
}
