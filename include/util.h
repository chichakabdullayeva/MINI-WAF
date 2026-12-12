/* Small string and time helpers shared by all modules. */
#ifndef MINIWAF_UTIL_H
#define MINIWAF_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* Bounded copy that always terminates dst (dst_size > 0). Returns false on truncation. */
bool str_copy(char *dst, size_t dst_size, const char *src);
/* Like str_copy but copies at most n bytes from src. */
bool str_ncopy(char *dst, size_t dst_size, const char *src, size_t n);

bool str_ieq(const char *a, const char *b);
bool str_nieq(const char *a, size_t alen, const char *b);
bool str_starts_with(const char *s, const char *prefix);
bool str_istarts_with(const char *s, const char *prefix);

/* Case-insensitive substring search in a length-delimited haystack. */
const char *mem_icase_find(const char *hay, size_t hay_len, const char *needle);

/* Trims ASCII whitespace in place, returns the start of the trimmed string. */
char *str_trim(char *s);

void str_lower(char *s);
char *str_dup(const char *s);
char *str_ndup(const char *s, size_t n);

/* Strict decimal parsing with range checking. */
bool parse_long(const char *s, long min, long max, long *out);
bool parse_bool(const char *s, bool *out);

int hex_value(int c);

/* Wall clock in milliseconds and monotonic clock in milliseconds. */
int64_t time_now_ms(void);
int64_t time_mono_ms(void);

/* Formats an ISO-8601 UTC timestamp with milliseconds ("2026-01-02T03:04:05.678Z"). */
void time_format_iso(int64_t epoch_ms, char *buf, size_t size);

/* Fills buf with n cryptographically random bytes (getrandom/urandom). */
bool random_bytes(void *buf, size_t n);

#endif
