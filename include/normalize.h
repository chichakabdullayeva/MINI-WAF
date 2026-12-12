/*
 * Input normalization applied before detection.
 *
 * Attackers rely on the WAF and the application decoding input differently.
 * Every inspected value is therefore reduced to a canonical form, and the
 * evasion techniques found along the way are reported as flags, which the
 * engine scores on their own (double encoding is rarely legitimate).
 */
#ifndef MINIWAF_NORMALIZE_H
#define MINIWAF_NORMALIZE_H

#include <stdbool.h>
#include <stddef.h>

#include "strbuf.h"

#define NF_DOUBLE_ENCODED   (1u << 0) /* value still contained %XX after one decode   */
#define NF_INVALID_ENCODING (1u << 1) /* '%' not followed by two hex digits           */
#define NF_NUL_BYTE         (1u << 2) /* decoded NUL byte                             */
#define NF_OVERLONG_UTF8    (1u << 3) /* overlong UTF-8 encoding of ASCII             */
#define NF_UNICODE_ESCAPE   (1u << 4) /* IIS-style %uXXXX                             */
#define NF_HTML_ENTITY      (1u << 5) /* HTML character references                    */
#define NF_FULLWIDTH        (1u << 6) /* fullwidth Unicode forms of ASCII             */
#define NF_PATH_ESCAPE      (1u << 7) /* "../" climbs above the root                  */
#define NF_BACKSLASH        (1u << 8) /* backslash used as path separator             */
#define NF_DOT_SEGMENTS     (1u << 9) /* path contained "." or ".." segments          */

#define NORM_MAX_DECODE_PASSES 3

/* One pass of percent-decoding; out must hold len + 1 bytes. Returns output length. */
size_t norm_url_decode(const char *in, size_t len, char *out, bool plus_as_space, unsigned *flags);

/*
 * Full canonicalization for inspection: repeated URL decoding, %u and overlong
 * UTF-8 folding, fullwidth folding, HTML entity decoding, NUL removal and
 * ASCII lower-casing. `out` is reset first.
 */
bool norm_for_inspection(const char *in, size_t len, bool plus_as_space, strbuf *out, unsigned *flags);

/* RFC 3986 dot-segment removal on an already-decoded path. */
bool norm_path(const char *path, strbuf *out, unsigned *flags);

/* Decodes HTML character references in place semantics (out reset first). */
bool norm_html_entities(const char *in, size_t len, strbuf *out, unsigned *flags);

const char *norm_flag_name(unsigned flag);

#endif
