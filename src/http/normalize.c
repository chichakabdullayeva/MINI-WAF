#include "normalize.h"

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

static void put_cp(strbuf *sb, uint32_t cp)
{
    char b[4];
    if (cp < 0x80) {
        b[0] = (char)cp;
        sb_append(sb, b, 1);
    } else if (cp < 0x800) {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 2);
    } else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 3);
    } else if (cp <= 0x10FFFF) {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        sb_append(sb, b, 4);
    }
}

size_t norm_url_decode(const char *in, size_t len, char *out, bool plus_as_space, unsigned *flags)
{
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c == '%') {
            int h1 = i + 1 < len ? hex_value((unsigned char)in[i + 1]) : -1;
            int h2 = i + 2 < len ? hex_value((unsigned char)in[i + 2]) : -1;
            if (h1 >= 0 && h2 >= 0) {
                out[o++] = (char)(h1 * 16 + h2);
                i += 2;
                continue;
            }
            /* %uXXXX is decoded in norm_for_inspection; plain invalid escape is kept */
            if (!(i + 1 < len && (in[i + 1] == 'u' || in[i + 1] == 'U')))
                *flags |= NF_INVALID_ENCODING;
            out[o++] = c;
        } else if (c == '+' && plus_as_space) {
            out[o++] = ' ';
        } else {
            out[o++] = c;
        }
    }
    out[o] = '\0';
    return o;
}

static bool has_percent_escape(const char *s, size_t len)
{
    for (size_t i = 0; i + 2 < len; i++)
        if (s[i] == '%' && hex_value((unsigned char)s[i + 1]) >= 0 && hex_value((unsigned char)s[i + 2]) >= 0)
            return true;
    return false;
}

/* Folds %uXXXX, overlong UTF-8 and fullwidth forms into canonical text. */
static void fold_unicode(const char *in, size_t len, strbuf *out, unsigned *flags)
{
    const unsigned char *p = (const unsigned char *)in;
    for (size_t i = 0; i < len;) {
        unsigned char c = p[i];

        if (c == '%' && i + 5 < len && (p[i + 1] == 'u' || p[i + 1] == 'U')) {
            int h[4];
            bool ok = true;
            for (int k = 0; k < 4; k++) {
                h[k] = hex_value(p[i + 2 + (size_t)k]);
                if (h[k] < 0)
                    ok = false;
            }
            if (ok) {
                uint32_t cp = (uint32_t)((h[0] << 12) | (h[1] << 8) | (h[2] << 4) | h[3]);
                *flags |= NF_UNICODE_ESCAPE;
                if (cp >= 0xFF01 && cp <= 0xFF5E) {
                    cp = cp - 0xFF01 + 0x21;
                    *flags |= NF_FULLWIDTH;
                }
                put_cp(out, cp);
                i += 6;
                continue;
            }
        }

        /* overlong 2-byte: C0/C1 xx encodes ASCII */
        if ((c == 0xC0 || c == 0xC1) && i + 1 < len && (p[i + 1] & 0xC0) == 0x80) {
            *flags |= NF_OVERLONG_UTF8;
            sb_putc(out, (char)(((c & 0x1F) << 6) | (p[i + 1] & 0x3F)));
            i += 2;
            continue;
        }
        /* overlong 3-byte: E0 80..9F xx */
        if (c == 0xE0 && i + 2 < len && p[i + 1] >= 0x80 && p[i + 1] <= 0x9F &&
            (p[i + 2] & 0xC0) == 0x80) {
            uint32_t cp = ((uint32_t)(p[i + 1] & 0x3F) << 6) | (p[i + 2] & 0x3F);
            *flags |= NF_OVERLONG_UTF8;
            put_cp(out, cp);
            i += 3;
            continue;
        }
        /* fullwidth ASCII U+FF01..U+FF5E = EF BC 81..EF BD 9E */
        if (c == 0xEF && i + 2 < len && (p[i + 1] == 0xBC || p[i + 1] == 0xBD) &&
            (p[i + 2] & 0xC0) == 0x80) {
            uint32_t cp = 0xF000 | ((uint32_t)(p[i + 1] & 0x3F) << 6) | (p[i + 2] & 0x3F);
            if (cp >= 0xFF01 && cp <= 0xFF5E) {
                *flags |= NF_FULLWIDTH;
                sb_putc(out, (char)(cp - 0xFF01 + 0x21));
                i += 3;
                continue;
            }
        }
        sb_putc(out, (char)c);
        i++;
    }
}

struct entity {
    const char *name;
    uint32_t cp;
};

static const struct entity named_entities[] = {
    {"lt", '<'},      {"gt", '>'},       {"amp", '&'},    {"quot", '"'},   {"apos", '\''},
    {"colon", ':'},   {"tab", '\t'},     {"newline", '\n'}, {"lpar", '('}, {"rpar", ')'},
    {"sol", '/'},     {"bsol", '\\'},    {"semi", ';'},   {"equals", '='}, {"period", '.'},
    {"comma", ','},   {"excl", '!'},     {"num", '#'},    {"nbsp", ' '},   {"grave", '`'},
    {"lsqb", '['},    {"rsqb", ']'},     {"lcub", '{'},   {"rcub", '}'},   {"plus", '+'},
    {"percnt", '%'},  {"dollar", '$'},   {"quest", '?'},  {"commat", '@'}, {"Hat", '^'},
};

bool norm_html_entities(const char *in, size_t len, strbuf *out, unsigned *flags)
{
    sb_reset(out);
    sb_append(out, "", 0);
    for (size_t i = 0; i < len;) {
        if (in[i] != '&') {
            sb_putc(out, in[i++]);
            continue;
        }
        size_t j = i + 1;
        if (j < len && in[j] == '#') {
            j++;
            bool hex = j < len && (in[j] == 'x' || in[j] == 'X');
            if (hex)
                j++;
            uint32_t cp = 0;
            size_t digits = 0;
            /* browsers ignore leading zeros ("&#0000106;" is 'j') */
            while (j < len && in[j] == '0' && j + 1 < len &&
                   (hex ? hex_value((unsigned char)in[j + 1]) >= 0 : isdigit((unsigned char)in[j + 1]))) {
                j++;
            }
            while (j < len && digits < 8) {
                int v = hex ? hex_value((unsigned char)in[j])
                            : (isdigit((unsigned char)in[j]) ? in[j] - '0' : -1);
                if (v < 0)
                    break;
                cp = cp * (hex ? 16u : 10u) + (uint32_t)v;
                digits++;
                j++;
            }
            /* swallow absurdly long digit runs; the value is already out of range */
            while (j < len && (hex ? hex_value((unsigned char)in[j]) >= 0 : isdigit((unsigned char)in[j])))
                j++;
            if (digits > 0) {
                if (j < len && in[j] == ';')
                    j++;
                *flags |= NF_HTML_ENTITY;
                if (cp == 0 || cp > 0x10FFFF)
                    cp = 0xFFFD;
                put_cp(out, cp);
                i = j;
                continue;
            }
        } else {
            size_t k = j;
            while (k < len && k - j < 10 && isalpha((unsigned char)in[k]))
                k++;
            bool matched = false;
            for (size_t e = 0; e < ARRAY_LEN(named_entities); e++) {
                size_t nl = strlen(named_entities[e].name);
                if (nl == k - j && strncasecmp(in + j, named_entities[e].name, nl) == 0) {
                    size_t end = k;
                    if (end < len && in[end] == ';')
                        end++;
                    *flags |= NF_HTML_ENTITY;
                    put_cp(out, named_entities[e].cp);
                    i = end;
                    matched = true;
                    break;
                }
            }
            if (matched)
                continue;
        }
        sb_putc(out, in[i++]);
    }
    return sb_ok(out);
}

bool norm_for_inspection(const char *in, size_t len, bool plus_as_space, strbuf *out, unsigned *flags)
{
    sb_reset(out);
    sb_append(out, "", 0);

    char *a = malloc(len + 1);
    if (!a)
        return false;
    memcpy(a, in, len);
    a[len] = '\0';
    size_t alen = len;

    for (size_t i = 0; i < alen; i++) {
        if (a[i] == '%' && !(i + 2 < alen && hex_value((unsigned char)a[i + 1]) >= 0 &&
                             hex_value((unsigned char)a[i + 2]) >= 0) &&
            !(i + 1 < alen && (a[i + 1] == 'u' || a[i + 1] == 'U'))) {
            *flags |= NF_INVALID_ENCODING;
            break;
        }
    }

    /* Repeated percent-decoding until stable (bounded). */
    for (int pass = 0; pass < NORM_MAX_DECODE_PASSES; pass++) {
        if (!has_percent_escape(a, alen) && !(pass == 0 && plus_as_space && memchr(a, '+', alen)))
            break;
        if (pass >= 1)
            *flags |= NF_DOUBLE_ENCODED;
        alen = norm_url_decode(a, alen, a, plus_as_space && pass == 0, flags);
    }

    strbuf tmp;
    sb_init(&tmp, out->cap);
    fold_unicode(a, alen, &tmp, flags);
    free(a);

    strbuf ent;
    sb_init(&ent, out->cap);
    /* Two rounds catch "&amp;lt;" style nesting. */
    norm_html_entities(sb_str(&tmp), tmp.len, &ent, flags);
    if (memchr(sb_str(&ent), '&', ent.len)) {
        unsigned f2 = 0;
        norm_html_entities(sb_str(&ent), ent.len, &tmp, &f2);
        if (f2) {
            *flags |= f2;
            sb_reset(&ent);
            sb_append(&ent, sb_str(&tmp), tmp.len);
        }
    }

    const char *s = sb_str(&ent);
    for (size_t i = 0; i < ent.len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\0') {
            *flags |= NF_NUL_BYTE;
            continue; /* drop NULs so "scr\0ipt" is seen as "script" */
        }
        sb_putc(out, (char)tolower(c));
    }
    bool ok = sb_ok(&tmp) && sb_ok(&ent) && sb_ok(out);
    sb_free(&tmp);
    sb_free(&ent);
    return ok;
}

bool norm_path(const char *path, strbuf *out, unsigned *flags)
{
    sb_reset(out);
    sb_putc(out, '/');

    /* segment start offsets in `out` for popping on ".." */
    size_t stack[256];
    size_t depth = 0;
    const char *p = path;

    while (*p) {
        while (*p == '/' || *p == '\\') {
            if (*p == '\\')
                *flags |= NF_BACKSLASH;
            p++;
        }
        if (!*p)
            break;
        const char *seg = p;
        while (*p && *p != '/' && *p != '\\')
            p++;
        size_t slen = (size_t)(p - seg);

        if (slen == 1 && seg[0] == '.') {
            *flags |= NF_DOT_SEGMENTS;
            continue;
        }
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            *flags |= NF_DOT_SEGMENTS;
            if (depth == 0) {
                *flags |= NF_PATH_ESCAPE;
            } else {
                depth--;
                if (depth < ARRAY_LEN(stack)) {
                    out->len = stack[depth];
                    out->data[out->len] = '\0';
                }
            }
            continue;
        }
        if (depth < ARRAY_LEN(stack))
            stack[depth] = out->len;
        depth++;
        if (out->len > 1)
            sb_putc(out, '/');
        sb_append(out, seg, slen);
    }
    /* keep a trailing slash for directory-style paths */
    size_t plen = strlen(path);
    if (plen > 1 && (path[plen - 1] == '/') && out->len > 1)
        sb_putc(out, '/');
    return sb_ok(out);
}

const char *norm_flag_name(unsigned flag)
{
    switch (flag) {
    case NF_DOUBLE_ENCODED: return "multiple URL encoding";
    case NF_INVALID_ENCODING: return "invalid URL encoding";
    case NF_NUL_BYTE: return "NUL byte";
    case NF_OVERLONG_UTF8: return "overlong UTF-8";
    case NF_UNICODE_ESCAPE: return "%u Unicode escape";
    case NF_HTML_ENTITY: return "HTML entity encoding";
    case NF_FULLWIDTH: return "fullwidth Unicode";
    case NF_PATH_ESCAPE: return "path escapes web root";
    case NF_BACKSLASH: return "backslash path separator";
    case NF_DOT_SEGMENTS: return "dot segments in path";
    default: return "unknown";
    }
}
