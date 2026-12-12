/*
 * Cross-site scripting detection.
 *
 * Works on normalized (decoded, lower-cased) input. A small HTML scanner
 * walks every '<' and inspects the tag name and its attributes the way a
 * browser tokenizer would: event handlers, script-capable tags, javascript:
 * and data: URLs in URL attributes, srcdoc, CSS expressions. Outside of tags
 * it looks for attribute break-outs and JavaScript-context injection.
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "detect.h"
#include "util.h"

struct tag_score {
    const char *name;
    int score;
};

/* Tags that execute or load active content on their own. */
static const struct tag_score dangerous_tags[] = {
    {"script", 95}, {"iframe", 85}, {"frame", 80}, {"frameset", 75}, {"object", 80},
    {"embed", 80},  {"applet", 80}, {"base", 70},  {"meta", 55},     {"style", 55},
    {"svg", 50},    {"math", 50},   {"xml", 45},   {"template", 45}, {"portal", 70},
};

/* Ordinary markup; injecting it is HTML injection but not script execution. */
static const char *const benign_tags[] = {
    "a", "b", "i", "u", "p", "s", "br", "hr", "em", "strong", "div", "span", "img", "h1", "h2", "h3",
    "h4", "h5", "h6", "ul", "ol", "li", "table", "tr", "td", "th", "form", "input", "button",
    "textarea", "select", "option", "video", "audio", "source", "body", "html", "head", "title",
    "link", "details", "summary", "marquee", "isindex", "keygen", "dialog", "label", "font",
    "center", "pre", "code", "blockquote", "image", "picture", "canvas", "noscript", "x",
};

static const char *const url_attrs[] = {
    "href", "src", "action", "formaction", "data", "xlink:href", "background", "dynsrc",
    "lowsrc", "poster", "codebase", "cite", "longdesc", "usemap", "icon", "manifest", "to", "from",
    "values", "by",
};

static bool is_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '/';
}

/*
 * Browsers ignore control characters and whitespace inside URL schemes
 * ("java\tscript:"). Returns the scheme risk of the URL starting at s.
 */
static int dangerous_scheme(const char *s, size_t len, const char **which)
{
    char buf[32];
    size_t n = 0;
    for (size_t i = 0; i < len && n < sizeof buf - 1; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c == 0x7F)
            continue; /* stripped by URL parsers */
        if (n == 0 && (c == '"' || c == '\'' || c == '`'))
            continue;
        buf[n++] = (char)c;
        if (c == ':')
            break;
    }
    buf[n] = '\0';
    if (str_starts_with(buf, "javascript:")) { *which = "javascript:"; return 90; }
    if (str_starts_with(buf, "vbscript:"))   { *which = "vbscript:"; return 90; }
    if (str_starts_with(buf, "livescript:")) { *which = "livescript:"; return 85; }
    if (str_starts_with(buf, "data:")) {
        /* look a little further for the media type */
        const char *hit = mem_icase_find(s, len < 64 ? len : 64, "text/html");
        const char *hit2 = mem_icase_find(s, len < 64 ? len : 64, "image/svg");
        const char *hit3 = mem_icase_find(s, len < 64 ? len : 64, "xhtml");
        if (hit || hit2 || hit3) { *which = "data: HTML document"; return 85; }
    }
    return 0;
}

/* Parses a tag starting at s[i] == '<'. Returns how far the tag extends. */
static size_t scan_tag(const char *s, size_t len, size_t i, struct det_result *r)
{
    size_t p = i + 1;
    if (p < len && s[p] == '/')
        p++;
    size_t name_start = p;
    while (p < len && (isalnum((unsigned char)s[p]) || s[p] == '-' || s[p] == ':' || s[p] == '_'))
        p++;
    size_t name_len = p - name_start;
    if (name_len == 0 || !isalpha((unsigned char)s[name_start]))
        return i + 1; /* "<3", "< b", "<=" are not tags */

    char name[24];
    size_t cn = name_len < sizeof name - 1 ? name_len : sizeof name - 1;
    memcpy(name, s + name_start, cn);
    name[cn] = '\0';

    for (size_t k = 0; k < ARRAY_LEN(dangerous_tags); k++)
        if (strcmp(name, dangerous_tags[k].name) == 0)
            det_result_set(r, dangerous_tags[k].score, s, len, i, "<%s> tag injection", name);

    bool known = false;
    for (size_t k = 0; k < ARRAY_LEN(benign_tags) && !known; k++)
        known = strcmp(name, benign_tags[k]) == 0;
    if (known)
        det_result_set(r, 30, s, len, i, "HTML markup injection (<%s>)", name);

    /* attributes */
    while (p < len && s[p] != '>' && s[p] != '<') {
        if (is_ws((unsigned char)s[p]) || s[p] == '"' || s[p] == '\'') {
            p++;
            continue;
        }
        size_t an = p;
        while (p < len && !is_ws((unsigned char)s[p]) && s[p] != '=' && s[p] != '>' && s[p] != '<')
            p++;
        size_t alen = p - an;
        while (p < len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
            p++;
        bool has_value = p < len && s[p] == '=';
        size_t vstart = p, vend = p;
        if (has_value) {
            p++;
            while (p < len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n'))
                p++;
            vstart = p;
            if (p < len && (s[p] == '"' || s[p] == '\'' || s[p] == '`')) {
                char q = s[p++];
                vstart = p;
                while (p < len && s[p] != q)
                    p++;
                vend = p;
                if (p < len)
                    p++;
            } else {
                while (p < len && !isspace((unsigned char)s[p]) && s[p] != '>')
                    p++;
                vend = p;
            }
        }
        if (alen == 0)
            continue;

        char attr[24];
        size_t ca = alen < sizeof attr - 1 ? alen : sizeof attr - 1;
        memcpy(attr, s + an, ca);
        attr[ca] = '\0';

        if (alen > 2 && attr[0] == 'o' && attr[1] == 'n' && isalpha((unsigned char)attr[2]) && has_value)
            det_result_set(r, 85, s, len, an, "event handler attribute %s= in <%s>", attr, name);
        else if (strcmp(attr, "srcdoc") == 0 && has_value)
            det_result_set(r, 75, s, len, an, "srcdoc attribute in <%s>", name);
        else if (strcmp(attr, "style") == 0 && has_value &&
                 (mem_icase_find(s + vstart, vend - vstart, "expression(") ||
                  mem_icase_find(s + vstart, vend - vstart, "javascript:") ||
                  mem_icase_find(s + vstart, vend - vstart, "behavior:")))
            det_result_set(r, 75, s, len, an, "script in style attribute of <%s>", name);
        else if (has_value) {
            for (size_t k = 0; k < ARRAY_LEN(url_attrs); k++) {
                if (strcmp(attr, url_attrs[k]) != 0)
                    continue;
                const char *which = NULL;
                int sc = dangerous_scheme(s + vstart, len - vstart, &which);
                if (sc)
                    det_result_set(r, sc, s, len, an, "%s URL in %s= of <%s>", which, attr, name);
                break;
            }
            if (strcmp(name, "meta") == 0 && strcmp(attr, "http-equiv") == 0 &&
                mem_icase_find(s + vstart, vend - vstart, "refresh"))
                det_result_set(r, 70, s, len, an, "<meta http-equiv=refresh> redirect injection");
        }
    }
    return p > i + 1 ? p : i + 1;
}

int det_xss(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    (void)ctx;
    det_result_clear(r);
    if (len == 0)
        return 0;
    if (len > 65536)
        len = 65536;

    for (size_t i = 0; i < len;) {
        if (s[i] == '<')
            i = scan_tag(s, len, i, r);
        else
            i++;
    }

    /* value used directly as a URL (href="{value}") */
    const char *which = NULL;
    int sc = dangerous_scheme(s, len, &which);
    if (sc)
        det_result_set(r, sc - 5, s, len, 0, "%s URL in parameter", which);

    /* attribute break-out without a new tag: " onmouseover=alert(1) x=" */
    for (size_t i = 0; i < len; i++) {
        if (s[i] != '"' && s[i] != '\'' && s[i] != '`')
            continue;
        size_t p = i + 1;
        bool ws = false;
        while (p < len && (is_ws((unsigned char)s[p]))) {
            ws = true;
            p++;
        }
        if (!ws)
            continue;
        /* walk a few attribute tokens: '" autofocus onfocus=alert(1)' */
        for (int attrs = 0; attrs < 4 && p < len; attrs++) {
            size_t an = p;
            while (p < len && (isalpha((unsigned char)s[p]) || s[p] == '-'))
                p++;
            if (p == an)
                break;
            size_t q = p;
            while (q < len && (s[q] == ' ' || s[q] == '\t'))
                q++;
            bool eq = q < len && s[q] == '=';
            if (eq && p - an > 2 && s[an] == 'o' && s[an + 1] == 'n') {
                det_result_set(r, 80, s, len, i, "attribute break-out with event handler");
                break;
            }
            if (eq) { /* skip the attribute value */
                q++;
                while (q < len && !is_ws((unsigned char)s[q]))
                    q++;
            }
            p = q;
            while (p < len && is_ws((unsigned char)s[p]))
                p++;
        }
    }

    /* JavaScript sinks; strong only when combined with a string/statement break */
    static const char *const sinks[] = {"alert(", "prompt(", "confirm(", "eval(", "settimeout(",
                                        "setinterval(", "function(", "fromcharcode", "document.cookie",
                                        "document.domain", "document.write", "window.location",
                                        "location.href", ".innerhtml", "import(", "fetch(", "atob(",
                                        "constructor.constructor", "top[", "self[", "globalthis["};
    for (size_t k = 0; k < ARRAY_LEN(sinks); k++) {
        const char *hit = mem_icase_find(s, len, sinks[k]);
        if (!hit)
            continue;
        size_t at = (size_t)(hit - s);
        /* look backwards for a JS-context break: quote followed by ; - + or ) */
        bool breakout = false;
        for (size_t b = at; b > 0 && at - b < 12; b--) {
            char c = s[b - 1];
            if ((c == ';' || c == '-' || c == '+' || c == '}' || c == '|' || c == '&' || c == '*') && b >= 2) {
                for (size_t q = b - 1; q > 0 && b - 1 - q < 4; q--)
                    if (s[q - 1] == '\'' || s[q - 1] == '"' || s[q - 1] == '`')
                        breakout = true;
            }
        }
        if (breakout)
            det_result_set(r, 75, s, len, at, "JavaScript context break-out calling %s", sinks[k]);
        else
            det_result_set(r, 35, s, len, at, "JavaScript sink %s", sinks[k]);
    }

    /* client-side template injection */
    const char *tpl = mem_icase_find(s, len, "{{");
    if (tpl && (mem_icase_find(tpl, len - (size_t)(tpl - s), "constructor") ||
                mem_icase_find(tpl, len - (size_t)(tpl - s), "$on.") ||
                mem_icase_find(tpl, len - (size_t)(tpl - s), "alert(")))
        det_result_set(r, 80, s, len, (size_t)(tpl - s), "client-side template injection");

    return r->score;
}
