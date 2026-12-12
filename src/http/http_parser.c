#include "http.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void http_request_init(struct http_request *req)
{
    memset(req, 0, sizeof *req);
    req->content_length = -1;
}

void http_request_free(struct http_request *req)
{
    free(req->head);
    free(req->path);
    free(req->query);
    free(req->body);
    http_request_init(req);
}

bool http_is_token_char(unsigned char c)
{
    if (isalnum(c))
        return true;
    return c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

/*
 * Locates the end of the head: the first empty line. Accepts CRLF and bare LF
 * (the latter is flagged later). Returns the number of bytes up to and
 * including the terminating empty line, or 0 when not yet complete.
 */
static size_t find_head_end(const char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != '\n')
            continue;
        if (i + 1 < len && buf[i + 1] == '\n')
            return i + 2;
        if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n')
            return i + 3;
    }
    return 0;
}

/* Splits the next line in place. Returns NULL at end of buffer. */
static char *next_line(char *buf, size_t len, size_t *pos, uint32_t *anom)
{
    if (*pos >= len)
        return NULL;
    char *start = buf + *pos;
    char *nl = memchr(start, '\n', len - *pos);
    if (!nl)
        return NULL;
    char *end = nl;
    if (end > start && end[-1] == '\r')
        end--;
    else
        *anom |= HA_BARE_LF;
    *end = '\0';
    *pos = (size_t)(nl - buf) + 1;
    return start;
}

static bool split_target(struct http_request *req, const char *target)
{
    const char *path = target;

    if (strncasecmp(target, "http://", 7) == 0 || strncasecmp(target, "https://", 8) == 0) {
        req->anomalies |= HA_ABS_URI;
        const char *auth = strstr(target, "://") + 3;
        path = strchr(auth, '/');
        if (!path) {
            const char *q = strchr(auth, '?');
            path = q ? q : auth + strlen(auth);
        }
    }

    const char *frag = strchr(path, '#');
    size_t total = frag ? (size_t)(frag - path) : strlen(path);
    if (frag)
        req->anomalies |= HA_FRAGMENT;

    const char *q = memchr(path, '?', total);
    size_t plen = q ? (size_t)(q - path) : total;
    req->path = plen ? str_ndup(path, plen) : str_dup("/");
    if (!req->path)
        return false;
    if (q) {
        req->query = str_ndup(q + 1, total - plen - 1);
        if (!req->query)
            return false;
    }
    return true;
}

static bool all_digits(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++)
        if (*s < '0' || *s > '9')
            return false;
    return true;
}

#define FAIL(code, text)        \
    do {                        \
        *status = (code);       \
        *reason = (text);       \
        return HTTP_ERROR;      \
    } while (0)

enum http_result http_parse_request_head(const char *buf, size_t len, const struct http_limits *lim,
                                         struct http_request *req, int *status, const char **reason)
{
    /* RFC 9112 2.2: ignore at least one empty line before the request-line */
    size_t skip = 0;
    while (skip < len && skip < 4 && (buf[skip] == '\r' || buf[skip] == '\n'))
        skip++;

    size_t head_end = find_head_end(buf + skip, len - skip);
    if (head_end == 0) {
        if (len > lim->max_head_bytes)
            FAIL(431, "request header fields too large");
        return HTTP_INCOMPLETE;
    }
    if (head_end > lim->max_head_bytes)
        FAIL(431, "request header fields too large");

    req->head = malloc(head_end + 1);
    if (!req->head)
        FAIL(500, "out of memory");
    memcpy(req->head, buf + skip, head_end);
    req->head[head_end] = '\0';
    req->head_len = skip + head_end;

    /* NUL bytes would truncate C strings; flag them and neutralize. */
    for (size_t i = 0; i < head_end; i++) {
        if (req->head[i] == '\0') {
            req->anomalies |= HA_NUL_BYTE;
            req->head[i] = 0x1A; /* ASCII SUB keeps the line structure intact */
        }
    }

    size_t pos = 0;
    char *line = next_line(req->head, head_end, &pos, &req->anomalies);
    if (!line || !*line)
        FAIL(400, "empty request line");

    /* request-line = method SP request-target SP HTTP-version (exactly two spaces) */
    char *sp1 = strchr(line, ' ');
    char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
    if (!sp1 || !sp2 || strchr(sp2 + 1, ' ') || sp2 == sp1 + 1)
        FAIL(400, "malformed request line");
    *sp1 = '\0';
    *sp2 = '\0';
    req->method = line;
    req->target = sp1 + 1;
    char *version = sp2 + 1;

    size_t mlen = strlen(req->method);
    if (mlen == 0 || mlen > 20)
        FAIL(400, "malformed method");
    for (size_t i = 0; i < mlen; i++)
        if (!http_is_token_char((unsigned char)req->method[i]))
            FAIL(400, "malformed method");

    if (strncmp(version, "HTTP/", 5) != 0 || !isdigit((unsigned char)version[5]) ||
        version[6] != '.' || !isdigit((unsigned char)version[7]) || version[8] != '\0')
        FAIL(400, "malformed HTTP version");
    req->http_major = version[5] - '0';
    req->http_minor = version[7] - '0';
    if (req->http_major != 1)
        FAIL(505, "HTTP version not supported");

    size_t tlen = strlen(req->target);
    if (tlen > lim->max_uri)
        FAIL(414, "URI too long");
    for (size_t i = 0; i < tlen; i++) {
        unsigned char c = (unsigned char)req->target[i];
        if (c < 0x21 || c > 0x7E)
            req->anomalies |= HA_INVALID_URI;
    }

    if (req->target[0] == '*' && req->target[1] == '\0') {
        if (strcmp(req->method, "OPTIONS") != 0)
            FAIL(400, "asterisk-form only valid for OPTIONS");
        req->path = str_dup("*");
    } else if (req->target[0] != '/' && strncasecmp(req->target, "http://", 7) != 0 &&
               strncasecmp(req->target, "https://", 8) != 0) {
        FAIL(400, "unsupported request-target form");
    } else if (!split_target(req, req->target)) {
        FAIL(500, "out of memory");
    }

    /* header fields */
    struct http_header *last = NULL;
    while ((line = next_line(req->head, head_end, &pos, &req->anomalies)) != NULL) {
        if (*line == '\0')
            break; /* end of head */

        if (*line == ' ' || *line == '\t') {
            /* obs-fold: join onto the previous value (RFC 9112 5.2 permits replacing with SP) */
            req->anomalies |= HA_OBS_FOLD;
            if (!last)
                FAIL(400, "header continuation without header");
            /* previous value ended where its line terminator was; bridge the gap with spaces */
            char *p = last->value + strlen(last->value);
            while (p < line)
                *p++ = ' ';
            char *v = str_trim(last->value);
            last->value = v;
            continue;
        }

        char *colon = strchr(line, ':');
        if (!colon || colon == line)
            FAIL(400, "malformed header field");
        *colon = '\0';
        char *name = line;
        size_t nlen = strlen(name);
        if (name[nlen - 1] == ' ' || name[nlen - 1] == '\t') {
            req->anomalies |= HA_WS_BEFORE_COLON;
            while (nlen > 0 && (name[nlen - 1] == ' ' || name[nlen - 1] == '\t'))
                name[--nlen] = '\0';
            if (nlen == 0)
                FAIL(400, "malformed header field");
        }
        for (size_t i = 0; i < nlen; i++)
            if (!http_is_token_char((unsigned char)name[i]))
                req->anomalies |= HA_BAD_HEADER_NAME;

        char *value = colon + 1;
        while (*value == ' ' || *value == '\t')
            value++;
        size_t vlen = strlen(value);
        while (vlen > 0 && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t'))
            value[--vlen] = '\0';
        for (size_t i = 0; i < vlen; i++) {
            unsigned char c = (unsigned char)value[i];
            if ((c < 0x20 && c != '\t') || c == 0x7F)
                req->anomalies |= HA_CTRL_CHAR;
        }

        if (req->nheaders >= lim->max_headers || req->nheaders >= HTTP_MAX_HEADERS)
            FAIL(431, "too many header fields");
        last = &req->headers[req->nheaders++];
        last->name = name;
        last->value = value;
    }

    /* ---- semantic checks on framing headers ---- */
    size_t hosts = http_count_header(req, "Host");
    if (hosts > 1)
        req->anomalies |= HA_MULTI_HOST;
    if (hosts == 0 && req->http_minor >= 1)
        req->anomalies |= HA_NO_HOST;

    size_t te_count = 0;
    bool te_chunked = false;
    bool te_other = false;
    for (size_t i = 0; i < req->nheaders; i++) {
        struct http_header *h = &req->headers[i];
        if (strcasecmp(h->name, "Content-Length") == 0) {
            if (!all_digits(h->value) || strlen(h->value) > 15) {
                req->anomalies |= HA_BAD_CL;
                FAIL(400, "invalid Content-Length");
            }
            long long v = atoll(h->value);
            if (req->content_length >= 0) {
                if (v != req->content_length) {
                    req->anomalies |= HA_CL_CONFLICT;
                    FAIL(400, "conflicting Content-Length headers");
                }
                req->anomalies |= HA_DUP_CL;
            }
            req->content_length = v;
        } else if (strcasecmp(h->name, "Transfer-Encoding") == 0) {
            te_count++;
            if (strcasecmp(h->value, "chunked") == 0)
                te_chunked = true;
            else if (mem_icase_find(h->value, strlen(h->value), "chunked"))
                req->anomalies |= HA_TE_OBFUSCATED;
            else
                te_other = true;
        }
    }
    if (te_count > 1)
        req->anomalies |= HA_DUP_TE;
    if (req->anomalies & HA_TE_OBFUSCATED)
        FAIL(400, "ambiguous Transfer-Encoding");
    if (te_count > 0) {
        if (req->http_minor == 0)
            req->anomalies |= HA_TE_HTTP10;
        if (te_other || !te_chunked)
            FAIL(501, "unsupported Transfer-Encoding");
        if (req->content_length >= 0)
            req->anomalies |= HA_CL_AND_TE; /* TE wins (RFC 9112 6.3); flagged as smuggling */
        req->chunked = true;
        req->content_length = -1;
    }
    if (req->content_length > (long long)lim->max_body)
        FAIL(413, "request body too large");

    return HTTP_OK;
}

enum http_result http_decode_chunked(const char *in, size_t len, size_t max_body, strbuf *out,
                                     size_t *consumed, uint32_t *anomalies, int *status)
{
    size_t pos = 0;
    sb_reset(out);
    sb_append(out, "", 0);
    *status = 400;

    for (;;) {
        /* chunk-size line */
        const char *nl = memchr(in + pos, '\n', len - pos);
        if (!nl)
            return (len - pos > 1024) ? (*anomalies |= HA_BAD_CHUNK, HTTP_ERROR) : HTTP_INCOMPLETE;
        size_t line_end = (size_t)(nl - in);
        size_t le = line_end;
        if (le > pos && in[le - 1] == '\r')
            le--;
        else
            *anomalies |= HA_BARE_LF;

        size_t i = pos;
        unsigned long long size = 0;
        size_t digits = 0;
        while (i < le && hex_value((unsigned char)in[i]) >= 0) {
            if (++digits > 15) {
                *anomalies |= HA_BAD_CHUNK;
                return HTTP_ERROR;
            }
            size = size * 16 + (unsigned long long)hex_value((unsigned char)in[i]);
            i++;
        }
        if (digits == 0) {
            *anomalies |= HA_BAD_CHUNK;
            return HTTP_ERROR;
        }
        /* optional BWS + chunk extensions */
        while (i < le && (in[i] == ' ' || in[i] == '\t'))
            i++;
        if (i < le) {
            if (in[i] != ';') {
                *anomalies |= HA_BAD_CHUNK;
                return HTTP_ERROR;
            }
            *anomalies |= HA_CHUNK_EXT;
        }
        pos = line_end + 1;

        if (size == 0) {
            /* trailer section ends with an empty line */
            for (;;) {
                const char *tnl = memchr(in + pos, '\n', len - pos);
                if (!tnl)
                    return HTTP_INCOMPLETE;
                size_t tend = (size_t)(tnl - in);
                bool empty = tend == pos || (tend == pos + 1 && in[pos] == '\r');
                pos = tend + 1;
                if (empty) {
                    *consumed = pos;
                    return sb_ok(out) ? HTTP_OK : HTTP_ERROR;
                }
            }
        }

        if (size > max_body || out->len + size > max_body) {
            *status = 413;
            return HTTP_ERROR;
        }
        if (len - pos < size + 1)
            return HTTP_INCOMPLETE;
        sb_append(out, in + pos, (size_t)size);
        pos += (size_t)size;
        if (in[pos] == '\r') {
            if (len - pos < 2)
                return HTTP_INCOMPLETE;
            if (in[pos + 1] != '\n') {
                *anomalies |= HA_BAD_CHUNK;
                return HTTP_ERROR;
            }
            pos += 2;
        } else if (in[pos] == '\n') {
            *anomalies |= HA_BARE_LF;
            pos += 1;
        } else {
            *anomalies |= HA_BAD_CHUNK; /* data longer than declared size */
            return HTTP_ERROR;
        }
    }
}

const char *http_get_header(const struct http_request *req, const char *name)
{
    for (size_t i = 0; i < req->nheaders; i++)
        if (strcasecmp(req->headers[i].name, name) == 0)
            return req->headers[i].value;
    return NULL;
}

size_t http_count_header(const struct http_request *req, const char *name)
{
    size_t n = 0;
    for (size_t i = 0; i < req->nheaders; i++)
        if (strcasecmp(req->headers[i].name, name) == 0)
            n++;
    return n;
}

const char *http_status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 411: return "Length Required";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 422: return "Unprocessable Content";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    default: return "Unknown";
    }
}

const char *http_anomaly_name(uint32_t flag)
{
    switch (flag) {
    case HA_BARE_LF: return "bare LF line terminator";
    case HA_OBS_FOLD: return "obsolete header folding";
    case HA_WS_BEFORE_COLON: return "whitespace before header colon";
    case HA_DUP_CL: return "duplicate Content-Length";
    case HA_CL_CONFLICT: return "conflicting Content-Length";
    case HA_CL_AND_TE: return "both Content-Length and Transfer-Encoding";
    case HA_TE_OBFUSCATED: return "obfuscated Transfer-Encoding";
    case HA_TE_HTTP10: return "Transfer-Encoding on HTTP/1.0";
    case HA_MULTI_HOST: return "multiple Host headers";
    case HA_NO_HOST: return "missing Host header";
    case HA_NUL_BYTE: return "NUL byte in request head";
    case HA_BAD_HEADER_NAME: return "invalid header name";
    case HA_CTRL_CHAR: return "control character in header";
    case HA_INVALID_URI: return "invalid characters in request target";
    case HA_ABS_URI: return "absolute-form request target";
    case HA_DUP_TE: return "duplicate Transfer-Encoding";
    case HA_BAD_CHUNK: return "malformed chunked encoding";
    case HA_CHUNK_EXT: return "chunk extensions";
    case HA_FRAGMENT: return "fragment in request target";
    case HA_BAD_CL: return "invalid Content-Length";
    default: return "unknown anomaly";
    }
}

/* ---------------------------------------------------------------- response */

void http_response_init(struct http_response *res)
{
    memset(res, 0, sizeof *res);
}

void http_response_free(struct http_response *res)
{
    free(res->head);
    http_response_init(res);
}

enum http_result http_parse_response_head(const char *buf, size_t len, size_t max_head,
                                          struct http_response *res)
{
    size_t end = find_head_end(buf, len);
    if (end == 0)
        return len > max_head ? HTTP_ERROR : HTTP_INCOMPLETE;
    if (end > max_head)
        return HTTP_ERROR;
    res->head = malloc(end + 1);
    if (!res->head)
        return HTTP_ERROR;
    memcpy(res->head, buf, end);
    res->head[end] = '\0';
    res->head_len = end;
    for (size_t i = 0; i < end; i++)
        if (res->head[i] == '\0')
            return HTTP_ERROR;

    uint32_t anom = 0;
    size_t pos = 0;
    char *line = next_line(res->head, end, &pos, &anom);
    if (!line || strncmp(line, "HTTP/1.", 7) != 0 || !isdigit((unsigned char)line[7]) || line[8] != ' ')
        return HTTP_ERROR;
    res->http_minor = line[7] - '0';
    char *code = line + 9;
    if (!isdigit((unsigned char)code[0]) || !isdigit((unsigned char)code[1]) ||
        !isdigit((unsigned char)code[2]) || (code[3] != ' ' && code[3] != '\0'))
        return HTTP_ERROR;
    res->status = (code[0] - '0') * 100 + (code[1] - '0') * 10 + (code[2] - '0');
    res->reason = code[3] ? code + 4 : code + 3;

    while ((line = next_line(res->head, end, &pos, &anom)) != NULL) {
        if (*line == '\0')
            break;
        char *colon = strchr(line, ':');
        if (!colon || colon == line || res->nheaders >= HTTP_MAX_HEADERS)
            return HTTP_ERROR;
        *colon = '\0';
        char *value = colon + 1;
        while (*value == ' ' || *value == '\t')
            value++;
        size_t vlen = strlen(value);
        while (vlen > 0 && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t'))
            value[--vlen] = '\0';
        res->headers[res->nheaders].name = line;
        res->headers[res->nheaders].value = value;
        res->nheaders++;
    }
    return HTTP_OK;
}

const char *http_response_header(const struct http_response *res, const char *name)
{
    for (size_t i = 0; i < res->nheaders; i++)
        if (strcasecmp(res->headers[i].name, name) == 0)
            return res->headers[i].value;
    return NULL;
}
