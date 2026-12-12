/*
 * HTTP/1.x message parsing.
 *
 * The parser rejects only input that cannot be interpreted. Ambiguous or
 * dangerous-but-parseable constructs (the classic request-smuggling
 * ingredients) are recorded as anomaly flags so the detection engine can
 * classify, log and block them with a meaningful reason.
 */
#ifndef MINIWAF_HTTP_H
#define MINIWAF_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

#define HTTP_MAX_HEADERS 128

/* Anomaly flags (bitmask) */
#define HA_BARE_LF          (1u << 0)  /* line terminated by LF without CR       */
#define HA_OBS_FOLD         (1u << 1)  /* obsolete header line folding           */
#define HA_WS_BEFORE_COLON  (1u << 2)  /* "Header : value"                       */
#define HA_DUP_CL           (1u << 3)  /* repeated Content-Length (same value)   */
#define HA_CL_CONFLICT      (1u << 4)  /* repeated Content-Length, values differ */
#define HA_CL_AND_TE        (1u << 5)  /* both Content-Length and Transfer-Enc.  */
#define HA_TE_OBFUSCATED    (1u << 6)  /* TE mentions chunked but is not exactly "chunked" */
#define HA_TE_HTTP10        (1u << 7)  /* Transfer-Encoding on an HTTP/1.0 request */
#define HA_MULTI_HOST       (1u << 8)  /* more than one Host header              */
#define HA_NO_HOST          (1u << 9)  /* HTTP/1.1 without Host                  */
#define HA_NUL_BYTE         (1u << 10) /* NUL byte in request head               */
#define HA_BAD_HEADER_NAME  (1u << 11) /* non-token characters in a header name  */
#define HA_CTRL_CHAR        (1u << 12) /* control characters in a header value   */
#define HA_INVALID_URI      (1u << 13) /* raw control / non-ASCII bytes in target */
#define HA_ABS_URI          (1u << 14) /* absolute-form request target           */
#define HA_DUP_TE           (1u << 15) /* repeated Transfer-Encoding             */
#define HA_BAD_CHUNK        (1u << 16) /* malformed chunked framing              */
#define HA_CHUNK_EXT        (1u << 17) /* chunk extensions present               */
#define HA_FRAGMENT         (1u << 18) /* '#' fragment sent in the request target */
#define HA_BAD_CL           (1u << 19) /* non-numeric Content-Length             */

struct http_header {
    char *name;
    char *value;
};

struct http_request {
    char *head;          /* owned, modified copy of the request head */
    size_t head_len;     /* bytes of input consumed by the head      */

    char *method;
    char *target;        /* raw request-target                        */
    char *path;          /* owned: raw path (no query, no fragment)   */
    char *query;         /* owned: raw query without '?', NULL if none */
    int http_major;
    int http_minor;

    struct http_header headers[HTTP_MAX_HEADERS];
    size_t nheaders;

    long long content_length; /* -1 when absent */
    bool chunked;
    uint32_t anomalies;

    char *body;          /* owned, de-chunked body */
    size_t body_len;
};

struct http_limits {
    size_t max_uri;
    size_t max_headers;
    size_t max_head_bytes;
    size_t max_body;
};

enum http_result { HTTP_OK = 0, HTTP_INCOMPLETE, HTTP_ERROR };

void http_request_init(struct http_request *req);
void http_request_free(struct http_request *req);

/*
 * Parses the request line and headers from buf. On HTTP_ERROR, *status is a
 * suitable response code (400, 414, 431, 501, 505) and *reason a static text.
 */
enum http_result http_parse_request_head(const char *buf, size_t len, const struct http_limits *lim,
                                         struct http_request *req, int *status, const char **reason);

/*
 * Decodes a complete chunked body from `in`. Returns HTTP_INCOMPLETE when more
 * input is needed; *consumed is the number of framing+data bytes used.
 */
enum http_result http_decode_chunked(const char *in, size_t len, size_t max_body, strbuf *out,
                                     size_t *consumed, uint32_t *anomalies, int *status);

const char *http_get_header(const struct http_request *req, const char *name);
size_t http_count_header(const struct http_request *req, const char *name);

bool http_is_token_char(unsigned char c);
const char *http_status_text(int status);
const char *http_anomaly_name(uint32_t flag);

/* Response head (used by the proxy for response inspection). */
struct http_response {
    char *head;
    size_t head_len;
    int status;
    char *reason;
    int http_minor;
    struct http_header headers[HTTP_MAX_HEADERS];
    size_t nheaders;
};

void http_response_init(struct http_response *res);
void http_response_free(struct http_response *res);
enum http_result http_parse_response_head(const char *buf, size_t len, size_t max_head,
                                          struct http_response *res);
const char *http_response_header(const struct http_response *res, const char *name);

#endif
