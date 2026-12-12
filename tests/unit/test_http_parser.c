#include "test.h"

#include "http.h"

static const struct http_limits LIM = {4096, 64, 16384, 1 << 20};

static enum http_result parse(const char *raw, struct http_request *req, int *status)
{
    const char *reason = NULL;
    http_request_init(req);
    return http_parse_request_head(raw, strlen(raw), &LIM, req, status, &reason);
}

TEST(http_parses_simple_get)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("GET /search?q=shoes&page=2 HTTP/1.1\r\nHost: shop.local\r\n"
                    "User-Agent: curl/8\r\nAccept:  */*  \r\n\r\nBODY", &r, &st), HTTP_OK);
    CHECK_STR(r.method, "GET");
    CHECK_STR(r.path, "/search");
    CHECK_STR(r.query, "q=shoes&page=2");
    CHECK_INT(r.http_minor, 1);
    CHECK_INT(r.nheaders, 3);
    CHECK_STR(http_get_header(&r, "accept"), "*/*");
    CHECK_STR(http_get_header(&r, "HOST"), "shop.local");
    CHECK_INT(r.content_length, -1);
    CHECK_INT(r.anomalies, 0);
    CHECK_INT(r.head_len, strlen("GET /search?q=shoes&page=2 HTTP/1.1\r\nHost: shop.local\r\n"
                                "User-Agent: curl/8\r\nAccept:  */*  \r\n\r\n"));
    http_request_free(&r);
}

TEST(http_incomplete_and_limits)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("GET / HTTP/1.1\r\nHost: a\r\n", &r, &st), HTTP_INCOMPLETE);
    http_request_free(&r);

    char big[5000];
    memset(big, 'a', sizeof big);
    memcpy(big, "GET /", 5);
    strcpy(big + 4200, " HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_INT(parse(big, &r, &st), HTTP_ERROR);
    CHECK_INT(st, 414);
    http_request_free(&r);
}

TEST(http_rejects_malformed_request_lines)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("GET  / HTTP/1.1\r\n\r\n", &r, &st), HTTP_ERROR);
    CHECK_INT(st, 400);
    http_request_free(&r);
    CHECK_INT(parse("GET / HTTP/2.0\r\n\r\n", &r, &st), HTTP_ERROR);
    CHECK_INT(st, 505);
    http_request_free(&r);
    CHECK_INT(parse("GE(T / HTTP/1.1\r\n\r\n", &r, &st), HTTP_ERROR);
    http_request_free(&r);
    CHECK_INT(parse("GET relative HTTP/1.1\r\nHost: a\r\n\r\n", &r, &st), HTTP_ERROR);
    http_request_free(&r);
    CHECK_INT(parse("GET / HTTP/1.1\r\nNoColonHere\r\n\r\n", &r, &st), HTTP_ERROR);
    http_request_free(&r);
}

TEST(http_flags_smuggling_cl_te)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n"
                    "Transfer-Encoding: chunked\r\n\r\n", &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_CL_AND_TE);
    CHECK(r.chunked);
    CHECK_INT(r.content_length, -1);
    http_request_free(&r);
}

TEST(http_flags_te_obfuscation_and_conflicts)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", &r, &st),
              HTTP_ERROR);
    CHECK(r.anomalies & HA_TE_OBFUSCATED);
    http_request_free(&r);

    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", &r, &st),
              HTTP_ERROR);
    CHECK_INT(st, 501);
    http_request_free(&r);

    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\n",
                    &r, &st), HTTP_ERROR);
    CHECK(r.anomalies & HA_CL_CONFLICT);
    http_request_free(&r);

    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                    &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_DUP_CL);
    http_request_free(&r);

    CHECK_INT(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n", &r, &st), HTTP_ERROR);
    CHECK(r.anomalies & HA_BAD_CL);
    http_request_free(&r);
}

TEST(http_flags_header_anomalies)
{
    struct http_request r;
    int st = 0;
    CHECK_INT(parse("GET / HTTP/1.1\nHost: a\nX-Test : 1\nX-Fold: a\n  b\n\n", &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_BARE_LF);
    CHECK(r.anomalies & HA_WS_BEFORE_COLON);
    CHECK(r.anomalies & HA_OBS_FOLD);
    CHECK_STR(http_get_header(&r, "X-Fold"), "a   b");
    CHECK_STR(http_get_header(&r, "X-Test"), "1");
    http_request_free(&r);

    CHECK_INT(parse("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_MULTI_HOST);
    http_request_free(&r);

    CHECK_INT(parse("GET / HTTP/1.1\r\n\r\n", &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_NO_HOST);
    http_request_free(&r);

    CHECK_INT(parse("GET http://evil.example/x?y=1 HTTP/1.1\r\nHost: a\r\n\r\n", &r, &st), HTTP_OK);
    CHECK(r.anomalies & HA_ABS_URI);
    CHECK_STR(r.path, "/x");
    CHECK_STR(r.query, "y=1");
    http_request_free(&r);
}

TEST(http_nul_byte_is_flagged)
{
    const char raw[] = "GET /a\0b HTTP/1.1\r\nHost: a\r\n\r\n";
    struct http_request r;
    int st = 0;
    const char *reason;
    http_request_init(&r);
    CHECK_INT(http_parse_request_head(raw, sizeof raw - 1, &LIM, &r, &st, &reason), HTTP_OK);
    CHECK(r.anomalies & HA_NUL_BYTE);
    CHECK(r.anomalies & HA_INVALID_URI);
    http_request_free(&r);
}

TEST(http_chunked_decoding)
{
    strbuf out;
    sb_init(&out, 0);
    size_t used = 0;
    uint32_t an = 0;
    int st = 0;
    const char *body = "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\nNEXT";
    CHECK_INT(http_decode_chunked(body, strlen(body), 1000, &out, &used, &an, &st), HTTP_OK);
    CHECK_STR(sb_str(&out), "Wikipedia");
    CHECK_INT(used, strlen(body) - 4);
    CHECK(an & HA_CHUNK_EXT);

    an = 0;
    CHECK_INT(http_decode_chunked("4\r\nWi", 6, 1000, &out, &used, &an, &st), HTTP_INCOMPLETE);
    CHECK_INT(http_decode_chunked("zz\r\n", 4, 1000, &out, &used, &an, &st), HTTP_ERROR);
    CHECK(an & HA_BAD_CHUNK);
    an = 0;
    CHECK_INT(http_decode_chunked("2\r\nabc\r\n0\r\n\r\n", 14, 1000, &out, &used, &an, &st), HTTP_ERROR);
    CHECK(an & HA_BAD_CHUNK);
    CHECK_INT(http_decode_chunked("ff\r\n", 4, 10, &out, &used, &an, &st), HTTP_ERROR);
    CHECK_INT(st, 413);
    sb_free(&out);
}

TEST(http_parses_response_head)
{
    struct http_response res;
    http_response_init(&res);
    const char *raw = "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n";
    CHECK_INT(http_parse_response_head(raw, strlen(raw), 8192, &res), HTTP_OK);
    CHECK_INT(res.status, 404);
    CHECK_STR(res.reason, "Not Found");
    CHECK_STR(http_response_header(&res, "server"), "nginx");
    http_response_free(&res);

    http_response_init(&res);
    CHECK_INT(http_parse_response_head("garbage\r\n\r\n", 11, 8192, &res), HTTP_ERROR);
    http_response_free(&res);
}
