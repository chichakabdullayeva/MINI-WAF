/*
 * Mutation fuzzer for the request-processing path.
 *
 * Built with AddressSanitizer + UndefinedBehaviorSanitizer by `make fuzz`.
 * Seeds are realistic and hostile HTTP requests; each iteration mutates one
 * (bit flips, byte insertion/deletion, splicing of protocol-significant
 * tokens, truncation, duplication) and feeds it through the HTTP parser,
 * chunked decoder, normalizer, JSON parser, every detector and the full
 * engine. Any memory error or undefined behaviour aborts with a report.
 *
 *   ./build/fuzz_harness [iterations] [seed]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "detect.h"
#include "engine.h"
#include "http.h"
#include "json.h"
#include "normalize.h"
#include "util.h"

static const char *const seeds[] = {
    "GET /search?q=boots&page=2 HTTP/1.1\r\nHost: shop\r\nUser-Agent: Mozilla/5.0\r\nCookie: a=b; c=d\r\n\r\n",
    "POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\n"
    "user=admin%27--&password=x",
    "POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 44\r\n\r\n"
    "{\"a\":[1,{\"b\":\"<script>x</script>\"}],\"c\":null}",
    "POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n"
    "3f\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\n\r\n<?php\r\n--B--\r\n\r\n0\r\n\r\n",
    "GET /a/../../etc/passwd?x=%252e%252e%c0%af&y=%u003cscript%u003e HTTP/1.1\r\nHost: a\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "GET http://evil/x?u=http://2130706433/&c=;cat%20/etc/passwd HTTP/1.1\nHost: a\nX: y\n  folded\n\n",
    "POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\nContent-Length: 70\r\n\r\n"
    "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r/>",
};

static const char *const tokens[] = {
    "\r\n", "\n", "\r\n\r\n", "%", "%25", "%00", "%c0%af", "%u00", "&#", "&#x", "&lt;", "\x00", "\xff", "\xef\xbc",
    "../", "..\\", "'", "\"", "`", "<", ">", "/*", "*/", "/*!", "--", "#", ";", "|", "&&", "$(", "${", "@@",
    "chunked", "Transfer-Encoding: ", "Content-Length: ", "Content-Type: application/json\r\n", "boundary=",
    " HTTP/1.1", "\t", " ", "=", "?", "[", "{", "\\u", "\\ud800", "0x", "http://", "gopher://", "[::1]", "@",
    "UNION SELECT", " OR 1=1", "<svg onload=", "javascript:", "0\r\n\r\n", "ffffffff\r\n",
};

static uint64_t rng_state;

static uint64_t rnd(void)
{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return rng_state = x;
}

static size_t mutate(const char *in, size_t len, char *out, size_t cap)
{
    if (len > cap)
        len = cap;
    memcpy(out, in, len);
    int rounds = 1 + (int)(rnd() % 8);
    for (int r = 0; r < rounds; r++) {
        size_t pos = len ? rnd() % (len + 1) : 0;
        switch (rnd() % 7) {
        case 0: /* bit flip */
            if (len)
                out[rnd() % len] ^= (char)(1u << (rnd() % 8));
            break;
        case 1: /* random byte */
            if (len)
                out[rnd() % len] = (char)(rnd() & 0xFF);
            break;
        case 2: { /* insert token */
            const char *t = tokens[rnd() % ARRAY_LEN(tokens)];
            size_t tl = strlen(t);
            if (t[0] == '\0')
                tl = 1; /* the NUL token */
            if (len + tl <= cap) {
                memmove(out + pos + tl, out + pos, len - pos);
                memcpy(out + pos, t, tl);
                len += tl;
            }
            break;
        }
        case 3: { /* delete range */
            if (!len)
                break;
            size_t n = 1 + rnd() % 16;
            if (pos >= len)
                pos = len - 1;
            if (pos + n > len)
                n = len - pos;
            memmove(out + pos, out + pos + n, len - pos - n);
            len -= n;
            break;
        }
        case 4: /* truncate */
            len = pos;
            break;
        case 5: { /* duplicate a slice */
            if (!len)
                break;
            size_t start = rnd() % len, n = 1 + rnd() % 64;
            if (start + n > len)
                n = len - start;
            if (len + n <= cap) {
                memmove(out + pos + n, out + pos, len - pos);
                memmove(out + pos, out + start + (start >= pos ? n : 0), n); /* same buffer: may overlap */
                len += n;
            }
            break;
        }
        default: { /* splice with another seed */
            const char *o = seeds[rnd() % ARRAY_LEN(seeds)];
            size_t ol = strlen(o), from = rnd() % ol, n = rnd() % (ol - from + 1);
            if (pos + n <= cap) {
                memcpy(out + pos, o + from, n);
                if (pos + n > len)
                    len = pos + n;
            }
            break;
        }
        }
    }
    return len;
}

static detector_fn detectors[] = {det_sqli, det_xss, det_traversal, det_lfi, det_rfi, det_cmdi, det_ssrf};

static void fuzz_one(struct engine *e, const struct waf_config *cfg, const char *buf, size_t len)
{
    struct http_limits lim = {cfg->max_uri_length, cfg->max_header_count, cfg->max_header_bytes, cfg->max_body_bytes};
    struct http_request req;
    http_request_init(&req);
    int status;
    const char *reason;
    if (http_parse_request_head(buf, len, &lim, &req, &status, &reason) == HTTP_OK) {
        size_t rest = len - req.head_len;
        if (req.chunked) {
            strbuf body;
            sb_init(&body, cfg->max_body_bytes + 1);
            size_t used = 0;
            if (http_decode_chunked(buf + req.head_len, rest, cfg->max_body_bytes, &body, &used, &req.anomalies,
                                    &status) == HTTP_OK)
                req.body = sb_detach(&body, &req.body_len);
            sb_free(&body);
        } else if (rest) {
            req.body = str_ndup(buf + req.head_len, rest);
            req.body_len = rest;
        }
        struct inspection in;
        engine_inspect_request(e, &req, cfg, &in);
        if (in.nmatches > MAX_MATCHES || in.anomaly_score < 0)
            abort();
    }
    http_request_free(&req);

    /* components on raw bytes */
    strbuf sb;
    sb_init(&sb, 0);
    unsigned f = 0;
    norm_for_inspection(buf, len, true, &sb, &f);
    struct det_result r;
    struct det_ctx ctx = {"file", false};
    for (size_t i = 0; i < ARRAY_LEN(detectors); i++) {
        int s = detectors[i](sb_str(&sb), sb.len, &ctx, &r);
        if (s < 0 || s > 100)
            abort();
    }
    sb_reset(&sb);
    norm_path(sb_str(&sb), &sb, &f);
    sb_free(&sb);
    json_free(json_parse(buf, len, NULL, 0));

    struct http_response res;
    http_response_init(&res);
    http_parse_response_head(buf, len, 65536, &res);
    http_response_free(&res);
}

int main(int argc, char **argv)
{
    long iterations = argc > 1 ? atol(argv[1]) : 200000;
    rng_state = argc > 2 ? strtoull(argv[2], NULL, 10) : 0x9E3779B97F4A7C15ULL;
    if (rng_state == 0)
        rng_state = 1;

    struct waf_config cfg;
    config_defaults(&cfg);
    cfg.sensitivity = 4; /* run every rule */
    char dir[] = "/tmp/miniwaf_fuzz_XXXXXX";
    if (!mkdtemp(dir))
        return 1;
    str_copy(cfg.data_dir, sizeof cfg.data_dir, dir);
    struct engine e;
    char err[256];
    if (!engine_init(&e, &cfg, err, sizeof err)) {
        fprintf(stderr, "engine_init: %s\n", err);
        return 1;
    }

    enum { CAP = 16384 };
    char *buf = malloc(CAP);
    if (!buf)
        return 1;
    for (long i = 0; i < iterations; i++) {
        const char *seed = seeds[rnd() % ARRAY_LEN(seeds)];
        size_t n = mutate(seed, strlen(seed), buf, CAP);
        /* exact-size copy so ASan catches any read past the input */
        char *exact = malloc(n ? n : 1);
        if (!exact)
            return 1;
        memcpy(exact, buf, n);
        fuzz_one(&e, &cfg, exact, n);
        free(exact);
        if ((i + 1) % 50000 == 0)
            printf("fuzz: %ld iterations\n", i + 1);
    }
    free(buf);
    engine_destroy(&e);
    rmdir(dir);
    printf("fuzz: %ld iterations completed without sanitizer findings\n", iterations);
    return 0;
}
