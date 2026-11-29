#include <stdint.h>
#include <string.h>
#include <strings.h>
#include "http_parser.h"

size_t http_find_head_end(const char *buf, size_t len)
{
	size_t i;

	if (len < 4)
		return 0;
	for (i = 0; i + 3 < len; i++) {
		if (buf[i] == '\r' && buf[i + 1] == '\n' &&
		    buf[i + 2] == '\r' && buf[i + 3] == '\n')
			return i + 4;
	}
	return 0;
}

/* \r yalnız \n ilə, \n yalnız \r-dan sonra gəlməlidir. NUL və digər idarəetmə simvolları yoxdur */
static int head_bytes_ok(const char *buf, size_t len)
{
	size_t i;
	unsigned char c;

	for (i = 0; i < len; i++) {
		c = (unsigned char)buf[i];
		if (c == '\r') {
			if (i + 1 >= len || buf[i + 1] != '\n')
				return 0;
		} else if (c == '\n') {
			if (i == 0 || buf[i - 1] != '\r')
				return 0;
		} else if ((c < 0x20 && c != '\t') || c == 0x7f) {
			return 0;
		}
	}
	return 1;
}

static int is_token_char(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return 1;
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
		return 1;
	return c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int name_is(const char *name, size_t nlen, const char *want)
{
	return nlen == strlen(want) && strncasecmp(name, want, nlen) == 0;
}

/* Content-Length dəyərini oxuyur. çox böyük rəqəmlər doyur ki, sonra 413 qaytara bilək */
static int parse_length(const char *s, size_t len, size_t *out)
{
	size_t i, v = 0;

	if (len == 0)
		return -1;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		if (v > (SIZE_MAX - 9) / 10)
			v = SIZE_MAX / 2;
		else
			v = v * 10 + (size_t)(s[i] - '0');
	}
	*out = v;
	return 0;
}

static void trim_value(const char **s, size_t *len)
{
	while (*len > 0 && (**s == ' ' || **s == '\t')) {
		(*s)++;
		(*len)--;
	}
	while (*len > 0 && ((*s)[*len - 1] == ' ' || (*s)[*len - 1] == '\t'))
		(*len)--;
}

static int parse_headers(const char *p, size_t len, http_request_t *req)
{
	size_t pos = 0, llen, nlen, i, vlen;
	const char *line, *eol, *colon, *val;

	while (pos < len) {
		line = p + pos;
		eol = memchr(line, '\r', len - pos);
		if (eol == NULL)
			return HTTP_ERR_BAD;
		llen = (size_t)(eol - line);
		colon = memchr(line, ':', llen);
		if (colon == NULL || colon == line)
			return HTTP_ERR_BAD;
		nlen = (size_t)(colon - line);
		for (i = 0; i < nlen; i++) {
			if (!is_token_char((unsigned char)line[i]))
				return HTTP_ERR_BAD;
		}
		val = colon + 1;
		vlen = llen - nlen - 1;
		trim_value(&val, &vlen);

		if (name_is(line, nlen, "content-length")) {
			if (req->has_content_length)
				return HTTP_ERR_BAD;
			if (parse_length(val, vlen, &req->content_length) < 0)
				return HTTP_ERR_BAD;
			req->has_content_length = 1;
		} else if (name_is(line, nlen, "transfer-encoding")) {
			req->chunked = 1;
		} else if (name_is(line, nlen, "expect")) {
			if (vlen == 12 && strncasecmp(val, "100-continue", 12) == 0)
				req->expect_continue = 1;
		}
		pos += llen + 2;
	}
	return HTTP_OK;
}

static int parse_request_line(const char *buf, size_t line_len,
			      http_request_t *req)
{
	const char *sp1, *sp2;
	size_t mlen, ulen, vlen, i;

	sp1 = memchr(buf, ' ', line_len);
	if (sp1 == NULL)
		return HTTP_ERR_BAD;
	sp2 = memchr(sp1 + 1, ' ', line_len - (size_t)(sp1 + 1 - buf));
	if (sp2 == NULL)
		return HTTP_ERR_BAD;

	mlen = (size_t)(sp1 - buf);
	ulen = (size_t)(sp2 - sp1 - 1);
	vlen = line_len - (size_t)(sp2 + 1 - buf);

	if (mlen == 0 || mlen >= sizeof(req->method))
		return HTTP_ERR_BAD;
	for (i = 0; i < mlen; i++) {
		if (buf[i] < 'A' || buf[i] > 'Z')
			return HTTP_ERR_BAD;
	}
	if (ulen == 0)
		return HTTP_ERR_BAD;
	if (ulen >= sizeof(req->uri))
		return HTTP_ERR_URI_LONG;
	if (vlen != 8 || (memcmp(sp2 + 1, "HTTP/1.1", 8) != 0 &&
			  memcmp(sp2 + 1, "HTTP/1.0", 8) != 0))
		return HTTP_ERR_BAD;

	memcpy(req->method, buf, mlen);
	req->method[mlen] = '\0';
	memcpy(req->uri, sp1 + 1, ulen);
	req->uri[ulen] = '\0';
	memcpy(req->version, sp2 + 1, vlen);
	req->version[vlen] = '\0';
	return HTTP_OK;
}

int http_parse_head(const char *buf, size_t head_len, http_request_t *req)
{
	const char *eol;
	size_t line_len, hdr_len;
	int rc;

	memset(req, 0, sizeof(*req));
	if (head_len < 4 || !head_bytes_ok(buf, head_len))
		return HTTP_ERR_BAD;

	eol = memchr(buf, '\r', head_len);
	if (eol == NULL)
		return HTTP_ERR_BAD;
	line_len = (size_t)(eol - buf);

	rc = parse_request_line(buf, line_len, req);
	if (rc != HTTP_OK)
		return rc;

	/* başlıqlar: sorğu sətrindən sonra, sondakı boş sətirdən əvvəl */
	hdr_len = head_len - 2 - (line_len + 2);
	if (hdr_len >= sizeof(req->headers))
		return HTTP_ERR_HDR_LARGE;
	memcpy(req->headers, buf + line_len + 2, hdr_len);
	req->headers[hdr_len] = '\0';
	req->headers_len = hdr_len;

	return parse_headers(req->headers, hdr_len, req);
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

size_t url_decode(const char *src, size_t len, char *dst, size_t *out_len)
{
	size_t i = 0, o = 0, n = 0;
	int hi, lo, v;
	unsigned char c;

	while (i < len) {
		c = (unsigned char)src[i];
		if (c == '%' && i + 2 < len &&
		    (hi = hexval(src[i + 1])) >= 0 &&
		    (lo = hexval(src[i + 2])) >= 0) {
			v = hi * 16 + lo;
			if (v == 0) {
				/* %00 olduğu kimi qalır, imza qaydası onu tutur */
				dst[o++] = '%';
				dst[o++] = '0';
				dst[o++] = '0';
			} else {
				dst[o++] = (char)v;
				n++;
			}
			i += 3;
		} else if (c == '+' || c == '\0') {
			/* + boşluq olur. xam NUL baytı da boşluğa çevrilir ki, regex sətri erkən bitməsin */
			dst[o++] = ' ';
			i++;
		} else {
			dst[o++] = (char)c;
			i++;
		}
	}
	dst[o] = '\0';
	*out_len = o;
	return n;
}
