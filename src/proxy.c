#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
#include "proxy.h"

int proxy_resolve(const char *host, int port, struct sockaddr_in *out)
{
	struct addrinfo hints, *res;
	char portstr[16];

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(portstr, sizeof(portstr), "%d", port);
	if (getaddrinfo(host, portstr, &hints, &res) != 0 || res == NULL)
		return -1;
	memcpy(out, res->ai_addr, sizeof(*out));
	freeaddrinfo(res);
	return 0;
}

int proxy_connect(const struct sockaddr_in *addr)
{
	int fd, one = 1;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) < 0 &&
	    errno != EINPROGRESS) {
		close(fd);
		return -1;
	}
	return fd;
}

static int hdr_is(const char *line, size_t nlen, const char *name)
{
	return nlen == strlen(name) && strncasecmp(line, name, nlen) == 0;
}

/* backend-ə getməməli başlıqlar: biz özümüz yenisini yazırıq və ya lazım deyil */
static int skip_header(const char *line, size_t nlen)
{
	return hdr_is(line, nlen, "connection") ||
	       hdr_is(line, nlen, "proxy-connection") ||
	       hdr_is(line, nlen, "keep-alive") ||
	       hdr_is(line, nlen, "upgrade") ||
	       hdr_is(line, nlen, "expect") ||
	       hdr_is(line, nlen, "x-forwarded-for") ||
	       hdr_is(line, nlen, "x-real-ip");
}

char *proxy_build_request(const http_request_t *req, const char *client_ip,
			  size_t *out_len)
{
	size_t cap, pos = 0, llen, nlen;
	const char *p, *eol, *colon;
	char *out;
	int n;

	cap = strlen(req->method) + strlen(req->uri) + strlen(req->version) +
	      req->headers_len + strlen(client_ip) + req->body_len + 256;
	out = malloc(cap);
	if (out == NULL)
		return NULL;

	n = snprintf(out, cap, "%s %s %s\r\n", req->method, req->uri, req->version);
	pos = (size_t)n;

	p = req->headers;
	while ((size_t)(p - req->headers) < req->headers_len) {
		eol = strstr(p, "\r\n");
		if (eol == NULL)
			break;
		llen = (size_t)(eol - p);
		colon = memchr(p, ':', llen);
		nlen = colon != NULL ? (size_t)(colon - p) : 0;
		if (!skip_header(p, nlen)) {
			memcpy(out + pos, p, llen);
			pos += llen;
			out[pos++] = '\r';
			out[pos++] = '\n';
		}
		p = eol + 2;
	}

	n = snprintf(out + pos, cap - pos,
		     "X-Forwarded-For: %s\r\nConnection: close\r\n\r\n", client_ip);
	pos += (size_t)n;

	if (req->body_len > 0) {
		memcpy(out + pos, req->body, req->body_len);
		pos += req->body_len;
	}
	*out_len = pos;
	return out;
}
