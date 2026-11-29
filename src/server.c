#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include "http_parser.h"
#include "logger.h"
#include "proxy.h"
#include "server.h"
#include "waf.h"

#define MAX_EVENTS  256
#define RELAY_CHUNK 16384
#define DRAIN_LIMIT (1024 * 1024)
#define DRAIN_SECS  2

enum { TAG_LISTEN, TAG_CLIENT, TAG_BACKEND };

typedef enum {
	S_READ,		/* müştərinin sorğusunu oxuyuruq */
	S_CONNECT,	/* backend-ə qoşulur */
	S_SEND_BACK,	/* sorğunu backend-ə yazırıq */
	S_RELAY,	/* backend cavabını müştəriyə ötürürük */
	S_ERR_SEND,	/* xəta cavabını müştəriyə yazırıq */
	S_DRAIN		/* cavab bitdi, müştərinin bağlamasını gözləyirik */
} cstate_t;

struct conn;
typedef struct {
	int kind;
	struct conn *conn;
} ep_tag_t;

typedef struct conn {
	ep_tag_t ctag, btag;
	int cfd, bfd;
	cstate_t state;
	char ip[INET_ADDRSTRLEN];
	uint32_t ip_raw;
	time_t deadline;

	char *in;		/* müştəridən gələn xam sorğu */
	size_t in_len, in_cap;
	size_t hdr_len, total_len;
	int head_done;

	char *fwd;		/* backend-ə gedən sorğu */
	size_t fwd_len, fwd_off;

	char *out;		/* müştəriyə yazılmağı gözləyən data */
	size_t out_len, out_off;

	size_t drained;
	int got_resp;
	int dead;
	struct conn *prev, *next;
} conn_t;

static struct {
	int ep, lfd;
	const server_cfg_t *cfg;
	waf_t *waf;
	conn_t *head;
	conn_t *dead;
	int nconns;
	time_t now;
	ep_tag_t ltag;
} g_srv;

static void ep_ctl(int op, int fd, uint32_t events, ep_tag_t *tag)
{
	struct epoll_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.events = events;
	ev.data.ptr = tag;
	epoll_ctl(g_srv.ep, op, fd, &ev);
}

static void set_client_events(conn_t *c, uint32_t events)
{
	ep_ctl(EPOLL_CTL_MOD, c->cfd, events, &c->ctag);
}

static void set_backend_events(conn_t *c, uint32_t events)
{
	if (c->bfd >= 0)
		ep_ctl(EPOLL_CTL_MOD, c->bfd, events, &c->btag);
}

/* ---------- bağlantının yaranması və bağlanması ---------- */

static conn_t *conn_new(int fd, const struct sockaddr_in *sa)
{
	conn_t *c = calloc(1, sizeof(*c));

	if (c == NULL)
		return NULL;
	c->cfd = fd;
	c->bfd = -1;
	c->state = S_READ;
	c->ctag.kind = TAG_CLIENT;
	c->ctag.conn = c;
	c->btag.kind = TAG_BACKEND;
	c->btag.conn = c;
	inet_ntop(AF_INET, &sa->sin_addr, c->ip, sizeof(c->ip));
	c->ip_raw = sa->sin_addr.s_addr;
	c->deadline = g_srv.now + g_srv.cfg->idle_timeout;

	c->next = g_srv.head;
	if (g_srv.head != NULL)
		g_srv.head->prev = c;
	g_srv.head = c;
	g_srv.nconns++;

	ep_ctl(EPOLL_CTL_ADD, fd, EPOLLIN, &c->ctag);
	return c;
}

static void close_backend(conn_t *c)
{
	if (c->bfd >= 0) {
		close(c->bfd);	/* close epoll-dan da çıxarır */
		c->bfd = -1;
	}
}

static void drop_buffers(conn_t *c)
{
	free(c->in);
	free(c->fwd);
	free(c->out);
	c->in = c->fwd = c->out = NULL;
	c->in_len = c->in_cap = 0;
	c->fwd_len = c->fwd_off = 0;
	c->out_len = c->out_off = 0;
}

/*
 * burda free etmirik, çünki eyni epoll_wait nəticəsində bu conn üçün başqa
 * hadisə də gələ bilər. dead siyahısına qoyub dövrün sonunda təmizləyirik.
 */
static void conn_close(conn_t *c)
{
	if (c->dead)
		return;
	c->dead = 1;
	close(c->cfd);
	close_backend(c);
	drop_buffers(c);

	if (c->prev != NULL)
		c->prev->next = c->next;
	else
		g_srv.head = c->next;
	if (c->next != NULL)
		c->next->prev = c->prev;
	g_srv.nconns--;

	c->prev = NULL;
	c->next = g_srv.dead;
	g_srv.dead = c;
}

static void reap_dead(void)
{
	conn_t *c, *next;

	for (c = g_srv.dead; c != NULL; c = next) {
		next = c->next;
		free(c);
	}
	g_srv.dead = NULL;
}

/* ---------- müştəriyə yazmaq ---------- */

/* 1 = hamısı getdi, 0 = hələ qalıb, -1 = xəta */
static int flush_out(conn_t *c)
{
	ssize_t n;

	while (c->out_off < c->out_len) {
		n = send(c->cfd, c->out + c->out_off, c->out_len - c->out_off,
			 MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			return -1;
		}
		c->out_off += (size_t)n;
		c->deadline = g_srv.now + g_srv.cfg->idle_timeout;
	}
	free(c->out);
	c->out = NULL;
	c->out_len = c->out_off = 0;
	return 1;
}

/* cavab tam getdi: yazma tərəfini bağlayıb müştərinin bağlamasını gözləyirik */
static void finish_conn(conn_t *c)
{
	close_backend(c);
	drop_buffers(c);
	shutdown(c->cfd, SHUT_WR);
	c->state = S_DRAIN;
	c->drained = 0;
	c->deadline = g_srv.now + DRAIN_SECS;
	set_client_events(c, EPOLLIN);
}

static void after_err_flush(conn_t *c)
{
	int r = flush_out(c);

	if (r < 0) {
		conn_close(c);
		return;
	}
	if (r == 0) {
		set_client_events(c, EPOLLOUT);
		return;
	}
	finish_conn(c);
}

static const char *reason(int status)
{
	switch (status) {
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 405: return "Method Not Allowed";
	case 411: return "Length Required";
	case 413: return "Payload Too Large";
	case 414: return "URI Too Long";
	case 429: return "Too Many Requests";
	case 431: return "Request Header Fields Too Large";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	case 504: return "Gateway Timeout";
	default: return "Error";
	}
}

static void send_error(conn_t *c, int status)
{
	char body[128], extra[96] = "";
	char *resp;
	int bl, hl;

	close_backend(c);
	drop_buffers(c);

	if (status >= 500)
		bl = snprintf(body, sizeof(body), "%d %s\n", status, reason(status));
	else
		bl = snprintf(body, sizeof(body), "%d %s - blocked by mini-waf\n",
			      status, reason(status));
	if (status == 429)
		snprintf(extra, sizeof(extra), "Retry-After: 60\r\n");
	else if (status == 405)
		snprintf(extra, sizeof(extra),
			 "Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS\r\n");

	resp = malloc(512 + (size_t)bl);
	if (resp == NULL) {
		conn_close(c);
		return;
	}
	hl = snprintf(resp, 512,
		      "HTTP/1.1 %d %s\r\n"
		      "Content-Type: text/plain; charset=utf-8\r\n"
		      "Content-Length: %d\r\n"
		      "%s"
		      "Connection: close\r\n\r\n",
		      status, reason(status), bl, extra);
	memcpy(resp + hl, body, (size_t)bl);

	c->out = resp;
	c->out_len = (size_t)hl + (size_t)bl;
	c->out_off = 0;
	c->state = S_ERR_SEND;
	c->deadline = g_srv.now + g_srv.cfg->idle_timeout;
	after_err_flush(c);
}

static void reject(conn_t *c, const http_request_t *req, const waf_verdict_t *v)
{
	logger_alert(c->ip, v->type, req ? req->method : "-", req ? req->uri : "-",
		     v->where, v->payload);
	send_error(c, v->status);
}

/* parse olunmayan sorğular üçün: sorğu sətrinin başlanğıcını log-a yazırıq */
static void reject_raw(conn_t *c, int status, const char *type)
{
	char line[128];
	size_t n = c->in_len < c->hdr_len || c->hdr_len == 0 ? c->in_len : c->hdr_len;
	const char *eol = memchr(c->in, '\r', n);

	if (eol != NULL)
		n = (size_t)(eol - c->in);
	if (n >= sizeof(line))
		n = sizeof(line) - 1;
	memcpy(line, c->in, n);
	line[n] = '\0';
	logger_alert(c->ip, type, "-", "-", "request-line", line);
	send_error(c, status);
}

/* ---------- sorğunun emalı ---------- */

/* başlıqlar gələn kimi bir dəfə çağırılır. 1 = davam, 0 = rədd edildi */
static int process_head(conn_t *c)
{
	http_request_t req;
	waf_verdict_t v;
	int rc, rl;

	rl = waf_check_rate(g_srv.waf, c->ip_raw, g_srv.now);
	if (rl != RATE_OK) {
		/* hər 429-u yazsaq log şişər, ona görə yalnız blok başlayanda yazırıq */
		if (rl == RATE_NEWLY_BLOCKED)
			logger_alert(c->ip, "RateLimit", "-", "-", "ip",
				     "rate limit exceeded");
		send_error(c, 429);
		return 0;
	}

	rc = http_parse_head(c->in, c->hdr_len, &req);
	if (rc == HTTP_ERR_URI_LONG) {
		reject_raw(c, 414, "URISize");
		return 0;
	}
	if (rc == HTTP_ERR_HDR_LARGE) {
		reject_raw(c, 431, "HeaderSize");
		return 0;
	}
	if (rc != HTTP_OK) {
		reject_raw(c, 400, "Malformed");
		return 0;
	}

	waf_check_head(g_srv.waf, &req, &v);
	if (v.status != 0) {
		reject(c, &req, &v);
		return 0;
	}

	c->total_len = c->hdr_len + (req.has_content_length ? req.content_length : 0);
	c->head_done = 1;
	c->deadline = g_srv.now + g_srv.cfg->idle_timeout;

	if (req.expect_continue && c->in_len < c->total_len)
		(void)send(c->cfd, "HTTP/1.1 100 Continue\r\n\r\n", 25, MSG_NOSIGNAL);
	return 1;
}

/* sorğu tam gəlib: imzaları yoxla, təmizdirsə backend-ə yolla */
static void process_request(conn_t *c)
{
	http_request_t req;
	waf_verdict_t v;
	char *fwd;
	size_t flen;

	if (http_parse_head(c->in, c->hdr_len, &req) != HTTP_OK) {
		send_error(c, 400);
		return;
	}
	req.body = c->in + c->hdr_len;
	req.body_len = c->total_len - c->hdr_len;

	waf_inspect(g_srv.waf, &req, &v);
	if (v.status != 0) {
		reject(c, &req, &v);
		return;
	}

	fwd = proxy_build_request(&req, c->ip, &flen);
	if (fwd == NULL) {
		send_error(c, 503);
		return;
	}
	free(c->in);
	c->in = NULL;
	c->in_len = c->in_cap = 0;
	c->fwd = fwd;
	c->fwd_len = flen;
	c->fwd_off = 0;

	c->bfd = proxy_connect(&g_srv.cfg->backend);
	if (c->bfd < 0) {
		send_error(c, 502);
		return;
	}
	c->state = S_CONNECT;
	c->deadline = g_srv.now + g_srv.cfg->idle_timeout;
	ep_ctl(EPOLL_CTL_ADD, c->bfd, EPOLLOUT, &c->btag);
	set_client_events(c, 0);
}

static void try_process(conn_t *c)
{
	size_t he;

	if (!c->head_done) {
		he = http_find_head_end(c->in, c->in_len);
		if (he == 0) {
			if (c->in_len >= HTTP_MAX_HEAD)
				reject_raw(c, 431, "HeaderSize");
			return;
		}
		c->hdr_len = he;
		if (!process_head(c))
			return;
	}
	if (c->state == S_READ && c->in_len >= c->total_len)
		process_request(c);
}

/* ---------- müştəri hadisələri ---------- */

static void drain_read(conn_t *c)
{
	char buf[4096];
	ssize_t n = recv(c->cfd, buf, sizeof(buf), 0);

	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
		conn_close(c);
		return;
	}
	if (n > 0) {
		c->drained += (size_t)n;
		if (c->drained > DRAIN_LIMIT)
			conn_close(c);
	}
}

static int grow_input(conn_t *c, size_t limit)
{
	size_t ncap;
	char *t;

	if (c->in_cap > c->in_len)
		return 0;
	ncap = c->in_cap ? c->in_cap * 2 : 2048;
	if (ncap > limit)
		ncap = limit;
	if (ncap <= c->in_cap)
		return -1;
	t = realloc(c->in, ncap);
	if (t == NULL)
		return -1;
	c->in = t;
	c->in_cap = ncap;
	return 0;
}

static void client_read(conn_t *c)
{
	size_t limit, room;
	ssize_t n;

	if (c->state == S_DRAIN) {
		drain_read(c);
		return;
	}
	if (c->state != S_READ)
		return;

	limit = c->head_done ? c->total_len : HTTP_MAX_HEAD;
	if (c->in_len >= limit)
		return;
	if (grow_input(c, limit) < 0) {
		send_error(c, 503);
		return;
	}
	room = limit - c->in_len;
	if (room > c->in_cap - c->in_len)
		room = c->in_cap - c->in_len;

	n = recv(c->cfd, c->in + c->in_len, room, 0);
	if (n == 0) {
		conn_close(c);
		return;
	}
	if (n < 0) {
		if (errno != EAGAIN && errno != EINTR)
			conn_close(c);
		return;
	}
	c->in_len += (size_t)n;
	if (c->head_done)
		c->deadline = g_srv.now + g_srv.cfg->idle_timeout;
	try_process(c);
}

static void relay_flush(conn_t *c)
{
	int r = flush_out(c);

	if (r < 0) {
		conn_close(c);
		return;
	}
	if (r == 0)
		return;
	/* hamısı getdi, backend-dən oxumağa davam */
	set_client_events(c, 0);
	set_backend_events(c, EPOLLIN);
}

static void on_client(conn_t *c, uint32_t ev)
{
	if (ev & EPOLLERR) {
		conn_close(c);
		return;
	}
	if ((ev & EPOLLHUP) && c->state != S_READ) {
		conn_close(c);
		return;
	}
	if (ev & EPOLLOUT) {
		if (c->state == S_ERR_SEND)
			after_err_flush(c);
		else if (c->state == S_RELAY)
			relay_flush(c);
		if (c->dead)
			return;
	}
	if (ev & (EPOLLIN | EPOLLHUP))
		client_read(c);
}

/* ---------- backend hadisələri ---------- */

static void backend_fail(conn_t *c)
{
	if (c->state == S_RELAY && c->got_resp)
		conn_close(c);	/* cavabın yarısı getmişdi, düzgün status artıq yoxdur */
	else
		send_error(c, 502);
}

static void backend_send(conn_t *c)
{
	ssize_t n;

	while (c->fwd_off < c->fwd_len) {
		n = send(c->bfd, c->fwd + c->fwd_off, c->fwd_len - c->fwd_off,
			 MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			backend_fail(c);
			return;
		}
		c->fwd_off += (size_t)n;
		c->deadline = g_srv.now + g_srv.cfg->idle_timeout;
	}
	free(c->fwd);
	c->fwd = NULL;
	c->state = S_RELAY;
	set_backend_events(c, EPOLLIN);
}

static void relay_read(conn_t *c)
{
	char buf[RELAY_CHUNK];
	ssize_t n, s;
	size_t rest;

	n = recv(c->bfd, buf, sizeof(buf), 0);
	if (n < 0) {
		if (errno == EAGAIN || errno == EINTR)
			return;
		n = 0;		/* reset olub, bağlanma kimi qəbul edirik */
	}
	if (n == 0) {
		if (!c->got_resp)
			send_error(c, 502);
		else
			finish_conn(c);
		return;
	}
	c->got_resp = 1;
	c->deadline = g_srv.now + g_srv.cfg->idle_timeout;

	s = send(c->cfd, buf, (size_t)n, MSG_NOSIGNAL);
	if (s < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			conn_close(c);
			return;
		}
		s = 0;
	}
	if (s < n) {
		/* müştəri yavaşdır: qalanını saxla, o oxuyana qədər backend-dən götürmə */
		rest = (size_t)(n - s);
		c->out = malloc(rest);
		if (c->out == NULL) {
			conn_close(c);
			return;
		}
		memcpy(c->out, buf + s, rest);
		c->out_len = rest;
		c->out_off = 0;
		set_backend_events(c, 0);
		set_client_events(c, EPOLLOUT);
	}
}

static void on_backend(conn_t *c, uint32_t ev)
{
	int err = 0;
	socklen_t el = sizeof(err);

	if (c->bfd < 0)
		return;

	if (c->state == S_CONNECT) {
		if (getsockopt(c->bfd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0 ||
		    (!(ev & EPOLLOUT) && (ev & (EPOLLERR | EPOLLHUP)))) {
			send_error(c, 502);
			return;
		}
		c->state = S_SEND_BACK;
	}
	if (c->state == S_SEND_BACK) {
		backend_send(c);
		return;
	}
	if (c->state == S_RELAY && (ev & (EPOLLIN | EPOLLHUP | EPOLLERR)))
		relay_read(c);
}

/* ---------- accept, timeout, əsas dövr ---------- */

static void on_listen(void)
{
	struct sockaddr_in sa;
	socklen_t sl;
	int fd, one = 1;

	for (;;) {
		sl = sizeof(sa);
		fd = accept4(g_srv.lfd, (struct sockaddr *)&sa, &sl,
			     SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (fd < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (g_srv.nconns >= g_srv.cfg->max_conns) {
			close(fd);
			continue;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		if (conn_new(fd, &sa) == NULL)
			close(fd);
	}
}

static void sweep_timeouts(void)
{
	conn_t *c, *next;

	for (c = g_srv.head; c != NULL; c = next) {
		next = c->next;
		if (g_srv.now < c->deadline)
			continue;
		switch (c->state) {
		case S_CONNECT:
		case S_SEND_BACK:
			send_error(c, 504);
			break;
		case S_RELAY:
			if (c->got_resp)
				conn_close(c);
			else
				send_error(c, 504);
			break;
		default:
			conn_close(c);
		}
	}
}

static int open_listener(int port)
{
	struct sockaddr_in sa;
	int fd, one = 1;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons((uint16_t)port);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 1024) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* hər bağlantı 2 fd işlədə bilər, limiti buna görə hesablayırıq */
static int fit_max_conns(int wanted)
{
	struct rlimit rl;
	int cap;

	if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
		if (rl.rlim_cur < rl.rlim_max) {
			rl.rlim_cur = rl.rlim_max;
			setrlimit(RLIMIT_NOFILE, &rl);
			getrlimit(RLIMIT_NOFILE, &rl);
		}
		cap = ((int)(rl.rlim_cur > 1000000 ? 1000000 : rl.rlim_cur) - 32) / 2;
		if (cap < 16)
			cap = 16;
		if (wanted > cap) {
			logger_info("fd limiti kiçikdir, max bağlantı %d-ə endirildi", cap);
			return cap;
		}
	}
	return wanted;
}

static void shutdown_all(void)
{
	while (g_srv.head != NULL)
		conn_close(g_srv.head);
	reap_dead();
	if (g_srv.lfd >= 0)
		close(g_srv.lfd);
	if (g_srv.ep >= 0)
		close(g_srv.ep);
}

int server_run(const server_cfg_t *cfg, waf_t *waf)
{
	struct epoll_event evs[MAX_EVENTS];
	server_cfg_t local = *cfg;
	time_t last_tick, last_rate_sweep;
	ep_tag_t *tag;
	int i, n;

	memset(&g_srv, 0, sizeof(g_srv));
	local.max_conns = fit_max_conns(cfg->max_conns);
	g_srv.cfg = &local;
	g_srv.waf = waf;
	g_srv.now = time(NULL);
	g_srv.ep = -1;
	g_srv.lfd = open_listener(cfg->listen_port);
	if (g_srv.lfd < 0) {
		logger_info("%d portu açılmadı: %s", cfg->listen_port, strerror(errno));
		return -1;
	}
	g_srv.ep = epoll_create1(EPOLL_CLOEXEC);
	if (g_srv.ep < 0) {
		logger_info("epoll_create1 xətası: %s", strerror(errno));
		shutdown_all();
		return -1;
	}
	g_srv.ltag.kind = TAG_LISTEN;
	g_srv.ltag.conn = NULL;
	ep_ctl(EPOLL_CTL_ADD, g_srv.lfd, EPOLLIN, &g_srv.ltag);

	logger_info("dinləyirəm: %d, max bağlantı: %d", cfg->listen_port, local.max_conns);
	last_tick = last_rate_sweep = g_srv.now;

	while (!g_stop) {
		n = epoll_wait(g_srv.ep, evs, MAX_EVENTS, 1000);
		g_srv.now = time(NULL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			logger_info("epoll_wait xətası: %s", strerror(errno));
			break;
		}
		for (i = 0; i < n; i++) {
			tag = evs[i].data.ptr;
			if (tag->kind == TAG_LISTEN) {
				on_listen();
			} else if (!tag->conn->dead) {
				if (tag->kind == TAG_CLIENT)
					on_client(tag->conn, evs[i].events);
				else
					on_backend(tag->conn, evs[i].events);
			}
		}
		reap_dead();

		if (g_srv.now != last_tick) {
			last_tick = g_srv.now;
			sweep_timeouts();
			reap_dead();
		}
		if (g_srv.now - last_rate_sweep >= 30) {
			last_rate_sweep = g_srv.now;
			waf_rate_sweep(waf, g_srv.now);
		}
	}
	shutdown_all();
	return 0;
}
