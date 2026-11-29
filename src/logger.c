#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "logger.h"

#define QN   64
#define QLEN 2048

static FILE *g_log;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

/* uzaq alert üçün növbə. əsas thread yalnız bura yazır, göndərməni ayrı thread edir */
static char g_q[QN][QLEN];
static size_t g_qhead, g_qcount;
static pthread_mutex_t g_qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_qcond = PTHREAD_COND_INITIALIZER;
static pthread_t g_thr;
static int g_remote_on, g_qstop, g_remote_failing;
static struct sockaddr_in g_remote_addr;

static void stamp(char *buf, size_t n)
{
	time_t now = time(NULL);
	struct tm tm;

	localtime_r(&now, &tm);
	strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tm);
}

/*
 * payload istənilən bayt ola bilər (log faylına yeni sətir salıb saxta
 * qeyd yazmaq cəhdi kimi). ona görə hamısını görünən simvollara çeviririk.
 */
static void escape(char *dst, size_t dstsz, const char *src, int json)
{
	static const char hex[] = "0123456789abcdef";
	size_t o = 0, tl;
	int cut = 0;
	unsigned char c;
	char tmp[8];

	for (; *src; src++) {
		c = (unsigned char)*src;
		if (c == '"' || c == '\\') {
			tmp[0] = '\\';
			tmp[1] = (char)c;
			tl = 2;
		} else if (c >= 0x20 && c < 0x7f) {
			tmp[0] = (char)c;
			tl = 1;
		} else if (json && c >= 0x80) {
			tmp[0] = '?';
			tl = 1;
		} else if (json) {
			memcpy(tmp, "\\u00", 4);
			tmp[4] = hex[c >> 4];
			tmp[5] = hex[c & 15];
			tl = 6;
		} else {
			tmp[0] = '\\';
			tmp[1] = 'x';
			tmp[2] = hex[c >> 4];
			tmp[3] = hex[c & 15];
			tl = 4;
		}
		if (o + tl + 4 >= dstsz) {
			cut = 1;
			break;
		}
		memcpy(dst + o, tmp, tl);
		o += tl;
	}
	if (cut) {
		memcpy(dst + o, "...", 3);
		o += 3;
	}
	dst[o] = '\0';
}

int logger_init(const char *path)
{
	g_log = fopen(path, "a");
	if (g_log == NULL) {
		fprintf(stderr, "log faylı açılmadı (%s): %s\n", path, strerror(errno));
		return -1;
	}
	return 0;
}

void logger_info(const char *fmt, ...)
{
	char ts[32];
	va_list ap;

	stamp(ts, sizeof(ts));
	fprintf(stderr, "[%s] ", ts);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static void remote_enqueue(const char *json)
{
	pthread_mutex_lock(&g_qlock);
	if (g_qcount < QN) {
		snprintf(g_q[(g_qhead + g_qcount) % QN], QLEN, "%s", json);
		g_qcount++;
		pthread_cond_signal(&g_qcond);
	}
	/* növbə doludursa atırıq, hücum vaxtı backend-i boğmaq istəmirik */
	pthread_mutex_unlock(&g_qlock);
}

void logger_alert(const char *ip, const char *type, const char *method,
		  const char *uri, const char *where, const char *payload)
{
	char ts[32], eip[64], etype[96], emeth[48], ewhere[48];
	char euri[512], epay[400];
	char json[QLEN];

	stamp(ts, sizeof(ts));
	escape(eip, sizeof(eip), ip, 0);
	escape(etype, sizeof(etype), type, 0);
	escape(emeth, sizeof(emeth), method, 0);
	escape(ewhere, sizeof(ewhere), where, 0);
	escape(euri, sizeof(euri), uri, 0);
	escape(epay, sizeof(epay), payload, 0);

	pthread_mutex_lock(&g_log_lock);
	if (g_log != NULL) {
		fprintf(g_log, "[%s] [BLOCKED - %s] ip=%s method=%s uri=\"%s\" where=%s payload=\"%s\"\n",
			ts, etype, eip, emeth, euri, ewhere, epay);
		fflush(g_log);
	}
	pthread_mutex_unlock(&g_log_lock);

	fprintf(stderr, "[%s] [BLOCKED - %s] %s %s %s\n", ts, etype, eip, emeth, euri);

	if (g_remote_on) {
		char jt[96], jp[400], ju[512], jw[48], jm[48], ji[64];

		escape(ji, sizeof(ji), ip, 1);
		escape(jt, sizeof(jt), type, 1);
		escape(jm, sizeof(jm), method, 1);
		escape(jw, sizeof(jw), where, 1);
		escape(ju, sizeof(ju), uri, 1);
		escape(jp, sizeof(jp), payload, 1);
		snprintf(json, sizeof(json),
			 "{\"time\":\"%s\",\"ip\":\"%s\",\"type\":\"%s\",\"method\":\"%s\","
			 "\"uri\":\"%s\",\"where\":\"%s\",\"payload\":\"%s\"}",
			 ts, ji, jt, jm, ju, jw, jp);
		remote_enqueue(json);
	}
}

static void remote_send(const char *body)
{
	char req[QLEN + 256], resp[256];
	struct timeval tv = { 1, 0 };
	int fd, n;
	size_t off = 0;
	ssize_t s;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	if (connect(fd, (struct sockaddr *)&g_remote_addr, sizeof(g_remote_addr)) < 0) {
		if (!g_remote_failing)
			logger_info("backend-ə alert göndərilmədi: %s", strerror(errno));
		g_remote_failing = 1;
		close(fd);
		return;
	}
	g_remote_failing = 0;

	n = snprintf(req, sizeof(req),
		     "POST /internal/waf-alert HTTP/1.1\r\n"
		     "Host: 127.0.0.1\r\n"
		     "Content-Type: application/json\r\n"
		     "Content-Length: %zu\r\n"
		     "Connection: close\r\n\r\n%s", strlen(body), body);
	while (n > 0 && off < (size_t)n) {
		s = send(fd, req + off, (size_t)n - off, MSG_NOSIGNAL);
		if (s <= 0)
			break;
		off += (size_t)s;
	}
	/* cavabı oxuyuruq ki, backend tərəf bağlantını səliqəli bağlasın */
	(void)recv(fd, resp, sizeof(resp), 0);
	close(fd);
}

static void *remote_worker(void *arg)
{
	char msg[QLEN];

	(void)arg;
	for (;;) {
		pthread_mutex_lock(&g_qlock);
		while (g_qcount == 0 && !g_qstop)
			pthread_cond_wait(&g_qcond, &g_qlock);
		if (g_qstop) {
			pthread_mutex_unlock(&g_qlock);
			break;
		}
		memcpy(msg, g_q[g_qhead], QLEN);
		g_qhead = (g_qhead + 1) % QN;
		g_qcount--;
		pthread_mutex_unlock(&g_qlock);
		remote_send(msg);
	}
	return NULL;
}

int logger_enable_remote(const struct sockaddr_in *addr)
{
	g_remote_addr = *addr;
	g_qstop = 0;
	if (pthread_create(&g_thr, NULL, remote_worker, NULL) != 0)
		return -1;
	g_remote_on = 1;
	return 0;
}

void logger_close(void)
{
	if (g_remote_on) {
		pthread_mutex_lock(&g_qlock);
		g_qstop = 1;
		pthread_cond_signal(&g_qcond);
		pthread_mutex_unlock(&g_qlock);
		pthread_join(g_thr, NULL);
		g_remote_on = 0;
	}
	if (g_log != NULL) {
		fclose(g_log);
		g_log = NULL;
	}
}
