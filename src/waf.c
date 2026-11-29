#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "waf.h"

#define RATE_MAX_ENTRIES 100000

waf_t *waf_create(const waf_cfg_t *cfg)
{
	waf_t *w = calloc(1, sizeof(*w));

	if (w == NULL)
		return NULL;
	w->cfg = *cfg;
	return w;
}

void waf_destroy(waf_t *w)
{
	size_t i;
	rate_ent_t *e, *next;

	if (w == NULL)
		return;
	for (i = 0; i < w->nrules; i++) {
		regfree(&w->rules[i].re);
		free(w->rules[i].pattern);
	}
	free(w->rules);
	for (i = 0; i < RATE_BUCKETS; i++) {
		for (e = w->buckets[i]; e != NULL; e = next) {
			next = e->next;
			free(e);
		}
	}
	free(w);
}

/* ---------- qaydaların oxunması ---------- */

static int add_rule(waf_t *w, const char *category, const char *pattern, int lineno)
{
	waf_rule_t *tmp, *r;
	char errbuf[128];
	int rc;

	tmp = realloc(w->rules, (w->nrules + 1) * sizeof(*tmp));
	if (tmp == NULL)
		return -1;
	w->rules = tmp;
	r = &w->rules[w->nrules];
	memset(r, 0, sizeof(*r));
	snprintf(r->category, sizeof(r->category), "%s", category);
	r->pattern = strdup(pattern);
	if (r->pattern == NULL)
		return -1;

	rc = regcomp(&r->re, pattern, REG_EXTENDED | REG_ICASE);
	if (rc != 0) {
		regerror(rc, &r->re, errbuf, sizeof(errbuf));
		fprintf(stderr, "signatures.conf sətir %d: regex xətası: %s\n", lineno, errbuf);
		free(r->pattern);
		return -1;
	}
	w->nrules++;
	return 0;
}

static char *trim(char *s)
{
	char *end;

	while (*s == ' ' || *s == '\t')
		s++;
	end = s + strlen(s);
	while (end > s && (end[-1] == '\n' || end[-1] == '\r' ||
			   end[-1] == ' ' || end[-1] == '\t'))
		end--;
	*end = '\0';
	return s;
}

int waf_load_rules(waf_t *w, const char *path)
{
	FILE *f = fopen(path, "r");
	char line[1024], *p, *sep, *cat, *pat;
	int lineno = 0;
	size_t len;

	if (f == NULL) {
		perror(path);
		return -1;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		lineno++;
		len = strlen(line);
		if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
			fprintf(stderr, "signatures.conf sətir %d çox uzundur\n", lineno);
			fclose(f);
			return -1;
		}
		p = trim(line);
		if (*p == '\0' || *p == '#')
			continue;
		sep = strstr(p, "=>");
		if (sep == NULL) {
			fprintf(stderr, "signatures.conf sətir %d: '=>' tapılmadı\n", lineno);
			fclose(f);
			return -1;
		}
		*sep = '\0';
		cat = trim(p);
		pat = trim(sep + 2);
		if (*cat == '\0' || *pat == '\0') {
			fprintf(stderr, "signatures.conf sətir %d: boş sahə\n", lineno);
			fclose(f);
			return -1;
		}
		if (add_rule(w, cat, pat, lineno) < 0) {
			fclose(f);
			return -1;
		}
	}
	fclose(f);
	return (int)w->nrules;
}

/* ---------- rate limit ---------- */

static unsigned int hash_ip(uint32_t ip)
{
	return (unsigned int)((ip * 2654435761u) % RATE_BUCKETS);
}

static rate_ent_t *get_entry(waf_t *w, uint32_t ip, time_t now)
{
	unsigned int h = hash_ip(ip);
	rate_ent_t *e;

	for (e = w->buckets[h]; e != NULL; e = e->next) {
		if (e->ip == ip)
			return e;
	}
	if (w->nentries >= RATE_MAX_ENTRIES) {
		waf_rate_sweep(w, now);
		if (w->nentries >= RATE_MAX_ENTRIES)
			return NULL;	/* cədvəl doludur, bu IP-ni izləmirik */
	}
	e = calloc(1, sizeof(*e) + sizeof(time_t) * (size_t)w->cfg.rate_limit);
	if (e == NULL)
		return NULL;
	e->ip = ip;
	e->next = w->buckets[h];
	w->buckets[h] = e;
	w->nentries++;
	return e;
}

/*
 * hər IP üçün son N sorğunun vaxtını dairəvi massivdə saxlayırıq.
 * N dolubsa və ən köhnə vaxt hələ pəncərənin içindədirsə, limit keçilib.
 */
int waf_check_rate(waf_t *w, uint32_t ip, time_t now)
{
	int lim = w->cfg.rate_limit;
	rate_ent_t *e;

	if (lim <= 0)
		return RATE_OK;
	e = get_entry(w, ip, now);
	if (e == NULL)
		return RATE_OK;

	if (e->blocked_until != 0) {
		if (now < e->blocked_until)
			return RATE_BLOCKED;
		e->blocked_until = 0;
		e->head = 0;
		e->count = 0;
	}
	if (e->count == lim && now - e->stamps[e->head] < w->cfg.rate_window) {
		e->blocked_until = now + w->cfg.block_secs;
		return RATE_NEWLY_BLOCKED;
	}
	if (e->count < lim) {
		e->stamps[(e->head + e->count) % lim] = now;
		e->count++;
	} else {
		e->stamps[e->head] = now;
		e->head = (e->head + 1) % lim;
	}
	return RATE_OK;
}

void waf_rate_sweep(waf_t *w, time_t now)
{
	int lim = w->cfg.rate_limit;
	size_t b;
	rate_ent_t **pp, *e;
	int stale;

	if (lim <= 0)
		return;
	for (b = 0; b < RATE_BUCKETS; b++) {
		pp = &w->buckets[b];
		while (*pp != NULL) {
			e = *pp;
			if (e->blocked_until != 0)
				stale = now >= e->blocked_until;
			else if (e->count == 0)
				stale = 1;
			else
				stale = now - e->stamps[(e->head + e->count - 1) % lim]
					>= w->cfg.rate_window;
			if (stale) {
				*pp = e->next;
				free(e);
				w->nentries--;
			} else {
				pp = &e->next;
			}
		}
	}
}

/* ---------- yoxlamalar ---------- */

static void set_verdict(waf_verdict_t *v, int status, const char *type,
			const char *where, const char *payload, size_t plen)
{
	v->status = status;
	snprintf(v->type, sizeof(v->type), "%s", type);
	snprintf(v->where, sizeof(v->where), "%s", where);
	if (plen >= sizeof(v->payload))
		plen = sizeof(v->payload) - 1;
	memcpy(v->payload, payload, plen);
	v->payload[plen] = '\0';
}

/* %252e kimi ikiqat kodlanmış hücumlar üçün 3 dəfəyə qədər decode edirik */
static char *decode_all(const char *src, size_t len, size_t *out_len)
{
	char *a = malloc(len + 1), *b = malloc(len + 1), *t;
	size_t cur = 0, n;
	int pass;

	if (a == NULL || b == NULL) {
		free(a);
		free(b);
		return NULL;
	}
	n = url_decode(src, len, a, &cur);
	for (pass = 1; pass < 3 && n > 0; pass++) {
		n = url_decode(a, cur, b, &cur);
		t = a;
		a = b;
		b = t;
	}
	free(b);
	*out_len = cur;
	return a;
}

static int method_allowed(const char *m)
{
	static const char *const ok[] = {
		"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", NULL
	};
	int i;

	for (i = 0; ok[i] != NULL; i++) {
		if (strcmp(m, ok[i]) == 0)
			return 1;
	}
	return 0;
}

/* /internal/... yolu xaricdən gələ bilməz (alert endpoint-i saxtalaşdırmasınlar) */
static int hits_internal(const char *uri)
{
	char path[HTTP_MAX_URI];
	char *dec, *p;
	size_t plen = strcspn(uri, "?#"), dlen, i;
	int hit = 0;

	memcpy(path, uri, plen);
	path[plen] = '\0';
	dec = decode_all(path, plen, &dlen);
	if (dec == NULL)
		return 1;	/* yaddaş yoxdur, təhlükəsiz tərəfdə qalırıq */
	for (i = 0; i < dlen; i++)
		dec[i] = (char)tolower((unsigned char)dec[i]);
	for (p = strstr(dec, "/internal"); p != NULL; p = strstr(p + 1, "/internal")) {
		if (p[9] == '/' || p[9] == '\0') {
			hit = 1;
			break;
		}
	}
	free(dec);
	return hit;
}

void waf_check_head(const waf_t *w, const http_request_t *req, waf_verdict_t *v)
{
	char tmp[64];

	memset(v, 0, sizeof(*v));
	if (!method_allowed(req->method)) {
		set_verdict(v, 405, "Method", "uri", req->method, strlen(req->method));
		return;
	}
	if (req->chunked) {
		set_verdict(v, 411, "Chunked", "headers", "Transfer-Encoding", 17);
		return;
	}
	if (req->has_content_length && req->content_length > w->cfg.max_body) {
		snprintf(tmp, sizeof(tmp), "Content-Length: %zu", req->content_length);
		set_verdict(v, 413, "Size", "headers", tmp, strlen(tmp));
		return;
	}
	if (req->uri[0] != '/' &&
	    !(strcmp(req->uri, "*") == 0 && strcmp(req->method, "OPTIONS") == 0)) {
		set_verdict(v, 400, "Malformed", "uri", req->uri, strlen(req->uri));
		return;
	}
	if (hits_internal(req->uri))
		set_verdict(v, 403, "Internal", "uri", req->uri, strlen(req->uri));
}

static int scan(const waf_t *w, const char *text, const char *where, waf_verdict_t *v)
{
	regmatch_t m[1];
	size_t i;

	for (i = 0; i < w->nrules; i++) {
		if (regexec(&w->rules[i].re, text, 1, m, 0) == 0) {
			set_verdict(v, 403, w->rules[i].category, where,
				    text + m[0].rm_so,
				    (size_t)(m[0].rm_eo - m[0].rm_so));
			return 1;
		}
	}
	return 0;
}

static int scan_part(const waf_t *w, const char *raw, size_t len,
		     const char *where, waf_verdict_t *v)
{
	char *dec;
	size_t dlen;
	int hit;

	if (len == 0)
		return 0;
	dec = decode_all(raw, len, &dlen);
	if (dec == NULL) {
		set_verdict(v, 503, "Error", where, "out of memory", 13);
		return 1;
	}
	hit = scan(w, dec, where, v);
	free(dec);
	return hit;
}

void waf_inspect(const waf_t *w, const http_request_t *req, waf_verdict_t *v)
{
	memset(v, 0, sizeof(*v));
	if (scan_part(w, req->uri, strlen(req->uri), "uri", v))
		return;
	if (scan_part(w, req->headers, req->headers_len, "headers", v))
		return;
	if (req->body != NULL)
		scan_part(w, req->body, req->body_len, "body", v);
}
