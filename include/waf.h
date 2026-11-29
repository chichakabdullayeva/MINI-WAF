#ifndef WAF_H
#define WAF_H

#include <regex.h>
#include <stdint.h>
#include <time.h>
#include "http_parser.h"

#define RATE_OK            0
#define RATE_BLOCKED       1	/* artıq bloklanıb */
#define RATE_NEWLY_BLOCKED 2	/* limit indicə keçildi */

typedef struct {
	int rate_limit;		/* pəncərə ərzində icazə verilən sorğu sayı */
	int rate_window;	/* saniyə */
	int block_secs;		/* limit keçilsə neçə saniyə bloklanır */
	size_t max_body;	/* Content-Length üçün yuxarı hədd */
} waf_cfg_t;

typedef struct {
	int status;		/* 0 = keçə bilər, əks halda cavab kodu */
	char type[32];		/* SQLi, XSS, PathTraversal, Method... */
	char where[16];		/* uri / headers / body */
	char payload[160];
} waf_verdict_t;

typedef struct {
	char category[32];
	char *pattern;
	regex_t re;
} waf_rule_t;

typedef struct rate_ent {
	uint32_t ip;
	time_t blocked_until;
	int head;
	int count;
	struct rate_ent *next;
	time_t stamps[];
} rate_ent_t;

#define RATE_BUCKETS 4096

typedef struct {
	waf_cfg_t cfg;
	waf_rule_t *rules;
	size_t nrules;
	rate_ent_t *buckets[RATE_BUCKETS];
	size_t nentries;
} waf_t;

waf_t *waf_create(const waf_cfg_t *cfg);
void waf_destroy(waf_t *w);

/* rules/signatures.conf oxuyur. neçə qayda yükləndiyini qaytarır, xəta olsa -1 */
int waf_load_rules(waf_t *w, const char *path);

int waf_check_rate(waf_t *w, uint32_t ip, time_t now);
void waf_rate_sweep(waf_t *w, time_t now);

/* başlıq gələn kimi edilən yoxlamalar: metod, ölçü, uri forması, /internal */
void waf_check_head(const waf_t *w, const http_request_t *req, waf_verdict_t *v);

/* tam sorğu gələndən sonra imza yoxlaması (uri + başlıqlar + body) */
void waf_inspect(const waf_t *w, const http_request_t *req, waf_verdict_t *v);

#endif
