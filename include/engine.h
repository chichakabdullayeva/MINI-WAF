/*
 * Detection engine: turns a parsed request into a verdict.
 *
 *   1. collect every inspectable value (path, URI, query/form/JSON/multipart
 *      arguments and names, cookies, headers, raw body, upload file names)
 *   2. normalize each value once (normalize.h)
 *   3. run every enabled rule whose level <= sensitivity against its targets
 *   4. drop matches covered by a false-positive exclusion
 *   5. anomaly scoring: severity weights are summed; a total >= threshold, or
 *      any 'deny' rule, blocks the request when mode = block
 */
#ifndef MINIWAF_ENGINE_H
#define MINIWAF_ENGINE_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include "config.h"
#include "http.h"
#include "rules.h"

#define MAX_MATCHES 16

struct match {
    int rule_id;
    enum category category;
    enum severity severity;
    enum rule_action action;
    int confidence;              /* detector score, 100 for signatures */
    char message[RULE_MSG_MAX];  /* rule message                       */
    char location[96];           /* ARGS:q, HEADER:User-Agent, PATH... */
    char reason[160];            /* specific explanation               */
    char evidence[96];           /* matched fragment (normalized)      */
};

enum verdict { VERDICT_ALLOW = 0, VERDICT_DETECT, VERDICT_BLOCK };

struct inspection {
    enum verdict verdict;
    int anomaly_score;
    int threshold;
    bool denied;                 /* a deny rule matched */
    int status;                  /* response status when blocked */
    enum severity max_severity;
    uint32_t categories;         /* bitmask of enum category */
    struct match matches[MAX_MATCHES];
    size_t nmatches;
    size_t values_inspected;
    char canonical_path[256];
};

struct exclusion {
    int id;
    int rule_id;                 /* 0 = all rules */
    char path_prefix[256];       /* "" = any path */
    char param[128];             /* "" = any location; else argument/header/cookie name */
    char note[160];
    int64_t created_ms;
};

struct engine {
    struct ruleset rules;
    pthread_rwlock_t excl_lock;
    struct exclusion *excl;
    size_t nexcl;
    size_t excl_alloc;
    int next_excl_id;
    char excl_path[600];
};

bool engine_init(struct engine *e, const struct waf_config *cfg, char *err, size_t errlen);
void engine_destroy(struct engine *e);

void engine_inspect_request(struct engine *e, const struct http_request *req, const struct waf_config *cfg,
                            struct inspection *out);

/* Inspects response headers and the first bytes of the body for information leaks. */
void engine_inspect_response(struct engine *e, const char *path, const struct http_response *res,
                             const char *body, size_t body_len, const struct waf_config *cfg,
                             struct inspection *out);

const char *verdict_name(enum verdict v);
int engine_min_confidence(int sensitivity);
enum severity engine_severity_from_confidence(int confidence);

/* False-positive exclusions (thread-safe, persisted to data_dir/exclusions.conf). */
int engine_add_exclusion(struct engine *e, int rule_id, const char *path_prefix, const char *param,
                         const char *note, char *err, size_t errlen);
bool engine_remove_exclusion(struct engine *e, int id);
/* Copies the list; caller frees *out. */
size_t engine_list_exclusions(struct engine *e, struct exclusion **out);

#endif
