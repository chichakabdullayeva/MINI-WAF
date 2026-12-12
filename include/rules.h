/*
 * Security rules.
 *
 * Rules live in a plain text file, one per line, '|' separated:
 *
 *   id | category | severity | level | action | targets | operator | argument | message
 *
 *   severity  low | medium | high | critical | auto (detectors: from confidence)
 *   level     1-4, the rule runs when the configured sensitivity >= level
 *   action    score (anomaly scoring) | deny (block on match) | log (record only)
 *   targets   comma list of PATH, URI, ARGS, QUERY_ARGS, BODY_ARGS, ARGS_NAMES,
 *             BODY, COOKIES, HEADERS, HEADER:<name>, FILES, RESPONSE_BODY, RESPONSE_HEADERS, REQUEST
 *   operator  detect (argument = sqli|xss|traversal|lfi|rfi|cmdi|ssrf)
 *             builtin (argument = name of a protocol/policy check)
 *             regex (POSIX ERE, case-insensitive) | contains | pm (comma separated phrases)
 *
 * Built-in rules come from the rules file; custom rules (id >= 100000) are
 * created at run time and persisted under the data directory together with
 * per-rule enable/disable state.
 */
#ifndef MINIWAF_RULES_H
#define MINIWAF_RULES_H

#include <pthread.h>
#include <regex.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>

#include "detect.h"
#include "strbuf.h"

enum severity { SEV_NONE = 0, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL, SEV_AUTO };

enum rule_action { ACT_SCORE = 0, ACT_DENY, ACT_LOG };

enum rule_op { OP_DETECT = 0, OP_BUILTIN, OP_REGEX, OP_CONTAINS, OP_PM };

/* target bits */
#define TGT_PATH             (1u << 0)
#define TGT_URI              (1u << 1)
#define TGT_QUERY_ARGS       (1u << 2)
#define TGT_BODY_ARGS        (1u << 3)
#define TGT_ARGS_NAMES       (1u << 4)
#define TGT_BODY             (1u << 5)
#define TGT_COOKIES          (1u << 6)
#define TGT_HEADERS          (1u << 7)
#define TGT_HEADER           (1u << 8)  /* one named header */
#define TGT_RESPONSE_BODY    (1u << 9)
#define TGT_RESPONSE_HEADERS (1u << 10)
#define TGT_REQUEST          (1u << 11) /* whole-request builtin checks */
#define TGT_FILES            (1u << 12) /* multipart upload file names */
#define TGT_ARGS             (TGT_QUERY_ARGS | TGT_BODY_ARGS)

/* Attack categories (bitmask so a request can carry several). */
enum category {
    CAT_SQLI = 0, CAT_XSS, CAT_TRAVERSAL, CAT_LFI, CAT_RFI, CAT_CMDI, CAT_SSRF, CAT_SMUGGLING,
    CAT_PROTOCOL, CAT_EVASION, CAT_SCANNER, CAT_XXE, CAT_POLICY, CAT_RATELIMIT, CAT_IPBLOCK,
    CAT_INFOLEAK, CAT_CORRELATION, CAT_CUSTOM, CAT__COUNT
};

#define CUSTOM_RULE_ID_MIN 100000
#define RULE_MSG_MAX 160
#define RULE_ARG_MAX 1024

typedef int (*detector_fn)(const char *, size_t, const struct det_ctx *, struct det_result *);

struct waf_rule {
    int id;
    enum category category;
    enum severity severity;
    int level;
    enum rule_action action;
    unsigned targets;
    char header[160];            /* for TGT_HEADER: comma separated header names */
    enum rule_op op;
    char arg[RULE_ARG_MAX];
    char message[RULE_MSG_MAX];
    bool enabled;
    bool custom;

    /* compiled forms */
    detector_fn detector;
    int builtin;                 /* index into the builtin table */
    regex_t re;
    bool re_compiled;
    char **phrases;
    size_t nphrases;

    atomic_ulong hits;
};

struct ruleset {
    struct waf_rule **rules;
    size_t count;
    size_t alloc;
    pthread_rwlock_t lock;
    char custom_path[600];
    char state_path[600];
};

const char *severity_name(enum severity s);
bool severity_parse(const char *s, enum severity *out);
int severity_weight(enum severity s);
const char *category_name(enum category c);
bool category_parse(const char *s, enum category *out);
const char *action_name(enum rule_action a);
const char *op_name(enum rule_op op);

/*
 * Parses one rule line. Returns NULL with an explanation in err for invalid
 * input (also used to validate rules submitted through the admin API).
 */
struct waf_rule *rule_parse_line(const char *line, char *err, size_t errlen);
struct waf_rule *rule_create(int id, const char *category, const char *severity, int level,
                             const char *action, const char *targets, const char *op,
                             const char *arg, const char *message, char *err, size_t errlen);
void rule_free(struct waf_rule *r);
void rule_format_line(const struct waf_rule *r, strbuf *out);
void rule_targets_format(unsigned targets, const char *header, strbuf *out);
/* Does the rule's HEADER:<name> list include `name` (case-insensitive)? */
bool rule_targets_header(const struct waf_rule *r, const char *name);

int builtin_index(const char *name);
const char *builtin_name(int idx);
size_t builtin_count(void);

void ruleset_init(struct ruleset *rs);
void ruleset_destroy(struct ruleset *rs);
/* Loads built-in rules, then custom rules and saved state from data_dir. */
bool ruleset_load(struct ruleset *rs, const char *rules_file, const char *data_dir, char *err, size_t errlen);

/* All of the following take the write lock internally. */
bool ruleset_set_enabled(struct ruleset *rs, int id, bool enabled);
bool ruleset_add_custom(struct ruleset *rs, struct waf_rule *rule, char *err, size_t errlen);
bool ruleset_remove_custom(struct ruleset *rs, int id, char *err, size_t errlen);
int ruleset_next_custom_id(struct ruleset *rs);
bool ruleset_save(struct ruleset *rs);

/* Caller must hold at least the read lock. */
struct waf_rule *ruleset_find(struct ruleset *rs, int id);

#endif
