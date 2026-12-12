#include "rules.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

static const char *const sev_names[] = {"none", "low", "medium", "high", "critical", "auto"};
static const int sev_weights[] = {0, 2, 3, 4, 5, 0};

static const char *const cat_names[CAT__COUNT] = {
    "sqli", "xss", "traversal", "lfi", "rfi", "cmdi", "ssrf", "smuggling", "protocol", "evasion",
    "scanner", "xxe", "policy", "ratelimit", "ipblock", "infoleak", "correlation", "custom",
};

static const char *const builtin_names[] = {
    "method_allowed", "smuggling", "malformed", "missing_host", "encoding_evasion", "arg_limits",
    "path_escape", "prototype_pollution", "param_pollution", "missing_user_agent", "absolute_uri",
    "xxe", "crlf_injection", "bad_host",
};

static const struct {
    const char *name;
    detector_fn fn;
} detectors[] = {
    {"sqli", det_sqli}, {"xss", det_xss}, {"traversal", det_traversal}, {"lfi", det_lfi},
    {"rfi", det_rfi},   {"cmdi", det_cmdi}, {"ssrf", det_ssrf},
};

static const struct {
    const char *name;
    unsigned bit;
} target_names[] = {
    {"PATH", TGT_PATH},           {"URI", TGT_URI},
    {"ARGS", TGT_ARGS},           {"QUERY_ARGS", TGT_QUERY_ARGS},
    {"BODY_ARGS", TGT_BODY_ARGS}, {"ARGS_NAMES", TGT_ARGS_NAMES},
    {"BODY", TGT_BODY},           {"COOKIES", TGT_COOKIES},
    {"HEADERS", TGT_HEADERS},     {"RESPONSE_BODY", TGT_RESPONSE_BODY},
    {"RESPONSE_HEADERS", TGT_RESPONSE_HEADERS},
    {"REQUEST", TGT_REQUEST},           {"FILES", TGT_FILES},
};

const char *severity_name(enum severity s)
{
    return (unsigned)s < ARRAY_LEN(sev_names) ? sev_names[s] : "none";
}

bool severity_parse(const char *s, enum severity *out)
{
    for (size_t i = 1; i < ARRAY_LEN(sev_names); i++) {
        if (str_ieq(s, sev_names[i])) {
            *out = (enum severity)i;
            return true;
        }
    }
    return false;
}

int severity_weight(enum severity s)
{
    return (unsigned)s < ARRAY_LEN(sev_weights) ? sev_weights[s] : 0;
}

const char *category_name(enum category c)
{
    return (unsigned)c < CAT__COUNT ? cat_names[c] : "custom";
}

bool category_parse(const char *s, enum category *out)
{
    for (int i = 0; i < CAT__COUNT; i++) {
        if (str_ieq(s, cat_names[i])) {
            *out = (enum category)i;
            return true;
        }
    }
    return false;
}

const char *action_name(enum rule_action a)
{
    switch (a) {
    case ACT_SCORE: return "score";
    case ACT_DENY: return "deny";
    case ACT_LOG: return "log";
    }
    return "score";
}

const char *op_name(enum rule_op op)
{
    switch (op) {
    case OP_DETECT: return "detect";
    case OP_BUILTIN: return "builtin";
    case OP_REGEX: return "regex";
    case OP_CONTAINS: return "contains";
    case OP_PM: return "pm";
    }
    return "?";
}

int builtin_index(const char *name)
{
    for (size_t i = 0; i < ARRAY_LEN(builtin_names); i++)
        if (strcmp(name, builtin_names[i]) == 0)
            return (int)i;
    return -1;
}

const char *builtin_name(int idx)
{
    return idx >= 0 && (size_t)idx < ARRAY_LEN(builtin_names) ? builtin_names[idx] : "?";
}

size_t builtin_count(void)
{
    return ARRAY_LEN(builtin_names);
}

static bool parse_targets(const char *spec, unsigned *out, char *header, size_t hsz, char *err, size_t errlen)
{
    *out = 0;
    header[0] = '\0';
    char buf[256];
    if (!str_copy(buf, sizeof buf, spec)) {
        snprintf(err, errlen, "targets too long");
        return false;
    }
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        tok = str_trim(tok);
        if (!*tok)
            continue;
        if (strncasecmp(tok, "HEADER:", 7) == 0) {
            const char *h = tok + 7;
            if (!*h) {
                snprintf(err, errlen, "HEADER: requires a header name");
                return false;
            }
            for (const char *p = h; *p; p++)
                if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_') {
                    snprintf(err, errlen, "invalid header name '%s'", h);
                    return false;
                }
            size_t used = strlen(header);
            if (used + strlen(h) + 2 > hsz) {
                snprintf(err, errlen, "too many header targets");
                return false;
            }
            if (used)
                header[used++] = ',';
            str_copy(header + used, hsz - used, h);
            *out |= TGT_HEADER;
            continue;
        }
        bool found = false;
        for (size_t i = 0; i < ARRAY_LEN(target_names); i++) {
            if (str_ieq(tok, target_names[i].name)) {
                *out |= target_names[i].bit;
                found = true;
                break;
            }
        }
        if (!found) {
            snprintf(err, errlen, "unknown target '%s'", tok);
            return false;
        }
    }
    if (*out == 0) {
        snprintf(err, errlen, "at least one target is required");
        return false;
    }
    return true;
}

void rule_targets_format(unsigned targets, const char *header, strbuf *out)
{
    bool first = true;
    /* prefer the ARGS alias when both halves are present */
    if ((targets & TGT_ARGS) == TGT_ARGS) {
        sb_puts(out, "ARGS");
        first = false;
        targets &= ~TGT_ARGS;
    }
    for (size_t i = 0; i < ARRAY_LEN(target_names); i++) {
        unsigned bit = target_names[i].bit;
        if (bit == TGT_ARGS || !(targets & bit))
            continue;
        if (!first)
            sb_putc(out, ',');
        sb_puts(out, target_names[i].name);
        first = false;
    }
    if (targets & TGT_HEADER) {
        const char *p = header;
        while (*p) {
            const char *e = strchr(p, ',');
            size_t n = e ? (size_t)(e - p) : strlen(p);
            if (!first)
                sb_putc(out, ',');
            sb_puts(out, "HEADER:");
            sb_append(out, p, n);
            first = false;
            p += n;
            if (*p == ',')
                p++;
        }
    }
}

bool rule_targets_header(const struct waf_rule *r, const char *name)
{
    if (!(r->targets & TGT_HEADER))
        return false;
    size_t nl = strlen(name);
    const char *p = r->header;
    while (*p) {
        const char *e = strchr(p, ',');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n == nl && strncasecmp(p, name, n) == 0)
            return true;
        p += n;
        if (*p == ',')
            p++;
    }
    return false;
}

void rule_free(struct waf_rule *r)
{
    if (!r)
        return;
    if (r->re_compiled)
        regfree(&r->re);
    for (size_t i = 0; i < r->nphrases; i++)
        free(r->phrases[i]);
    free(r->phrases);
    free(r);
}

static bool compile_rule(struct waf_rule *r, char *err, size_t errlen)
{
    switch (r->op) {
    case OP_DETECT:
        for (size_t i = 0; i < ARRAY_LEN(detectors); i++)
            if (strcmp(r->arg, detectors[i].name) == 0)
                r->detector = detectors[i].fn;
        if (!r->detector) {
            snprintf(err, errlen, "unknown detector '%s'", r->arg);
            return false;
        }
        return true;
    case OP_BUILTIN:
        r->builtin = builtin_index(r->arg);
        if (r->builtin < 0) {
            snprintf(err, errlen, "unknown builtin check '%s'", r->arg);
            return false;
        }
        return true;
    case OP_REGEX: {
        if (!r->arg[0]) {
            snprintf(err, errlen, "regex must not be empty");
            return false;
        }
        int rc = regcomp(&r->re, r->arg, REG_EXTENDED | REG_ICASE | REG_NOSUB);
        if (rc != 0) {
            char msg[128];
            regerror(rc, &r->re, msg, sizeof msg);
            snprintf(err, errlen, "invalid regex: %s", msg);
            return false;
        }
        r->re_compiled = true;
        return true;
    }
    case OP_CONTAINS:
    case OP_PM: {
        char buf[RULE_ARG_MAX];
        str_copy(buf, sizeof buf, r->arg);
        char *save = NULL;
        const char *sep = r->op == OP_PM ? "," : "";
        char *tok = r->op == OP_PM ? strtok_r(buf, sep, &save) : buf;
        while (tok) {
            char *t = str_trim(tok);
            if (*t) {
                char **np = realloc(r->phrases, (r->nphrases + 1) * sizeof *np);
                if (!np)
                    return false;
                r->phrases = np;
                r->phrases[r->nphrases] = str_dup(t);
                if (!r->phrases[r->nphrases])
                    return false;
                str_lower(r->phrases[r->nphrases]);
                r->nphrases++;
            }
            tok = r->op == OP_PM ? strtok_r(NULL, sep, &save) : NULL;
        }
        if (r->nphrases == 0) {
            snprintf(err, errlen, "pattern must not be empty");
            return false;
        }
        return true;
    }
    }
    return false;
}

struct waf_rule *rule_create(int id, const char *category, const char *severity, int level,
                             const char *action, const char *targets, const char *op,
                             const char *arg, const char *message, char *err, size_t errlen)
{
    struct waf_rule *r = calloc(1, sizeof *r);
    if (!r) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    r->id = id;
    r->enabled = true;
    r->builtin = -1;
    atomic_init(&r->hits, 0);

    if (id <= 0) {
        snprintf(err, errlen, "rule id must be positive");
        goto fail;
    }
    if (!category_parse(category, &r->category)) {
        snprintf(err, errlen, "unknown category '%s'", category);
        goto fail;
    }
    if (!severity_parse(severity, &r->severity)) {
        snprintf(err, errlen, "unknown severity '%s'", severity);
        goto fail;
    }
    if (level < 1 || level > 4) {
        snprintf(err, errlen, "level must be 1-4");
        goto fail;
    }
    r->level = level;
    if (str_ieq(action, "score")) r->action = ACT_SCORE;
    else if (str_ieq(action, "deny")) r->action = ACT_DENY;
    else if (str_ieq(action, "log")) r->action = ACT_LOG;
    else {
        snprintf(err, errlen, "unknown action '%s'", action);
        goto fail;
    }
    if (!parse_targets(targets, &r->targets, r->header, sizeof r->header, err, errlen))
        goto fail;
    if (str_ieq(op, "detect")) r->op = OP_DETECT;
    else if (str_ieq(op, "builtin")) r->op = OP_BUILTIN;
    else if (str_ieq(op, "regex")) r->op = OP_REGEX;
    else if (str_ieq(op, "contains")) r->op = OP_CONTAINS;
    else if (str_ieq(op, "pm")) r->op = OP_PM;
    else {
        snprintf(err, errlen, "unknown operator '%s'", op);
        goto fail;
    }
    if (r->severity == SEV_AUTO && r->op != OP_DETECT) {
        snprintf(err, errlen, "severity 'auto' is only valid for detect rules");
        goto fail;
    }
    if (strchr(arg, '|') && r->op != OP_REGEX) {
        snprintf(err, errlen, "'|' is not allowed in the argument");
        goto fail;
    }
    if (!str_copy(r->arg, sizeof r->arg, arg)) {
        snprintf(err, errlen, "argument too long");
        goto fail;
    }
    if (strchr(message, '|') || strchr(message, '\n')) {
        snprintf(err, errlen, "message must not contain '|' or newlines");
        goto fail;
    }
    str_copy(r->message, sizeof r->message, message);
    if (!r->message[0]) {
        snprintf(err, errlen, "message is required");
        goto fail;
    }
    if (!compile_rule(r, err, errlen))
        goto fail;
    return r;
fail:
    rule_free(r);
    return NULL;
}

/*
 * Splits a rule line on '|'. The argument field of regex rules may itself
 * contain '|' (alternation), so the line is split into the first seven
 * fields from the left and the message from the right.
 */
struct waf_rule *rule_parse_line(const char *line, char *err, size_t errlen)
{
    char buf[2048];
    if (!str_copy(buf, sizeof buf, line)) {
        snprintf(err, errlen, "rule line too long");
        return NULL;
    }
    char *fields[9];
    char *p = buf;
    for (int i = 0; i < 7; i++) {
        char *bar = strchr(p, '|');
        if (!bar) {
            snprintf(err, errlen, "expected 9 '|' separated fields");
            return NULL;
        }
        *bar = '\0';
        fields[i] = str_trim(p);
        p = bar + 1;
    }
    char *last = strrchr(p, '|');
    if (!last) {
        snprintf(err, errlen, "expected 9 '|' separated fields");
        return NULL;
    }
    *last = '\0';
    fields[7] = str_trim(p);
    fields[8] = str_trim(last + 1);

    long id, level;
    if (!parse_long(fields[0], 1, 999999999, &id)) {
        snprintf(err, errlen, "invalid rule id '%s'", fields[0]);
        return NULL;
    }
    if (!parse_long(fields[3], 1, 4, &level)) {
        snprintf(err, errlen, "invalid level '%s'", fields[3]);
        return NULL;
    }
    return rule_create((int)id, fields[1], fields[2], (int)level, fields[4], fields[5], fields[6],
                       fields[7], fields[8], err, errlen);
}

void rule_format_line(const struct waf_rule *r, strbuf *out)
{
    sb_printf(out, "%d | %s | %s | %d | %s | ", r->id, category_name(r->category), severity_name(r->severity),
              r->level, action_name(r->action));
    rule_targets_format(r->targets, r->header, out);
    sb_printf(out, " | %s | %s | %s", op_name(r->op), r->arg, r->message);
}

/* ------------------------------------------------------------------ ruleset */

void ruleset_init(struct ruleset *rs)
{
    memset(rs, 0, sizeof *rs);
    pthread_rwlock_init(&rs->lock, NULL);
}

void ruleset_destroy(struct ruleset *rs)
{
    for (size_t i = 0; i < rs->count; i++)
        rule_free(rs->rules[i]);
    free(rs->rules);
    pthread_rwlock_destroy(&rs->lock);
    rs->rules = NULL;
    rs->count = 0;
}

struct waf_rule *ruleset_find(struct ruleset *rs, int id)
{
    for (size_t i = 0; i < rs->count; i++)
        if (rs->rules[i]->id == id)
            return rs->rules[i];
    return NULL;
}

static bool ruleset_append(struct ruleset *rs, struct waf_rule *r, char *err, size_t errlen)
{
    if (ruleset_find(rs, r->id)) {
        snprintf(err, errlen, "duplicate rule id %d", r->id);
        return false;
    }
    if (rs->count == rs->alloc) {
        size_t n = rs->alloc ? rs->alloc * 2 : 64;
        struct waf_rule **nr = realloc(rs->rules, n * sizeof *nr);
        if (!nr) {
            snprintf(err, errlen, "out of memory");
            return false;
        }
        rs->rules = nr;
        rs->alloc = n;
    }
    rs->rules[rs->count++] = r;
    return true;
}

static bool load_rule_file(struct ruleset *rs, const char *path, bool custom, bool required, char *err,
                           size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        if (!required && errno == ENOENT)
            return true;
        snprintf(err, errlen, "cannot open rules file '%s': %s", path, strerror(errno));
        return false;
    }
    char line[2048];
    int lineno = 0;
    bool ok = true;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *s = str_trim(line);
        if (!*s || *s == '#')
            continue;
        char e2[256];
        struct waf_rule *r = rule_parse_line(s, e2, sizeof e2);
        if (!r) {
            snprintf(err, errlen, "%s:%d: %s", path, lineno, e2);
            ok = false;
            break;
        }
        if (custom && r->id < CUSTOM_RULE_ID_MIN) {
            snprintf(err, errlen, "%s:%d: custom rule ids must be >= %d", path, lineno, CUSTOM_RULE_ID_MIN);
            rule_free(r);
            ok = false;
            break;
        }
        if (!custom && r->id >= CUSTOM_RULE_ID_MIN) {
            snprintf(err, errlen, "%s:%d: built-in rule ids must be < %d", path, lineno, CUSTOM_RULE_ID_MIN);
            rule_free(r);
            ok = false;
            break;
        }
        r->custom = custom;
        if (!ruleset_append(rs, r, e2, sizeof e2)) {
            snprintf(err, errlen, "%s:%d: %s", path, lineno, e2);
            rule_free(r);
            ok = false;
            break;
        }
    }
    fclose(f);
    return ok;
}

static void load_state(struct ruleset *rs)
{
    FILE *f = fopen(rs->state_path, "r");
    if (!f)
        return;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        long id, en;
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = '\0';
        if (!parse_long(str_trim(line), 1, 999999999, &id) || !parse_long(str_trim(eq + 1), 0, 1, &en))
            continue;
        struct waf_rule *r = ruleset_find(rs, (int)id);
        if (r)
            r->enabled = en != 0;
    }
    fclose(f);
}

bool ruleset_load(struct ruleset *rs, const char *rules_file, const char *data_dir, char *err, size_t errlen)
{
    snprintf(rs->custom_path, sizeof rs->custom_path, "%s/custom.rules", data_dir);
    snprintf(rs->state_path, sizeof rs->state_path, "%s/rule_state.conf", data_dir);
    pthread_rwlock_wrlock(&rs->lock);
    bool ok = load_rule_file(rs, rules_file, false, true, err, errlen) &&
              load_rule_file(rs, rs->custom_path, true, false, err, errlen);
    if (ok)
        load_state(rs);
    pthread_rwlock_unlock(&rs->lock);
    return ok;
}

/* Writes a file atomically: temp file + rename. */
static bool write_atomic(const char *path, const strbuf *content)
{
    char tmp[700];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        log_error("cannot write %s: %s", tmp, strerror(errno));
        return false;
    }
    bool ok = fwrite(sb_str(content), 1, content->len, f) == content->len;
    ok = (fflush(f) == 0) && ok;
    ok = (fsync(fileno(f)) == 0) && ok;
    ok = (fclose(f) == 0) && ok;
    if (ok && rename(tmp, path) != 0) {
        log_error("cannot rename %s: %s", tmp, strerror(errno));
        ok = false;
    }
    if (!ok)
        unlink(tmp);
    return ok;
}

/* Caller holds the lock. */
static bool save_locked(struct ruleset *rs)
{
    strbuf custom, state;
    sb_init(&custom, 0);
    sb_init(&state, 0);
    sb_puts(&custom, "# Custom rules managed by the Mini WAF admin API. Format: see rules/default.rules\n");
    sb_puts(&state, "# Rule enable/disable overrides (rule_id=1|0), managed by the admin API\n");
    for (size_t i = 0; i < rs->count; i++) {
        struct waf_rule *r = rs->rules[i];
        if (r->custom) {
            rule_format_line(r, &custom);
            sb_putc(&custom, '\n');
        }
        sb_printf(&state, "%d=%d\n", r->id, r->enabled ? 1 : 0);
    }
    bool ok = sb_ok(&custom) && sb_ok(&state) && write_atomic(rs->custom_path, &custom) &&
              write_atomic(rs->state_path, &state);
    sb_free(&custom);
    sb_free(&state);
    return ok;
}

bool ruleset_save(struct ruleset *rs)
{
    pthread_rwlock_rdlock(&rs->lock);
    bool ok = save_locked(rs);
    pthread_rwlock_unlock(&rs->lock);
    return ok;
}

bool ruleset_set_enabled(struct ruleset *rs, int id, bool enabled)
{
    pthread_rwlock_wrlock(&rs->lock);
    struct waf_rule *r = ruleset_find(rs, id);
    if (r) {
        r->enabled = enabled;
        save_locked(rs);
    }
    pthread_rwlock_unlock(&rs->lock);
    return r != NULL;
}

int ruleset_next_custom_id(struct ruleset *rs)
{
    pthread_rwlock_rdlock(&rs->lock);
    int max = CUSTOM_RULE_ID_MIN - 1;
    for (size_t i = 0; i < rs->count; i++)
        if (rs->rules[i]->id > max)
            max = rs->rules[i]->id;
    pthread_rwlock_unlock(&rs->lock);
    return max + 1;
}

bool ruleset_add_custom(struct ruleset *rs, struct waf_rule *rule, char *err, size_t errlen)
{
    if (rule->id < CUSTOM_RULE_ID_MIN) {
        snprintf(err, errlen, "custom rule ids must be >= %d", CUSTOM_RULE_ID_MIN);
        return false;
    }
    rule->custom = true;
    pthread_rwlock_wrlock(&rs->lock);
    bool ok = ruleset_append(rs, rule, err, errlen);
    if (ok && !save_locked(rs)) {
        rs->count--;
        snprintf(err, errlen, "could not persist custom rules");
        ok = false;
    }
    pthread_rwlock_unlock(&rs->lock);
    return ok;
}

bool ruleset_remove_custom(struct ruleset *rs, int id, char *err, size_t errlen)
{
    err[0] = '\0';
    pthread_rwlock_wrlock(&rs->lock);
    bool ok = false;
    for (size_t i = 0; i < rs->count; i++) {
        struct waf_rule *r = rs->rules[i];
        if (r->id != id)
            continue;
        if (!r->custom) {
            snprintf(err, errlen, "rule %d is built-in; disable it instead", id);
            break;
        }
        memmove(&rs->rules[i], &rs->rules[i + 1], (rs->count - i - 1) * sizeof rs->rules[0]);
        rs->count--;
        rule_free(r);
        save_locked(rs);
        ok = true;
        break;
    }
    if (!ok && !err[0])
        snprintf(err, errlen, "rule %d not found", id);
    pthread_rwlock_unlock(&rs->lock);
    return ok;
}
