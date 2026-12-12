#include "engine.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "collect.h"
#include "log.h"
#include "util.h"

const char *verdict_name(enum verdict v)
{
    switch (v) {
    case VERDICT_ALLOW: return "ALLOW";
    case VERDICT_DETECT: return "DETECT";
    case VERDICT_BLOCK: return "BLOCK";
    }
    return "ALLOW";
}

/* Minimum detector confidence that counts as a match at each sensitivity. */
int engine_min_confidence(int sensitivity)
{
    switch (sensitivity) {
    case 1: return 60;
    case 2: return 45;
    case 3: return 35;
    default: return 30;
    }
}

enum severity engine_severity_from_confidence(int c)
{
    if (c >= 80) return SEV_CRITICAL;
    if (c >= 60) return SEV_HIGH;
    if (c >= 45) return SEV_MEDIUM;
    if (c >= 30) return SEV_LOW;
    return SEV_NONE;
}

/* ------------------------------------------------------------ exclusions */

static bool excluded(struct engine *e, int rule_id, const char *path, const char *param)
{
    bool hit = false;
    pthread_rwlock_rdlock(&e->excl_lock);
    for (size_t i = 0; i < e->nexcl && !hit; i++) {
        const struct exclusion *x = &e->excl[i];
        if (x->rule_id != 0 && x->rule_id != rule_id)
            continue;
        if (x->path_prefix[0] && strncasecmp(path, x->path_prefix, strlen(x->path_prefix)) != 0)
            continue;
        if (x->param[0] && (!param || strcasecmp(param, x->param) != 0))
            continue;
        hit = true;
    }
    pthread_rwlock_unlock(&e->excl_lock);
    return hit;
}

static bool save_exclusions_locked(struct engine *e)
{
    char tmp[700];
    snprintf(tmp, sizeof tmp, "%s.tmp", e->excl_path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        log_error("cannot write %s: %s", tmp, strerror(errno));
        return false;
    }
    fprintf(f, "# id|rule_id|path_prefix|param|created_ms|note  (managed by the admin API)\n");
    for (size_t i = 0; i < e->nexcl; i++) {
        const struct exclusion *x = &e->excl[i];
        fprintf(f, "%d|%d|%s|%s|%lld|%s\n", x->id, x->rule_id, x->path_prefix, x->param,
                (long long)x->created_ms, x->note);
    }
    bool ok = fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = fclose(f) == 0 && ok;
    if (ok && rename(tmp, e->excl_path) != 0)
        ok = false;
    if (!ok)
        unlink(tmp);
    return ok;
}

static bool push_exclusion(struct engine *e, const struct exclusion *x)
{
    if (e->nexcl == e->excl_alloc) {
        size_t n = e->excl_alloc ? e->excl_alloc * 2 : 16;
        struct exclusion *nx = realloc(e->excl, n * sizeof *nx);
        if (!nx)
            return false;
        e->excl = nx;
        e->excl_alloc = n;
    }
    e->excl[e->nexcl++] = *x;
    if (x->id >= e->next_excl_id)
        e->next_excl_id = x->id + 1;
    return true;
}

static void load_exclusions(struct engine *e)
{
    FILE *f = fopen(e->excl_path, "r");
    if (!f)
        return;
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        char *s = str_trim(line);
        if (!*s || *s == '#')
            continue;
        char *fields[6];
        int nf = 0;
        char *p = s;
        while (nf < 5) {
            char *bar = strchr(p, '|');
            if (!bar)
                break;
            *bar = '\0';
            fields[nf++] = p;
            p = bar + 1;
        }
        if (nf != 5)
            continue;
        fields[5] = p;
        struct exclusion x;
        memset(&x, 0, sizeof x);
        long id, rid;
        if (!parse_long(fields[0], 1, 1000000000, &id) || !parse_long(fields[1], 0, 1000000000, &rid))
            continue;
        x.id = (int)id;
        x.rule_id = (int)rid;
        str_copy(x.path_prefix, sizeof x.path_prefix, fields[2]);
        str_copy(x.param, sizeof x.param, fields[3]);
        x.created_ms = atoll(fields[4]);
        str_copy(x.note, sizeof x.note, fields[5]);
        push_exclusion(e, &x);
    }
    fclose(f);
}

static bool clean_field(const char *s)
{
    for (; *s; s++)
        if (*s == '|' || *s == '\n' || *s == '\r')
            return false;
    return true;
}

int engine_add_exclusion(struct engine *e, int rule_id, const char *path_prefix, const char *param,
                         const char *note, char *err, size_t errlen)
{
    path_prefix = path_prefix ? path_prefix : "";
    param = param ? param : "";
    note = note ? note : "";
    if (rule_id < 0) {
        snprintf(err, errlen, "rule_id must be >= 0");
        return -1;
    }
    if (!clean_field(path_prefix) || !clean_field(param) || !clean_field(note)) {
        snprintf(err, errlen, "fields must not contain '|' or newlines");
        return -1;
    }
    if (path_prefix[0] && path_prefix[0] != '/') {
        snprintf(err, errlen, "path_prefix must start with '/'");
        return -1;
    }
    if (rule_id == 0 && !path_prefix[0] && !param[0]) {
        snprintf(err, errlen, "refusing a global exclusion of all rules; set a path or parameter");
        return -1;
    }
    struct exclusion x;
    memset(&x, 0, sizeof x);
    if (!str_copy(x.path_prefix, sizeof x.path_prefix, path_prefix) || !str_copy(x.param, sizeof x.param, param)) {
        snprintf(err, errlen, "path or parameter too long");
        return -1;
    }
    str_copy(x.note, sizeof x.note, note);
    x.rule_id = rule_id;
    x.created_ms = time_now_ms();

    if (rule_id != 0) {
        pthread_rwlock_rdlock(&e->rules.lock);
        bool exists = ruleset_find(&e->rules, rule_id) != NULL;
        pthread_rwlock_unlock(&e->rules.lock);
        if (!exists) {
            snprintf(err, errlen, "rule %d does not exist", rule_id);
            return -1;
        }
    }
    pthread_rwlock_wrlock(&e->excl_lock);
    x.id = e->next_excl_id;
    bool ok = push_exclusion(e, &x);
    if (ok && !save_exclusions_locked(e)) {
        e->nexcl--;
        ok = false;
    }
    pthread_rwlock_unlock(&e->excl_lock);
    if (!ok) {
        snprintf(err, errlen, "could not store exclusion");
        return -1;
    }
    return x.id;
}

bool engine_remove_exclusion(struct engine *e, int id)
{
    bool found = false;
    pthread_rwlock_wrlock(&e->excl_lock);
    for (size_t i = 0; i < e->nexcl; i++) {
        if (e->excl[i].id == id) {
            memmove(&e->excl[i], &e->excl[i + 1], (e->nexcl - i - 1) * sizeof e->excl[0]);
            e->nexcl--;
            found = true;
            save_exclusions_locked(e);
            break;
        }
    }
    pthread_rwlock_unlock(&e->excl_lock);
    return found;
}

size_t engine_list_exclusions(struct engine *e, struct exclusion **out)
{
    pthread_rwlock_rdlock(&e->excl_lock);
    size_t n = e->nexcl;
    *out = NULL;
    if (n) {
        *out = malloc(n * sizeof **out);
        if (*out)
            memcpy(*out, e->excl, n * sizeof **out);
        else
            n = 0;
    }
    pthread_rwlock_unlock(&e->excl_lock);
    return n;
}

/* ------------------------------------------------------------ lifecycle */

bool engine_init(struct engine *e, const struct waf_config *cfg, char *err, size_t errlen)
{
    memset(e, 0, sizeof *e);
    ruleset_init(&e->rules);
    pthread_rwlock_init(&e->excl_lock, NULL);
    e->next_excl_id = 1;
    snprintf(e->excl_path, sizeof e->excl_path, "%s/exclusions.conf", cfg->data_dir);
    if (!ruleset_load(&e->rules, cfg->rules_file, cfg->data_dir, err, errlen))
        return false;
    load_exclusions(e);
    return true;
}

void engine_destroy(struct engine *e)
{
    ruleset_destroy(&e->rules);
    pthread_rwlock_destroy(&e->excl_lock);
    free(e->excl);
    e->excl = NULL;
}

/* ------------------------------------------------------------ matching */

static void add_match(struct inspection *out, const struct waf_rule *r, enum severity sev, int confidence,
                      const char *location, const char *reason, const char *evidence)
{
    /* one match per rule: keep the strongest */
    for (size_t i = 0; i < out->nmatches; i++) {
        struct match *m = &out->matches[i];
        if (m->rule_id != r->id)
            continue;
        if (sev > m->severity || (sev == m->severity && confidence > m->confidence)) {
            m->severity = sev;
            m->confidence = confidence;
            str_copy(m->location, sizeof m->location, location);
            str_copy(m->reason, sizeof m->reason, reason);
            str_copy(m->evidence, sizeof m->evidence, evidence);
        }
        return;
    }
    if (out->nmatches >= MAX_MATCHES)
        return;
    struct match *m = &out->matches[out->nmatches++];
    memset(m, 0, sizeof *m);
    m->rule_id = r->id;
    m->category = r->category;
    m->severity = sev;
    m->action = r->action;
    m->confidence = confidence;
    str_copy(m->message, sizeof m->message, r->message);
    str_copy(m->location, sizeof m->location, location);
    str_copy(m->reason, sizeof m->reason, reason);
    str_copy(m->evidence, sizeof m->evidence, evidence);
}

static const char *target_label(unsigned t)
{
    switch (t) {
    case TGT_PATH: return "PATH";
    case TGT_URI: return "URI";
    case TGT_QUERY_ARGS: return "ARGS";
    case TGT_BODY_ARGS: return "BODY_ARGS";
    case TGT_ARGS_NAMES: return "ARGS_NAMES";
    case TGT_BODY: return "BODY";
    case TGT_COOKIES: return "COOKIE";
    case TGT_HEADERS: return "HEADER";
    case TGT_FILES: return "FILES";
    case TGT_RESPONSE_BODY: return "RESPONSE_BODY";
    case TGT_RESPONSE_HEADERS: return "RESPONSE_HEADER";
    default: return "REQUEST";
    }
}

static void value_location(const struct ivalue *v, char *buf, size_t sz)
{
    if (v->target == TGT_PATH || v->target == TGT_URI || v->target == TGT_BODY)
        snprintf(buf, sz, "%s", target_label(v->target));
    else
        snprintf(buf, sz, "%s:%.72s", target_label(v->target), v->name);
}

static void snippet(const char *s, size_t len, size_t at, char *out, size_t outsz)
{
    size_t start = at > 16 ? at - 16 : 0;
    size_t n = len - start < outsz - 1 ? len - start : outsz - 1;
    memcpy(out, s + start, n);
    out[n] = '\0';
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)out[i] < 0x20 || out[i] == 0x7F)
            out[i] = ' ';
}

/* regex / contains / pm against one normalized value. */
static bool match_signature(const struct waf_rule *r, const char *s, size_t len, char *evidence, size_t evsz,
                            char *reason, size_t rsz)
{
    if (r->op == OP_REGEX) {
        regmatch_t m;
        /* REG_NOSUB was used, so only the yes/no answer is available */
        if (regexec(&r->re, s, 0, &m, 0) == 0) {
            snippet(s, len, 0, evidence, evsz);
            snprintf(reason, rsz, "matched pattern");
            return true;
        }
        return false;
    }
    for (size_t i = 0; i < r->nphrases; i++) {
        const char *hit = mem_icase_find(s, len, r->phrases[i]);
        if (hit) {
            snippet(s, len, (size_t)(hit - s), evidence, evsz);
            snprintf(reason, rsz, "contains \"%.100s\"", r->phrases[i]);
            return true;
        }
    }
    return false;
}

static bool rule_wants(const struct waf_rule *r, const struct ivalue *v)
{
    if (r->targets & v->target)
        return true;
    return v->target == TGT_HEADERS && rule_targets_header(r, v->name);
}

/* ------------------------------------------------------------ builtins */

static void flags_to_text(uint32_t flags, const char *(*namer)(uint32_t), char *buf, size_t sz)
{
    buf[0] = '\0';
    size_t used = 0;
    for (int b = 0; b < 32; b++) {
        uint32_t f = 1u << b;
        if (!(flags & f))
            continue;
        int n = snprintf(buf + used, sz - used, "%s%s", used ? ", " : "", namer(f));
        if (n < 0 || (size_t)n >= sz - used)
            break;
        used += (size_t)n;
    }
}

static const char *nf_namer(uint32_t f)
{
    return norm_flag_name(f);
}

static void run_builtin(struct engine *e, const struct waf_rule *r, const struct http_request *req,
                        const struct collection *c, const struct waf_config *cfg, struct inspection *out)
{
    const char *path = c->canonical_path;
    char reason[160] = "";
    char evidence[96] = "";
    const char *name = builtin_name(r->builtin);
    enum severity sev = r->severity;

    if (excluded(e, r->id, path, NULL))
        return;

    if (strcmp(name, "method_allowed") == 0) {
        if (!config_method_allowed(cfg, req->method)) {
            snprintf(reason, sizeof reason, "method %s is not in the allowed list", req->method);
            str_copy(evidence, sizeof evidence, req->method);
            add_match(out, r, sev, 100, "REQUEST_METHOD", reason, evidence);
            out->status = 405;
        }
    } else if (strcmp(name, "smuggling") == 0) {
        uint32_t f = req->anomalies & (HA_CL_AND_TE | HA_DUP_TE | HA_TE_HTTP10 | HA_DUP_CL | HA_CL_CONFLICT |
                                        HA_TE_OBFUSCATED | HA_BAD_CHUNK | HA_OBS_FOLD | HA_WS_BEFORE_COLON |
                                        HA_MULTI_HOST);
        if (f) {
            flags_to_text(f, http_anomaly_name, reason, sizeof reason);
            add_match(out, r, sev, 100, "REQUEST_HEADERS", reason, "");
        }
    } else if (strcmp(name, "malformed") == 0) {
        uint32_t f = req->anomalies & (HA_NUL_BYTE | HA_BAD_HEADER_NAME | HA_CTRL_CHAR | HA_INVALID_URI |
                                        HA_BARE_LF | HA_FRAGMENT | HA_BAD_CL);
        if (f) {
            flags_to_text(f, http_anomaly_name, reason, sizeof reason);
            add_match(out, r, sev, 100, "REQUEST", reason, "");
        }
    } else if (strcmp(name, "missing_host") == 0) {
        if (req->anomalies & HA_NO_HOST)
            add_match(out, r, sev, 100, "REQUEST_HEADERS", "no Host header", "");
    } else if (strcmp(name, "absolute_uri") == 0) {
        if (req->anomalies & HA_ABS_URI) {
            str_ncopy(evidence, sizeof evidence, req->target, 80);
            add_match(out, r, sev, 100, "REQUEST_LINE", "absolute-form target sent to origin server", evidence);
        }
    } else if (strcmp(name, "bad_host") == 0) {
        const char *h = http_get_header(req, "Host");
        if (h) {
            bool bad = h[0] == '\0';
            for (const char *p = h; *p && !bad; p++)
                if (!isalnum((unsigned char)*p) && !strchr(".-:[]_", *p))
                    bad = true;
            if (bad) {
                str_ncopy(evidence, sizeof evidence, h, 80);
                add_match(out, r, sev, 100, "HEADER:Host", "Host header contains invalid characters", evidence);
            }
        }
    } else if (strcmp(name, "encoding_evasion") == 0) {
        unsigned f = (c->nflags | c->path_flags) &
                     (NF_DOUBLE_ENCODED | NF_OVERLONG_UTF8 | NF_UNICODE_ESCAPE | NF_NUL_BYTE | NF_FULLWIDTH);
        if (f) {
            const char *loc = "REQUEST";
            char locbuf[96];
            for (size_t i = 0; i < c->n; i++) {
                if (c->v[i].nflags & f) {
                    value_location(&c->v[i], locbuf, sizeof locbuf);
                    loc = locbuf;
                    snippet(sb_str(&c->v[i].norm), c->v[i].norm.len, 0, evidence, sizeof evidence);
                    break;
                }
            }
            flags_to_text(f, nf_namer, reason, sizeof reason);
            add_match(out, r, sev, 100, loc, reason, evidence);
        }
    } else if (strcmp(name, "path_escape") == 0) {
        if (c->path_flags & NF_PATH_ESCAPE) {
            str_ncopy(evidence, sizeof evidence, req->path ? req->path : "", 80);
            add_match(out, r, sev, 100, "PATH", "dot segments climb above the web root", evidence);
        }
    } else if (strcmp(name, "arg_limits") == 0) {
        if (c->nargs > cfg->max_args) {
            snprintf(reason, sizeof reason, "%zu arguments (limit %zu)", c->nargs, cfg->max_args);
            add_match(out, r, sev, 100, "ARGS", reason, "");
        } else if (c->longest_arg > cfg->max_arg_length) {
            snprintf(reason, sizeof reason, "argument of %zu bytes (limit %zu)", c->longest_arg, cfg->max_arg_length);
            add_match(out, r, sev, 100, "ARGS", reason, "");
        } else if (c->truncated) {
            add_match(out, r, sev, 100, "REQUEST", "too many values to inspect", "");
        }
    } else if (strcmp(name, "prototype_pollution") == 0) {
        for (size_t i = 0; i < c->n; i++) {
            const struct ivalue *v = &c->v[i];
            if (!(v->target & (TGT_ARGS_NAMES | TGT_BODY_ARGS)))
                continue;
            const char *s = sb_str(&v->norm);
            const char *names[] = {v->name, s};
            for (int k = 0; k < 2; k++) {
                const char *t = names[k];
                if (strstr(t, "__proto__") || strstr(t, "constructor[prototype]") ||
                    strstr(t, "constructor.prototype")) {
                    char loc[96];
                    value_location(v, loc, sizeof loc);
                    str_ncopy(evidence, sizeof evidence, t, 80);
                    if (!excluded(e, r->id, path, v->name))
                        add_match(out, r, sev, 100, loc, "__proto__ / constructor.prototype in parameter", evidence);
                    break;
                }
            }
        }
    } else if (strcmp(name, "param_pollution") == 0) {
        if (c->duplicate_param)
            add_match(out, r, sev, 100, "ARGS", "the same query parameter appears more than once", "");
    } else if (strcmp(name, "missing_user_agent") == 0) {
        const char *ua = http_get_header(req, "User-Agent");
        if (!ua || !*ua)
            add_match(out, r, sev, 100, "HEADER:User-Agent", "User-Agent missing or empty", "");
    } else if (strcmp(name, "xxe") == 0) {
        if (req->body && req->body_len) {
            size_t n = req->body_len > 65536 ? 65536 : req->body_len;
            const char *doctype = mem_icase_find(req->body, n, "<!doctype");
            const char *entity = mem_icase_find(req->body, n, "<!entity");
            bool ext = entity && (mem_icase_find(entity, n - (size_t)(entity - req->body), "system") ||
                                  mem_icase_find(entity, n - (size_t)(entity - req->body), "public"));
            bool param_entity = entity && mem_icase_find(req->body, n, "<!entity %") != NULL;
            const char *xinc = mem_icase_find(req->body, n, "xinclude");
            if ((doctype && ext) || param_entity) {
                snippet(req->body, n, (size_t)(entity - req->body), evidence, sizeof evidence);
                add_match(out, r, sev, 100, "BODY",
                          param_entity ? "parameter entity declaration" : "external entity declaration (SYSTEM/PUBLIC)",
                          evidence);
            } else if (xinc) {
                snippet(req->body, n, (size_t)(xinc - req->body), evidence, sizeof evidence);
                add_match(out, r, sev, 100, "BODY", "XInclude directive", evidence);
            }
        }
    } else if (strcmp(name, "crlf_injection") == 0) {
        static const char *const hdrs[] = {"set-cookie:", "location:", "content-type:", "content-length:",
                                           "http/1.", "x-xss-protection:", "refresh:"};
        for (size_t i = 0; i < c->n; i++) {
            const struct ivalue *v = &c->v[i];
            if (!rule_wants(r, v))
                continue;
            const char *s = sb_str(&v->norm);
            const char *nl = memchr(s, '\n', v->norm.len);
            if (!nl)
                nl = memchr(s, '\r', v->norm.len);
            if (!nl)
                continue;
            const char *after = nl + 1;
            while (*after == '\r' || *after == '\n' || *after == ' ')
                after++;
            for (size_t k = 0; k < ARRAY_LEN(hdrs); k++) {
                if (str_starts_with(after, hdrs[k])) {
                    char loc[96];
                    value_location(v, loc, sizeof loc);
                    if (excluded(e, r->id, path, v->name))
                        break;
                    snippet(s, v->norm.len, (size_t)(nl - s), evidence, sizeof evidence);
                    snprintf(reason, sizeof reason, "line break followed by '%s' header", hdrs[k]);
                    add_match(out, r, sev, 100, loc, reason, evidence);
                    break;
                }
            }
        }
    }
}

static void evaluate_rule(struct engine *e, const struct waf_rule *r, const struct collection *c,
                          const struct waf_config *cfg, struct inspection *out)
{
    const char *path = c->canonical_path;
    int min_conf = engine_min_confidence(cfg->sensitivity);
    char loc[96], reason[160], evidence[96];

    for (size_t i = 0; i < c->n; i++) {
        const struct ivalue *v = &c->v[i];
        if (!rule_wants(r, v) || v->norm.len == 0)
            continue;
        if (r->op == OP_DETECT) {
            struct det_result d;
            struct det_ctx ctx = {v->name, v->target == TGT_PATH};
            int score = r->detector(sb_str(&v->norm), v->norm.len, &ctx, &d);
            if (score < min_conf)
                continue;
            if (excluded(e, r->id, path, v->name))
                continue;
            enum severity sev = r->severity == SEV_AUTO ? engine_severity_from_confidence(score) : r->severity;
            value_location(v, loc, sizeof loc);
            add_match(out, r, sev, score, loc, d.reason, d.evidence);
        } else if (match_signature(r, sb_str(&v->norm), v->norm.len, evidence, sizeof evidence, reason,
                                   sizeof reason)) {
            if (excluded(e, r->id, path, v->name))
                continue;
            value_location(v, loc, sizeof loc);
            add_match(out, r, r->severity, 100, loc, reason, evidence);
        }
    }
}

static void finish_verdict(struct inspection *out, const struct waf_config *cfg)
{
    out->threshold = config_effective_threshold(cfg);
    for (size_t i = 0; i < out->nmatches; i++) {
        const struct match *m = &out->matches[i];
        out->categories |= 1u << m->category;
        if (m->severity > out->max_severity)
            out->max_severity = m->severity;
        if (m->action == ACT_DENY)
            out->denied = true;
        if (m->action != ACT_LOG)
            out->anomaly_score += severity_weight(m->severity);
    }
    if (out->nmatches == 0) {
        out->verdict = VERDICT_ALLOW;
    } else if ((out->denied || out->anomaly_score >= out->threshold) && cfg->mode == WAF_MODE_BLOCK) {
        out->verdict = VERDICT_BLOCK;
        if (out->status == 0)
            out->status = 403;
    } else {
        out->verdict = VERDICT_DETECT;
    }
    if (out->verdict != VERDICT_BLOCK)
        out->status = 0;
}

void engine_inspect_request(struct engine *e, const struct http_request *req, const struct waf_config *cfg,
                            struct inspection *out)
{
    memset(out, 0, sizeof *out);
    if (cfg->mode == WAF_MODE_OFF)
        return;

    struct collection c;
    collection_build(&c, req, cfg);
    out->values_inspected = c.n;
    str_copy(out->canonical_path, sizeof out->canonical_path, c.canonical_path);

    pthread_rwlock_rdlock(&e->rules.lock);
    for (size_t i = 0; i < e->rules.count; i++) {
        struct waf_rule *r = e->rules.rules[i];
        if (!r->enabled || r->level > cfg->sensitivity)
            continue;
        if (r->targets & (TGT_RESPONSE_BODY | TGT_RESPONSE_HEADERS))
            continue;
        size_t before = out->nmatches;
        if (r->op == OP_BUILTIN)
            run_builtin(e, r, req, &c, cfg, out);
        else
            evaluate_rule(e, r, &c, cfg, out);
        if (out->nmatches > before)
            atomic_fetch_add(&r->hits, 1);
    }
    pthread_rwlock_unlock(&e->rules.lock);

    collection_free(&c);
    finish_verdict(out, cfg);
}

void engine_inspect_response(struct engine *e, const char *path, const struct http_response *res,
                             const char *body, size_t body_len, const struct waf_config *cfg,
                             struct inspection *out)
{
    memset(out, 0, sizeof *out);
    if (cfg->mode == WAF_MODE_OFF)
        return;
    str_copy(out->canonical_path, sizeof out->canonical_path, path);

    char *lower = malloc(body_len + 1);
    if (!lower)
        return;
    for (size_t i = 0; i < body_len; i++)
        lower[i] = (char)tolower((unsigned char)body[i]);
    lower[body_len] = '\0';

    char reason[160], evidence[96];
    pthread_rwlock_rdlock(&e->rules.lock);
    for (size_t i = 0; i < e->rules.count; i++) {
        struct waf_rule *r = e->rules.rules[i];
        if (!r->enabled || r->level > cfg->sensitivity || r->op == OP_DETECT || r->op == OP_BUILTIN)
            continue;
        if (excluded(e, r->id, path, NULL))
            continue;
        bool hit = false;
        if ((r->targets & TGT_RESPONSE_BODY) && body_len &&
            match_signature(r, lower, body_len, evidence, sizeof evidence, reason, sizeof reason)) {
            add_match(out, r, r->severity, 100, "RESPONSE_BODY", reason, evidence);
            hit = true;
        }
        if ((r->targets & TGT_RESPONSE_HEADERS) && res) {
            for (size_t h = 0; h < res->nheaders && !hit; h++) {
                char line[512];
                snprintf(line, sizeof line, "%s: %s", res->headers[h].name, res->headers[h].value);
                str_lower(line);
                if (match_signature(r, line, strlen(line), evidence, sizeof evidence, reason, sizeof reason)) {
                    char loc[96];
                    snprintf(loc, sizeof loc, "RESPONSE_HEADER:%s", res->headers[h].name);
                    add_match(out, r, r->severity, 100, loc, reason, evidence);
                    hit = true;
                }
            }
        }
        if (hit)
            atomic_fetch_add(&r->hits, 1);
    }
    pthread_rwlock_unlock(&e->rules.lock);
    free(lower);
    finish_verdict(out, cfg);
}
