#include "ipfilter.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "json.h"
#include "log.h"
#include "util.h"

static const uint8_t v4_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};

bool ip_parse(const char *text, struct ip_addr *out)
{
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, text, &a4) == 1) {
        memcpy(out->b, v4_prefix, 12);
        memcpy(out->b + 12, &a4.s_addr, 4);
        return true;
    }
    if (inet_pton(AF_INET6, text, &a6) == 1) {
        memcpy(out->b, a6.s6_addr, 16);
        return true;
    }
    return false;
}

bool ip_is_v4(const struct ip_addr *ip)
{
    return memcmp(ip->b, v4_prefix, 12) == 0;
}

void ip_format(const struct ip_addr *ip, char *buf, size_t size)
{
    if (ip_is_v4(ip))
        inet_ntop(AF_INET, ip->b + 12, buf, (socklen_t)size);
    else
        inet_ntop(AF_INET6, ip->b, buf, (socklen_t)size);
}

uint32_t ip_hash(const struct ip_addr *ip)
{
    uint32_t h = 2166136261u; /* FNV-1a */
    for (int i = 0; i < 16; i++) {
        h ^= ip->b[i];
        h *= 16777619u;
    }
    return h;
}

bool ip_equal(const struct ip_addr *a, const struct ip_addr *b)
{
    return memcmp(a->b, b->b, 16) == 0;
}

bool cidr_parse(const char *text, struct ip_entry *out, char *err, size_t errlen)
{
    memset(out, 0, sizeof *out);
    char buf[64];
    if (!str_copy(buf, sizeof buf, text)) {
        snprintf(err, errlen, "address too long");
        return false;
    }
    char *t = str_trim(buf);
    char *slash = strchr(t, '/');
    long prefix = -1;
    if (slash) {
        *slash = '\0';
        if (!parse_long(slash + 1, 0, 128, &prefix)) {
            snprintf(err, errlen, "invalid prefix length");
            return false;
        }
    }
    if (!ip_parse(t, &out->addr)) {
        snprintf(err, errlen, "invalid IP address '%s'", t);
        return false;
    }
    bool v4 = ip_is_v4(&out->addr);
    if (prefix < 0)
        prefix = v4 ? 32 : 128;
    if (v4 && prefix > 32) {
        snprintf(err, errlen, "IPv4 prefix must be <= 32");
        return false;
    }
    out->prefix = v4 ? (int)prefix + 96 : (int)prefix;

    /* zero host bits so the stored network is canonical */
    for (int bit = out->prefix; bit < 128; bit++)
        out->addr.b[bit / 8] &= (uint8_t)~(0x80u >> (bit % 8));

    char ipbuf[INET6_ADDRSTRLEN];
    ip_format(&out->addr, ipbuf, sizeof ipbuf);
    int plen = v4 ? out->prefix - 96 : out->prefix;
    if ((v4 && plen == 32) || (!v4 && plen == 128))
        snprintf(out->text, sizeof out->text, "%s", ipbuf);
    else
        snprintf(out->text, sizeof out->text, "%s/%d", ipbuf, plen);
    return true;
}

bool cidr_contains(const struct ip_entry *e, const struct ip_addr *ip)
{
    int full = e->prefix / 8;
    if (memcmp(e->addr.b, ip->b, (size_t)full) != 0)
        return false;
    int rem = e->prefix % 8;
    if (rem == 0)
        return true;
    uint8_t mask = (uint8_t)(0xFF << (8 - rem));
    return (e->addr.b[full] & mask) == (ip->b[full] & mask);
}

const char *ipf_list_name(enum ip_list l)
{
    switch (l) {
    case IPL_ALLOW: return "allow";
    case IPL_DENY: return "deny";
    case IPL_TEMP: return "temp";
    }
    return "?";
}

bool ipf_list_parse(const char *s, enum ip_list *out)
{
    if (str_ieq(s, "allow") || str_ieq(s, "allowlist")) *out = IPL_ALLOW;
    else if (str_ieq(s, "deny") || str_ieq(s, "denylist") || str_ieq(s, "block") || str_ieq(s, "blocklist")) *out = IPL_DENY;
    else if (str_ieq(s, "temp")) *out = IPL_TEMP;
    else return false;
    return true;
}

static bool vec_push(struct ip_vec *v, const struct ip_entry *e)
{
    if (v->n == v->alloc) {
        size_t na = v->alloc ? v->alloc * 2 : 16;
        struct ip_entry *ni = realloc(v->items, na * sizeof *ni);
        if (!ni)
            return false;
        v->items = ni;
        v->alloc = na;
    }
    v->items[v->n++] = *e;
    return true;
}

static void vec_remove_at(struct ip_vec *v, size_t i)
{
    memmove(&v->items[i], &v->items[i + 1], (v->n - i - 1) * sizeof v->items[0]);
    v->n--;
}

static void save_list_locked(struct ipfilter *f, enum ip_list l)
{
    char tmp[700];
    snprintf(tmp, sizeof tmp, "%s.tmp", f->paths[l]);
    FILE *fp = fopen(tmp, "w");
    if (!fp) {
        log_error("cannot write %s: %s", tmp, strerror(errno));
        return;
    }
    fprintf(fp, "# %s list: cidr|created_ms|expires_ms|note (managed by the admin API)\n", ipf_list_name(l));
    for (size_t i = 0; i < f->lists[l].n; i++) {
        const struct ip_entry *e = &f->lists[l].items[i];
        fprintf(fp, "%s|%lld|%lld|%s\n", e->text, (long long)e->created_ms, (long long)e->expires_ms, e->note);
    }
    bool ok = fflush(fp) == 0 && fsync(fileno(fp)) == 0;
    ok = fclose(fp) == 0 && ok;
    if (!ok || rename(tmp, f->paths[l]) != 0) {
        log_error("cannot persist %s", f->paths[l]);
        unlink(tmp);
    }
}

static void load_list(struct ipfilter *f, enum ip_list l)
{
    FILE *fp = fopen(f->paths[l], "r");
    if (!fp)
        return;
    char line[512];
    while (fgets(line, sizeof line, fp)) {
        char *s = str_trim(line);
        if (!*s || *s == '#')
            continue;
        char *parts[4] = {s, NULL, NULL, NULL};
        for (int k = 1; k < 4; k++) {
            char *bar = strchr(parts[k - 1], '|');
            if (!bar)
                break;
            *bar = '\0';
            parts[k] = bar + 1;
        }
        struct ip_entry e;
        char err[128];
        if (!cidr_parse(parts[0], &e, err, sizeof err)) {
            log_warn("%s: skipping '%s': %s", f->paths[l], parts[0], err);
            continue;
        }
        e.created_ms = parts[1] ? atoll(parts[1]) : 0;
        e.expires_ms = parts[2] ? atoll(parts[2]) : 0;
        if (parts[3])
            str_copy(e.note, sizeof e.note, parts[3]);
        vec_push(&f->lists[l], &e);
    }
    fclose(fp);
}

bool ipf_init(struct ipfilter *f, const char *data_dir)
{
    memset(f, 0, sizeof *f);
    if (pthread_rwlock_init(&f->lock, NULL) != 0)
        return false;
    snprintf(f->paths[IPL_ALLOW], sizeof f->paths[0], "%s/ip_allow.list", data_dir);
    snprintf(f->paths[IPL_DENY], sizeof f->paths[0], "%s/ip_deny.list", data_dir);
    snprintf(f->paths[IPL_TEMP], sizeof f->paths[0], "%s/ip_temp.list", data_dir);
    for (int l = 0; l < 3; l++)
        load_list(f, (enum ip_list)l);
    return true;
}

void ipf_destroy(struct ipfilter *f)
{
    for (int l = 0; l < 3; l++)
        free(f->lists[l].items);
    pthread_rwlock_destroy(&f->lock);
}

static struct ip_entry *find_match(struct ip_vec *v, const struct ip_addr *ip, int64_t now_ms)
{
    for (size_t i = 0; i < v->n; i++) {
        struct ip_entry *e = &v->items[i];
        if (e->expires_ms && e->expires_ms <= now_ms)
            continue;
        if (cidr_contains(e, ip))
            return e;
    }
    return NULL;
}

enum ip_decision ipf_check(struct ipfilter *f, const struct ip_addr *ip, int64_t now_ms, char *matched,
                           size_t matched_size)
{
    static const enum ip_decision decisions[3] = {IPD_ALLOW, IPD_DENY, IPD_TEMP_BLOCK};
    enum ip_decision d = IPD_NONE;
    /* write lock is not needed: hit counters are advisory */
    pthread_rwlock_rdlock(&f->lock);
    for (int l = 0; l < 3 && d == IPD_NONE; l++) {
        struct ip_entry *e = find_match(&f->lists[l], ip, now_ms);
        if (e) {
            d = decisions[l];
            __atomic_add_fetch(&e->hits, 1, __ATOMIC_RELAXED);
            if (matched)
                snprintf(matched, matched_size, "%s%s%s", e->text, e->note[0] ? ": " : "", e->note);
        }
    }
    pthread_rwlock_unlock(&f->lock);
    return d;
}

static bool valid_note(const char *s)
{
    for (; *s; s++)
        if (*s == '|' || *s == '\n' || *s == '\r')
            return false;
    return true;
}

bool ipf_add(struct ipfilter *f, enum ip_list list, const char *cidr, const char *note, char *err, size_t errlen)
{
    if (list == IPL_TEMP) {
        snprintf(err, errlen, "use a temporary block for the temp list");
        return false;
    }
    struct ip_entry e;
    if (!cidr_parse(cidr, &e, err, errlen))
        return false;
    note = note ? note : "";
    if (!valid_note(note)) {
        snprintf(err, errlen, "note must not contain '|' or newlines");
        return false;
    }
    str_copy(e.note, sizeof e.note, note);
    e.created_ms = time_now_ms();

    pthread_rwlock_wrlock(&f->lock);
    struct ip_vec *v = &f->lists[list];
    for (size_t i = 0; i < v->n; i++) {
        if (strcmp(v->items[i].text, e.text) == 0) {
            pthread_rwlock_unlock(&f->lock);
            snprintf(err, errlen, "%s is already in the %s list", e.text, ipf_list_name(list));
            return false;
        }
    }
    bool ok = vec_push(v, &e);
    if (ok)
        save_list_locked(f, list);
    pthread_rwlock_unlock(&f->lock);
    if (!ok)
        snprintf(err, errlen, "out of memory");
    return ok;
}

bool ipf_remove(struct ipfilter *f, enum ip_list list, const char *cidr)
{
    struct ip_entry probe;
    char err[64];
    if (!cidr_parse(cidr, &probe, err, sizeof err))
        return false;
    bool found = false;
    pthread_rwlock_wrlock(&f->lock);
    struct ip_vec *v = &f->lists[list];
    for (size_t i = 0; i < v->n; i++) {
        if (strcmp(v->items[i].text, probe.text) == 0) {
            vec_remove_at(v, i);
            found = true;
            save_list_locked(f, list);
            break;
        }
    }
    pthread_rwlock_unlock(&f->lock);
    return found;
}

bool ipf_temp_block(struct ipfilter *f, const struct ip_addr *ip, int seconds, const char *reason, int64_t now_ms)
{
    char text[INET6_ADDRSTRLEN];
    ip_format(ip, text, sizeof text);
    struct ip_entry e;
    char err[64];
    if (!cidr_parse(text, &e, err, sizeof err))
        return false;
    e.created_ms = now_ms;
    e.expires_ms = now_ms + (int64_t)seconds * 1000;
    str_copy(e.note, sizeof e.note, reason ? reason : "");
    for (char *p = e.note; *p; p++)
        if (*p == '|' || *p == '\n' || *p == '\r')
            *p = ' ';

    pthread_rwlock_wrlock(&f->lock);
    struct ip_vec *v = &f->lists[IPL_TEMP];
    bool ok = true;
    bool updated = false;
    for (size_t i = 0; i < v->n; i++) {
        if (ip_equal(&v->items[i].addr, &e.addr) && v->items[i].prefix == e.prefix) {
            if (v->items[i].expires_ms < e.expires_ms)
                v->items[i].expires_ms = e.expires_ms;
            str_copy(v->items[i].note, sizeof v->items[i].note, e.note);
            updated = true;
            break;
        }
    }
    if (!updated)
        ok = vec_push(v, &e);
    if (ok)
        save_list_locked(f, IPL_TEMP);
    pthread_rwlock_unlock(&f->lock);
    return ok;
}

size_t ipf_expire(struct ipfilter *f, int64_t now_ms)
{
    size_t removed = 0;
    pthread_rwlock_wrlock(&f->lock);
    struct ip_vec *v = &f->lists[IPL_TEMP];
    for (size_t i = 0; i < v->n;) {
        if (v->items[i].expires_ms && v->items[i].expires_ms <= now_ms) {
            vec_remove_at(v, i);
            removed++;
        } else {
            i++;
        }
    }
    if (removed)
        save_list_locked(f, IPL_TEMP);
    pthread_rwlock_unlock(&f->lock);
    return removed;
}

size_t ipf_count(struct ipfilter *f, enum ip_list list)
{
    pthread_rwlock_rdlock(&f->lock);
    size_t n = f->lists[list].n;
    pthread_rwlock_unlock(&f->lock);
    return n;
}

void ipf_to_json(struct ipfilter *f, int64_t now_ms, strbuf *out)
{
    pthread_rwlock_rdlock(&f->lock);
    sb_putc(out, '{');
    for (int l = 0; l < 3; l++) {
        if (l)
            sb_putc(out, ',');
        json_str(out, ipf_list_name((enum ip_list)l));
        sb_puts(out, ":[");
        size_t written = 0;
        for (size_t i = 0; i < f->lists[l].n; i++) {
            const struct ip_entry *e = &f->lists[l].items[i];
            if (e->expires_ms && e->expires_ms <= now_ms)
                continue;
            if (written++)
                sb_putc(out, ',');
            sb_putc(out, '{');
            json_kv_str(out, "cidr", e->text, false);
            json_kv_str(out, "note", e->note, true);
            json_kv_int(out, "created_ms", e->created_ms, true);
            json_kv_int(out, "expires_ms", e->expires_ms, true);
            json_kv_int(out, "remaining_s", e->expires_ms ? (e->expires_ms - now_ms + 999) / 1000 : 0, true);
            json_kv_int(out, "hits", (long long)__atomic_load_n(&e->hits, __ATOMIC_RELAXED), true);
            sb_putc(out, '}');
        }
        sb_putc(out, ']');
    }
    sb_putc(out, '}');
    pthread_rwlock_unlock(&f->lock);
}
