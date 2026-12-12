/*
 * IP-based access control.
 *
 * Addresses are stored as 16-byte IPv6 (IPv4 as ::ffff:a.b.c.d) so one CIDR
 * matcher handles both families. Precedence: allowlist (trusted, skips
 * inspection) > denylist (permanent block) > temporary block (expires).
 * Lists are persisted under the data directory.
 */
#ifndef MINIWAF_IPFILTER_H
#define MINIWAF_IPFILTER_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

struct ip_addr {
    uint8_t b[16];
};

bool ip_parse(const char *text, struct ip_addr *out);
void ip_format(const struct ip_addr *ip, char *buf, size_t size);
bool ip_is_v4(const struct ip_addr *ip);
uint32_t ip_hash(const struct ip_addr *ip);
bool ip_equal(const struct ip_addr *a, const struct ip_addr *b);

struct ip_entry {
    struct ip_addr addr;
    int prefix;               /* in IPv6 bits (IPv4 /24 is stored as /120) */
    char text[64];            /* canonical CIDR text as entered */
    char note[128];
    int64_t created_ms;
    int64_t expires_ms;       /* temporary blocks only */
    uint64_t hits;
};

/* Parses "1.2.3.4", "10.0.0.0/8", "2001:db8::/32". */
bool cidr_parse(const char *text, struct ip_entry *out, char *err, size_t errlen);
bool cidr_contains(const struct ip_entry *e, const struct ip_addr *ip);

enum ip_list { IPL_ALLOW = 0, IPL_DENY, IPL_TEMP };

enum ip_decision { IPD_NONE = 0, IPD_ALLOW, IPD_DENY, IPD_TEMP_BLOCK };

struct ip_vec {
    struct ip_entry *items;
    size_t n;
    size_t alloc;
};

struct ipfilter {
    pthread_rwlock_t lock;
    struct ip_vec lists[3];
    char paths[3][600];
};

bool ipf_init(struct ipfilter *f, const char *data_dir);
void ipf_destroy(struct ipfilter *f);

/* Returns the decision; `matched` (optional) receives the matching rule text/note. */
enum ip_decision ipf_check(struct ipfilter *f, const struct ip_addr *ip, int64_t now_ms, char *matched,
                           size_t matched_size);

bool ipf_add(struct ipfilter *f, enum ip_list list, const char *cidr, const char *note, char *err, size_t errlen);
bool ipf_remove(struct ipfilter *f, enum ip_list list, const char *cidr);
/* Adds or extends a temporary block for a single address. */
bool ipf_temp_block(struct ipfilter *f, const struct ip_addr *ip, int seconds, const char *reason, int64_t now_ms);
/* Drops expired temporary blocks; returns how many were removed. */
size_t ipf_expire(struct ipfilter *f, int64_t now_ms);

/* Serialises all three lists as a JSON object. */
void ipf_to_json(struct ipfilter *f, int64_t now_ms, strbuf *out);
size_t ipf_count(struct ipfilter *f, enum ip_list list);

const char *ipf_list_name(enum ip_list l);
bool ipf_list_parse(const char *s, enum ip_list *out);

#endif
