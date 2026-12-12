/* Extraction of inspectable values from a request (used by the engine). */
#ifndef MINIWAF_COLLECT_H
#define MINIWAF_COLLECT_H

#include <stdbool.h>
#include <stddef.h>

#include "config.h"
#include "http.h"
#include "normalize.h"
#include "rules.h"
#include "strbuf.h"

struct ivalue {
    unsigned target;      /* one TGT_* bit                        */
    char name[128];       /* parameter / header / cookie name     */
    size_t raw_len;
    strbuf norm;          /* normalized value                     */
    unsigned nflags;      /* NF_* evasion flags found             */
    bool from_query;
};

struct collection {
    struct ivalue *v;
    size_t n;
    size_t alloc;
    unsigned nflags;      /* union of all value flags             */
    unsigned path_flags;  /* flags from path canonicalization     */
    char canonical_path[256];
    size_t nargs;
    size_t longest_arg;
    size_t files;
    bool duplicate_param;
    bool bad_multipart;
    bool truncated;       /* too many values; the rest were skipped */
};

void collection_build(struct collection *c, const struct http_request *req, const struct waf_config *cfg);
void collection_free(struct collection *c);

#endif
