/*
 * Server-side request forgery detection.
 *
 * Finds URLs inside a value, extracts the real host (handling user-info
 * tricks such as http://trusted@127.0.0.1/) and classifies it: cloud
 * metadata endpoints, loopback, private and link-local ranges, IPv6 local
 * addresses, wildcard-DNS rebinding services and non-HTTP schemes that are
 * popular for SSRF (gopher, dict, file, ldap...). IPv4 hosts are parsed with
 * inet_aton(), which accepts the same decimal/octal/hex/short forms that
 * HTTP client libraries do, so 2130706433, 0x7f.1 and 0177.0.0.1 are seen
 * as 127.0.0.1.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>

#include "detect.h"
#include "util.h"

enum host_class { HOST_PUBLIC, HOST_METADATA, HOST_LOOPBACK, HOST_PRIVATE, HOST_REBIND };

static enum host_class classify_v4(uint32_t ip /* host order */)
{
    if (ip == 0xA9FEA9FEu || ip == 0x646464C8u) /* 169.254.169.254, 100.100.100.200 */
        return HOST_METADATA;
    if ((ip >> 24) == 127 || (ip >> 24) == 0)
        return HOST_LOOPBACK;
    if ((ip >> 24) == 10 || (ip >> 20) == 0xAC1 /* 172.16/12 */ || (ip >> 16) == 0xC0A8 ||
        (ip >> 16) == 0xA9FE /* 169.254/16 */ || (ip >> 22) == (0x64400000u >> 22) /* 100.64/10 */)
        return HOST_PRIVATE;
    return HOST_PUBLIC;
}

static bool is_dotted_quad(const char *h)
{
    int dots = 0;
    for (const char *p = h; *p; p++) {
        if (*p == '.')
            dots++;
        else if (!isdigit((unsigned char)*p))
            return false;
    }
    if (dots != 3)
        return false;
    /* no leading zeros (those would be octal) */
    for (const char *p = h; *p; p++)
        if (*p == '0' && (p == h || p[-1] == '.') && isdigit((unsigned char)p[1]))
            return false;
    return true;
}

static enum host_class classify_host(const char *host, bool *obfuscated)
{
    *obfuscated = false;
    size_t hl = strlen(host);
    if (hl == 0)
        return HOST_PUBLIC;

    if (host[0] == '[') {
        char v6[64];
        const char *close = strchr(host, ']');
        size_t n = close ? (size_t)(close - host - 1) : hl - 1;
        if (n >= sizeof v6)
            return HOST_PUBLIC;
        memcpy(v6, host + 1, n);
        v6[n] = '\0';
        char *pct = strchr(v6, '%'); /* zone id */
        if (pct)
            *pct = '\0';
        struct in6_addr a;
        if (inet_pton(AF_INET6, v6, &a) != 1)
            return HOST_PUBLIC;
        static const unsigned char loop[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        static const unsigned char any[16] = {0};
        if (memcmp(a.s6_addr, loop, 16) == 0 || memcmp(a.s6_addr, any, 16) == 0)
            return HOST_LOOPBACK;
        if ((a.s6_addr[0] & 0xFE) == 0xFC)
            return a.s6_addr[0] == 0xFD && a.s6_addr[1] == 0x00 && a.s6_addr[2] == 0x0E && a.s6_addr[3] == 0xC2
                       ? HOST_METADATA : HOST_PRIVATE; /* fd00:ec2::254 */
        if (a.s6_addr[0] == 0xFE && (a.s6_addr[1] & 0xC0) == 0x80)
            return HOST_PRIVATE;
        /* IPv4-mapped ::ffff:a.b.c.d */
        static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (memcmp(a.s6_addr, mapped, 12) == 0) {
            uint32_t ip = ((uint32_t)a.s6_addr[12] << 24) | ((uint32_t)a.s6_addr[13] << 16) |
                          ((uint32_t)a.s6_addr[14] << 8) | a.s6_addr[15];
            *obfuscated = true;
            return classify_v4(ip);
        }
        return HOST_PUBLIC;
    }

    static const char *const metadata_names[] = {"metadata.google.internal", "metadata", "instance-data",
                                                 "metadata.azure.internal", "169.254.169.254"};
    for (size_t k = 0; k < ARRAY_LEN(metadata_names); k++)
        if (str_ieq(host, metadata_names[k]))
            return HOST_METADATA;
    if (str_ieq(host, "localhost") || str_ieq(host, "localhost.localdomain") ||
        str_ieq(host, "ip6-localhost") || str_ieq(host, "ip6-loopback"))
        return HOST_LOOPBACK;
    if (hl > 10 && strcasecmp(host + hl - 10, ".localhost") == 0)
        return HOST_LOOPBACK;
    if (hl > 9 && (strcasecmp(host + hl - 9, ".internal") == 0 || strcasecmp(host + hl - 6, ".local") == 0))
        return HOST_PRIVATE;
    static const char *const rebind[] = {".nip.io", ".xip.io", ".sslip.io", ".localtest.me", ".lvh.me",
                                         ".vcap.me", ".1u.ms", ".rbndr.us"};
    for (size_t k = 0; k < ARRAY_LEN(rebind); k++) {
        size_t rl = strlen(rebind[k]);
        if ((hl > rl && strcasecmp(host + hl - rl, rebind[k]) == 0) || str_ieq(host, rebind[k] + 1))
            return HOST_REBIND;
    }

    /* numeric IPv4 in any notation accepted by inet_aton */
    bool numeric = true;
    for (const char *p = host; *p && numeric; p++)
        numeric = isxdigit((unsigned char)*p) || *p == '.' || *p == 'x' || *p == 'X';
    if (numeric) {
        struct in_addr a;
        if (inet_aton(host, &a)) {
            *obfuscated = !is_dotted_quad(host);
            return classify_v4(ntohl(a.s_addr));
        }
    }
    return HOST_PUBLIC;
}

static void analyse_url(const char *s, size_t len, size_t at, size_t scheme_len, struct det_result *r)
{
    char scheme[16] = "";
    if (scheme_len > 0 && scheme_len < sizeof scheme) {
        for (size_t i = 0; i < scheme_len; i++)
            scheme[i] = (char)tolower((unsigned char)s[at + i]);
        scheme[scheme_len] = '\0';
    }

    static const char *const bad_schemes[] = {"gopher", "dict", "ldap", "ldaps", "tftp", "file",
                                              "jar", "netdoc", "sftp", "smb", "redis", "mysql", "ftp"};
    for (size_t k = 0; k < ARRAY_LEN(bad_schemes); k++)
        if (strcmp(scheme, bad_schemes[k]) == 0 && strcmp(scheme, "ftp") != 0)
            det_result_set(r, strcmp(scheme, "gopher") == 0 || strcmp(scheme, "dict") == 0 ? 85 : 70, s, len, at,
                           "SSRF-prone URL scheme %s://", scheme);

    /* authority */
    size_t p = at + scheme_len + (scheme_len ? 3 : 2);
    size_t end = p;
    while (end < len && s[end] != '/' && s[end] != '?' && s[end] != '#' && s[end] != '\\' &&
           !isspace((unsigned char)s[end]) && s[end] != '"' && s[end] != '\'')
        end++;
    /* user-info: the real host follows the last '@' */
    size_t hstart = p;
    for (size_t i = p; i < end; i++)
        if (s[i] == '@')
            hstart = i + 1;
    char host[256];
    size_t hn = 0;
    bool v6 = hstart < end && s[hstart] == '[';
    for (size_t i = hstart; i < end && hn + 1 < sizeof host; i++) {
        if (!v6 && s[i] == ':')
            break;
        host[hn++] = (char)tolower((unsigned char)s[i]);
        if (v6 && s[i] == ']')
            break;
    }
    host[hn] = '\0';
    while (hn > 0 && host[hn - 1] == '.') /* trailing dot FQDN */
        host[--hn] = '\0';

    bool obf = false;
    enum host_class hc = classify_host(host, &obf);
    bool userinfo = hstart != p;
    switch (hc) {
    case HOST_METADATA:
        det_result_set(r, 95, s, len, at, "SSRF to cloud metadata endpoint (%s)", host);
        break;
    case HOST_LOOPBACK:
        det_result_set(r, obf || userinfo ? 90 : 80, s, len, at, "SSRF to loopback address %s%s", host,
                       obf ? " (obfuscated IP notation)" : "");
        break;
    case HOST_PRIVATE:
        det_result_set(r, obf || userinfo ? 85 : 80, s, len, at, "SSRF to internal network address %s%s", host,
                       obf ? " (obfuscated IP notation)" : "");
        break;
    case HOST_REBIND: {
        /* "127.0.0.1.nip.io" embeds the address it resolves to */
        struct in_addr embedded;
        char lead[64];
        size_t ll = 0;
        int dots = 0;
        while (host[ll] && ll < sizeof lead - 1 && (isdigit((unsigned char)host[ll]) || host[ll] == '.')) {
            if (host[ll] == '.' && ++dots == 4)
                break;
            lead[ll] = host[ll];
            ll++;
        }
        lead[ll] = '\0';
        bool internal = dots == 4 && inet_aton(lead, &embedded) && classify_v4(ntohl(embedded.s_addr)) != HOST_PUBLIC;
        det_result_set(r, internal ? 85 : 70, s, len, at, "SSRF via wildcard DNS host %s%s", host,
                       internal ? " (resolves to an internal address)" : "");
        break;
    }
    case HOST_PUBLIC:
        if (obf)
            det_result_set(r, 45, s, len, at, "URL with obfuscated numeric host %s", host);
        break;
    }
}

int det_ssrf(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    (void)ctx;
    det_result_clear(r);
    if (len > 65536)
        len = 65536;
    for (size_t i = 0; i + 2 < len; i++) {
        if (s[i] != ':' || s[i + 1] != '/' || s[i + 2] != '/')
            continue;
        size_t b = i;
        while (b > 0 && (isalnum((unsigned char)s[b - 1]) || s[b - 1] == '+' || s[b - 1] == '-' || s[b - 1] == '.'))
            b--;
        if (b == i)
            continue;
        analyse_url(s, len, b, i - b, r);
    }
    /* protocol-relative URL as the whole value: //169.254.169.254/ */
    if (len > 2 && s[0] == '/' && s[1] == '/' && s[2] != '/')
        analyse_url(s, len, 0, 0, r);
    return r->score;
}
