#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rules.h"

TEST(rules_parse_line_roundtrip)
{
    char err[256] = "";
    struct waf_rule *r = rule_parse_line(
        "4242 | sqli | high | 2 | deny | ARGS,HEADER:X-Api | regex | union[[:space:]]+select|sleep\\( | Union or sleep",
        err, sizeof err);
    CHECK(r != NULL);
    if (!r) {
        fprintf(stderr, "    %s\n", err);
        return;
    }
    CHECK_INT(r->id, 4242);
    CHECK_INT(r->category, CAT_SQLI);
    CHECK_INT(r->severity, SEV_HIGH);
    CHECK_INT(r->level, 2);
    CHECK_INT(r->action, ACT_DENY);
    CHECK((r->targets & TGT_ARGS) == TGT_ARGS);
    CHECK(r->targets & TGT_HEADER);
    CHECK_STR(r->header, "X-Api");
    CHECK_STR(r->arg, "union[[:space:]]+select|sleep\\(");
    CHECK_STR(r->message, "Union or sleep");
    CHECK(r->re_compiled);

    strbuf sb;
    sb_init(&sb, 0);
    rule_format_line(r, &sb);
    struct waf_rule *r2 = rule_parse_line(sb_str(&sb), err, sizeof err);
    CHECK(r2 != NULL);
    if (r2) {
        CHECK_INT(r2->targets, r->targets);
        CHECK_STR(r2->arg, r->arg);
    }
    rule_free(r2);
    sb_free(&sb);
    rule_free(r);
}

TEST(rules_reject_invalid_definitions)
{
    char err[256];
    CHECK(rule_parse_line("1 | sqli | high | 1 | score | ARGS | regex | ([ | bad regex", err, sizeof err) == NULL);
    CHECK(strstr(err, "regex") != NULL);
    CHECK(rule_parse_line("1 | nope | high | 1 | score | ARGS | contains | x | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | extreme | 1 | score | ARGS | contains | x | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | high | 9 | score | ARGS | contains | x | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | high | 1 | score | NOWHERE | contains | x | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | high | 1 | score | ARGS | detect | magic | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | auto | 1 | score | ARGS | contains | x | m", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | high | 1 | score | ARGS", err, sizeof err) == NULL);
    CHECK(rule_parse_line("1 | sqli | high | 1 | score | ARGS | pm | , , | m", err, sizeof err) == NULL);
}

TEST(rules_phrase_lists_are_lowercased)
{
    char err[256];
    struct waf_rule *r = rule_parse_line("7 | scanner | high | 1 | score | HEADER:User-Agent | pm | SQLMap, Nikto ,nmap | Tools",
                                         err, sizeof err);
    CHECK(r != NULL);
    if (r) {
        CHECK_INT(r->nphrases, 3);
        CHECK_STR(r->phrases[0], "sqlmap");
        CHECK_STR(r->phrases[1], "nikto");
    }
    rule_free(r);
}

TEST(rules_default_file_loads)
{
    struct ruleset rs;
    ruleset_init(&rs);
    char err[512] = "";
    char dir[] = "/tmp/miniwaf_rules_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    bool ok = ruleset_load(&rs, "rules/default.rules", dir, err, sizeof err);
    if (!ok)
        fprintf(stderr, "    %s\n", err);
    CHECK(ok);
    CHECK(rs.count > 30);
    CHECK(ruleset_find(&rs, 2001) != NULL);
    CHECK(ruleset_find(&rs, 2001)->detector == det_sqli);
    ruleset_destroy(&rs);
    rmdir(dir);
}

TEST(rules_custom_rules_and_state_persist)
{
    char dir[] = "/tmp/miniwaf_rules_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char err[512] = "";

    struct ruleset rs;
    ruleset_init(&rs);
    CHECK(ruleset_load(&rs, "rules/default.rules", dir, err, sizeof err));
    int id = ruleset_next_custom_id(&rs);
    CHECK_INT(id, CUSTOM_RULE_ID_MIN);
    struct waf_rule *r = rule_create(id, "custom", "critical", 1, "deny", "QUERY_ARGS", "contains",
                                     "forbidden-word", "Blocks the forbidden word", err, sizeof err);
    CHECK(r != NULL);
    CHECK(ruleset_add_custom(&rs, r, err, sizeof err));
    CHECK(ruleset_set_enabled(&rs, 2001, false));
    CHECK(!ruleset_remove_custom(&rs, 2001, err, sizeof err)); /* built-in cannot be removed */
    ruleset_destroy(&rs);

    /* reload from disk */
    ruleset_init(&rs);
    CHECK(ruleset_load(&rs, "rules/default.rules", dir, err, sizeof err));
    struct waf_rule *c = ruleset_find(&rs, id);
    CHECK(c != NULL && c->custom && c->action == ACT_DENY);
    CHECK(ruleset_find(&rs, 2001) && !ruleset_find(&rs, 2001)->enabled);
    CHECK(ruleset_remove_custom(&rs, id, err, sizeof err));
    CHECK(ruleset_find(&rs, id) == NULL);
    ruleset_destroy(&rs);

    char p[600];
    snprintf(p, sizeof p, "%s/custom.rules", dir);
    unlink(p);
    snprintf(p, sizeof p, "%s/rule_state.conf", dir);
    unlink(p);
    rmdir(dir);
}
