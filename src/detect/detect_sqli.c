/*
 * SQL injection detection.
 *
 * The input is tokenized with a small SQL lexer and the token stream is
 * examined for structures that only make sense as SQL: UNION SELECT, boolean
 * tautologies, stacked queries, comment truncation after a string break,
 * time-delay and data-exfiltration functions, versioned comments, etc.
 *
 * Injection usually starts inside an existing string literal, so the value is
 * analysed three times: as-is, as if preceded by a single quote and as if
 * preceded by a double quote (the approach popularised by libinjection).
 * Plain text like "O'Brien" or "Tom and Jerry" produces no SQL structure in
 * any context and therefore scores zero.
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "detect.h"
#include "util.h"

enum tok_type {
    T_STRING, T_NUMBER, T_KEYWORD, T_FUNCTION, T_WORD, T_OPERATOR, T_LOGIC,
    T_COMMENT, T_SEMI, T_LPAREN, T_RPAREN, T_COMMA, T_VARIABLE, T_BACKTICK
};

struct token {
    enum tok_type type;
    size_t start;      /* offset into the analysed buffer */
    size_t len;
    char text[24];     /* lower-cased prefix of the token  */
    bool unterminated; /* strings/comments running to the end */
    bool versioned;    /* MySQL versioned comment */
};

#define MAX_TOKENS 192

struct lexer {
    const char *s;
    size_t len;
    size_t pos;
    struct token toks[MAX_TOKENS];
    size_t n;
    int comments;
    int versioned_comments;
};

static const char *const keywords[] = {
    "select", "union", "insert", "update", "delete", "drop", "create", "alter", "truncate",
    "exec", "execute", "declare", "from", "where", "into", "values", "table", "database",
    "having", "group", "order", "by", "limit", "offset", "join", "like", "rlike", "regexp",
    "between", "in", "is", "null", "true", "false", "case", "when", "then", "else", "end",
    "waitfor", "delay", "cast", "convert", "all", "distinct", "set", "shutdown", "grant",
    "procedure", "outfile", "dumpfile", "sounds", "collate", "information_schema", "load",
    "data", "infile", "replace", "merge", "returning", "pg_sleep", "sleep", "benchmark",
};

static const char *const logic_words[] = {"or", "and", "xor", "not", "div", "mod"};

static bool in_list(const char *w, const char *const *list, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(w, list[i]) == 0)
            return true;
    return false;
}

static void push(struct lexer *lx, enum tok_type t, size_t start, size_t len)
{
    if (lx->n >= MAX_TOKENS)
        return;
    struct token *tk = &lx->toks[lx->n++];
    memset(tk, 0, sizeof *tk);
    tk->type = t;
    tk->start = start;
    tk->len = len;
    size_t c = len < sizeof tk->text - 1 ? len : sizeof tk->text - 1;
    for (size_t i = 0; i < c; i++)
        tk->text[i] = (char)tolower((unsigned char)lx->s[start + i]);
    tk->text[c] = '\0';
}

static void lex_string(struct lexer *lx, char q)
{
    size_t start = lx->pos;
    lx->pos++;
    while (lx->pos < lx->len) {
        char c = lx->s[lx->pos];
        if (c == '\\' && q != '`') {
            lx->pos += 2;
            continue;
        }
        if (c == q) {
            if (lx->pos + 1 < lx->len && lx->s[lx->pos + 1] == q) { /* '' escape */
                lx->pos += 2;
                continue;
            }
            lx->pos++;
            push(lx, q == '`' ? T_BACKTICK : T_STRING, start, lx->pos - start);
            return;
        }
        lx->pos++;
    }
    if (lx->pos > lx->len)
        lx->pos = lx->len;
    push(lx, q == '`' ? T_BACKTICK : T_STRING, start, lx->pos - start);
    if (lx->n)
        lx->toks[lx->n - 1].unterminated = true;
}

static void tokenize(struct lexer *lx)
{
    while (lx->pos < lx->len && lx->n < MAX_TOKENS) {
        size_t i = lx->pos;
        unsigned char c = (unsigned char)lx->s[i];

        if (isspace(c) || c == 0xA0 || c == 0x1A) {
            lx->pos++;
            continue;
        }
        /* comments */
        if (c == '-' && i + 1 < lx->len && lx->s[i + 1] == '-' &&
            (i + 2 >= lx->len || isspace((unsigned char)lx->s[i + 2]) || lx->s[i + 2] == '-' ||
             iscntrl((unsigned char)lx->s[i + 2]))) {
            size_t e = i;
            while (e < lx->len && lx->s[e] != '\n')
                e++;
            push(lx, T_COMMENT, i, e - i);
            lx->comments++;
            lx->pos = e;
            continue;
        }
        if (c == '#') {
            size_t e = i;
            while (e < lx->len && lx->s[e] != '\n')
                e++;
            push(lx, T_COMMENT, i, e - i);
            lx->comments++;
            lx->pos = e;
            continue;
        }
        if (c == '/' && i + 1 < lx->len && lx->s[i + 1] == '*') {
            if (i + 2 < lx->len && lx->s[i + 2] == '!') {
                /* MySQL executable comment: the content is code; skip marker and version */
                lx->versioned_comments++;
                lx->pos = i + 3;
                while (lx->pos < lx->len && isdigit((unsigned char)lx->s[lx->pos]))
                    lx->pos++;
                continue;
            }
            const char *end = NULL;
            for (size_t k = i + 2; k + 1 < lx->len; k++) {
                if (lx->s[k] == '*' && lx->s[k + 1] == '/') {
                    end = lx->s + k;
                    break;
                }
            }
            size_t e = end ? (size_t)(end - lx->s) + 2 : lx->len;
            push(lx, T_COMMENT, i, e - i);
            if (!end && lx->n)
                lx->toks[lx->n - 1].unterminated = true;
            lx->comments++;
            lx->pos = e;
            continue;
        }
        if (c == '*' && i + 1 < lx->len && lx->s[i + 1] == '/') {
            lx->pos += 2; /* closing marker of a versioned comment */
            continue;
        }
        if (c == '\'' || c == '"' || c == '`') {
            lex_string(lx, (char)c);
            continue;
        }
        if (isdigit(c) || (c == '.' && i + 1 < lx->len && isdigit((unsigned char)lx->s[i + 1]))) {
            size_t e = i;
            if (c == '0' && i + 1 < lx->len && (lx->s[i + 1] == 'x' || lx->s[i + 1] == 'X')) {
                e = i + 2;
                while (e < lx->len && isxdigit((unsigned char)lx->s[e]))
                    e++;
            } else {
                while (e < lx->len && (isdigit((unsigned char)lx->s[e]) || lx->s[e] == '.' ||
                                       lx->s[e] == 'e' || lx->s[e] == 'E'))
                    e++;
            }
            /* "1abc" is a word, not a number */
            if (e < lx->len && (isalpha((unsigned char)lx->s[e]) || lx->s[e] == '_')) {
                while (e < lx->len && det_is_word_char((unsigned char)lx->s[e]))
                    e++;
                push(lx, T_WORD, i, e - i);
            } else {
                push(lx, T_NUMBER, i, e - i);
            }
            lx->pos = e;
            continue;
        }
        if (c == '@') {
            size_t e = i + 1;
            if (e < lx->len && lx->s[e] == '@')
                e++;
            while (e < lx->len && (det_is_word_char((unsigned char)lx->s[e]) || lx->s[e] == '.'))
                e++;
            push(lx, T_VARIABLE, i, e - i);
            lx->pos = e;
            continue;
        }
        if (isalpha(c) || c == '_' || c == '$') {
            size_t e = i;
            while (e < lx->len && (det_is_word_char((unsigned char)lx->s[e]) || lx->s[e] == '$' ||
                                   lx->s[e] == '.'))
                e++;
            char w[32];
            size_t wl = e - i < sizeof w - 1 ? e - i : sizeof w - 1;
            for (size_t k = 0; k < wl; k++)
                w[k] = (char)tolower((unsigned char)lx->s[i + k]);
            w[wl] = '\0';
            size_t k = e;
            while (k < lx->len && (lx->s[k] == ' ' || lx->s[k] == '\t'))
                k++;
            enum tok_type t;
            if (in_list(w, logic_words, ARRAY_LEN(logic_words)))
                t = T_LOGIC;
            else if (k < lx->len && lx->s[k] == '(')
                t = T_FUNCTION;
            else if (in_list(w, keywords, ARRAY_LEN(keywords)))
                t = T_KEYWORD;
            else
                t = T_WORD;
            push(lx, t, i, e - i);
            lx->pos = e;
            continue;
        }
        switch (c) {
        case ';': push(lx, T_SEMI, i, 1); lx->pos++; continue;
        case '(': push(lx, T_LPAREN, i, 1); lx->pos++; continue;
        case ')': push(lx, T_RPAREN, i, 1); lx->pos++; continue;
        case ',': push(lx, T_COMMA, i, 1); lx->pos++; continue;
        default: break;
        }
        /* operators, longest match first */
        static const char *const ops[] = {"<=>", "<=", ">=", "<>", "!=", "||", "&&", ":=", "=",
                                          "<", ">", "+", "-", "*", "/", "%", "^", "|", "&", "~", "!"};
        size_t olen = 0;
        for (size_t k = 0; k < ARRAY_LEN(ops); k++) {
            size_t ol = strlen(ops[k]);
            if (i + ol <= lx->len && memcmp(lx->s + i, ops[k], ol) == 0) {
                olen = ol;
                break;
            }
        }
        if (olen) {
            bool logic = (olen == 2 && (memcmp(lx->s + i, "||", 2) == 0 || memcmp(lx->s + i, "&&", 2) == 0));
            push(lx, logic ? T_LOGIC : T_OPERATOR, i, olen);
            lx->pos += olen;
            continue;
        }
        lx->pos++; /* anything else is noise */
    }
}

static bool is_operand(const struct token *t)
{
    return t->type == T_STRING || t->type == T_NUMBER || t->type == T_WORD ||
           t->type == T_VARIABLE || t->type == T_BACKTICK ||
           (t->type == T_KEYWORD && (strcmp(t->text, "null") == 0 || strcmp(t->text, "true") == 0 ||
                                     strcmp(t->text, "false") == 0));
}

static bool is_comparison(const struct token *t)
{
    if (t->type == T_OPERATOR)
        return strcmp(t->text, "=") == 0 || strcmp(t->text, "<") == 0 || strcmp(t->text, ">") == 0 ||
               strcmp(t->text, "<=") == 0 || strcmp(t->text, ">=") == 0 ||
               strcmp(t->text, "<>") == 0 || strcmp(t->text, "!=") == 0 || strcmp(t->text, "<=>") == 0;
    return t->type == T_KEYWORD && (strcmp(t->text, "like") == 0 || strcmp(t->text, "rlike") == 0 ||
                                    strcmp(t->text, "regexp") == 0 || strcmp(t->text, "is") == 0);
}

/* Compares two literal operands by their raw text (quotes stripped). */
static bool same_literal(const char *s, const struct token *a, const struct token *b)
{
    size_t as = a->start, al = a->len, bs = b->start, bl = b->len;
    if (a->type == T_STRING && al >= 1) {
        as++;
        al -= a->unterminated ? 1 : (al >= 2 ? 2 : 1);
    }
    if (b->type == T_STRING && bl >= 1) {
        bs++;
        bl -= b->unterminated ? 1 : (bl >= 2 ? 2 : 1);
    }
    return al == bl && strncasecmp(s + as, s + bs, al) == 0;
}

static bool numeric_compare_true(const char *s, const struct token *a, const struct token *op,
                                 const struct token *b)
{
    if (a->type != T_NUMBER || b->type != T_NUMBER)
        return false;
    char x[32], y[32];
    size_t xl = a->len < 31 ? a->len : 31, yl = b->len < 31 ? b->len : 31;
    memcpy(x, s + a->start, xl);
    x[xl] = '\0';
    memcpy(y, s + b->start, yl);
    y[yl] = '\0';
    double l = strtod(x, NULL), r = strtod(y, NULL);
    const char *o = op->text;
    if (!strcmp(o, "=") || !strcmp(o, "<=>")) return l == r;
    if (!strcmp(o, "<")) return l < r;
    if (!strcmp(o, ">")) return l > r;
    if (!strcmp(o, "<=")) return l <= r;
    if (!strcmp(o, ">=")) return l >= r;
    if (!strcmp(o, "<>") || !strcmp(o, "!=")) return l != r;
    return false;
}

static const char *const time_funcs[] = {"sleep", "benchmark", "pg_sleep", "dbms_lock.sleep",
                                         "dbms_pipe.receive_message"};
/* error-based extraction primitives: practically never seen outside of SQL injection */
static const char *const error_funcs[] = {"extractvalue", "updatexml", "exp", "name_const", "geometrycollection",
                                          "polygon", "multipoint", "json_keys", "gtid_subset"};
static const char *const danger_funcs[] = {
    "load_file", "extractvalue", "updatexml", "xp_cmdshell", "sp_executesql", "utl_inaddr.get_host_address",
    "utl_http.request", "dbms_xmlgen.getxml", "group_concat", "version", "database", "current_user",
    "user", "system_user", "session_user", "schema", "char", "chr", "concat", "concat_ws",
    "substring", "substr", "mid", "ascii", "ord", "hex", "unhex", "if", "iif", "elt", "make_set",
    "exp", "floor", "rand", "count", "cast", "convert", "name_const", "json_keys", "polygon",
    "geometrycollection", "row", "lo_import", "pg_read_file", "sqlite_version", "randomblob"};
static const char *const meta_words[] = {"information_schema", "sysobjects", "syscolumns",
                                         "pg_catalog", "pg_shadow", "sqlite_master", "mysql.user",
                                         "all_tables", "user_tables", "msysobjects", "sys.objects",
                                         "information_schema.tables", "information_schema.columns"};

/* Next non-comment token index at or after i. */
static size_t next_nc(const struct lexer *lx, size_t i)
{
    while (i < lx->n && lx->toks[i].type == T_COMMENT)
        i++;
    return i;
}

static void analyse(const char *buf, size_t len, size_t prefix, const char *orig, size_t orig_len,
                    struct det_result *r)
{
    struct lexer *lx = calloc(1, sizeof *lx);
    if (!lx)
        return;
    lx->s = buf;
    lx->len = len;
    tokenize(lx);

    const struct token *t = lx->toks;
    size_t n = lx->n;
    /* Did the payload break out of the assumed string context? */
    bool broke_out = prefix > 0 && n > 0 && t[0].type == T_STRING && !t[0].unterminated &&
                     t[0].start + t[0].len < len;
    int bonus = broke_out ? 10 : 0;

#define AT(tok) ((tok).start >= prefix ? (tok).start - prefix : 0)

    for (size_t i = 0; i < n; i++) {
        const struct token *a = &t[i];
        size_t j = next_nc(lx, i + 1);
        const struct token *b = j < n ? &t[j] : NULL;

        /* UNION [ALL|DISTINCT] SELECT */
        if (a->type == T_KEYWORD && strcmp(a->text, "union") == 0 && b) {
            size_t k = j;
            if (b->type == T_KEYWORD && (!strcmp(b->text, "all") || !strcmp(b->text, "distinct")))
                k = next_nc(lx, j + 1);
            while (k < n && t[k].type == T_LPAREN)
                k = next_nc(lx, k + 1);
            if (k < n && (t[k].type == T_KEYWORD || t[k].type == T_FUNCTION) && !strcmp(t[k].text, "select"))
                det_result_set(r, 90, orig, orig_len, AT(*a), "UNION SELECT query injection");
        }

        /* SELECT <expr> FROM */
        if ((a->type == T_KEYWORD || a->type == T_FUNCTION) && strcmp(a->text, "select") == 0) {
            bool structured = i > 0 && t[i - 1].type == T_LPAREN; /* subquery: (select ...) */
            for (size_t k = i + 1; k < n && k < i + 24; k++) {
                if (t[k].type == T_COMMA || t[k].type == T_FUNCTION || t[k].type == T_VARIABLE ||
                    (t[k].type == T_OPERATOR && !strcmp(t[k].text, "*")))
                    structured = true;
                if (t[k].type == T_KEYWORD && !strcmp(t[k].text, "from")) {
                    int sc = structured ? 70 : 35;
                    det_result_set(r, sc + bonus, orig, orig_len, AT(*a),
                                   i > 0 && t[i - 1].type == T_LPAREN ? "subquery (SELECT ... FROM)" : "SELECT ... FROM statement");
                    break;
                }
            }
            if (b && b->type == T_VARIABLE)
                det_result_set(r, 70 + bonus, orig, orig_len, AT(*a), "SELECT of server variable %s", b->text);
        }

        /* stacked queries: ; <statement> */
        if (a->type == T_SEMI && b &&
            (b->type == T_KEYWORD || b->type == T_FUNCTION || b->type == T_WORD)) {
            static const char *const stmt[] = {"select", "insert", "update", "delete", "drop", "create",
                                               "alter", "truncate", "exec", "execute", "declare",
                                               "shutdown", "grant", "waitfor", "set", "replace", "merge"};
            if (in_list(b->text, stmt, ARRAY_LEN(stmt))) {
                /*
                 * "; set by the company" is prose; "; set @a=1", "; drop table t" and
                 * "; select * from t" are not. Require SQL structure after the keyword.
                 */
                static const char *const structural[] = {"from", "into", "table", "database", "values",
                                                         "where", "delay", "procedure", "set", "all"};
                bool sql_like = false;
                size_t end = n < j + 12 ? n : j + 12;
                for (size_t k = j + 1; k < end && !sql_like; k++)
                    sql_like = t[k].type == T_OPERATOR || t[k].type == T_FUNCTION || t[k].type == T_VARIABLE ||
                               t[k].type == T_STRING || t[k].type == T_COMMENT || t[k].type == T_LPAREN ||
                               (t[k].type == T_KEYWORD && in_list(t[k].text, structural, ARRAY_LEN(structural)));
                size_t k = next_nc(lx, j + 1);
                bool ends_here = k >= n;
                if (sql_like)
                    det_result_set(r, 85 + bonus, orig, orig_len, AT(*a), "stacked query (; %s)", b->text);
                else if (ends_here)
                    det_result_set(r, 60 + bonus, orig, orig_len, AT(*a), "stacked query (; %s)", b->text);
                else
                    det_result_set(r, 35, orig, orig_len, AT(*a), "statement keyword after ';' (%s)", b->text);
            }
        }

        /* destructive / data-changing statements */
        if (a->type == T_KEYWORD && b) {
            if ((!strcmp(a->text, "drop") || !strcmp(a->text, "truncate")) && b->type == T_KEYWORD &&
                (!strcmp(b->text, "table") || !strcmp(b->text, "database")))
                det_result_set(r, 70 + bonus, orig, orig_len, AT(*a), "%s %s statement", a->text, b->text);
            if (!strcmp(a->text, "insert") && b->type == T_KEYWORD && !strcmp(b->text, "into")) {
                for (size_t k = j; k < n && k < j + 16; k++)
                    if ((t[k].type == T_KEYWORD || t[k].type == T_FUNCTION) && !strcmp(t[k].text, "values")) {
                        det_result_set(r, 70 + bonus, orig, orig_len, AT(*a), "INSERT INTO ... VALUES statement");
                        break;
                    }
            }
            if (!strcmp(a->text, "delete") && b->type == T_KEYWORD && !strcmp(b->text, "from"))
                det_result_set(r, 50 + bonus, orig, orig_len, AT(*a), "DELETE FROM statement");
            if (!strcmp(a->text, "into") && b->type == T_KEYWORD &&
                (!strcmp(b->text, "outfile") || !strcmp(b->text, "dumpfile")))
                det_result_set(r, 90, orig, orig_len, AT(*a), "SELECT INTO %s file write", b->text);
            if (!strcmp(a->text, "waitfor") && b->type == T_KEYWORD && !strcmp(b->text, "delay"))
                det_result_set(r, 90, orig, orig_len, AT(*a), "time-based injection (WAITFOR DELAY)");
        }

        /* functions */
        if (a->type == T_FUNCTION) {
            if (in_list(a->text, time_funcs, ARRAY_LEN(time_funcs)))
                det_result_set(r, 85 + bonus, orig, orig_len, AT(*a), "time-based injection (%s)", a->text);
            else if (in_list(a->text, error_funcs, ARRAY_LEN(error_funcs)) && (broke_out || i > 0))
                det_result_set(r, 80 + bonus, orig, orig_len, AT(*a), "error-based injection (%s)", a->text);
            else if (in_list(a->text, danger_funcs, ARRAY_LEN(danger_funcs))) {
                /* only meaningful next to other SQL structure */
                bool ctx = broke_out;
                for (size_t k = 0; k < n && !ctx; k++)
                    if (t[k].type == T_LOGIC || t[k].type == T_SEMI ||
                        (t[k].type == T_KEYWORD && (!strcmp(t[k].text, "select") || !strcmp(t[k].text, "union"))))
                        ctx = true;
                if (ctx)
                    det_result_set(r, 60 + bonus, orig, orig_len, AT(*a), "SQL function %s() in injection context", a->text);
            }
        }

        /* catalog / metadata access and server variables */
        if ((a->type == T_WORD || a->type == T_KEYWORD) && in_list(a->text, meta_words, ARRAY_LEN(meta_words)))
            det_result_set(r, 75, orig, orig_len, AT(*a), "database catalog access (%s)", a->text);
        if (a->type == T_VARIABLE && a->text[1] == '@' &&
            (strstr(a->text, "version") || strstr(a->text, "datadir") || strstr(a->text, "hostname") ||
             strstr(a->text, "servername")))
            det_result_set(r, 70, orig, orig_len, AT(*a), "server variable disclosure (%s)", a->text);

        /* boolean logic: LOGIC operand CMP operand  (tautologies) */
        if (a->type == T_LOGIC && strcmp(a->text, "not") != 0 && b) {
            bool is_or = !strcmp(a->text, "or") || !strcmp(a->text, "||") || !strcmp(a->text, "xor");
            size_t k = j;
            while (k < n && t[k].type == T_LPAREN)
                k = next_nc(lx, k + 1);
            size_t k2 = next_nc(lx, k + 1), k3 = next_nc(lx, k2 + 1);
            if (k3 < n && is_operand(&t[k]) && is_comparison(&t[k2]) && is_operand(&t[k3])) {
                bool eq_op = !strcmp(t[k2].text, "=") || !strcmp(t[k2].text, "like") || !strcmp(t[k2].text, "<=>");
                if (eq_op && t[k].type != T_WORD && t[k3].type != T_WORD && same_literal(buf, &t[k], &t[k3]))
                    det_result_set(r, (is_or ? 80 : 65) + bonus, orig, orig_len, AT(*a),
                                   "boolean tautology (%s %s %s %s)", a->text, t[k].text, t[k2].text, t[k3].text);
                else if (numeric_compare_true(buf, &t[k], &t[k2], &t[k3]))
                    det_result_set(r, (is_or ? 60 : 45) + bonus * 2, orig, orig_len, AT(*a),
                                   "always-true comparison (%s %s %s %s)", a->text, t[k].text, t[k2].text, t[k3].text);
                else if (broke_out && t[k].type != T_WORD)
                    det_result_set(r, 70, orig, orig_len, AT(*a),
                                   "boolean condition injected after string break (%s)", a->text);
            } else if (k < n && broke_out) {
                /* ' or true -- / ' or 1# / ' and sleep(5) */
                bool truthy = (t[k].type == T_NUMBER) ||
                              (t[k].type == T_KEYWORD && (!strcmp(t[k].text, "true") || !strcmp(t[k].text, "null")));
                size_t after = k + 1;
                bool tail_ok = after >= n || t[after].type == T_COMMENT || t[after].type == T_SEMI ||
                               t[after].type == T_STRING;
                if (truthy && tail_ok)
                    det_result_set(r, 80, orig, orig_len, AT(*a), "boolean injection (%s %s)", a->text, t[k].text);
                else if (t[k].type == T_FUNCTION || t[k].type == T_LPAREN || t[k].type == T_VARIABLE)
                    det_result_set(r, 80, orig, orig_len, AT(*a), "blind injection: %s condition after string break",
                                   a->text);
            } else if (k < n && i > 0 && t[i - 1].type == T_NUMBER && is_or &&
                       t[k].type == T_NUMBER && (k + 1 >= n || t[k + 1].type == T_COMMENT)) {
                det_result_set(r, 60, orig, orig_len, AT(*a), "numeric boolean injection (%s %s)", a->text, t[k].text);
            }
        }
    }

    /* string break followed by ORDER BY / GROUP BY <n>: column enumeration */
    if (broke_out) {
        for (size_t k = 1; k + 2 < n && k < 4; k++) {
            if (t[k].type == T_KEYWORD && (!strcmp(t[k].text, "order") || !strcmp(t[k].text, "group")) &&
                t[k + 1].type == T_KEYWORD && !strcmp(t[k + 1].text, "by") && t[k + 2].type == T_NUMBER)
                det_result_set(r, 80, orig, orig_len, AT(t[k]), "column enumeration (%s BY %s)", t[k].text,
                               t[k + 2].text);
        }
    }

    /* string break followed by a comment: admin'-- */
    if (broke_out) {
        size_t j = 1;
        if (j < n && t[j].type == T_COMMENT)
            det_result_set(r, 80, orig, orig_len, AT(t[j]), "string terminated and query truncated by comment");
        else if (j < n && t[j].type == T_SEMI)
            det_result_set(r, 65, orig, orig_len, AT(t[j]), "string terminated followed by statement separator");
        else if (j + 1 < n && t[j].type == T_RPAREN &&
                 (t[j + 1].type == T_COMMENT || t[j + 1].type == T_LOGIC || t[j + 1].type == T_SEMI))
            det_result_set(r, 75, orig, orig_len, AT(t[j]), "string and parenthesis closed to alter query");
    }

    if (lx->versioned_comments > 0 && r->score > 0)
        det_result_set(r, r->score + 10, orig, orig_len, 0, "%s (MySQL versioned comment obfuscation)", r->reason);
    else if (lx->versioned_comments > 0)
        det_result_set(r, 50, orig, orig_len, 0, "MySQL versioned comment (/*! ... */)");

#undef AT
    free(lx);
}

int det_sqli(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    (void)ctx;
    det_result_clear(r);
    if (len == 0)
        return 0;

    /* Fast reject: SQL injection needs at least one of these characters/words. */
    bool interesting = false;
    for (size_t i = 0; i < len && !interesting; i++) {
        unsigned char c = (unsigned char)s[i];
        if (strchr("'\"`;=()#-/@<>|&", c) && c != '\0')
            interesting = true;
    }
    if (!interesting && !det_find_word(s, len, "union") && !det_find_word(s, len, "select") &&
        !det_find_word(s, len, "or") && !det_find_word(s, len, "and") && !det_find_word(s, len, "drop") &&
        !det_find_word(s, len, "insert") && !det_find_word(s, len, "waitfor"))
        return 0;

    size_t cap = len > 4096 ? 4096 : len; /* bound the work per value */
    char *buf = malloc(cap + 2);
    if (!buf)
        return 0;

    /* context 0: as-is */
    memcpy(buf, s, cap);
    buf[cap] = '\0';
    analyse(buf, cap, 0, s, len, r);

    /* contexts 1 and 2: value lands inside '...' or "..." */
    static const char quotes[] = {'\'', '"'};
    for (size_t q = 0; q < sizeof quotes; q++) {
        if (!memchr(s, quotes[q], cap))
            continue;
        buf[0] = quotes[q];
        memcpy(buf + 1, s, cap);
        buf[cap + 1] = '\0';
        analyse(buf, cap + 1, 1, s, len, r);
    }
    free(buf);
    return r->score;
}
