#include "test.h"

#include "normalize.h"

static const char *norm(const char *in, unsigned *flags)
{
    static strbuf sb;
    static int init;
    if (!init) {
        sb_init(&sb, 0);
        init = 1;
    }
    *flags = 0;
    norm_for_inspection(in, strlen(in), true, &sb, flags);
    return sb_str(&sb);
}

TEST(norm_single_and_plus_decoding)
{
    unsigned f;
    CHECK_STR(norm("hello+world%21", &f), "hello world!");
    CHECK_INT(f, 0);
    CHECK_STR(norm("UNION%20SELECT", &f), "union select");
}

TEST(norm_detects_double_encoding)
{
    unsigned f;
    CHECK_STR(norm("%253Cscript%253E", &f), "<script>");
    CHECK(f & NF_DOUBLE_ENCODED);
    CHECK_STR(norm("..%252f..%252fetc", &f), "../../etc");
    CHECK(f & NF_DOUBLE_ENCODED);
}

TEST(norm_invalid_encoding_kept)
{
    unsigned f;
    CHECK_STR(norm("100%zz", &f), "100%zz");
    CHECK(f & NF_INVALID_ENCODING);
}

TEST(norm_unicode_and_overlong)
{
    unsigned f;
    CHECK_STR(norm("%u003cscript%u003e", &f), "<script>");
    CHECK(f & NF_UNICODE_ESCAPE);
    CHECK_STR(norm("..%c0%af..%c0%afetc", &f), "../../etc");
    CHECK(f & NF_OVERLONG_UTF8);
    /* fullwidth < and > (U+FF1C / U+FF1E) */
    CHECK_STR(norm("\xef\xbc\x9cscript\xef\xbc\x9e", &f), "<script>");
    CHECK(f & NF_FULLWIDTH);
}

TEST(norm_html_entities_decoded)
{
    unsigned f;
    CHECK_STR(norm("&lt;img src=x onerror=alert(1)&gt;", &f), "<img src=x onerror=alert(1)>");
    CHECK(f & NF_HTML_ENTITY);
    CHECK_STR(norm("&#106;&#x61;vascript&colon;", &f), "javascript:");
    CHECK_STR(norm("&#0000106avascript", &f), "javascript");
    CHECK_STR(norm("&amp;lt;b&amp;gt;", &f), "<b>");
    CHECK_STR(norm("Tom &amp Jerry", &f), "tom & jerry");
    CHECK_STR(norm("AT&T rocks", &f), "at&t rocks");
}

TEST(norm_nul_bytes_removed)
{
    unsigned f;
    CHECK_STR(norm("scr%00ipt", &f), "script");
    CHECK(f & NF_NUL_BYTE);
}

static const char *npath(const char *in, unsigned *flags)
{
    static strbuf sb;
    static int init;
    if (!init) {
        sb_init(&sb, 0);
        init = 1;
    }
    *flags = 0;
    norm_path(in, &sb, flags);
    return sb_str(&sb);
}

TEST(norm_path_dot_segments)
{
    unsigned f;
    CHECK_STR(npath("/a/b/../c/./d", &f), "/a/c/d");
    CHECK(f & NF_DOT_SEGMENTS);
    CHECK(!(f & NF_PATH_ESCAPE));
    CHECK_STR(npath("//static///css/site.css", &f), "/static/css/site.css");
    CHECK_INT(f, 0);
    CHECK_STR(npath("/images/../../../etc/passwd", &f), "/etc/passwd");
    CHECK(f & NF_PATH_ESCAPE);
    CHECK_STR(npath("/a\\..\\..\\windows\\win.ini", &f), "/windows/win.ini");
    CHECK(f & NF_BACKSLASH);
    CHECK(f & NF_PATH_ESCAPE);
    CHECK_STR(npath("/docs/", &f), "/docs/");
    CHECK_STR(npath("/", &f), "/");
}
