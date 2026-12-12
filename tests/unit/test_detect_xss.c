#include "detect_helpers.h"
#include "util.h"

static const char *const xss_attacks[] = {
    "<script>alert(1)</script>",
    "<ScRiPt src=//evil.example/x.js></script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(document.domain)>",
    "<svg onload=alert(1)//",
    "<body onload=alert('x')>",
    "<iframe src=\"javascript:alert(1)\"></iframe>",
    "<a href=\"jav&#x09;ascript:alert(1)\">click</a>",
    "<a href=\"&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1)\">x</a>",
    "javascript:alert(document.cookie)",
    " JaVaScRiPt:alert(1)",
    "\"><script>alert(1)</script>",
    "\" onmouseover=\"alert(1)",
    "' autofocus onfocus=alert(1) x='",
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "%253Cscript%253Ealert(1)%253C%252Fscript%253E",
    "&lt;img src=x onerror=alert(1)&gt;",
    "\xef\xbc\x9cscript\xef\xbc\x9e" "alert(1)\xef\xbc\x9c/script\xef\xbc\x9e",
    "<details open ontoggle=alert(1)>",
    "<object data=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\"></object>",
    "<iframe srcdoc=\"&lt;script&gt;alert(1)&lt;/script&gt;\">",
    "<div style=\"width:expression(alert(1))\">",
    "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\">",
    "';alert(String.fromCharCode(88,83,83))//",
    "\";alert(1);//",
    "{{constructor.constructor('alert(1)')()}}",
    "<x onclick=alert(1)>click",
    "<input autofocus onfocus=alert(1)>",
};

static const char *const xss_benign[] = {
    "I <3 this product",
    "if a < b and c > d then",
    "x<y",
    "5 << 2",
    "Read the onboarding guide",
    "visit https://example.com/page?id=1",
    "Use javascript for the frontend",
    "on-call schedule",
    "<<not a tag>>",
    "email me at a@b.co",
    "the 'one' and the \"other\"",
    "data:image/png;base64,iVBORw0KGgo=",
    "alert level: high",
    "online = true",
    "<- back",
};

TEST(xss_detects_attacks_and_allows_benign)
{
    expect_scores(det_xss, xss_attacks, ARRAY_LEN(xss_attacks), 60, xss_benign, ARRAY_LEN(xss_benign), 40,
                  "comment");
}

TEST(xss_markup_is_low_severity)
{
    struct det_result r;
    int s = run_detector(det_xss, "<b>bold</b> and <i>italic</i>", "bio", &r);
    CHECK(s > 0 && s < 40);
    s = run_detector(det_xss, "<img src=x onerror=alert(1)>", "bio", &r);
    CHECK(s >= 85);
    CHECK(strstr(r.reason, "onerror") != NULL);
}
