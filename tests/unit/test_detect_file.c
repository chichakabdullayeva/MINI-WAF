#include "detect_helpers.h"
#include "util.h"

static const char *const traversal_attacks[] = {
    "../../../etc/passwd",
    "..\\..\\..\\windows\\win.ini",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "%252e%252e%252f%252e%252e%252fetc",
    "..%c0%af..%c0%af..%c0%afetc",
    "....//....//etc/passwd",
    "/static/..;/..;/WEB-INF/web.xml",
    "images/../../../../var/log/nginx/access.log",
};

static const char *const traversal_benign[] = {
    "report..final.pdf",
    "Wait... what?",
    "v1.2.3",
    "/images/logo.png",
    "../style.css",
    "a.b.c",
};

TEST(traversal_detection)
{
    expect_scores(det_traversal, traversal_attacks, ARRAY_LEN(traversal_attacks), 70, traversal_benign,
                  ARRAY_LEN(traversal_benign), 45, "file");
}

static const char *const lfi_attacks[] = {
    "/etc/passwd",
    "../../etc/shadow",
    "php://filter/convert.base64-encode/resource=index.php",
    "php://input",
    "expect://id",
    "file:///etc/passwd",
    "zip://uploads/avatar.jpg%23shell.php",
    "/proc/self/environ",
    "C:\\Windows\\win.ini",
    "../../../../.git/config",
    "../.env/../../home/user/.ssh/id_rsa",
};

static const char *const lfi_benign[] = {
    "passwords must be 12 characters",
    "my etc collection",
    "the environ variable",
    "winning ticket",
    "notes.txt",
    "sample size",
};

TEST(lfi_detection)
{
    expect_scores(det_lfi, lfi_attacks, ARRAY_LEN(lfi_attacks), 60, lfi_benign, ARRAY_LEN(lfi_benign), 40,
                  "page");
}

TEST(rfi_detection_depends_on_parameter)
{
    struct det_result r;
    CHECK(run_detector(det_rfi, "http://evil.example/shell.txt?", "page", &r) >= 80);
    CHECK(run_detector(det_rfi, "https://attacker.example/c99.php", "include", &r) >= 80);
    CHECK(run_detector(det_rfi, "ftp://10.0.0.5/x.php?", "q", &r) >= 70);
    CHECK(run_detector(det_rfi, "\\\\attacker\\share\\x.php", "file", &r) >= 70);
    /* ordinary links in ordinary parameters are fine */
    CHECK(run_detector(det_rfi, "https://example.com/blog/post", "website", &r) == 0);
    CHECK(run_detector(det_rfi, "https://example.com/index.php", "homepage", &r) == 0);
    CHECK(run_detector(det_rfi, "not a url", "page", &r) == 0);
}
