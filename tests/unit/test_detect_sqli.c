#include "detect_helpers.h"
#include "util.h"

static const char *const sqli_attacks[] = {
    "' OR '1'='1",
    "' or 'a'='a' --",
    "admin'--",
    "admin' #",
    "1' OR 1=1--",
    "1 OR 1=1",
    "\" or \"\"=\"",
    "') or ('a'='a",
    "1 UNION SELECT username, password FROM users",
    "-1' UNION ALL SELECT NULL,NULL,@@version-- -",
    "1%27%20UNION%20SELECT%201,2,3--",
    "1 UNION/**/SELECT/**/1,2",
    "1'; DROP TABLE users;--",
    "1; DELETE FROM accounts WHERE 1=1",
    "1' AND SLEEP(5)--",
    "1 AND BENCHMARK(5000000,MD5(1))",
    "'; WAITFOR DELAY '0:0:5'--",
    "1' AND extractvalue(1,concat(0x7e,version()))--",
    "' UNION SELECT table_name FROM information_schema.tables--",
    "1 /*!50000UNION*/ /*!50000SELECT*/ 1,2",
    "x' AND 1=(SELECT COUNT(*) FROM users)--",
    "1' or true--",
    "' INTO OUTFILE '/var/www/shell.php",
    "1;exec xp_cmdshell('dir')",
    "%2527%2520or%25201%253D1--",
    "1' AND ascii(substring((select password from users limit 1),1,1))>64--",
    "1' ORDER BY 10--",
    "1; SET @a = 1",
};

/* These must score as critical (>= 80) so they block on their own at default sensitivity. */
static const char *const sqli_critical[] = {
    "1' AND extractvalue(1,concat(0x7e,version()))--",
    "1' AND ascii(substring((select password from users limit 1),1,1))>64--",
    "1' ORDER BY 10--",
    "1'; DROP TABLE users;--",
    "' OR '1'='1",
};

TEST(sqli_strong_signals_are_critical)
{
    struct det_result r;
    for (size_t i = 0; i < ARRAY_LEN(sqli_critical); i++) {
        int s = run_detector(det_sqli, sqli_critical[i], "q", &r);
        if (s < 80)
            fprintf(stderr, "    %d %s (%s)\n", s, sqli_critical[i], r.reason);
        CHECK(s >= 80);
    }
}

static const char *const sqli_benign[] = {
    "O'Brien",
    "rock 'n' roll",
    "Tom and Jerry",
    "select your size",
    "Please select one from the menu",
    "union station",
    "it's 1 + 1 = 2",
    "100% cotton - machine wash",
    "C# developer #hiring",
    "john.doe@example.com",
    "I can't believe it's not butter",
    "drop me a line",
    "Order by phone: +1 (555) 010-0199",
    "price >= 10 and <= 20",
    "where is the nearest store?",
    "{\"name\": \"widget\", \"qty\": 3}",
    "--help",
    "best-of-2024 -- updated list",
    "Shakespeare's \"Romeo and Juliet\"",
    "update: we moved to a new office",
    "and/or",
    "SELECT",
    "Terms; set by the company",
    "Note; select the blue one",
    "Shipping; update address in your profile",
};

TEST(sqli_detects_attacks_and_allows_benign)
{
    expect_scores(det_sqli, sqli_attacks, ARRAY_LEN(sqli_attacks), 60, sqli_benign, ARRAY_LEN(sqli_benign),
                  45, "q");
}

TEST(sqli_reports_reason_and_evidence)
{
    struct det_result r;
    CHECK(run_detector(det_sqli, "1 UNION SELECT a,b FROM t", "id", &r) >= 90);
    CHECK(strstr(r.reason, "UNION SELECT") != NULL);
    CHECK(strstr(r.evidence, "union select") != NULL);

    CHECK(run_detector(det_sqli, "' or 'x'='x", "user", &r) >= 80);
    CHECK(strstr(r.reason, "tautology") != NULL);
}
