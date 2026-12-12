/*
 * OS command injection detection.
 *
 * Looks for a shell separator or substitution followed by a command. Many
 * command names are also English words ("cat", "more", "set"), so for those
 * the following token must look like a shell argument (an option, a path,
 * a variable, a redirection) or the command must end the value.
 */
#include <ctype.h>
#include <string.h>

#include "detect.h"
#include "util.h"

/* Commands that are essentially never ordinary words. */
static const char *const strong_cmds[] = {
    "whoami", "uname", "wget", "curl", "ncat", "netcat", "nc", "bash", "sh", "zsh", "ksh", "csh",
    "dash", "python", "python2", "python3", "perl", "ruby", "php", "nslookup", "ifconfig", "ipconfig",
    "netstat", "chmod", "chown", "crontab", "useradd", "usermod", "powershell", "pwsh", "certutil",
    "bitsadmin", "mshta", "rundll32", "regsvr32", "wmic", "tasklist", "taskkill", "systeminfo",
    "xterm", "socat", "telnet", "tftp", "base64", "xxd", "nohup", "busybox", "lsb_release",
    "getent", "passwd", "sudo", "ping", "traceroute", "dig", "ls", "id", "pwd", "cmd", "net1",
};

/* Commands that collide with English words; need argument-like context. */
static const char *const weak_cmds[] = {
    "cat", "echo", "printf", "sleep", "timeout", "kill", "rm", "cp", "mv", "dd", "touch", "mkdir",
    "find", "grep", "awk", "sed", "head", "tail", "more", "less", "nl", "env", "set", "export",
    "ps", "who", "w", "host", "type", "dir", "net", "reg", "ssh", "scp", "ftp", "java", "node",
    "su", "service", "systemctl", "uptime", "date", "hostname", "ip", "free", "df", "du", "last",
    "history", "tar", "zip", "unzip", "exec", "eval", "source", "sort", "tee", "ln",
};

static bool in_list(const char *w, const char *const *list, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(w, list[i]) == 0)
            return true;
    return false;
}

static bool looks_like_arg(const char *s, size_t len, size_t p)
{
    while (p < len && (s[p] == ' ' || s[p] == '\t' || s[p] == '+'))
        p++;
    if (p >= len)
        return true; /* command ends the value: "; id" */
    char c = s[p];
    if (strchr("-/$.~'\"`|&;><\\*", c))
        return true;
    if (isdigit((unsigned char)c))
        return true; /* "sleep 5", "ping 10.0.0.1" */
    /* "cat flag.txt" style: word containing a dot or slash */
    size_t e = p;
    while (e < len && !isspace((unsigned char)s[e]))
        e++;
    for (size_t k = p; k < e; k++)
        if (s[k] == '.' || s[k] == '/' || s[k] == '=')
            return true;
    return false;
}

/* Reads a command word at p (skipping a leading path like /usr/bin/). */
static size_t read_cmd(const char *s, size_t len, size_t p, char *out, size_t outsz)
{
    while (p < len && (s[p] == ' ' || s[p] == '\t' || s[p] == '+' || s[p] == '(' || s[p] == '{'))
        p++;
    /* optional absolute path */
    size_t last_slash = (size_t)-1;
    size_t q = p;
    while (q < len && (isalnum((unsigned char)s[q]) || s[q] == '/' || s[q] == '_' || s[q] == '.' ||
                       s[q] == '-' || s[q] == '\\')) {
        if (s[q] == '/' || s[q] == '\\')
            last_slash = q;
        q++;
    }
    size_t start = last_slash != (size_t)-1 && last_slash + 1 < q ? last_slash + 1 : p;
    size_t n = 0;
    size_t e = start;
    while (e < len && (isalnum((unsigned char)s[e]) || s[e] == '_') && n + 1 < outsz)
        out[n++] = s[e++];
    out[n] = '\0';
    /* tolerate ".exe" suffix */
    if (e + 4 <= len && strncasecmp(s + e, ".exe", 4) == 0)
        e += 4;
    return e;
}

static void check_command_at(const char *s, size_t len, size_t sep_at, size_t p, const char *sep,
                             struct det_result *r, bool strong_sep)
{
    char cmd[24];
    size_t end = read_cmd(s, len, p, cmd, sizeof cmd);
    if (cmd[0] == '\0')
        return;
    bool strong = in_list(cmd, strong_cmds, ARRAY_LEN(strong_cmds));
    bool weak = !strong && in_list(cmd, weak_cmds, ARRAY_LEN(weak_cmds));
    if (!strong && !weak)
        return;
    bool arg = looks_like_arg(s, len, end);
    if (strong && (arg || strong_sep))
        det_result_set(r, strong_sep ? 85 : (arg ? 80 : 75), s, len, sep_at, "command injection: '%s' after %s", cmd, sep);
    else if (weak && arg)
        det_result_set(r, strong_sep ? 80 : 65, s, len, sep_at, "command injection: '%s' after %s", cmd, sep);
    else
        det_result_set(r, 30, s, len, sep_at, "possible command after %s ('%s')", sep, cmd);
}

int det_cmdi(const char *s, size_t len, const struct det_ctx *ctx, struct det_result *r)
{
    (void)ctx;
    det_result_clear(r);
    if (len > 65536)
        len = 65536;

    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == ';')
            check_command_at(s, len, i, i + 1, "';'", r, true);
        else if (c == '\n' || c == '\r')
            check_command_at(s, len, i, i + 1, "newline", r, true);
        else if (c == '|') {
            size_t p = i + 1 < len && s[i + 1] == '|' ? i + 2 : i + 1;
            check_command_at(s, len, i, p, p == i + 2 ? "'||'" : "'|'", r, true);
            i = p - 1;
        } else if (c == '&') {
            size_t p = i + 1 < len && s[i + 1] == '&' ? i + 2 : i + 1;
            /* a single '&' is common in prose ("fish & chips"); treat it as weaker */
            check_command_at(s, len, i, p, p == i + 2 ? "'&&'" : "'&'", r, p == i + 2);
            i = p - 1;
        } else if (c == '`') {
            const char *close = memchr(s + i + 1, '`', len - i - 1);
            if (close) {
                check_command_at(s, len, i, i + 1, "backtick substitution", r, true);
                i = (size_t)(close - s);
            }
        } else if (c == '$' && i + 1 < len && s[i + 1] == '(') {
            if (memchr(s + i + 2, ')', len - i - 2)) {
                check_command_at(s, len, i, i + 2, "$() substitution", r, true);
                det_result_set(r, 40, s, len, i, "shell command substitution $()");
            }
        }
    }

    static const struct {
        const char *needle;
        int score;
        const char *why;
    } shell_iocs[] = {
        {"${ifs}", 85, "shell $IFS whitespace evasion"},
        {"$ifs$", 85, "shell $IFS whitespace evasion"},
        {"/bin/sh", 85, "shell binary path"},
        {"/bin/bash", 85, "shell binary path"},
        {"/bin/busybox", 85, "busybox invocation"},
        {"cmd.exe", 80, "Windows command interpreter"},
        {"cmd /c", 80, "Windows command interpreter"},
        {"powershell -", 85, "PowerShell invocation"},
        {"/dev/tcp/", 90, "bash /dev/tcp reverse shell"},
        {"/dev/udp/", 90, "bash /dev/udp reverse shell"},
        {"nc -e", 90, "netcat with -e (reverse shell)"},
        {"mkfifo", 75, "named pipe creation (reverse shell)"},
        {"| sh", 80, "pipe into shell"},
        {"|sh", 80, "pipe into shell"},
        {"| bash", 85, "pipe into shell"},
        {"|bash", 85, "pipe into shell"},
        {"() { :;};", 95, "Shellshock function definition"},
        {"() { :; };", 95, "Shellshock function definition"},
    };
    for (size_t k = 0; k < ARRAY_LEN(shell_iocs); k++) {
        const char *hit = mem_icase_find(s, len, shell_iocs[k].needle);
        if (hit)
            det_result_set(r, shell_iocs[k].score, s, len, (size_t)(hit - s), "%s", shell_iocs[k].why);
    }
    return r->score;
}
