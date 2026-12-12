#include "log.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>

#include "util.h"

static atomic_int g_level = LOG_INFO;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static const char *const level_names[] = {"DEBUG", "INFO", "WARN", "ERROR"};

void log_set_level(enum log_level level)
{
    atomic_store(&g_level, (int)level);
}

enum log_level log_get_level(void)
{
    return (enum log_level)atomic_load(&g_level);
}

int log_level_from_string(const char *s)
{
    for (int i = 0; i < (int)ARRAY_LEN(level_names); i++)
        if (str_ieq(s, level_names[i]))
            return i;
    return -1;
}

void log_msg(enum log_level level, const char *fmt, ...)
{
    if ((int)level < atomic_load(&g_level))
        return;

    char ts[40];
    time_format_iso(time_now_ms(), ts, sizeof ts);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_lock);
    fprintf(stderr, "%s [%-5s] %s\n", ts, level_names[level], msg);
    pthread_mutex_unlock(&g_lock);
}
