/* Admin API (minimal bootstrap: health endpoint only). */
#include <string.h>

#include "app.h"

void admin_handle(struct conn *c, void *ctx)
{
    (void)ctx;
    char buf[1024];
    if (conn_read(c, buf, sizeof buf) <= 0)
        return;
    static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n"
                               "Connection: close\r\n\r\n{\"status\":\"ok\"}\n";
    conn_write_all(c, resp, sizeof resp - 1);
}
