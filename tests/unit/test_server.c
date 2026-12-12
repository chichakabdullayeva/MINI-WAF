#include "test.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "conn.h"
#include "server.h"

/* Echo handler: reads one chunk and writes it back prefixed with the peer IP. */
static void echo_handler(struct conn *c, void *ctx)
{
    (void)ctx;
    char buf[256];
    ssize_t n = conn_read(c, buf, sizeof buf);
    if (n <= 0)
        return;
    char out[400];
    int m = snprintf(out, sizeof out, "%s:%.*s", c->peer_ip, (int)n, buf);
    conn_write_all(c, out, (size_t)m);
}

static int roundtrip(int port, const char *msg, char *reply, size_t rsz)
{
    char err[128];
    int fd = tcp_connect("127.0.0.1", port, 2000, err, sizeof err);
    if (fd < 0)
        return -1;
    if (send(fd, msg, strlen(msg), 0) < 0) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    ssize_t n;
    while (got + 1 < rsz && (n = recv(fd, reply + got, rsz - 1 - got, 0)) > 0)
        got += (size_t)n;
    reply[got] = '\0';
    close(fd);
    return (int)got;
}

TEST(server_serves_concurrent_connections)
{
    struct server s;
    char err[256];
    CHECK(server_start(&s, "test", "127.0.0.1", 0, 4, 2000, echo_handler, NULL, NULL, err, sizeof err));
    int port = server_bound_port(&s);
    CHECK(port > 0);
    char reply[512];
    for (int i = 0; i < 20; i++) {
        char msg[32];
        snprintf(msg, sizeof msg, "ping-%d", i);
        CHECK(roundtrip(port, msg, reply, sizeof reply) > 0);
        char expect[64];
        snprintf(expect, sizeof expect, "127.0.0.1:%s", msg);
        CHECK_STR(reply, expect);
    }
    server_stop(&s);
    /* the port is released after stop */
    char err2[128];
    CHECK(tcp_connect("127.0.0.1", port, 500, err2, sizeof err2) < 0);
}

TEST(server_rejects_bad_listen_address)
{
    struct server s;
    char err[256];
    CHECK(!server_start(&s, "bad", "not-an-ip", 0, 1, 1000, echo_handler, NULL, NULL, err, sizeof err));
    CHECK(strstr(err, "invalid listen address") != NULL);
}

TEST(tcp_connect_reports_refused)
{
    char err[256] = "";
    /* port 1 on loopback is essentially never listening */
    CHECK(tcp_connect("127.0.0.1", 1, 500, err, sizeof err) < 0);
    CHECK(err[0] != '\0');
    CHECK(tcp_connect("no-such-host.invalid", 80, 500, err, sizeof err) < 0);
}
