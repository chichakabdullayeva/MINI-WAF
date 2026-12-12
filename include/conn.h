/*
 * Connection abstraction over plain TCP or TLS (OpenSSL), with per-socket
 * timeouts, plus outbound connections to the upstream application.
 */
#ifndef MINIWAF_CONN_H
#define MINIWAF_CONN_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "ipfilter.h"

struct tls_server;

struct conn {
    int fd;
    void *ssl;            /* SSL* when TLS is active */
    char peer_ip[48];
    struct ip_addr peer;
    int peer_port;
    bool tls;
};

/* Applies send/receive timeouts to a socket. */
bool sock_set_timeouts(int fd, int timeout_ms);

/* Returns >0 bytes read, 0 on orderly close, -1 on error or timeout. */
ssize_t conn_read(struct conn *c, void *buf, size_t len);
bool conn_write_all(struct conn *c, const void *buf, size_t len);
void conn_close(struct conn *c);

/* TLS termination (no-ops returning false when built without OpenSSL). */
struct tls_server *tls_server_create(const char *cert_file, const char *key_file, char *err, size_t errlen);
void tls_server_free(struct tls_server *t);
bool conn_tls_accept(struct conn *c, struct tls_server *t);
bool tls_available(void);

/* Opens a TCP connection to host:port with a connect timeout. Returns fd or -1. */
int tcp_connect(const char *host, int port, int timeout_ms, char *err, size_t errlen);

/* Creates a listening socket (SO_REUSEADDR, CLOEXEC). Returns fd or -1. */
int tcp_listen(const char *addr, int port, int backlog, char *err, size_t errlen);

#endif
