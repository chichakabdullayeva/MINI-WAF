/*
 * Generic TCP server: one accept thread feeding a bounded queue served by a
 * fixed pool of worker threads. Each worker handles one connection at a time
 * with blocking I/O and socket timeouts, which keeps the request-handling
 * code straightforward. When the queue is full the accept thread answers
 * 503 immediately instead of letting connections pile up.
 */
#ifndef MINIWAF_SERVER_H
#define MINIWAF_SERVER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "conn.h"

typedef void (*conn_handler)(struct conn *c, void *ctx);

struct pending {
    int fd;
    struct ip_addr peer;
    char peer_ip[48];
    int peer_port;
};

struct server {
    char name[16];
    int listen_fd;
    int timeout_ms;
    conn_handler handler;
    void *ctx;
    struct tls_server *tls;

    pthread_t accept_thread;
    pthread_t *workers;
    int nworkers;

    pthread_mutex_t lock;
    pthread_cond_t cond;
    struct pending *queue;
    size_t qcap;
    size_t qhead;
    size_t qlen;
    atomic_bool stopping;
    atomic_int active;     /* connections being handled */
    atomic_ullong rejected; /* dropped because the queue was full */
    bool started;
};

bool server_start(struct server *s, const char *name, const char *addr, int port, int workers, int timeout_ms,
                  conn_handler handler, void *ctx, struct tls_server *tls, char *err, size_t errlen);
void server_stop(struct server *s);
/* Port actually bound (useful when started with port 0). */
int server_bound_port(const struct server *s);

#endif
