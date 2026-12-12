#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

static const char overload_response[] =
    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 18\r\n"
    "Retry-After: 1\r\nConnection: close\r\n\r\nserver overloaded\n";

static void peer_from_sockaddr(const struct sockaddr_storage *ss, struct pending *p)
{
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &s4->sin_addr, p->peer_ip, sizeof p->peer_ip);
        p->peer_port = ntohs(s4->sin_port);
    } else {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        inet_ntop(AF_INET6, &s6->sin6_addr, p->peer_ip, sizeof p->peer_ip);
        p->peer_port = ntohs(s6->sin6_port);
        /* show IPv4-mapped peers in their IPv4 form */
        if (str_starts_with(p->peer_ip, "::ffff:") && strchr(p->peer_ip, '.'))
            memmove(p->peer_ip, p->peer_ip + 7, strlen(p->peer_ip + 7) + 1);
    }
    if (!ip_parse(p->peer_ip, &p->peer))
        memset(&p->peer, 0, sizeof p->peer);
}

static void *accept_loop(void *arg)
{
    struct server *s = arg;
    while (!atomic_load(&s->stopping)) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        int fd = accept4(s->listen_fd, (struct sockaddr *)&ss, &sl, SOCK_CLOEXEC);
        if (fd < 0) {
            if (atomic_load(&s->stopping))
                break;
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (errno == EMFILE || errno == ENFILE) {
                log_warn("%s: out of file descriptors", s->name);
                usleep(50000);
                continue;
            }
            if (errno == EINVAL || errno == EBADF)
                break; /* listener closed */
            log_warn("%s: accept: %s", s->name, strerror(errno));
            continue;
        }
        struct pending p;
        p.fd = fd;
        peer_from_sockaddr(&ss, &p);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        sock_set_timeouts(fd, s->timeout_ms);

        pthread_mutex_lock(&s->lock);
        if (s->qlen == s->qcap) {
            pthread_mutex_unlock(&s->lock);
            atomic_fetch_add(&s->rejected, 1);
            ssize_t w = send(fd, overload_response, sizeof overload_response - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
            (void)w;
            close(fd);
            continue;
        }
        s->queue[(s->qhead + s->qlen) % s->qcap] = p;
        s->qlen++;
        pthread_cond_signal(&s->cond);
        pthread_mutex_unlock(&s->lock);
    }
    return NULL;
}

static void *worker_loop(void *arg)
{
    struct server *s = arg;
    for (;;) {
        pthread_mutex_lock(&s->lock);
        while (s->qlen == 0 && !atomic_load(&s->stopping))
            pthread_cond_wait(&s->cond, &s->lock);
        if (s->qlen == 0 && atomic_load(&s->stopping)) {
            pthread_mutex_unlock(&s->lock);
            break;
        }
        struct pending p = s->queue[s->qhead];
        s->qhead = (s->qhead + 1) % s->qcap;
        s->qlen--;
        pthread_mutex_unlock(&s->lock);

        struct conn c;
        memset(&c, 0, sizeof c);
        c.fd = p.fd;
        c.peer = p.peer;
        c.peer_port = p.peer_port;
        str_copy(c.peer_ip, sizeof c.peer_ip, p.peer_ip);

        atomic_fetch_add(&s->active, 1);
        if (s->tls && !conn_tls_accept(&c, s->tls)) {
            log_debug("%s: TLS handshake failed from %s", s->name, c.peer_ip);
        } else {
            s->handler(&c, s->ctx);
        }
        conn_close(&c);
        atomic_fetch_sub(&s->active, 1);
    }
    return NULL;
}

bool server_start(struct server *s, const char *name, const char *addr, int port, int workers, int timeout_ms,
                  conn_handler handler, void *ctx, struct tls_server *tls, char *err, size_t errlen)
{
    memset(s, 0, sizeof *s);
    str_copy(s->name, sizeof s->name, name);
    s->timeout_ms = timeout_ms;
    s->handler = handler;
    s->ctx = ctx;
    s->tls = tls;
    s->listen_fd = tcp_listen(addr, port, 512, err, errlen);
    if (s->listen_fd < 0)
        return false;
    pthread_mutex_init(&s->lock, NULL);
    pthread_cond_init(&s->cond, NULL);
    s->qcap = (size_t)workers * 16;
    s->queue = calloc(s->qcap, sizeof *s->queue);
    s->workers = calloc((size_t)workers, sizeof *s->workers);
    if (!s->queue || !s->workers) {
        snprintf(err, errlen, "out of memory");
        close(s->listen_fd);
        free(s->queue);
        free(s->workers);
        return false;
    }
    for (int i = 0; i < workers; i++) {
        if (pthread_create(&s->workers[i], NULL, worker_loop, s) != 0) {
            snprintf(err, errlen, "cannot create worker thread");
            atomic_store(&s->stopping, true);
            pthread_cond_broadcast(&s->cond);
            for (int k = 0; k < i; k++)
                pthread_join(s->workers[k], NULL);
            close(s->listen_fd);
            free(s->queue);
            free(s->workers);
            return false;
        }
        s->nworkers++;
    }
    if (pthread_create(&s->accept_thread, NULL, accept_loop, s) != 0) {
        snprintf(err, errlen, "cannot create accept thread");
        server_stop(s);
        return false;
    }
    s->started = true;
    log_info("%s listening on %s:%d (%d workers%s)", name, addr, port, workers, tls ? ", TLS" : "");
    return true;
}

void server_stop(struct server *s)
{
    if (!s->workers)
        return;
    atomic_store(&s->stopping, true);
    if (s->listen_fd >= 0) {
        shutdown(s->listen_fd, SHUT_RDWR); /* wakes accept() */
        if (s->started)
            pthread_join(s->accept_thread, NULL);
        close(s->listen_fd);
        s->listen_fd = -1;
    }
    pthread_mutex_lock(&s->lock);
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    for (int i = 0; i < s->nworkers; i++)
        pthread_join(s->workers[i], NULL);
    /* close connections that were accepted but never served */
    for (size_t i = 0; i < s->qlen; i++)
        close(s->queue[(s->qhead + i) % s->qcap].fd);
    free(s->queue);
    free(s->workers);
    s->queue = NULL;
    s->workers = NULL;
    pthread_cond_destroy(&s->cond);
    pthread_mutex_destroy(&s->lock);
}

int server_bound_port(const struct server *s)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    if (s->listen_fd < 0 || getsockname(s->listen_fd, (struct sockaddr *)&ss, &sl) != 0)
        return -1;
    if (ss.ss_family == AF_INET)
        return ntohs(((struct sockaddr_in *)&ss)->sin_port);
    return ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
}
