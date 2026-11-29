#ifndef SERVER_H
#define SERVER_H

#include <netinet/in.h>
#include <signal.h>
#include "waf.h"

typedef struct {
	int listen_port;
	struct sockaddr_in backend;
	int idle_timeout;	/* saniyə */
	int max_conns;
} server_cfg_t;

/* main.c-də təyin olunub, siqnal gələndə 1 olur */
extern volatile sig_atomic_t g_stop;

int server_run(const server_cfg_t *cfg, waf_t *waf);

#endif
