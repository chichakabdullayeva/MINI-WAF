#ifndef PROXY_H
#define PROXY_H

#include <netinet/in.h>
#include "http_parser.h"

/* backend-ə bloklanmayan connect açır, fd qaytarır (xəta olsa -1) */
int proxy_connect(const struct sockaddr_in *addr);

/*
 * backend-ə gedəcək sorğunu hazırlayır. Connection başlığı dəyişdirilir
 * (hər sorğu üçün bağlantı bağlanır), X-Forwarded-For müştəri IP-si ilə yazılır.
 * qaytarılan buffer-i çağıran free() etməlidir.
 */
char *proxy_build_request(const http_request_t *req, const char *client_ip,
			  size_t *out_len);

/* host adını (məs. localhost) IPv4 ünvana çevirir */
int proxy_resolve(const char *host, int port, struct sockaddr_in *out);

#endif
