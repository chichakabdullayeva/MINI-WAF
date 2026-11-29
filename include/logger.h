#ifndef LOGGER_H
#define LOGGER_H

#include <netinet/in.h>

/* waf_alerts.log faylını açır (append rejimində) */
int logger_init(const char *path);
void logger_close(void);

/* adi məlumat mesajları, stderr-ə gedir */
void logger_info(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/*
 * bloklanan sorğunu fayla yazır.
 * where = uri / headers / body, payload = tapılan şübhəli hissə
 */
void logger_alert(const char *ip, const char *type, const char *method,
		  const char *uri, const char *where, const char *payload);

/* istəyə bağlı: alert-ləri node backend-ə də göndər (POST /internal/waf-alert) */
int logger_enable_remote(const struct sockaddr_in *addr);

#endif
