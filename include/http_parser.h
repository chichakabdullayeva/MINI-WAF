#ifndef HTTP_PARSER_H
#define HTTP_PARSER_H

#include <stddef.h>

#define HTTP_MAX_HEAD    8192	/* sorğu sətri + başlıqlar üçün ümumi limit */
#define HTTP_MAX_URI     2048
#define HTTP_MAX_HEADERS 4096

/* parserin qaytara biləcəyi nəticələr */
#define HTTP_OK              0
#define HTTP_ERR_BAD        -1
#define HTTP_ERR_URI_LONG   -2
#define HTTP_ERR_HDR_LARGE  -3

typedef struct {
	char method[16];	/* GET, POST, DELETE... */
	char uri[HTTP_MAX_URI];	/* /api/complaints?id=1 (olduğu kimi, decode olunmamış) */
	char version[16];	/* HTTP/1.1 */
	char headers[HTTP_MAX_HEADERS];	/* hər sətir \r\n ilə bitir */
	size_t headers_len;
	char *body;		/* buffer-in içinə işarə edir, ayrıca kopyalanmır */
	size_t body_len;
	size_t content_length;
	int has_content_length;
	int chunked;		/* Transfer-Encoding başlığı var */
	int expect_continue;
} http_request_t;

/* \r\n\r\n-in axırıncı baytından sonrakı mövqeyi qaytarır, tapmasa 0 */
size_t http_find_head_end(const char *buf, size_t len);

/* sorğu sətri və başlıqları parçalayır. head_len = \r\n\r\n daxil olmaqla uzunluq */
int http_parse_head(const char *buf, size_t head_len, http_request_t *req);

/*
 * url decode. dst-nin uzunluğu ən azı len + 1 olmalıdır.
 * neçə %XX decode olunduğunu qaytarır, yeni uzunluq out_len-ə yazılır
 */
size_t url_decode(const char *src, size_t len, char *dst, size_t *out_len);

#endif
