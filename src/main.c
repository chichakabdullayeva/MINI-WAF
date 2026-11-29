#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "logger.h"
#include "proxy.h"
#include "server.h"
#include "waf.h"

volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void usage(const char *prog)
{
	printf("İstifadə: %s [seçimlər]\n\n"
	       "  -l PORT   dinlənən port (default 8080)\n"
	       "  -b PORT   backend portu (default 5000)\n"
	       "  -H HOST   backend ünvanı (default 127.0.0.1)\n"
	       "  -s FAYL   imza faylı (default rules/signatures.conf)\n"
	       "  -o FAYL   log faylı (default waf_alerts.log)\n"
	       "  -r SAY    pəncərədə icazə verilən sorğu sayı, 0 = söndür (default 20)\n"
	       "  -w SANİYƏ rate limit pəncərəsi (default 10)\n"
	       "  -t SANİYƏ limit keçən IP-nin bloklanma müddəti (default 60)\n"
	       "  -m BAYT   maksimum Content-Length (default 1048576)\n"
	       "  -i SANİYƏ boş qalan bağlantının timeout-u (default 15)\n"
	       "  -c SAY    eyni anda maksimum bağlantı (default 4096)\n"
	       "  -a        bloklanan sorğuları backend-ə də göndər (POST /internal/waf-alert)\n"
	       "  -h        bu mesaj\n", prog);
}

static int num_arg(const char *s, long min, long max, const char *name, long *out)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || *s == '\0' || *end != '\0' || v < min || v > max) {
		fprintf(stderr, "%s üçün yanlış dəyər: %s (%ld ilə %ld arası olmalıdır)\n",
			name, s, min, max);
		return -1;
	}
	*out = v;
	return 0;
}

int main(int argc, char **argv)
{
	server_cfg_t scfg;
	waf_cfg_t wcfg;
	waf_t *waf;
	struct sigaction sa;
	const char *rules = "rules/signatures.conf";
	const char *logfile = "waf_alerts.log";
	const char *bhost = "127.0.0.1";
	long bport = 5000, v;
	int opt, remote = 0, rc = 1, nrules;

	memset(&scfg, 0, sizeof(scfg));
	scfg.listen_port = 8080;
	scfg.idle_timeout = 15;
	scfg.max_conns = 4096;
	wcfg.rate_limit = 20;
	wcfg.rate_window = 10;
	wcfg.block_secs = 60;
	wcfg.max_body = 1048576;

	while ((opt = getopt(argc, argv, "l:b:H:s:o:r:w:t:m:i:c:ah")) != -1) {
		switch (opt) {
		case 'l':
			if (num_arg(optarg, 1, 65535, "-l", &v) < 0)
				return 1;
			scfg.listen_port = (int)v;
			break;
		case 'b':
			if (num_arg(optarg, 1, 65535, "-b", &bport) < 0)
				return 1;
			break;
		case 'H':
			bhost = optarg;
			break;
		case 's':
			rules = optarg;
			break;
		case 'o':
			logfile = optarg;
			break;
		case 'r':
			if (num_arg(optarg, 0, 100000, "-r", &v) < 0)
				return 1;
			wcfg.rate_limit = (int)v;
			break;
		case 'w':
			if (num_arg(optarg, 1, 3600, "-w", &v) < 0)
				return 1;
			wcfg.rate_window = (int)v;
			break;
		case 't':
			if (num_arg(optarg, 0, 86400, "-t", &v) < 0)
				return 1;
			wcfg.block_secs = (int)v;
			break;
		case 'm':
			if (num_arg(optarg, 1, 67108864, "-m", &v) < 0)
				return 1;
			wcfg.max_body = (size_t)v;
			break;
		case 'i':
			if (num_arg(optarg, 1, 3600, "-i", &v) < 0)
				return 1;
			scfg.idle_timeout = (int)v;
			break;
		case 'c':
			if (num_arg(optarg, 1, 1000000, "-c", &v) < 0)
				return 1;
			scfg.max_conns = (int)v;
			break;
		case 'a':
			remote = 1;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (proxy_resolve(bhost, (int)bport, &scfg.backend) < 0) {
		fprintf(stderr, "backend ünvanı tapılmadı: %s\n", bhost);
		return 1;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (logger_init(logfile) < 0)
		return 1;
	waf = waf_create(&wcfg);
	if (waf == NULL) {
		fprintf(stderr, "yaddaş çatmır\n");
		logger_close();
		return 1;
	}
	nrules = waf_load_rules(waf, rules);
	if (nrules <= 0) {
		if (nrules == 0)
			fprintf(stderr, "%s faylında heç bir qayda yoxdur\n", rules);
		goto out;
	}
	logger_info("%d imza qaydası yükləndi (%s)", nrules, rules);

	if (remote && logger_enable_remote(&scfg.backend) < 0) {
		fprintf(stderr, "alert thread-i başlamadı\n");
		goto out;
	}

	logger_info("backend: %s:%ld, rate limit: %d sorğu / %d san, blok: %d san",
		    bhost, bport, wcfg.rate_limit, wcfg.rate_window, wcfg.block_secs);
	if (server_run(&scfg, waf) == 0)
		rc = 0;
	logger_info("dayandırıldı");
out:
	waf_destroy(waf);
	logger_close();
	return rc;
}
