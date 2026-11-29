#!/usr/bin/env bash
# WAF-ı real backend-in qarşısında yoxlayır. İstifadə: bash tests/run_tests.sh [valgrind]
cd "$(dirname "$0")/.." || exit 1

BPORT=15000
WPORT=18080
RPORT=18081
DPORT=18082
TMP=$(mktemp -d)
PASS=0
FAIL=0
PIDS=()
USE_VG=0
[ "$1" = "valgrind" ] && USE_VG=1

cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	rm -rf "$TMP"
}
trap cleanup EXIT

ok()   { PASS=$((PASS+1)); echo "PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL  $1"; }

wait_port() {
	local i
	for i in $(seq 1 100); do
		if (exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null; then return 0; fi
		sleep 0.1
	done
	return 1
}

# kod qaytarır; qalan arqumentlər curl-a gedir
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@"; }

expect() {
	local name=$1 want=$2 got
	shift 2
	got=$(code "$@")
	if [ "$got" = "$want" ]; then ok "$name"; else bad "$name (gözlənilən $want, gələn $got)"; fi
}

start_waf() { # log port bport extra...
	local log=$1 port=$2 bport=$3
	shift 3
	local cmd=(./mini_waf -l "$port" -b "$bport" -o "$log" "$@")
	if [ $USE_VG -eq 1 ]; then
		cmd=(valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=99 -q \
		     --log-file="$TMP/vg_$port.txt" "${cmd[@]}")
	fi
	"${cmd[@]}" 2>"$TMP/waf_$port.err" &
	PIDS+=($!)
	LAST_PID=$!
	wait_port "$port" || { echo "WAF $port portunda qalxmadı"; cat "$TMP/waf_$port.err"; exit 1; }
}

[ -x ./mini_waf ] || make || exit 1

echo "== backend başladılır"
PORT=$BPORT node test-backend/server.js >"$TMP/backend.log" 2>&1 &
PIDS+=($!)
wait_port $BPORT || { echo "backend qalxmadı"; exit 1; }

echo "== WAF başladılır (rate limit söndürülüb, timeout 3 san, alert göndərmə açıq)"
LOG="$TMP/main.log"
start_waf "$LOG" $WPORT $BPORT -r 0 -i 3 -a
MAINPID=$LAST_PID
U=http://127.0.0.1:$WPORT

echo "== normal sorğular"
expect "GET /"                         200 "$U/"
expect "GET sorğu parametri ilə"       200 "$U/api/complaints?id=1"
expect "HEAD"                          200 -I "$U/"
expect "POST normal JSON"              200 -d '{"title":"Su yoxdur","color":"#fff"}' -H 'Content-Type: application/json' "$U/api/complaints"
expect "PUT"                           200 -X PUT -d 'a=b' "$U/api/complaints"
expect "DELETE"                        200 -X DELETE "$U/api/complaints?id=3"
expect "OPTIONS"                       200 -X OPTIONS "$U/api/complaints"
expect "mətn içində apostrof və and"   200 -d "text=students' and teachers' room" "$U/api/complaints"
expect "boşluqlu axtarış (+)"          200 "$U/api/complaints?q=hello+world"
expect "iki nöqtə, nöqtəli vergül"     200 "$U/api/complaints?a=1;b=2&t=12:30"
expect "faylın adında nöqtə"           200 "$U/a/b.c/file..name.txt"
expect "Expect: 100-continue, böyük body" 200 -H 'Expect: 100-continue' --data-binary @<(head -c 5000 /dev/zero | tr '\0' 'a') "$U/api/complaints"
expect "keep-alive istəyən müştəri"    200 -H 'Connection: keep-alive' "$U/"

echo "== SQL Injection"
expect "OR 1=1 --"          403 "$U/api/complaints?id=1%27%20OR%201%3D1%20--%20"
expect "OR 'a'='a'"         403 "$U/api/complaints?name=x%27%20or%20%27a%27%3D%27a"
expect "UNION SELECT"       403 "$U/api/complaints?id=1%20UNION%20SELECT%20password%20FROM%20users"
expect "UNION/**/SELECT"    403 "$U/api/complaints?id=1%20UNION/**/SELECT%20null"
expect ";DROP TABLE"        403 "$U/api/complaints?id=1;DROP%20TABLE%20users"
expect "sleep()"            403 "$U/api/complaints?id=1%20and%20sleep(5)"
expect "information_schema" 403 "$U/api/complaints?t=information_schema.tables"
expect "ikiqat kodlama"     403 "$U/api/complaints?id=1%2527%2520OR%25201%253D1"
expect "böyük-kiçik hərf qarışıq" 403 "$U/api/complaints?id=1%20uNiOn%20SeLeCt%201"
expect "body-də SQLi (form)" 403 -d "id=1' OR '1'='1" "$U/api/complaints"
expect "body-də SQLi (JSON)" 403 -H 'Content-Type: application/json' -d '{"id":"1; DROP TABLE complaints"}' "$U/api/complaints"
expect "User-Agent-də SQLi"  403 -A "' OR 1=1 --" "$U/"
expect "Cookie-də SQLi"      403 -H "Cookie: sid=1' UNION SELECT 1" "$U/"

echo "== XSS"
expect "<script>"           403 "$U/api/complaints?q=%3Cscript%3Ealert(1)%3C/script%3E"
expect "< script (boşluqla)" 403 "$U/api/complaints?q=%3C%20script%3E"
expect "javascript:"        403 "$U/api/complaints?u=javascript:alert(1)"
expect "onerror="           403 "$U/api/complaints?q=%3Cimg%20src=x%20onerror=alert(1)%3E"
expect "onload="            403 "$U/api/complaints?q=%3Csvg%20onload=alert(1)%3E"
expect "iframe"             403 "$U/api/complaints?q=%3Ciframe%20src=//evil%3E"
expect "document.cookie"    403 "$U/api/complaints?q=document.cookie"
expect "body-də XSS"        403 -d 'comment=<script>alert(1)</script>' "$U/api/complaints"
expect "Referer-də XSS"     403 -e '"><script>alert(1)</script>' "$U/"
expect "online=1 normal parametr" 200 "$U/api/complaints?online=1&only=2"

echo "== Path Traversal"
expect "../../etc/passwd"   403 --path-as-is "$U/../../etc/passwd"
expect "%2e%2e%2f"          403 --path-as-is "$U/%2e%2e%2f%2e%2e%2fetc%2fpasswd"
expect "..\\ (backslash)"   403 --path-as-is "$U/..%5c..%5cwindows"
expect "ikiqat kodlu ../"   403 --path-as-is "$U/%252e%252e%252f"
expect "/bin/sh"            403 "$U/api/complaints?cmd=/bin/sh"
expect "/proc/self/environ" 403 "$U/api/complaints?f=/proc/self/environ"
expect "win.ini"            403 "$U/api/complaints?f=win.ini"
expect "null bayt %00"      403 "$U/api/complaints?f=a.txt%00.png"

echo "== metod və ölçü"
expect "TRACE"              405 -X TRACE "$U/"
expect "TRACK"              405 -X TRACK "$U/"
expect "Transfer-Encoding: chunked" 411 -H 'Transfer-Encoding: chunked' -d 'abc' "$U/api/complaints"
head -c 2097152 /dev/zero | tr '\0' 'a' > "$TMP/big.bin"
expect "2 MB body (limit 1 MB)" 413 --data-binary @"$TMP/big.bin" "$U/api/complaints"
head -c 900000 /dev/zero | tr '\0' 'a' > "$TMP/mid.bin"
expect "900 KB body (limit daxilində)" 200 --data-binary @"$TMP/mid.bin" "$U/api/complaints"

echo "== /internal qorunması"
expect "POST /internal/waf-alert xaricdən" 403 -d '{"type":"fake"}' "$U/internal/waf-alert"
expect "/INTERNAL/waf-alert"               403 -d '{}' "$U/INTERNAL/waf-alert"
expect "/%69nternal/waf-alert"             403 -d '{}' "$U/%69nternal/waf-alert"
expect "//internal/waf-alert"              403 -d '{}' --path-as-is "$U//internal/waf-alert"

echo "== proxy davranışı"
XFF=$(curl -s -H 'X-Forwarded-For: 6.6.6.6' "$U/api/complaints" | python3 -c 'import sys,json; print(json.load(sys.stdin)["xForwardedFor"])')
if [ "$XFF" = "127.0.0.1" ]; then ok "X-Forwarded-For saxtalaşdırıla bilmir ($XFF)"; else bad "X-Forwarded-For ($XFF)"; fi
CONN=$(curl -s "$U/api/complaints" | python3 -c 'import sys,json; print(json.load(sys.stdin)["connection"])')
if [ "$CONN" = "close" ]; then ok "backend-ə Connection: close gedir"; else bad "Connection başlığı ($CONN)"; fi
EXPH=$(curl -s -H 'Expect: 100-continue' -d "$(head -c 3000 /dev/zero | tr '\0' b)" "$U/api/complaints" | python3 -c 'import sys,json; print(json.load(sys.stdin)["expect"])')
if [ "$EXPH" = "None" ]; then ok "Expect başlığı backend-ə getmir"; else bad "Expect başlığı ($EXPH)"; fi
ECHO=$(curl -s -d '{"title":"salam dünya"}' -H 'Content-Type: application/json' "$U/api/complaints" | python3 -c 'import sys,json; print(json.load(sys.stdin)["body"])')
if [ "$ECHO" = '{"title":"salam dünya"}' ]; then ok "POST body dəyişmədən çatır (UTF-8 daxil)"; else bad "POST body ($ECHO)"; fi
QRY=$(curl -s "$U/api/complaints?q=a%26b%3Dc" | python3 -c 'import sys,json; print(json.load(sys.stdin)["query"]["q"])')
if [ "$QRY" = "a&b=c" ]; then ok "uri decode olunmadan backend-ə gedir"; else bad "uri ($QRY)"; fi
SZ=$(curl -s --max-time 30 "$U/big?mb=12" | wc -c)
if [ "$SZ" = "12582912" ]; then ok "12 MB cavab tam gəlir"; else bad "12 MB cavab ($SZ bayt)"; fi
T0=$(date +%s.%N)
expect "yavaş backend (1.5 san)" 200 "$U/slow"

echo "== paralel yük (300 sorğu, 40 paralel)"
OKN=$(seq 1 300 | xargs -P 40 -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time 20 "$U/api/complaints?id={}" | grep -c '^200$')
if [ "$OKN" = "300" ]; then ok "300 paralel sorğunun hamısı 200"; else bad "paralel sorğular ($OKN/300)"; fi
MIX=$(seq 1 200 | xargs -P 40 -I{} sh -c 'if [ $(({}%2)) -eq 0 ]; then curl -s -o /dev/null -w "%{http_code}\n" --max-time 20 "'$U'/api/complaints?id=1%27%20OR%201%3D1%20--"; else curl -s -o /dev/null -w "%{http_code}\n" --max-time 20 "'$U'/"; fi' | sort | uniq -c | tr -s ' ' | tr '\n' ' ')
if [ "$MIX" = " 100 200  100 403 " ]; then ok "qarışıq yük: 100 təmiz = 200, 100 hücum = 403"; else bad "qarışıq yük ($MIX)"; fi

echo "== xam socket testləri"
python3 tests/raw_tests.py $WPORT 3
if [ $? -eq 0 ]; then ok "raw_tests.py"; else bad "raw_tests.py"; fi

echo "== log faylı"
sleep 0.5
for t in SQLi XSS PathTraversal Method Size Internal Malformed Chunked; do
	if grep -q "\[BLOCKED - $t\]" "$LOG"; then ok "logda [BLOCKED - $t] var"; else bad "logda [BLOCKED - $t] yoxdur"; fi
done
if grep -q 'ip=127.0.0.1 method=GET uri="/api/complaints?id=1%27%20OR' "$LOG"; then ok "log sətrində ip, metod, uri var"; else bad "log formatı"; fi
LINES_BAD=$(grep -vc '^\[20[0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9:]*\] \[BLOCKED - ' "$LOG")
if [ "$LINES_BAD" = "0" ]; then ok "log-da hər sətir düzgün formatdadır (sətir saxtalaşdırma yoxdur)"; else bad "formatdan kənar $LINES_BAD sətir"; fi
# payload-ın içində real yeni sətir olsun deyə regex-in .{0,100} hissəsindən istifadə edirik
curl -s -o /dev/null "$U/api/complaints?x=union%0a%0a%5b2020-01-01%5d%20%5bBLOCKED%20-%20fake%5d%0aselect"
sleep 0.3
if grep -q 'BLOCKED - fake' "$LOG" && ! grep -q '^\[BLOCKED - fake' "$LOG" && ! grep -q '^\[2020-01-01\]' "$LOG" && grep -q 'union.x0a' "$LOG"; then ok "log injection: payload-dakı yeni sətir \\x0a kimi yazılır, saxta qeyd yaranmır"; else bad "log injection"; fi

echo "== backend-ə alert göndərilməsi (-a)"
sleep 1
NALERT=$(curl -s "http://127.0.0.1:$BPORT/admin/alerts" | python3 -c 'import sys,json; a=json.load(sys.stdin); print(len(a), sorted(set(x["type"] for x in a))[:3])')
echo "     backend-ə çatan alert: $NALERT"
if curl -s "http://127.0.0.1:$BPORT/admin/alerts" | python3 -c 'import sys,json; a=json.load(sys.stdin); sys.exit(0 if len(a)>0 and "ip" in a[0] and "payload" in a[0] else 1)'; then ok "alert-lər /internal/waf-alert vasitəsilə backend-ə çatır"; else bad "alert backend-ə çatmadı"; fi
if curl -s "http://127.0.0.1:$BPORT/admin/alerts" | python3 -c 'import sys,json; a=json.load(sys.stdin); sys.exit(1 if any(x.get("type")=="fake" for x in a) else 0)'; then ok "saxta alert xaricdən yazıla bilmədi"; else bad "saxta alert yazıldı"; fi

echo "== rate limit (5 sorğu / 10 san, blok 4 san)"
start_waf "$TMP/rate.log" $RPORT $BPORT -r 5 -w 10 -t 4 -i 3
R=http://127.0.0.1:$RPORT
CODES=""
for i in $(seq 1 8); do CODES="$CODES $(code "$R/")"; done
if [ "$CODES" = " 200 200 200 200 200 429 429 429" ]; then ok "ilk 5 sorğu 200, sonrakılar 429 ($CODES )"; else bad "rate limit ardıcıllığı ($CODES )"; fi
sleep 5
AFTER=$(code "$R/")
if [ "$AFTER" = "200" ]; then ok "blok müddəti bitəndən sonra IP yenidən işləyir"; else bad "blokdan sonra ($AFTER)"; fi
if [ "$(grep -c 'BLOCKED - RateLimit' "$TMP/rate.log")" = "1" ]; then ok "rate limit logda yalnız bir dəfə yazılıb"; else bad "rate limit log sayı $(grep -c 'RateLimit' "$TMP/rate.log")"; fi

echo "== backend işləmir (502)"
start_waf "$TMP/dead.log" $DPORT 15999 -r 0 -i 3
expect "ölü backend" 502 "http://127.0.0.1:$DPORT/"

echo "== səliqəli dayandırma (SIGINT)"
for p in "${PIDS[@]}"; do :; done
kill -INT $MAINPID
for i in $(seq 1 100); do kill -0 $MAINPID 2>/dev/null || break; sleep 0.1; done
if kill -0 $MAINPID 2>/dev/null; then bad "SIGINT-dən sonra proses bağlanmadı"; kill -9 $MAINPID; else
	wait $MAINPID; RC=$?
	if [ $RC -eq 0 ]; then ok "SIGINT ilə çıxış kodu 0"; else bad "çıxış kodu $RC"; fi
fi
for port in $RPORT $DPORT; do
	pid=$(pgrep -f "mini_waf -l $port" | head -1)
	[ -n "$pid" ] && kill -INT "$pid"
done
sleep 1.5
if [ $USE_VG -eq 1 ]; then
	echo "== valgrind nəticələri"
	for f in "$TMP"/vg_*.txt; do
		if [ -s "$f" ]; then bad "valgrind xəbərdarlığı: $f"; cat "$f"; else ok "valgrind təmiz: $(basename "$f")"; fi
	done
fi

echo
echo "cəmi: $PASS keçdi, $FAIL uğursuz"
[ $FAIL -eq 0 ]
