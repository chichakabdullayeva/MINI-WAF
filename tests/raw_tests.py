#!/usr/bin/env python3
# Xam socket ilə qəliz sorğular. curl bunları göndərməyə icazə vermir.
import socket
import sys
import time

PORT = int(sys.argv[1])
IDLE = int(sys.argv[2])
fails = 0


def talk(data, wait=None, half_close=False):
    """data göndərir, gələn hər şeyi oxuyur. (cavab, bağlantı bağlandımı) qaytarır"""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=wait or (IDLE + 4))
    if data:
        s.sendall(data)
    if half_close:
        s.shutdown(socket.SHUT_WR)
    buf = b""
    closed = False
    try:
        while True:
            d = s.recv(65536)
            if not d:
                closed = True
                break
            buf += d
    except socket.timeout:
        pass
    s.close()
    return buf, closed


def status(buf):
    try:
        return int(buf.split(b" ", 2)[1])
    except Exception:
        return None


def check(name, ok):
    global fails
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1


def expect(name, data, want):
    buf, _ = talk(data)
    got = status(buf)
    check("%s (gözlənilən %s, gələn %s)" % (name, want, got), got == want)


H = b"Host: x\r\n"
expect("normal sorğu", b"GET / HTTP/1.1\r\n" + H + b"\r\n", 200)
expect("kiçik hərfli metod", b"get / HTTP/1.1\r\n" + H + b"\r\n", 400)
expect("yanlış versiya", b"GET / HTTP/2.0\r\n" + H + b"\r\n", 400)
expect("versiya yoxdur", b"GET /\r\n\r\n", 400)
expect("absolute uri", b"GET http://evil.example/internal/waf-alert HTTP/1.1\r\n" + H + b"\r\n", 400)
expect("çox uzun uri", b"GET /" + b"a" * 3000 + b" HTTP/1.1\r\n" + H + b"\r\n", 414)
expect("5000 baytlıq başlıq", b"GET / HTTP/1.1\r\n" + H + b"X: " + b"a" * 5000 + b"\r\n\r\n", 431)
expect("terminatorsuz 9000 bayt", b"GET / HTTP/1.1\r\n" + H + b"X: " + b"a" * 9000, 431)
expect("başlıqda NUL bayt", b"GET / HTTP/1.1\r\n" + H + b"X: a\x00b\r\n\r\n", 400)
expect("tək LF", b"GET / HTTP/1.1\r\nHost: x\nFoo: bar\r\n\r\n", 400)
expect("iki Content-Length", b"POST / HTTP/1.1\r\n" + H + b"Content-Length: 1\r\nContent-Length: 1\r\n\r\nx", 400)
expect("Content-Length: abc", b"POST / HTTP/1.1\r\n" + H + b"Content-Length: abc\r\n\r\n", 400)
expect("TRACE", b"TRACE / HTTP/1.1\r\n" + H + b"\r\n", 405)
expect("CONNECT", b"CONNECT x:443 HTTP/1.1\r\n" + H + b"\r\n", 405)
expect("Transfer-Encoding chunked", b"POST /api/complaints HTTP/1.1\r\n" + H + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 411)
expect("çox böyük Content-Length", b"POST / HTTP/1.1\r\n" + H + b"Content-Length: 99999999999999999999999\r\n\r\n", 413)

# gizlətmə cəhdləri
NULBODY = b"a\x00' OR 1=1 --"
expect("body-də NUL-dan sonra SQLi",
       b"POST /api/complaints HTTP/1.1\r\n" + H + b"Content-Length: %d\r\n\r\n" % len(NULBODY) + NULBODY, 403)
expect("uri-də %00", b"GET /a%00.png HTTP/1.1\r\n" + H + b"\r\n", 403)
expect("ikiqat kodlanmış traversal", b"GET /%252e%252e%252fetc%252fpasswd HTTP/1.1\r\n" + H + b"\r\n", 403)
expect("üçqat kodlanmış deyil, normal %25", b"GET /api/complaints?p=100%25 HTTP/1.1\r\n" + H + b"\r\n", 200)
expect("kodlanmış /internal", b"GET /%69nternal/waf-alert HTTP/1.1\r\n" + H + b"\r\n", 403)
expect("böyük hərfli /INTERNAL", b"POST /INTERNAL/waf-alert HTTP/1.1\r\n" + H + b"Content-Length: 0\r\n\r\n", 403)
expect("/./internal", b"GET /x/./internal/a HTTP/1.1\r\n" + H + b"\r\n", 403)
expect("/internal-docs normal yol", b"GET /internal-docs HTTP/1.1\r\n" + H + b"\r\n", 200)

# pipelining: ikinci sorğu ötürülmür, amma birincinin cavabı düzgün gəlməlidir
buf, closed = talk(b"GET / HTTP/1.1\r\n" + H + b"\r\nGET /second HTTP/1.1\r\n" + H + b"\r\n")
check("pipelining: birinci cavab 200, bağlantı bağlandı", status(buf) == 200 and closed)

# yarımçıq sorğular timeout ilə bağlanmalıdır
t0 = time.time()
buf, closed = talk(b"GET / HTT")
dt = time.time() - t0
check("slowloris: yarımçıq sorğu %.1f san sonra bağlandı" % dt, closed and buf == b"" and dt < IDLE + 3)

t0 = time.time()
buf, closed = talk(b"POST /api/complaints HTTP/1.1\r\n" + H + b"Content-Length: 10\r\n\r\nabc")
dt = time.time() - t0
check("yarımçıq body %.1f san sonra bağlandı" % dt, closed and dt < IDLE + 3)

# müştəri sorğunun ortasında bağlayır, server sağ qalmalıdır
for _ in range(20):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.sendall(b"POST /api/complaints HTTP/1.1\r\n" + H + b"Content-Length: 500\r\n\r\nabc")
    s.close()
expect("yarımçıq bağlanan müştərilərdən sonra normal sorğu", b"GET / HTTP/1.1\r\n" + H + b"\r\n", 200)

# cavab gəlməmiş bağlayan müştəri (backend-dən böyük cavab gözlənilir)
for _ in range(10):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.sendall(b"GET /big?mb=20 HTTP/1.1\r\n" + H + b"\r\n")
    s.recv(100)
    s.close()
expect("böyük cavab yarımçıq kəsildikdən sonra normal sorğu", b"GET / HTTP/1.1\r\n" + H + b"\r\n", 200)

# çoxlu boş bağlantı: server digərlərinə cavab verməyə davam etməlidir
idle = []
for _ in range(600):
    idle.append(socket.create_connection(("127.0.0.1", PORT)))
expect("600 boş bağlantı açıq ikən sorğu", b"GET / HTTP/1.1\r\n" + H + b"\r\n", 200)
for s in idle:
    s.close()

# yavaş oxuyan müştəri: cavab böyükdür, geri təzyiq (backpressure) işləməlidir
s = socket.create_connection(("127.0.0.1", PORT))
s.sendall(b"GET /big?mb=6 HTTP/1.1\r\n" + H + b"\r\n")
total = 0
time.sleep(1.0)
while True:
    d = s.recv(8192)
    if not d:
        break
    total += len(d)
    if total < 200000:
        time.sleep(0.01)
s.close()
check("yavaş oxuyan müştəri tam cavab alır (%d bayt)" % total, total > 6 * 1048576)

print("raw testlər bitdi, uğursuz: %d" % fails)
sys.exit(1 if fails else 0)
