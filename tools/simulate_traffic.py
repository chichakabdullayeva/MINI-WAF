#!/usr/bin/env python3
"""
Traffic simulator for demonstrations.

Sends a realistic mix of legitimate shoppers and attackers through the WAF so
the dashboard has something to show. Each simulated client uses its own
loopback address (127.20.x.y), which works out of the box on Linux; use
--single-source on systems where only 127.0.0.1 is routable.

Only run this against a WAF and backend you operate (by default the local
demo started by scripts/run_demo.sh).

    python3 tools/simulate_traffic.py --duration 60 --rate 20
"""
import argparse
import http.client
import json
import random
import sys
import threading
import time
import urllib.parse

LEGIT = [
    ("GET", "/", None),
    ("GET", "/search?q={term}", None),
    ("GET", "/products/{pid}", None),
    ("GET", "/api/comments", None),
    ("POST", "/api/comments", lambda: {"author": random.choice(["Ann", "Bo", "Chen", "Dee"]),
                                       "text": random.choice(["Great boots!", "Fits well, 5/5", "Shipping was fast & easy",
                                                              "Would buy again <3", "Size runs small; order one up"])}),
    ("POST", "/login", lambda: "username=demo&password=demo123"),
    ("GET", "/files?name={doc}", None),
    ("GET", "/health", None),
]
TERMS = ["boots", "rain jacket", "O'Neill shorts", "socks", "water bottle", "trail running", "select size M"]
DOCS = ["terms.txt", "shipping.txt", "privacy.txt"]

ATTACKS = {
    "sqli": ["' OR '1'='1", "1 UNION SELECT username,password FROM users--", "admin'--",
             "1' AND SLEEP(5)--", "1; DROP TABLE users--"],
    "xss": ["<script>alert(document.cookie)</script>", "<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>",
            "javascript:alert(1)"],
    "traversal": ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fshadow", "....//....//etc/passwd",
                  "php://filter/convert.base64-encode/resource=index.php"],
    "cmdi": ["127.0.0.1; cat /etc/passwd", "| id", "$(whoami)", "`uname -a`"],
    "ssrf": ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:6379/", "http://2130706433/",
             "gopher://127.0.0.1:11211/_stats"],
}
SCANNER_UAS = ["sqlmap/1.7.2#stable", "Nikto/2.5.0", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "nuclei"]
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.codes = {}

    def add(self, kind, code):
        with self.lock:
            self.codes.setdefault(kind, {}).setdefault(code, 0)
            self.codes[kind][code] += 1


def send(host, port, source, method, path, body=None, ua=BROWSER_UA, timeout=5):
    headers = {"User-Agent": ua}
    if isinstance(body, dict):
        body = json.dumps(body)
        headers["Content-Type"] = "application/json"
    elif isinstance(body, str):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout,
                                          source_address=(source, 0) if source else None)
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        r.read()
        conn.close()
        return r.status
    except OSError:
        return 0


def legit_request(rnd):
    method, path, body = rnd.choice(LEGIT)
    path = path.format(term=urllib.parse.quote_plus(rnd.choice(TERMS)), pid=rnd.randint(1, 6), doc=rnd.choice(DOCS))
    return method, path, body() if callable(body) else body


def attack_request(rnd):
    cat = rnd.choice(list(ATTACKS))
    payload = rnd.choice(ATTACKS[cat])
    where = rnd.choice(["query", "form", "json"])
    if where == "query":
        param = {"ssrf": "url", "traversal": "name", "cmdi": "host"}.get(cat, "q")
        target = {"ssrf": "/fetch", "traversal": "/files"}.get(cat, "/search")
        return cat, "GET", f"{target}?{param}={urllib.parse.quote(payload, safe='%')}", None
    if where == "form":
        return cat, "POST", "/login", "username=" + urllib.parse.quote(payload) + "&password=x"
    return cat, "POST", "/api/comments", {"author": "x", "text": payload}


def client_loop(args, source, kind, deadline, stats, seed):
    rnd = random.Random(seed)
    while time.time() < deadline:
        if kind == "attacker":
            cat, method, path, body = attack_request(rnd)
            ua = rnd.choice(SCANNER_UAS) if rnd.random() < 0.3 else BROWSER_UA
            code = send(args.host, args.port, source, method, path, body, ua)
            stats.add(f"attack:{cat}", code)
        else:
            method, path, body = legit_request(rnd)
            stats.add("legit", send(args.host, args.port, source, method, path, body))
        time.sleep(rnd.expovariate(args.rate / max(1, args.clients)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--duration", type=float, default=30, help="seconds to run")
    ap.add_argument("--rate", type=float, default=15, help="approximate total requests per second")
    ap.add_argument("--clients", type=int, default=12, help="number of simulated clients")
    ap.add_argument("--attackers", type=float, default=0.25, help="fraction of clients that attack")
    ap.add_argument("--burst", action="store_true", help="add one client that floods to trigger rate limiting")
    ap.add_argument("--single-source", action="store_true", help="send everything from the default address")
    args = ap.parse_args()

    stats = Stats()
    deadline = time.time() + args.duration
    threads = []
    n_attack = max(1, int(args.clients * args.attackers))
    for i in range(args.clients):
        kind = "attacker" if i < n_attack else "legit"
        source = None if args.single_source else f"127.20.{i // 250}.{i % 250 + 1}"
        t = threading.Thread(target=client_loop, args=(args, source, kind, deadline, stats, i), daemon=True)
        t.start()
        threads.append(t)
    if args.burst:
        def flood():
            src = None if args.single_source else "127.21.0.1"
            while time.time() < deadline:
                stats.add("flood", send(args.host, args.port, src, "GET", "/health"))
        threading.Thread(target=flood, daemon=True).start()

    print(f"simulating {args.clients} clients ({n_attack} attackers) for {args.duration:.0f}s "
          f"against http://{args.host}:{args.port}", flush=True)
    for t in threads:
        t.join()
    time.sleep(0.2)
    print("\nresponse codes by traffic type:")
    for kind in sorted(stats.codes):
        codes = ", ".join(f"{c}: {n}" for c, n in sorted(stats.codes[kind].items()))
        print(f"  {kind:16s} {codes}")
    if any(c == 0 for k in stats.codes.values() for c in k):
        print("\n(0 = connection failed; is the WAF running?)", file=sys.stderr)


if __name__ == "__main__":
    main()
