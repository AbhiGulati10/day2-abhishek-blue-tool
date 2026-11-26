#!/usr/bin/env python3
"""Generate a synthetic server log (SSH auth + web access lines) for testing.

All IPs come from the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), so nothing here points at a real host.
A fixed random seed makes the output reproducible.
"""
import argparse
import random
from datetime import datetime, timedelta
from urllib.parse import quote

SEED = 42
START = datetime(2026, 11, 26, 14, 0, 0)

BRUTE_IP = "203.0.113.45"       # SSH brute-forcer that eventually gets in
SPRAY_IP = "203.0.113.77"       # low-and-slow password sprayer
SCANNER_IP = "198.51.100.23"    # web scanner (404s, sensitive paths, sqlmap)
ATTACKER_WEB_IP = "198.51.100.99"  # injection / traversal attempts
GOOD_IPS = ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.50"]

ADMIN_USERS = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "git", "user"]
GOOD_PATHS = ["/", "/index.html", "/about", "/products", "/contact", "/api/v1/items",
              "/static/app.js", "/static/style.css", "/login", "/blog/hello-world"]
SCAN_PATHS = ["/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/", "/admin/",
              "/backup.zip", "/config.php", "/server-status", "/xmlrpc.php", "/old/", "/test.php"]
ATTACK_PATHS = [
    "/products?id=1' OR 1=1--",
    "/products?id=1 UNION SELECT username,password FROM users",
    "/search?q=<script>alert(1)</script>",
    "/download?file=../../../../etc/passwd",
    "/static/..%2f..%2f..%2fetc%2fshadow",
    "/index.php?page=../../../../windows/win.ini",
]
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"


def ssh_ts(t):
    # classic syslog format: day of month is space-padded
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"


def web_ts(t):
    return t.strftime("%d/%b/%Y:%H:%M:%S +0000")


def build(rng):
    events = []  # (datetime, line)
    pid = lambda: rng.randint(1000, 30000)

    def add(offset_s, line):
        events.append((START + timedelta(seconds=offset_s), line))

    def ssh(t, msg):
        return f"{ssh_ts(t)} web01 sshd[{pid()}]: {msg}"

    # 1) Brute-force burst then a successful login
    t = 600
    for _ in range(40):
        t += rng.randint(1, 4)
        user = rng.choice(ADMIN_USERS)
        when = START + timedelta(seconds=t)
        if user in ("root", "ubuntu"):
            msg = f"Failed password for {user} from {BRUTE_IP} port {rng.randint(40000, 65000)} ssh2"
        else:
            msg = f"Failed password for invalid user {user} from {BRUTE_IP} port {rng.randint(40000, 65000)} ssh2"
        add(t, ssh(when, msg))
    t += 5
    when = START + timedelta(seconds=t)
    add(t, ssh(when, f"Accepted password for deploy from {BRUTE_IP} port 52211 ssh2"))

    # 2) Slower password spray across many usernames
    for i in range(8):
        t = 1200 + i * 90
        when = START + timedelta(seconds=t)
        user = ADMIN_USERS[i % len(ADMIN_USERS)]
        add(t, ssh(when, f"Invalid user {user} from {SPRAY_IP} port {rng.randint(40000, 65000)}"))
        add(t + 1, ssh(when, f"Failed password for invalid user {user} from {SPRAY_IP} port {rng.randint(40000, 65000)} ssh2"))

    # 3) A couple of normal typos + legit logins
    for ip, user in [("192.0.2.10", "alice"), ("192.0.2.11", "bob")]:
        t = rng.randint(100, 3000)
        when = START + timedelta(seconds=t)
        add(t, ssh(when, f"Failed password for {user} from {ip} port 50122 ssh2"))
        add(t + 8, ssh(when, f"Accepted publickey for {user} from {ip} port 50123 ssh2"))
    for _ in range(6):
        t = rng.randint(100, 3400)
        when = START + timedelta(seconds=t)
        ip = rng.choice(GOOD_IPS)
        add(t, ssh(when, f"Accepted publickey for alice from {ip} port {rng.randint(40000, 65000)} ssh2"))

    # 4) Normal web traffic
    def web(ip, t_s, method, path, status, size, ua=BROWSER_UA):
        when = START + timedelta(seconds=t_s)
        return f'{ip} - - [{web_ts(when)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'

    for _ in range(120):
        t = rng.randint(0, 3500)
        ip = rng.choice(GOOD_IPS)
        status = rng.choices([200, 200, 200, 301, 304, 404, 500], weights=[60, 20, 10, 5, 5, 2, 1])[0]
        add(t, web(ip, t, "GET", rng.choice(GOOD_PATHS), status, rng.randint(200, 9000)))

    # 5) Scanner: lots of 404s + sensitive files + scanner UA
    for i in range(35):
        t = 2000 + i * 2
        path = rng.choice(SCAN_PATHS)
        ua = "Nikto/2.5.0" if i % 3 == 0 else "Mozilla/5.0 (compatible; zgrab/0.x)"
        add(t, web(SCANNER_IP, t, "GET", path, rng.choice([404, 404, 404, 403]), 512, ua))
    for i in range(6):
        t = 2100 + i
        add(t, web(SCANNER_IP, t, "GET", rng.choice(GOOD_PATHS), 200, 4096, "sqlmap/1.7.2#stable"))

    # 6) Injection / traversal attempts and some auth failures on /login
    for i, path in enumerate(ATTACK_PATHS * 2):
        t = 2500 + i * 3
        add(t, web(ATTACKER_WEB_IP, t, "GET", quote(path, safe="/?=&%"), rng.choice([400, 403, 404, 500]), 300))
    for i in range(12):
        t = 3000 + i * 4
        add(t, web(ATTACKER_WEB_IP, t, "POST", "/login", 401, 180))

    events.sort(key=lambda e: e[0])
    return [line for _, line in events]


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("-o", "--output", default="sample_input/sample.log")
    p.add_argument("--seed", type=int, default=SEED)
    args = p.parse_args()
    lines = build(random.Random(args.seed))
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} synthetic log lines to {args.output}")


if __name__ == "__main__":
    main()
