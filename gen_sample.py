"""Generate a deterministic sample access log with realistic problems baked in.

Usage: python gen_sample.py [--lines 1500] [--seed 11] [--out sample_access.log]
"""

import argparse
import random
from datetime import datetime, timedelta, timezone

PATHS = ["/", "/index.html", "/api/products", "/api/cart", "/api/login", "/about",
         "/static/app.js", "/static/style.css", "/api/search", "/checkout", "/blog/post-1"]
WEIGHTS = [20, 6, 14, 8, 5, 4, 12, 10, 7, 4, 3]
UAS = ["Mozilla/5.0 (Windows NT 10.0) Chrome/118.0", "Mozilla/5.0 (Macintosh) Safari/605.1",
       "Mozilla/5.0 (iPhone) Mobile Safari", "Mozilla/5.0 (Linux) Firefox/119.0"]
BOTS = ["Googlebot/2.1 (+http://www.google.com/bot.html)", "python-requests/2.31", "curl/8.4.0"]
SLOW = {"/api/search": 1.4, "/checkout": 0.9}


def line(ip, ts, method, path, status, size, ua, rt):
    t = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}" {rt:.3f}'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lines", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--out", default="sample_access.log")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    start = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    ips = [f"203.0.113.{i}" for i in range(1, 61)]
    out = []
    for _ in range(args.lines):
        ts = start + timedelta(seconds=rng.randint(0, 24 * 3600 - 1))
        path = rng.choices(PATHS, WEIGHTS)[0]
        r = rng.random()
        status = 200 if r < 0.93 else 404 if r < 0.97 else 301 if r < 0.985 else 500
        if path == "/api/cart" and rng.random() < 0.12:
            status = 500  # flaky endpoint
        ua = rng.choice(BOTS) if rng.random() < 0.12 else rng.choice(UAS)
        rt = max(0.005, rng.gauss(SLOW.get(path, 0.08), 0.03 + SLOW.get(path, 0.08) * 0.3))
        out.append((ts, line(rng.choice(ips), ts, "GET", path, status, rng.randint(300, 40000), ua, rt)))

    # scanner: one IP probing for admin paths
    for k in range(40):
        ts = start + timedelta(hours=3, seconds=k * 5)
        p = rng.choice(["/wp-login.php", "/admin", "/.env", "/phpmyadmin", "/backup.zip"])
        out.append((ts, line("198.51.100.77", ts, "GET", p, 404, 162, "Mozilla/5.0 zgrab", 0.004)))

    out.sort(key=lambda x: x[0])
    lines = [l for _, l in out]
    lines.insert(len(lines) // 2, "this line is not a valid access log entry")
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} lines to {args.out}")


if __name__ == "__main__":
    main()
