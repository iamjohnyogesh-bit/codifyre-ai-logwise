"""Turn parsed log entries into a report dict."""

from collections import Counter, defaultdict

BOT_WORDS = ("bot", "crawler", "spider", "slurp", "curl", "python-requests", "scrapy")
SCAN_MIN_ERRORS = 10      # 4xx responses from one IP before it is flagged
SCAN_MIN_RATIO = 0.6      # ...and at least this share of that IP's requests


def is_bot(ua: str) -> bool:
    u = ua.lower()
    return any(w in u for w in BOT_WORDS)


def percentile(values, pct):
    if not values:
        return 0.0
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(pct / 100.0 * len(s) + 0.5)) - 1))
    return s[k]


def analyze(entries: list, malformed: int = 0, top_n: int = 10) -> dict:
    total = len(entries)
    status_class = Counter()
    paths, ips = Counter(), Counter()
    err_paths = Counter()
    per_hour = Counter()
    per_ip_err = Counter()
    rt_by_path = defaultdict(list)
    bytes_total = 0
    bots = 0
    for e in entries:
        status_class[f"{e['status'] // 100}xx"] += 1
        paths[e["path"]] += 1
        ips[e["ip"]] += 1
        per_hour[e["time"].strftime("%Y-%m-%d %H:00")] += 1
        bytes_total += e["bytes"]
        if e["status"] >= 500:
            err_paths[e["path"]] += 1
        if 400 <= e["status"] < 500:
            per_ip_err[e["ip"]] += 1
        if e["rt"] is not None:
            rt_by_path[e["path"]].append(e["rt"])
        if is_bot(e["ua"]):
            bots += 1

    slow = []
    for p, vals in rt_by_path.items():
        if len(vals) >= 3:
            slow.append({"path": p, "count": len(vals),
                         "avg": round(sum(vals) / len(vals), 3),
                         "p95": round(percentile(vals, 95), 3)})
    slow.sort(key=lambda r: -r["p95"])

    suspicious = []
    for ip, errs in per_ip_err.items():
        ratio = errs / ips[ip]
        if errs >= SCAN_MIN_ERRORS and ratio >= SCAN_MIN_RATIO:
            suspicious.append({"ip": ip, "requests": ips[ip], "errors_4xx": errs,
                               "error_ratio": round(ratio, 2)})
    suspicious.sort(key=lambda r: -r["errors_4xx"])

    server_errors = status_class.get("5xx", 0)
    times = [e["time"] for e in entries]
    return {
        "total_requests": total,
        "malformed_lines": malformed,
        "unique_ips": len(ips),
        "bytes_total": bytes_total,
        "first_seen": min(times).isoformat() if times else "",
        "last_seen": max(times).isoformat() if times else "",
        "status_classes": dict(sorted(status_class.items())),
        "error_rate_5xx": round(100.0 * server_errors / total, 2) if total else 0.0,
        "bot_share": round(100.0 * bots / total, 1) if total else 0.0,
        "top_paths": paths.most_common(top_n),
        "top_ips": ips.most_common(top_n),
        "top_5xx_paths": err_paths.most_common(top_n),
        "slowest_endpoints": slow[:top_n],
        "suspicious_ips": suspicious[:top_n],
        "requests_per_hour": sorted(per_hour.items()),
    }
