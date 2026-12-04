"""CLI: analyze an access log.

Usage:
    python analyze.py --log sample_access.log --out out/
"""

import argparse
import json
import os

from logwise.parser import parse_file
from logwise.analyzer import analyze
from logwise.dashboard import render_dashboard, human_bytes


def main():
    ap = argparse.ArgumentParser(description="Logwise: web access log analyzer")
    ap.add_argument("--log", required=True, help="nginx/Apache combined-format log")
    ap.add_argument("--out", default="out", help="output directory")
    ap.add_argument("--top", type=int, default=10, help="rows per top-N list")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    entries, bad = parse_file(args.log)
    rep = analyze(entries, bad, args.top)

    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, indent=2)
    with open(os.path.join(args.out, "dashboard.html"), "w", encoding="utf-8") as fh:
        fh.write(render_dashboard(rep, os.path.basename(args.log)))

    print(f"Analyzed {rep['total_requests']:,} requests ({rep['malformed_lines']} malformed lines skipped)")
    print(f"  {rep['unique_ips']} unique IPs | {human_bytes(rep['bytes_total'])} | bots {rep['bot_share']}% | 5xx {rep['error_rate_5xx']}%")
    print("  Status classes: " + ", ".join(f"{k}={v}" for k, v in rep["status_classes"].items()))
    if rep["top_5xx_paths"]:
        p, c = rep["top_5xx_paths"][0]
        print(f"  Worst 5xx endpoint: {p} ({c} errors)")
    if rep["slowest_endpoints"]:
        s = rep["slowest_endpoints"][0]
        print(f"  Slowest endpoint: {s['path']} (p95 {s['p95']}s)")
    for s in rep["suspicious_ips"]:
        print(f"  Suspicious: {s['ip']} {s['errors_4xx']}x 4xx of {s['requests']} requests")
    print("Wrote: " + os.path.join(args.out, "report.json") + ", " + os.path.join(args.out, "dashboard.html"))


if __name__ == "__main__":
    main()
