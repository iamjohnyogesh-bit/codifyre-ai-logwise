"""Parse nginx/Apache combined-format access logs.

Line format (request time at the end is optional):
    IP - USER [10/Oct/2026:13:55:36 +0000] "GET /path?x=1 HTTP/1.1" 200 2326 "REFERER" "UA" 0.123
"""

import re
from datetime import datetime

LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
    r'(?: (?P<rt>\d+(?:\.\d+)?))?\s*$'
)

TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str):
    """Return a dict for a valid line, or None if it does not parse."""
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    try:
        ts = datetime.strptime(d["time"], TIME_FMT)
    except ValueError:
        return None
    path = d["path"].split("?", 1)[0] or "/"
    return {
        "ip": d["ip"],
        "time": ts,
        "method": d["method"],
        "path": path,
        "status": int(d["status"]),
        "bytes": 0 if d["bytes"] == "-" else int(d["bytes"]),
        "referer": d["referer"] or "",
        "ua": d["ua"] or "",
        "rt": float(d["rt"]) if d["rt"] is not None else None,
    }


def parse_file(path: str):
    """Return (entries, malformed_count)."""
    entries, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            e = parse_line(line)
            if e is None:
                bad += 1
            else:
                entries.append(e)
    return entries, bad
