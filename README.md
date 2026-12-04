# Codifyre AI - Logwise

A web server **access log analyzer**. Point it at an nginx or Apache log and
get the answers you usually grep for: error rate, worst endpoints, slow
endpoints, bot traffic and IPs that look like scanners.

Part of the **Codifyre AI** series of small, complete tools by Yogesh Ramasubbu.

## What it does

- Parses nginx/Apache **combined** format (and common format). An optional
  request time as the last field enables latency stats.
- Skips and counts malformed lines instead of crashing.
- Reports totals, unique IPs, bytes, status class counts and 5xx error rate.
- Top paths, top IPs, top 5xx endpoints.
- Slowest endpoints by p95 (needs 3+ samples per path and a request time field).
- Bot share from user agent keywords.
- Flags scanner-like IPs: 10+ 4xx responses making up 60%+ of that IP's traffic.
- Writes `report.json` and a self-contained `dashboard.html` (dark theme,
  light toggle, hourly traffic chart).

## Quickstart

Python 3.8+, standard library only.

```bash
python gen_sample.py                                   # sample_access.log
python analyze.py --log sample_access.log --out out/
```

Output on the bundled sample:

```
Analyzed 1,540 requests (1 malformed lines skipped)
  61 unique IPs | 29.2 MB | bots 11.2% | 5xx 3.25%
  Status classes: 2xx=1370, 3xx=19, 4xx=101, 5xx=50
  Worst 5xx endpoint: /api/cart (16 errors)
  Slowest endpoint: /api/search (p95 2.236s)
  Suspicious: 198.51.100.77 40x 4xx of 40 requests
```

Open `out/dashboard.html` in a browser. Sample output is committed in `out/`.

## Using your own log

For request times in nginx, append `$request_time` to the end of your
`log_format combined` line. Then:

```bash
python analyze.py --log /var/log/nginx/access.log --out report/ --top 20
```

## Tests

```bash
python -m unittest discover -s tests -v
```

14 tests cover parsing (query stripping, `-` bytes, missing request time,
common format, garbage), malformed counting, bot detection, percentiles,
error rates, slow endpoint rules, scanner detection, empty input and
dashboard rendering (including HTML escaping of hostile paths).

## Layout

```
logwise/    parser.py, analyzer.py, dashboard.py
analyze.py  CLI
gen_sample.py  deterministic sample log generator
tests/      unittest suite
out/        committed sample output
```

## License

MIT - see [LICENSE](LICENSE). Copyright (c) 2026 Yogesh Ramasubbu.
