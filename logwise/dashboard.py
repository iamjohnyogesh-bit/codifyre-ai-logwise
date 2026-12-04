"""Self-contained HTML dashboard (dark default, light toggle)."""

import html


def esc(s):
    return html.escape(str(s))


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024


CSS = """
:root{--bg:#0d1117;--card:#161b22;--fg:#e6edf3;--mut:#8b949e;--acc:#58a6ff;--bad:#f85149;--warn:#d29922;--ok:#3fb950;--bd:#30363d}
body.light{--bg:#f6f8fa;--card:#fff;--fg:#1f2328;--mut:#59636e;--acc:#0969da;--bad:#cf222e;--warn:#9a6700;--ok:#1a7f37;--bd:#d0d7de}
*{box-sizing:border-box}body{margin:0;font:14px system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;justify-content:space-between;align-items:center;padding:18px 28px;border-bottom:1px solid var(--bd)}
h1{font-size:18px;margin:0}h2{font-size:13px;margin:0 0 12px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em}
button{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:6px 12px;cursor:pointer}
main{padding:24px 28px;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(420px,1fr))}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:18px}.wide{grid-column:1/-1}
.kpis{grid-column:1/-1;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.kpi b{display:block;font-size:24px;margin-top:4px}.muted{color:var(--mut)}
.col{display:flex;align-items:flex-end;gap:4px;height:170px;padding-top:10px}
.col div{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;min-width:3px}
.col i{display:block;border-radius:3px 3px 0 0;background:var(--acc)}
table{width:100%;border-collapse:collapse}td,th{padding:6px 6px;border-bottom:1px solid var(--bd);text-align:left;white-space:nowrap}
td.n,th.n{text-align:right}.bad{color:var(--bad)}.warn{color:var(--warn)}.ok{color:var(--ok)}
.scroll{overflow-x:auto}footer{padding:18px 28px;color:var(--mut)}
"""

JS = """
const b=document.body,t=document.getElementById('theme-toggle');
function get(){try{return localStorage.getItem('codifyre-theme')}catch(e){return null}}
function put(v){try{localStorage.setItem('codifyre-theme',v)}catch(e){}}
function lbl(){t.textContent=b.classList.contains('light')?'\\u263E Dark':'\\u2600 Light'}
if(get()==='light')b.classList.add('light');
lbl();
t.addEventListener('click',function(){b.classList.toggle('light');put(b.classList.contains('light')?'light':'dark');lbl()});
"""


def table(headers, rows, num_cols=()):
    head = "".join(f"<th class='{'n' if i in num_cols else ''}'>{esc(h)}</th>" for i, h in enumerate(headers))
    body = "".join(
        "<tr>" + "".join(f"<td class='{'n' if i in num_cols else ''}'>{c}</td>" for i, c in enumerate(r)) + "</tr>"
        for r in rows
    ) or f"<tr><td colspan='{len(headers)}' class='muted'>Nothing to report.</td></tr>"
    return f"<div class='scroll'><table><tr>{head}</tr>{body}</table></div>"


def render_dashboard(rep, source_name="access.log"):
    err_cls = "bad" if rep["error_rate_5xx"] >= 1 else "ok"
    kpis = [
        ("Requests", f"{rep['total_requests']:,}"),
        ("Unique IPs", f"{rep['unique_ips']:,}"),
        ("5xx error rate", f"<span class='{err_cls}'>{rep['error_rate_5xx']}%</span>"),
        ("Bot share", f"{rep['bot_share']}%"),
        ("Transferred", human_bytes(rep["bytes_total"])),
        ("Malformed lines", rep["malformed_lines"]),
    ]
    kpi_html = "".join(f"<div class='card kpi'><span class='muted'>{esc(k)}</span><b>{v if '<span' in str(v) else esc(v)}</b></div>" for k, v in kpis)

    hours = rep["requests_per_hour"]
    top = max((c for _, c in hours), default=0) or 1
    cols = "".join(
        f"<div title='{esc(h)}: {c} requests'><i style='height:{max(2, int(150 * c / top))}px'></i></div>" for h, c in hours
    )

    classes = "".join(f"<tr><td>{esc(k)}</td><td class='n'>{v:,}</td></tr>" for k, v in rep["status_classes"].items())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Codifyre AI - Logwise</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>{CSS}</style></head><body>
<header><h1>Codifyre AI &middot; Logwise <span class="muted">{esc(source_name)}</span></h1><button id="theme-toggle" type="button">Light</button></header>
<main><section class="kpis">{kpi_html}</section>
<section class="card wide"><h2>Requests per hour</h2><div class="col">{cols}</div></section>
<section class="card"><h2>Status classes</h2><table>{classes}</table></section>
<section class="card"><h2>Top 5xx endpoints</h2>{table(["Path", "5xx"], [(esc(p), c) for p, c in rep["top_5xx_paths"]], (1,))}</section>
<section class="card"><h2>Top paths</h2>{table(["Path", "Hits"], [(esc(p), f"{c:,}") for p, c in rep["top_paths"]], (1,))}</section>
<section class="card"><h2>Top IPs</h2>{table(["IP", "Hits"], [(esc(p), f"{c:,}") for p, c in rep["top_ips"]], (1,))}</section>
<section class="card"><h2>Slowest endpoints (p95)</h2>{table(["Path", "Reqs", "Avg s", "p95 s"], [(esc(r["path"]), r["count"], r["avg"], r["p95"]) for r in rep["slowest_endpoints"]], (1, 2, 3))}</section>
<section class="card"><h2>Suspicious IPs (scanning pattern)</h2>{table(["IP", "Requests", "4xx", "4xx ratio"], [(esc(r["ip"]), r["requests"], f"<span class='bad'>{r['errors_4xx']}</span>", r["error_ratio"]) for r in rep["suspicious_ips"]], (1, 2, 3))}</section>
</main><footer>Generated by Codifyre AI Logwise. {esc(rep['first_seen'])} to {esc(rep['last_seen'])}.</footer>
<script>{JS}</script></body></html>"""
