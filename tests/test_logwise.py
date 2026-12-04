import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logwise.parser import parse_line, parse_file
from logwise.analyzer import analyze, is_bot, percentile
from logwise.dashboard import render_dashboard, human_bytes

GOOD = '203.0.113.5 - - [01/Dec/2026:10:15:30 +0000] "GET /api/cart?id=3 HTTP/1.1" 500 1234 "-" "Mozilla/5.0" 0.250'
NO_RT = '203.0.113.6 - bob [01/Dec/2026:11:00:00 +0000] "POST /api/login HTTP/1.1" 200 - "http://x" "curl/8.0"'
BARE = '10.0.0.1 - - [01/Dec/2026:11:00:00 +0000] "GET / HTTP/1.1" 200 512'


def entry(**kw):
    e = parse_line(GOOD)
    e.update(kw)
    return e


class TestParser(unittest.TestCase):
    def test_parses_fields_and_strips_query(self):
        e = parse_line(GOOD)
        self.assertEqual(e["ip"], "203.0.113.5")
        self.assertEqual(e["path"], "/api/cart")
        self.assertEqual(e["status"], 500)
        self.assertEqual(e["bytes"], 1234)
        self.assertEqual(e["rt"], 0.25)
        self.assertEqual(e["time"].hour, 10)

    def test_dash_bytes_and_no_request_time(self):
        e = parse_line(NO_RT)
        self.assertEqual(e["bytes"], 0)
        self.assertIsNone(e["rt"])
        self.assertEqual(e["method"], "POST")

    def test_common_format_without_referer_ua(self):
        e = parse_line(BARE)
        self.assertEqual(e["status"], 200)
        self.assertEqual(e["ua"], "")

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_line("not a log line"))
        self.assertIsNone(parse_line('1.1.1.1 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1'))

    def test_parse_file_counts_malformed(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "a.log")
            with open(p, "w") as fh:
                fh.write(GOOD + "\n\nbroken\n" + BARE + "\n")
            entries, bad = parse_file(p)
            self.assertEqual((len(entries), bad), (2, 1))


class TestAnalyzer(unittest.TestCase):
    def test_bot_detection(self):
        self.assertTrue(is_bot("Googlebot/2.1"))
        self.assertTrue(is_bot("python-requests/2.31"))
        self.assertFalse(is_bot("Mozilla/5.0 Chrome/118"))

    def test_percentile(self):
        self.assertEqual(percentile([], 95), 0.0)
        self.assertEqual(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95), 10)
        self.assertEqual(percentile([5], 95), 5)

    def test_totals_and_error_rate(self):
        rep = analyze([entry(status=200), entry(status=200), entry(status=500), entry(status=404)], 2)
        self.assertEqual(rep["total_requests"], 4)
        self.assertEqual(rep["malformed_lines"], 2)
        self.assertEqual(rep["error_rate_5xx"], 25.0)
        self.assertEqual(rep["status_classes"], {"2xx": 2, "4xx": 1, "5xx": 1})
        self.assertEqual(rep["top_5xx_paths"][0], ("/api/cart", 1))

    def test_slowest_needs_three_samples(self):
        fast = [entry(path="/a", rt=0.1) for _ in range(3)]
        slow = [entry(path="/b", rt=v) for v in (1.0, 2.0, 3.0)]
        lone = [entry(path="/c", rt=9.0)]
        rep = analyze(fast + slow + lone)
        self.assertEqual([r["path"] for r in rep["slowest_endpoints"]], ["/b", "/a"])

    def test_scanner_flagged_but_normal_ip_not(self):
        scan = [entry(ip="9.9.9.9", status=404) for _ in range(12)]
        normal = [entry(ip="1.1.1.1", status=200) for _ in range(20)] + [entry(ip="1.1.1.1", status=404) for _ in range(12)]
        rep = analyze(scan + normal)
        self.assertEqual([s["ip"] for s in rep["suspicious_ips"]], ["9.9.9.9"])

    def test_bot_share_and_empty_input(self):
        rep = analyze([entry(ua="Googlebot"), entry(ua="Chrome")])
        self.assertEqual(rep["bot_share"], 50.0)
        empty = analyze([])
        self.assertEqual(empty["total_requests"], 0)
        self.assertEqual(empty["error_rate_5xx"], 0.0)


class TestDashboard(unittest.TestCase):
    def test_renders(self):
        rep = analyze([entry(), entry(ip="9.9.9.9", status=404)])
        page = render_dashboard(rep, "x.log")
        self.assertIn("Codifyre AI", page)
        self.assertIn("theme-toggle", page)
        self.assertIn("/api/cart", page)

    def test_escapes_paths(self):
        page = render_dashboard(analyze([entry(path="/<script>alert(1)</script>")]), "x.log")
        self.assertNotIn("<script>alert(1)", page)

    def test_human_bytes(self):
        self.assertEqual(human_bytes(512), "512 B")
        self.assertEqual(human_bytes(2048), "2.0 KB")


if __name__ == "__main__":
    unittest.main()
