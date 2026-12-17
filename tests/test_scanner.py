"""Automated unit and integration tests for VulnCheck."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest
import urllib.request

from demo_target import start_demo_server
from scanner.engine import calculate_score_and_grade, normalize_target, run_scan
from scanner.models import Finding
from scanner.report import render_html_report
from web_ui import DashboardHandler


class Soft404Handler(BaseHTTPRequestHandler):
    """Simulates a site returning HTTP 200 for every unknown path."""

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=()")
        self.end_headers()
        self.wfile.write(b"<html><body>Custom Soft 404 Page</body></html>")

    def log_message(self, format: str, *args) -> None:
        return


class TestVulnCheck(unittest.TestCase):
    def test_normalize_target(self):
        url, host, port, scheme = normalize_target("example.com")
        self.assertEqual(url, "https://example.com")
        self.assertEqual(host, "example.com")
        self.assertEqual(port, 443)
        self.assertEqual(scheme, "https")

        url2, host2, port2, scheme2 = normalize_target("127.0.0.1:8001")
        self.assertEqual(url2, "http://127.0.0.1:8001")
        self.assertEqual(host2, "127.0.0.1")
        self.assertEqual(port2, 8001)
        self.assertEqual(scheme2, "http")

        with self.assertRaises(ValueError):
            normalize_target("")

    def test_scoring_and_grades(self):
        score, grade = calculate_score_and_grade([])
        self.assertEqual((score, grade), (100, "A"))

        findings = [
            Finding("Cat", "H1", "High", "d", "w", "r"),
            Finding("Cat", "M1", "Medium", "d", "w", "r"),
            Finding("Cat", "L1", "Low", "d", "w", "r"),
        ]
        score2, grade2 = calculate_score_and_grade(findings)
        self.assertEqual((score2, grade2), (65, "C"))

    def test_demo_server_scan(self):
        srv = start_demo_server(port=0)
        port = srv.server_address[1]
        try:
            report = run_scan(f"http://127.0.0.1:{port}")
            self.assertIsNone(report.error)
            self.assertLess(report.score, 60)

            titles = {f.title for f in report.findings}
            self.assertIn("Site Served Over Unencrypted HTTP", titles)
            self.assertIn("Exposed Path: /.env", titles)
            self.assertIn("Exposed Path: /.git/HEAD", titles)
            self.assertIn("Insecure Cookie Flags on 'session_id'", titles)
            self.assertIn(f"Open Port {port} (Custom-Target-Port)", titles)

            html_output = render_html_report(report)
            self.assertIn("VulnCheck Security Report", html_output)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_soft_404_prevents_false_positives(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Soft404Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            report = run_scan(f"http://127.0.0.1:{port}")
            exposed = report.checks_summary["files"]["exposed_paths"]
            self.assertEqual(exposed, [])
            self.assertTrue(report.checks_summary["files"]["soft_404_detected"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_web_ui_api_demo_endpoint(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            # Verify dashboard HTML loads
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn(b"VulnCheck Web & Network Scanner", resp.read())

            # Verify /api/demo returns valid scan JSON
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                self.assertEqual(resp.status, 200)
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertIn("score", payload)
                self.assertIn("findings", payload)
                self.assertGreater(len(payload["findings"]), 0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
