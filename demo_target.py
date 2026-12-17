"""Safe, intentionally misconfigured local HTTP server for offline college demos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from typing import Optional


DEMO_FILES = {
    "/": (
        200,
        "text/html",
        "<html><body><h1>Demo Student Portal (Intentionally Vulnerable)</h1>"
        "<p>This local server exists only to demonstrate VulnCheck safely.</p></body></html>",
    ),
    "/.env": (
        200,
        "text/plain",
        "DB_HOST=127.0.0.1\nDB_USER=admin\nDB_PASS=demo_secret_123\nAPI_KEY=demo_key_abc\n",
    ),
    "/.git/HEAD": (
        200,
        "text/plain",
        "ref: refs/heads/main\n",
    ),
    "/robots.txt": (
        200,
        "text/plain",
        "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n",
    ),
    "/admin": (
        200,
        "text/html",
        "<html><body><h2>Admin Login (Demo)</h2><form><input placeholder='user'></form></body></html>",
    ),
}


class VulnerableDemoHandler(BaseHTTPRequestHandler):
    """HTTP handler that omits security headers and exposes sample sensitive files."""

    server_version = "Apache/2.4.49"
    sys_version = "(Demo)"

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in DEMO_FILES:
            status, ctype, body = DEMO_FILES[path]
        else:
            status, ctype, body = 404, "text/html", "<h1>404 Not Found</h1>"

        self.send_response(status)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        # Deliberately leaky header & insecure cookie for educational detection
        self.send_header("X-Powered-By", "PHP/7.4.3")
        if path == "/":
            self.send_header("Set-Cookie", "session_id=demo_token_xyz; Path=/")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:
        # Keep demo output clean; override noisy stderr access logs.
        return


def start_demo_server(host: str = "127.0.0.1", port: int = 8001) -> ThreadingHTTPServer:
    """Start the demo target server in a background daemon thread."""
    server = ThreadingHTTPServer((host, port), VulnerableDemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


if __name__ == "__main__":
    srv: Optional[ThreadingHTTPServer] = None
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", 8001), VulnerableDemoHandler)
        print("Vulnerable Demo Target running at http://127.0.0.1:8001 (Press Ctrl+C to stop)")
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping demo target...")
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
