"""Local Web Dashboard for VulnCheck using Python's built-in http.server."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import webbrowser

from demo_target import VulnerableDemoHandler
from scanner.engine import run_scan
from scanner.report import render_html_report, save_reports


REPORTS_DIR = Path(__file__).resolve().parent / "reports"
_DEMO_LOCK = threading.Lock()
_DEMO_SERVER = None


def ensure_demo_server(port: int = 8001) -> str:
    """Start the local vulnerable demo server once and return its URL."""
    global _DEMO_SERVER
    with _DEMO_LOCK:
        if _DEMO_SERVER is None:
            try:
                _DEMO_SERVER = ThreadingHTTPServer(("127.0.0.1", port), VulnerableDemoHandler)
            except OSError:
                _DEMO_SERVER = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableDemoHandler)
            t = threading.Thread(target=_DEMO_SERVER.serve_forever, daemon=True)
            t.start()
    return f"http://127.0.0.1:{_DEMO_SERVER.server_address[1]}"


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VulnCheck — Cybersecurity Vulnerability Scanner</title>
  <style>
    :root {
      --bg: #0b1120;
      --panel: #111827;
      --card: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --high: #ef4444;
      --medium: #f59e0b;
      --low: #3b82f6;
      --info: #64748b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top, #172554 0%, var(--bg) 45%);
      color: var(--text);
      min-height: 100vh;
      padding: 28px 16px;
    }
    .container { max-width: 1020px; margin: 0 auto; }
    .hero {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 24px;
      margin-bottom: 20px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.35);
    }
    .brand { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 26px; letter-spacing: -0.02em; }
    .tag { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #0ea5e922; color: var(--accent); border: 1px solid #38bdf844; }
    .disclaimer {
      margin-top: 10px;
      font-size: 13px;
      color: #fde68a;
      background: #78350f33;
      border: 1px solid #f59e0b44;
      padding: 8px 12px;
      border-radius: 8px;
    }
    .scan-bar { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
    input[type="text"] {
      flex: 1;
      min-width: 240px;
      padding: 12px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #0f172a;
      color: var(--text);
      font-size: 15px;
      outline: none;
    }
    input[type="text"]:focus { border-color: var(--accent); }
    button {
      padding: 12px 18px;
      border-radius: 10px;
      border: none;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      transition: transform 0.1s ease, opacity 0.15s ease;
    }
    button:hover { opacity: 0.92; }
    button:active { transform: scale(0.98); }
    .btn-primary { background: #0284c7; color: #fff; }
    .btn-demo { background: #7c3aed; color: #fff; }
    .btn-secondary { background: var(--card); color: var(--text); border: 1px solid var(--border); }
    .status { margin-top: 12px; font-size: 14px; color: var(--accent); min-height: 20px; }
    .hidden { display: none; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .metric {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      text-align: center;
    }
    .metric .val { font-size: 28px; font-weight: 800; }
    .metric .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; margin-top: 4px; }
    .toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
    .filters { display: flex; gap: 8px; flex-wrap: wrap; }
    .filter-btn { padding: 6px 12px; font-size: 13px; border-radius: 999px; background: var(--card); color: var(--muted); border: 1px solid var(--border); }
    .filter-btn.active { background: var(--accent); color: #0f172a; border-color: var(--accent); }
    .finding {
      background: var(--panel);
      border: 1px solid var(--border);
      border-left: 4px solid var(--info);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 12px;
    }
    .finding.High { border-left-color: var(--high); }
    .finding.Medium { border-left-color: var(--medium); }
    .finding.Low { border-left-color: var(--low); }
    .finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
    .badge { font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; text-transform: uppercase; }
    .badge.High { background: #ef444425; color: #fca5a5; border: 1px solid #ef444455; }
    .badge.Medium { background: #f59e0b25; color: #fcd34d; border: 1px solid #f59e0b55; }
    .badge.Low { background: #3b82f625; color: #93c5fd; border: 1px solid #3b82f655; }
    .badge.Info { background: #64748b25; color: #cbd5e1; border: 1px solid #64748b55; }
    .cat { font-size: 12px; color: var(--muted); }
    .finding h3 { margin: 0; font-size: 16px; }
    .finding p { margin: 6px 0; font-size: 14px; color: #cbd5e1; line-height: 1.5; }
    .ev { background: #0f172a; padding: 6px 10px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 12px; color: #7dd3fc; display: inline-block; margin-top: 4px; word-break: break-all; }
  </style>
</head>
<body>
  <div class="container">
    <div class="hero">
      <div class="brand">
        <h1>VulnCheck Web & Network Scanner</h1>
        <span class="tag">College Cybersecurity Project</span>
      </div>
      <div class="disclaimer">
        Ethical Use Notice: Only scan localhost, demo targets, or websites you own / have explicit permission to test.
      </div>
      <div class="scan-bar">
        <input id="targetInput" type="text" placeholder="Enter URL or host (e.g., https://example.com or http://127.0.0.1:8001)" />
        <button class="btn-primary" id="scanBtn">Scan Target</button>
        <button class="btn-demo" id="demoBtn">Run Safe Local Demo</button>
      </div>
      <div class="status" id="statusText">Ready. Try "Run Safe Local Demo" for an instant offline demonstration.</div>
    </div>

    <div id="resultsSection" class="hidden">
      <div class="grid">
        <div class="metric"><div class="val" id="scoreVal" style="color:var(--accent)">--</div><div class="lbl">Security Score</div></div>
        <div class="metric"><div class="val" id="highVal" style="color:var(--high)">0</div><div class="lbl">High</div></div>
        <div class="metric"><div class="val" id="medVal" style="color:var(--medium)">0</div><div class="lbl">Medium</div></div>
        <div class="metric"><div class="val" id="lowVal" style="color:var(--low)">0</div><div class="lbl">Low</div></div>
        <div class="metric"><div class="val" id="infoVal" style="color:var(--muted)">0</div><div class="lbl">Info</div></div>
      </div>

      <div class="toolbar">
        <div class="filters" id="filterBar">
          <button class="filter-btn active" data-sev="All">All</button>
          <button class="filter-btn" data-sev="High">High</button>
          <button class="filter-btn" data-sev="Medium">Medium</button>
          <button class="filter-btn" data-sev="Low">Low</button>
          <button class="filter-btn" data-sev="Info">Info</button>
        </div>
        <button class="btn-secondary" id="downloadBtn">Download HTML Report</button>
      </div>

      <div id="findingsList"></div>
    </div>
  </div>

  <script>
    let lastReport = null;
    let currentFilter = "All";

    const statusText = document.getElementById("statusText");
    const targetInput = document.getElementById("targetInput");
    const resultsSection = document.getElementById("resultsSection");
    const findingsList = document.getElementById("findingsList");

    async function startScan(endpoint, payload) {
      statusText.textContent = "Scanning headers, SSL/TLS, common ports, and exposed paths...";
      document.getElementById("scanBtn").disabled = true;
      document.getElementById("demoBtn").disabled = true;

      try {
        const res = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload || {})
        });
        const data = await res.json();
        if (!res.ok || data.error) {
          statusText.textContent = "Scan error: " + (data.error || "Unknown error");
          return;
        }
        lastReport = data;
        targetInput.value = data.normalized_url;
        statusText.textContent = `Completed scan of ${data.normalized_url} (${data.ip_address}) in ${data.duration_seconds}s.`;
        renderReport();
      } catch (err) {
        statusText.textContent = "Request failed: " + err.message;
      } finally {
        document.getElementById("scanBtn").disabled = false;
        document.getElementById("demoBtn").disabled = false;
      }
    }

    function addLine(parent, label, text) {
      const p = document.createElement("p");
      const strong = document.createElement("strong");
      strong.textContent = label + ": ";
      p.appendChild(strong);
      p.appendChild(document.createTextNode(text));
      parent.appendChild(p);
    }

    function renderReport() {
      if (!lastReport) return;
      resultsSection.classList.remove("hidden");
      document.getElementById("scoreVal").textContent = `${lastReport.score}/100 (${lastReport.grade})`;
      document.getElementById("highVal").textContent = lastReport.severity_counts.High || 0;
      document.getElementById("medVal").textContent = lastReport.severity_counts.Medium || 0;
      document.getElementById("lowVal").textContent = lastReport.severity_counts.Low || 0;
      document.getElementById("infoVal").textContent = lastReport.severity_counts.Info || 0;

      findingsList.innerHTML = "";
      const filtered = lastReport.findings.filter(f => currentFilter === "All" || f.severity === currentFilter);

      if (filtered.length === 0) {
        const empty = document.createElement("p");
        empty.textContent = "No findings match this filter.";
        findingsList.appendChild(empty);
        return;
      }

      for (const f of filtered) {
        const card = document.createElement("div");
        card.className = "finding " + f.severity;

        const head = document.createElement("div");
        head.className = "finding-head";

        const badge = document.createElement("span");
        badge.className = "badge " + f.severity;
        badge.textContent = f.severity;

        const cat = document.createElement("span");
        cat.className = "cat";
        cat.textContent = f.category;

        const title = document.createElement("h3");
        title.textContent = f.title;

        head.append(badge, cat, title);
        card.appendChild(head);

        addLine(card, "What was found", f.description);
        addLine(card, "Why it matters", f.why_it_matters);
        addLine(card, "How to fix", f.remediation);

        if (f.evidence) {
          const ev = document.createElement("div");
          ev.className = "ev";
          ev.textContent = "Evidence: " + f.evidence;
          card.appendChild(ev);
        }
        findingsList.appendChild(card);
      }
    }

    document.getElementById("scanBtn").addEventListener("click", () => {
      startScan("/api/scan", { target: targetInput.value });
    });

    targetInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") startScan("/api/scan", { target: targetInput.value });
    });

    document.getElementById("demoBtn").addEventListener("click", () => {
      startScan("/api/demo", {});
    });

    document.getElementById("filterBar").addEventListener("click", (e) => {
      if (!e.target.dataset.sev) return;
      currentFilter = e.target.dataset.sev;
      document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
      e.target.classList.add("active");
      renderReport();
    });

    document.getElementById("downloadBtn").addEventListener("click", () => {
      if (!lastReport || !lastReport.html_report) return;
      const blob = new Blob([lastReport.html_report], { type: "text/html" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vulncheck_${lastReport.hostname}.html`;
      a.click();
      URL.revokeObjectURL(url);
    });
  </script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves the dashboard UI and JSON scan API endpoints."""

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            body = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/health":
            self._send_json(200, {"status": "ok"})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="ignore") if length > 0 else "{}"
        try:
            data = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if self.path == "/api/demo":
            target = ensure_demo_server()
        elif self.path == "/api/scan":
            target = (data.get("target") or "").strip()
        else:
            self._send_json(404, {"error": "Unknown API endpoint"})
            return

        try:
            report = run_scan(target)
            if not report.error:
                save_reports(report, REPORTS_DIR)
            payload = report.to_dict()
            payload["html_report"] = render_html_report(report)
            self._send_json(200, payload)
        except ValueError as err:
            self._send_json(400, {"error": str(err)})
        except Exception as err:
            self._send_json(500, {"error": f"Unexpected error: {err}"})

    def log_message(self, format: str, *args) -> None:
        return


def launch_web_ui(port: int = 8088, open_browser: bool = True, host: str = "127.0.0.1") -> None:
    """Start the Web Dashboard HTTP server."""
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    url = f"http://{host}:{port}"
    print(f"VulnCheck Web Dashboard running at {url}")
    print("Press Ctrl+C to stop.")
    if open_browser and host != "0.0.0.0":
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Web Dashboard...")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    env_port = os.environ.get("PORT")
    default_port = int(env_port) if env_port else 8088
    default_host = os.environ.get("HOST", "0.0.0.0" if env_port else "127.0.0.1")

    parser = argparse.ArgumentParser(description="VulnCheck Web Dashboard")
    parser.add_argument("--host", default=default_host, help="Host interface to bind")
    parser.add_argument("--port", type=int, default=default_port, help="Port for the dashboard")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")
    args = parser.parse_args()

    should_open = (not args.no_browser) and (env_port is None) and (args.host != "0.0.0.0")
    launch_web_ui(port=args.port, open_browser=should_open, host=args.host)
