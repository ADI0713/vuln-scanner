# VulnCheck — Beginner Web & Network Vulnerability Scanner

A pure-Python (zero external dependencies) vulnerability checking tool built for learning and college cybersecurity demonstrations.

> **Ethical Use Reminder:** Only scan `localhost`, the built-in demo server, or websites/networks you own or have explicit permission to test.

## What It Checks

1. **HTTP Security Headers & Cookies** (`scanner/headers_check.py`)
   - Detects unencrypted `HTTP` vs `HTTPS`
   - Checks for `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`
   - Flags server version disclosure (`Server`, `X-Powered-By`) and cookies missing `HttpOnly`, `Secure`, or `SameSite`
2. **SSL/TLS Certificate & Protocol** (`scanner/ssl_check.py`)
   - Verifies certificate trust and expiration days remaining
   - Flags outdated protocols (`TLSv1.0`, `TLSv1.1`)
3. **Common Open TCP Ports** (`scanner/port_check.py`)
   - Concurrently probes 14 common service/database ports (`21`, `22`, `23`, `25`, `53`, `80`, `443`, `3306`, `3389`, `5432`, `6379`, `8000`, `8080`, `27017`)
4. **Exposed Sensitive Files** (`scanner/files_check.py`)
   - Checks for `/.env`, `/.git/HEAD`, `/config.json`, `/backup.zip`, `/phpinfo.php`, `/.htaccess`, `/admin`, `/robots.txt`
   - Uses a Soft-404 baseline check to prevent false positives
5. **Security Score & Reports** (`scanner/engine.py`, `scanner/report.py`)
   - Computes a `0–100` score and `A–F` grade, and saves standalone HTML & JSON reports in `reports/`

## Quick Start

```powershell
# 1. Run an instant offline demo in the terminal
python cli.py --demo

# 2. Launch the interactive Web Dashboard in your browser
python cli.py --web

# 3. Scan a specific URL from the terminal
python cli.py https://example.com

# 4. Run automated unit tests
python -m unittest discover -s tests -v
```
