# 205 - Log Analyzer (Cybersecurity)

Built by MITHAIGHAR TOUFIQ

Paste or upload Apache/Nginx access logs (common log format, plus a generic
fallback) and get instant statistics and attack-pattern detection, fully
offline in the browser.

## Features
- Parse pasted or uploaded logs (up to 5 MB file)
- Stats: total lines, unique IPs, error count, flagged count
- Top IPs, status codes and top paths with bar charts
- Requests-by-hour SVG chart
- Detection: SQL injection, XSS attempts, path traversal, 404 scans
  (5+ missing paths from one IP) and brute-force login bursts
  (5+ failed logins from one IP)
- Search and pattern filter over flagged lines
- Built-in sample log generator with known attacks mixed in
- Export a plain-text analysis report

## How to run
Open `index.html` in any browser. No server, no internet, no build step.

## Safety and honest limits
For your own system and learning only. Never test or probe other people's
systems without permission, and only analyze logs you own or are authorized
to inspect. Nothing leaves the page - there are no network calls.
Detection is pattern-based teaching logic, not a replacement for a real
SIEM/WAF: it can miss encoded or novel attacks and can flag harmless lines.
