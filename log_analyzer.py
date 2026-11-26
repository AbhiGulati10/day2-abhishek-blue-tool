#!/usr/bin/env python3
"""Log Analyzer CLI

Parses a server .log file containing SSH (sshd) auth lines and/or web access
lines (Apache/Nginx "combined" format), extracts security indicators, prints
a summary table in the terminal and writes a JSON report.

Usage:
    python log_analyzer.py --input sample_input/sample.log
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Line patterns
# --------------------------------------------------------------------------
SSH_PREFIX = r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s[\d:]{8})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
SSH_FAILED = re.compile(
    SSH_PREFIX + r"Failed (?P<method>[\w-]+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
SSH_INVALID = re.compile(SSH_PREFIX + r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
SSH_ACCEPTED = re.compile(
    SSH_PREFIX + r"Accepted (?P<method>[\w-]+) for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
WEB = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

# --------------------------------------------------------------------------
# Suspicious-request signatures (matched against the URL-decoded path)
# --------------------------------------------------------------------------
ATTACK_SIGNATURES = {
    "SQL injection": re.compile(r"(union\s+select|or\s+1=1|'\s*or\s*'|sleep\(|information_schema)", re.I),
    "Path traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini)", re.I),
    "XSS": re.compile(r"(<script|javascript:|onerror=)", re.I),
    "Sensitive file probe": re.compile(
        r"(/\.env|/\.git|wp-login|xmlrpc\.php|phpmyadmin|/backup|config\.php|server-status)", re.I
    ),
}
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan)", re.I)


def analyze(path, threshold):
    """Read the log file line by line and collect indicators."""
    r = {
        "lines_total": 0,
        "lines_parsed": 0,
        "ssh_failed": [],       # dicts: ip, user
        "ssh_invalid": [],      # dicts: ip, user
        "ssh_accepted": [],     # dicts: ip, user, method, ts, fails_before
        "http": [],             # dicts: ip, path, status, ua
        "attacks": [],          # dicts: type, ip, path
        "scanner_hits": [],     # dicts: ip, ua
    }
    fails_so_far = Counter()

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            r["lines_total"] += 1

            m = SSH_FAILED.match(line)
            if m:
                r["lines_parsed"] += 1
                r["ssh_failed"].append({"ip": m["ip"], "user": m["user"]})
                fails_so_far[m["ip"]] += 1
                continue
            m = SSH_INVALID.match(line)
            if m:
                r["lines_parsed"] += 1
                r["ssh_invalid"].append({"ip": m["ip"], "user": m["user"]})
                continue
            m = SSH_ACCEPTED.match(line)
            if m:
                r["lines_parsed"] += 1
                r["ssh_accepted"].append({
                    "ip": m["ip"], "user": m["user"], "method": m["method"],
                    "time": m["ts"].replace("  ", " "), "fails_before": fails_so_far[m["ip"]],
                })
                continue
            m = WEB.match(line)
            if m:
                r["lines_parsed"] += 1
                status, ip, ua = int(m["status"]), m["ip"], m["ua"] or ""
                decoded = unquote(m["path"])
                r["http"].append({"ip": ip, "path": m["path"].split("?")[0], "status": status,
                                  "method": m["method"]})
                for name, rx in ATTACK_SIGNATURES.items():
                    if rx.search(decoded):
                        r["attacks"].append({"type": name, "ip": ip, "path": decoded})
                if SCANNER_UA.search(ua):
                    r["scanner_hits"].append({"ip": ip, "ua": ua.split("#")[0]})
    return r


def top(counter, n):
    return [{"value": k, "count": v} for k, v in counter.most_common(n)]


def build_report(data, args):
    failed_ips = Counter(e["ip"] for e in data["ssh_failed"])
    failed_users = Counter(e["user"] for e in data["ssh_failed"])
    invalid_users = Counter(e["user"] for e in data["ssh_invalid"])
    http = data["http"]
    s404 = [h for h in http if h["status"] == 404]
    auth_fail = [h for h in http if h["status"] in (401, 403)]
    s5xx = [h for h in http if 500 <= h["status"] < 600]
    attack_types = Counter(a["type"] for a in data["attacks"])
    attack_ips = Counter(a["ip"] for a in data["attacks"])
    scanner_ips = Counter(h["ip"] for h in data["scanner_hits"])

    brute_ips = {ip: c for ip, c in failed_ips.items() if c >= args.threshold}
    compromised = [a for a in data["ssh_accepted"] if a["fails_before"] >= args.threshold]

    alerts = []
    for ip, c in sorted(brute_ips.items(), key=lambda kv: -kv[1]):
        alerts.append({"severity": "HIGH", "type": "SSH brute force",
                       "detail": f"{ip} had {c} failed SSH logins (threshold {args.threshold})"})
    for a in compromised:
        alerts.append({"severity": "CRITICAL", "type": "Possible SSH compromise",
                       "detail": f"{a['ip']} logged in as '{a['user']}' after {a['fails_before']} failures"})
    for ip, c in scanner_ips.most_common():
        alerts.append({"severity": "MEDIUM", "type": "Scanner user-agent",
                       "detail": f"{ip} used scanner tooling in {c} requests"})
    for ip, c in attack_ips.most_common():
        alerts.append({"severity": "HIGH", "type": "Web attack patterns",
                       "detail": f"{ip} sent {c} requests matching attack signatures"})
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    alerts.sort(key=lambda a: order[a["severity"]])

    n = args.top
    return {
        "tool": {"name": "Log Analyzer CLI", "version": VERSION},
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input_file": args.input,
        "settings": {"brute_force_threshold": args.threshold, "top_n": n},
        "lines": {"total": data["lines_total"], "parsed": data["lines_parsed"],
                  "unparsed": data["lines_total"] - data["lines_parsed"]},
        "summary": {
            "ssh_failed_logins": len(data["ssh_failed"]),
            "ssh_invalid_user_attempts": len(data["ssh_invalid"]),
            "ssh_successful_logins": len(data["ssh_accepted"]),
            "ssh_brute_force_ips": len(brute_ips),
            "http_requests": len(http),
            "http_404": len(s404),
            "http_401_403": len(auth_fail),
            "http_5xx": len(s5xx),
            "attack_pattern_requests": len(data["attacks"]),
            "scanner_user_agent_requests": len(data["scanner_hits"]),
        },
        "findings": {
            "ssh": {
                "top_failed_ips": top(failed_ips, n),
                "top_targeted_usernames": top(failed_users, n),
                "top_invalid_usernames": top(invalid_users, n),
                "login_after_failures": compromised,
            },
            "http": {
                "top_404_paths": top(Counter(h["path"] for h in s404), n),
                "top_404_ips": top(Counter(h["ip"] for h in s404), n),
                "top_401_403_ips": top(Counter(h["ip"] for h in auth_fail), n),
                "attack_types": top(attack_types, n),
                "attack_samples": data["attacks"][:n],
                "scanner_ips": top(scanner_ips, n),
            },
        },
        "alerts": alerts,
    }


# --------------------------------------------------------------------------
# Terminal output
# --------------------------------------------------------------------------
SEV_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "yellow"}


def render(report, console):
    s, ln = report["summary"], report["lines"]
    console.print(Panel.fit(
        f"[bold]Log Analyzer CLI[/bold] v{VERSION}\n"
        f"File: {report['input_file']}\n"
        f"Lines: {ln['total']} total, {ln['parsed']} parsed, {ln['unparsed']} unparsed",
        border_style="cyan"))

    t = Table(title="Indicator Summary", header_style="bold cyan")
    t.add_column("Indicator")
    t.add_column("Count", justify="right")
    t.add_column("Status")
    rows = [
        ("Failed SSH logins", s["ssh_failed_logins"], 5),
        ("Invalid SSH user attempts", s["ssh_invalid_user_attempts"], 5),
        ("Successful SSH logins", s["ssh_successful_logins"], None),
        ("SSH brute-force IPs", s["ssh_brute_force_ips"], 1),
        ("HTTP requests (total)", s["http_requests"], None),
        ("HTTP 404 (Not Found)", s["http_404"], 10),
        ("HTTP 401/403 (Auth errors)", s["http_401_403"], 10),
        ("HTTP 5xx (Server errors)", s["http_5xx"], 5),
        ("Attack-pattern requests", s["attack_pattern_requests"], 1),
        ("Scanner user-agents", s["scanner_user_agent_requests"], 1),
    ]
    for name, count, warn_at in rows:
        if warn_at is None:
            status = "[dim]info[/dim]"
        else:
            status = "[red]suspicious[/red]" if count >= warn_at else "[green]ok[/green]"
        t.add_row(name, str(count), status)
    console.print(t)

    def top_table(title, items, col):
        if not items:
            return
        tb = Table(title=title, header_style="bold magenta", min_width=44)
        tb.add_column(col)
        tb.add_column("Count", justify="right")
        for it in items:
            tb.add_row(str(it["value"]), str(it["count"]))
        console.print(tb)

    f = report["findings"]
    top_table("Top Failed SSH Source IPs", f["ssh"]["top_failed_ips"], "IP")
    top_table("Top Targeted SSH Usernames", f["ssh"]["top_targeted_usernames"], "Username")
    top_table("Top 404 Paths", f["http"]["top_404_paths"], "Path")
    top_table("Top 404 Source IPs", f["http"]["top_404_ips"], "IP")
    top_table("Attack Types Detected", f["http"]["attack_types"], "Type")

    if report["alerts"]:
        a = Table(title="Alerts", header_style="bold red")
        a.add_column("Severity")
        a.add_column("Type")
        a.add_column("Detail")
        for al in report["alerts"]:
            a.add_row(f"[{SEV_STYLE[al['severity']]}]{al['severity']}[/]", al["type"], al["detail"])
        console.print(a)
    else:
        console.print("[green]No alerts raised.[/green]")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Extract security indicators (failed SSH logins, HTTP 404s, attack patterns) from a log file.")
    p.add_argument("-i", "--input", required=True, help="path to the .log file to analyze")
    p.add_argument("-o", "--output", default="report.json", help="where to save the JSON report (default: report.json)")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="failed SSH logins from one IP that count as brute force (default: 5)")
    p.add_argument("-n", "--top", type=int, default=5, help="how many entries per 'top' table (default: 5)")
    p.add_argument("--svg", help="optional: also save the terminal output as an SVG (useful for screenshots)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    console = Console(record=bool(args.svg), width=110)
    try:
        data = analyze(args.input, args.threshold)
    except FileNotFoundError:
        console.print(f"[red]Error:[/red] file not found: {args.input}")
        return 1
    except OSError as exc:
        console.print(f"[red]Error:[/red] cannot read {args.input}: {exc}")
        return 1
    if data["lines_total"] == 0:
        console.print(f"[red]Error:[/red] {args.input} is empty")
        return 1

    report = build_report(data, args)
    render(report, console)

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    console.print(f"\n[bold green]Report saved to {args.output}[/bold green]")
    if args.svg:
        console.save_svg(args.svg, title="log_analyzer.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
