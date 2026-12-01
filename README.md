# Log Analyzer CLI

|||
|-|-|
|**Candidate Name**|Abhishek Gulati|
|**Track**|Blue Team|
|**Tool Name**|Log Analyzer CLI|
|**Time Spent**|1 hour 58 minutes|

## 

## Tool Description

Log Analyzer CLI is a Python command-line tool that reads a server `.log` file, extracts
security indicators, prints a colour-coded summary in the terminal, and saves a structured
`report.json`.

It understands two common log formats in the same file:

* **SSH auth logs** (`sshd` syslog lines)
* **Web access logs** (Apache / Nginx "combined" format)

**Indicators extracted**

|Area|Indicator|
|-|-|
|SSH|Failed password logins, invalid-user attempts, top attacking IPs, top targeted usernames|
|SSH|**Brute-force detection**: any IP with >= N failures (default 5, configurable)|
|SSH|**Possible compromise**: a successful login from an IP that previously had >= N failures|
|HTTP|404 responses (top paths and top source IPs), 401/403 auth errors, 5xx server errors|
|HTTP|Attack signatures: SQL injection, path traversal, XSS, sensitive-file probes (`/.env`, `/.git`, `wp-login`...)|
|HTTP|Scanner user-agents (sqlmap, nikto, zgrab, nmap, gobuster...)|

Every alert gets a severity (CRITICAL / HIGH / MEDIUM) so the most important findings appear first.

## Project Structure

```
day2-abhishek-blue-tool/
├── README.md
├── requirements.txt
├── log\_analyzer.py          <- the tool
├── generate\_sample\_log.py   <- creates the synthetic test log
├── sample\_input/
│   └── sample.log           <- synthetic log (RFC 5737 documentation IPs only)
├── sample\_output/
│   ├── report.json          <- generated JSON report
│   └── terminal\_output.txt  <- generated terminal summary (text)
└── screenshots/
    ├── terminal\_run.png     <- screenshot: end of run (alerts)
    └── terminal\_run2.png    <- screenshot: start of run (command + summary)
```

## How to Run

Requires Python 3.8+.

```bash
# 1. Clone and enter the repo
git clone https://github.com/AbhiGulati10/day2-abhishek-blue-tool.git
cd day2-abhishek-blue-tool

# 2. (Optional) virtual environment
python3 -m venv venv
source venv/bin/activate          # Windows: venv\\Scripts\\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) regenerate the synthetic log
python generate\_sample\_log.py

# 5. Run the analyzer
python log\_analyzer.py --input sample\_input/sample.log --output sample\_output/report.json
```

**Options**

|Flag|Meaning|Default|
|-|-|-|
|`-i`, `--input`|Log file to analyze (required)|-|
|`-o`, `--output`|JSON report path|`report.json`|
|`-t`, `--threshold`|Failed SSH logins per IP counted as brute force|`5`|
|`-n`, `--top`|Rows in each "top" table|`5`|
|`--svg`|Also save the terminal output as an SVG|off|

Exit code is `0` on success and `1` if the file is missing, unreadable or empty.

## Output Evidence

### Screenshots

<img width="815" height="612" alt="terminal\_run" src="https://github.com/user-attachments/assets/dd7fab16-31ae-40bb-b84a-a257972bc109" />



Terminal output (text)

```text
╭──────────────────────────────────────────╮
│ Log Analyzer CLI v1.0.0                  │
│ File: sample\_input/sample.log            │
│ Lines: 252 total, 252 parsed, 0 unparsed │
╰──────────────────────────────────────────╯
                 Indicator Summary                 
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━┓
┃ Indicator                  ┃ Count ┃ Status     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━┩
│ Failed SSH logins          │    50 │ suspicious │
│ Invalid SSH user attempts  │     8 │ suspicious │
│ Successful SSH logins      │     9 │ info       │
│ SSH brute-force IPs        │     2 │ suspicious │
│ HTTP requests (total)      │   185 │ info       │
│ HTTP 404 (Not Found)       │    31 │ suspicious │
│ HTTP 401/403 (Auth errors) │    22 │ suspicious │
│ HTTP 5xx (Server errors)   │     5 │ suspicious │
│ Attack-pattern requests    │    33 │ suspicious │
│ Scanner user-agents        │    41 │ suspicious │
└────────────────────────────┴───────┴────────────┘
         Top Failed SSH Source IPs          
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┓
┃ IP                         ┃       Count ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━┩
│ 203.0.113.45               │          40 │
│ 203.0.113.77               │           8 │
│ 192.0.2.11                 │           1 │
│ 192.0.2.10                 │           1 │
└────────────────────────────┴─────────────┘
         Top Targeted SSH Usernames         
┏━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Username                ┃          Count ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━┩
│ oracle                  │              9 │
│ root                    │              8 │
│ admin                   │              7 │
│ git                     │              7 │
│ test                    │              7 │
└─────────────────────────┴────────────────┘
               Top 404 Paths                
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Path                        ┃      Count ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ /admin/                     │          4 │
│ /old/                       │          4 │
│ /config.php                 │          3 │
│ /test.php                   │          3 │
│ /server-status              │          3 │
└─────────────────────────────┴────────────┘
             Top 404 Source IPs             
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┓
┃ IP                         ┃       Count ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━┩
│ 198.51.100.23              │          26 │
│ 198.51.100.99              │           4 │
│ 192.0.2.12                 │           1 │
└────────────────────────────┴─────────────┘
           Attack Types Detected            
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┓
┃ Type                           ┃   Count ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━┩
│ Sensitive file probe           │      21 │
│ Path traversal                 │       6 │
│ SQL injection                  │       4 │
│ XSS                            │       2 │
└────────────────────────────────┴─────────┘
                                              Alerts                                              
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Type                    ┃ Detail                                                    ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ Possible SSH compromise │ 203.0.113.45 logged in as 'deploy' after 40 failures      │
│ HIGH     │ SSH brute force         │ 203.0.113.45 had 40 failed SSH logins (threshold 5)       │
│ HIGH     │ SSH brute force         │ 203.0.113.77 had 8 failed SSH logins (threshold 5)        │
│ HIGH     │ Web attack patterns     │ 198.51.100.23 sent 21 requests matching attack signatures │
│ HIGH     │ Web attack patterns     │ 198.51.100.99 sent 12 requests matching attack signatures │
│ MEDIUM   │ Scanner user-agent      │ 198.51.100.23 used scanner tooling in 41 requests         │
└──────────┴─────────────────────────┴───────────────────────────────────────────────────────────┘

Report saved to sample\_output/report.json
```

### `sample\_output/report.json` (excerpt, full file in the folder)

```json
{
  "tool": {
    "name": "Log Analyzer CLI",
    "version": "1.0.0"
  },
  "lines": {
    "total": 252,
    "parsed": 252,
    "unparsed": 0
  },
  "summary": {
    "ssh\_failed\_logins": 50,
    "ssh\_invalid\_user\_attempts": 8,
    "ssh\_successful\_logins": 9,
    "ssh\_brute\_force\_ips": 2,
    "http\_requests": 185,
    "http\_404": 31,
    "http\_401\_403": 22,
    "http\_5xx": 5,
    "attack\_pattern\_requests": 33,
    "scanner\_user\_agent\_requests": 41
  },
  "alerts": \[
    {
      "severity": "CRITICAL",
      "type": "Possible SSH compromise",
      "detail": "203.0.113.45 logged in as 'deploy' after 40 failures"
    },
    {
      "severity": "HIGH",
      "type": "SSH brute force",
      "detail": "203.0.113.45 had 40 failed SSH logins (threshold 5)"
    },
    {
      "severity": "HIGH",
      "type": "SSH brute force",
      "detail": "203.0.113.77 had 8 failed SSH logins (threshold 5)"
    }
  ]
}
```

## How It Works

1. `analyze()` streams the file line by line (low memory) and matches each line against
pre-compiled regular expressions for SSH failures, invalid users, accepted logins and web requests.
2. Web paths are URL-decoded before signature matching, so encoded payloads such as `%3Cscript%3E` are still caught.
3. Per-IP failure counters are kept in file order, which is how a *login after failures* is detected.
4. `build\_report()` aggregates counts, ranks top offenders with `Counter.most\_common`, and creates severity-ranked alerts.
5. `render()` prints the tables using the `rich` library, and the report is written with `json.dump`.

## Validation

The tool's counts were cross-checked against plain `grep` on the same file:

```bash
grep -c "Failed password" sample\_input/sample.log     # 50  -> matches "Failed SSH logins"
grep -c '" 404 ' sample\_input/sample.log              # 31  -> matches "HTTP 404"
```

Raising `--threshold` to 20 drops the 8-attempt password sprayer from the brute-force alerts and keeps the 40-attempt attacker.
A missing input file returns a clean error and exit code 1.

## Limitations

* Matches the standard OpenSSH message format and Apache/Nginx combined format; other formats are counted as "unparsed".
* Syslog lines carry no year, so SSH timestamps are stored exactly as they appear.
* Signature matching is regex-based, so expect some false positives and misses compared to a real IDS/WAF.
* A single request matching more than one attack signature is counted once per signature.

## Self-Attestation

I self-sourced all materials, used only public/synthetic/self-owned resources, built a working tool, and performed non-destructive work.

