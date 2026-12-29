# AI Scan Prioritizer 🗺️

Turns raw **Nmap** results into a prioritized, step-by-step remediation plan.

Scanners tell you *what's open*. This tool answers the question an admin actually has: **what should I fix first, and how?**

1. **Parse:** reads Nmap XML (`-oX`) and builds an inventory of hosts, open ports and service versions.
2. **Rules (local, instant):** flags clear-text protocols (Telnet, FTP), exposed SMB / RDP / VNC, databases and caches reachable from the network (MySQL, PostgreSQL, MSSQL, Redis, MongoDB), weak SNMP, unencrypted HTTP and known-outdated versions (OpenSSH, Apache, IIS, vsftpd).
3. **AI plan (Claude):** ranks the fixes by real-world risk, groups related work, labels each one *quick win / moderate / project*, writes the fix steps and calls out likely false positives.
4. **Report:** a Markdown plan you can hand to a team or keep in a ticket.

> New to this? Follow **[STEP_BY_STEP.md](STEP_BY_STEP.md)**: it covers installing Nmap, scanning your own home lab safely, and running the tool.

## Example

The included sample (`samples/lab_scan.xml`) is a fake 4-host lab. The rules find 12 issues, including:

| Severity | Host:Port | Issue |
|---|---|---|
| 🔴 critical | `192.0.2.30:23` | Telnet sends logins in clear text |
| 🔴 critical | `192.0.2.30:6379` | Redis often runs with no authentication |
| 🟠 high | `192.0.2.10:21` | vsftpd 2.3.4 (the version that shipped with a backdoor) |
| 🟠 high | `192.0.2.10:445` | SMB exposed |
| 🟠 high | `192.0.2.20:22` | Outdated OpenSSH 7.2p2 |

The fully patched jump box (`192.0.2.40`) gets no findings.

## Quick start

```bash
git clone https://github.com/RodrickC2/ai-scan-prioritizer.git
cd ai-scan-prioritizer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m scan_prioritizer samples/lab_scan.xml --no-ai     # rules only
python -m scan_prioritizer samples/lab_scan.xml             # + Claude's prioritized plan
python -m scan_prioritizer my_scan.xml -o plan.md           # save the plan
```

The AI step needs Anthropic API access: run `ant auth login`, or set `ANTHROPIC_API_KEY`.

## Project layout

```
scan_prioritizer/
  scan.py   parse Nmap XML and apply the risk rules (offline)
  ai.py     send the inventory + findings to Claude, get a structured plan back
  cli.py    command line interface and Markdown report
samples/    a fake lab scan
tests/      tests that run without any API calls
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## ⚠️ Only scan what you own

Only scan networks and devices you own or have written permission to test. Scanning other people's systems can be illegal. Your home network, your own VMs and labs like TryHackMe or Hack The Box are good places to practice.

## License

MIT
