# Step-by-Step Guide

This guide takes you from zero to a prioritized fix plan for your own network, and explains how the project works so you can talk about it in an interview.

> ⚠️ **Only scan networks and devices you own or have written permission to test.**

---

## Part 1: Set it up

### Step 1: Install Python
You need Python 3.10 or newer:
```bash
python3 --version
```
Install it from [python.org](https://www.python.org/downloads/) if it's missing (or `brew install python` on a Mac).

### Step 2: Download the project
```bash
git clone https://github.com/RodrickC2/ai-scan-prioritizer.git
cd ai-scan-prioritizer
```

### Step 3: Create a virtual environment
```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
```

### Step 4: Install the dependencies
```bash
pip install -r requirements.txt
```

---

## Part 2: Try it on the sample scan

### Step 5: Run the rules only
```bash
python -m scan_prioritizer samples/lab_scan.xml --no-ai
```
You'll see a findings table sorted from critical to low, and an inventory of every host and open port. Nothing is sent anywhere in this mode.

### Step 6: Read the findings
Notice that:
- The Redis cache and Telnet service are **critical**: no authentication or clear-text logins.
- The file server has FTP, SMB and RDP all open: three ways in.
- The jump box with current OpenSSH has **no findings**. That's what "good" looks like.

---

## Part 3: Turn on the AI

### Step 7: Connect to the Claude API
Pick one:
- **Sign in (easiest):** install Anthropic's CLI and run `ant auth login`. A browser tab opens; sign in to the Claude Console (a separate account from claude.ai).
- **API key:** create a key in the [Claude Console](https://platform.claude.com/) and run `export ANTHROPIC_API_KEY=your-key`.

API usage is billed to your Console account (a small scan typically costs well under a dollar).

### Step 8: Get the prioritized plan
```bash
python -m scan_prioritizer samples/lab_scan.xml -o plan.md
```
Open `plan.md`. It starts with an overall risk level and a short summary for a manager, then a numbered list of fixes. Each fix has the hosts it affects, why it matters, numbered steps and an effort label (quick win / moderate / project).

---

## Part 4: Scan your own network

### Step 9: Install Nmap
- **Mac:** `brew install nmap`
- **Windows:** download the installer from [nmap.org](https://nmap.org/download.html)
- **Linux:** `sudo apt install nmap`

### Step 10: Find your network range
- **Mac:** `ipconfig getifaddr en0` (Wi-Fi)
- **Windows:** `ipconfig`
- **Linux:** `ip addr`

If your address is `192.168.1.23`, your home network is usually `192.168.1.0/24`.

### Step 11: Run a service scan and save it as XML
```bash
nmap -sV -oX my_scan.xml 192.168.1.0/24
```
- `-sV` detects service versions (needed for the outdated-version rules)
- `-oX my_scan.xml` saves the results as XML for this tool
- Add `sudo` and `-O` if you also want operating system detection

A home network scan takes a few minutes.

### Step 12: Build your plan
```bash
python -m scan_prioritizer my_scan.xml -o plan.md
```
Work through the plan from the top. Re-scan afterwards to confirm each fix.

---

## Part 5: How it works (for interviews)

### The pipeline
```
nmap -sV -oX ─► scan.py (parse + rules) ─► ai.py (Claude, JSON schema) ─► cli.py (plan)
```

### Why these services are flagged

| Service | Port | Risk |
|---|---|---|
| Telnet | 23 | Usernames and passwords travel in clear text |
| FTP | 21 | Same as Telnet, plus files |
| SMB | 445 | Used by WannaCry and many worms; should never face the internet |
| RDP | 3389 | One of the most brute-forced services; a common ransomware entry point |
| Redis / MongoDB | 6379 / 27017 | Often installed with no password at all |
| MySQL / PostgreSQL / MSSQL | 3306 / 5432 / 1433 | Databases should only be reachable by the apps that use them |
| SNMP | 161 | v1/v2 "community strings" are basically shared passwords |

### Why use rules *and* AI?
- **Rules** are fast, free and consistent; they never miss a known-bad service.
- **AI** does what a scanner can't: it weighs context. A database on a web server plus an outdated SSH on the same host is worse than either alone. It also writes fixes a junior admin can follow, and flags rule hits that are probably fine.

### Key technical decisions
- **Parsing XML, not screen output:** Nmap's XML format is stable and complete, so parsing it is reliable.
- **Structured outputs:** `ai.py` gives the API a JSON schema, so Claude always returns a plan with the exact fields the report needs.
- **No made-up CVEs:** the prompt tells Claude to cite a CVE only when it's confident it matches the exact version.
- **Testable without an API key:** the tests use a fake client.

---

## Part 6: Run the tests
```bash
pip install -r requirements-dev.txt
pytest
```

## Ideas to extend it
- Look up real CVEs for each service version from the NVD API
- Compare two scans and report what changed (new open ports)
- Export the plan as tickets (Jira / GitHub Issues)
- Add rules for UDP services and more products
