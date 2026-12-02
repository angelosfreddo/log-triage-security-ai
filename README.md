# log-triage-security-ai

Automated Linux SSH/authentication log parsing, deterministic anomaly detection, and structured incident triage reporting—built on Python 3.10+ with zero required third-party dependencies.

---

## Problem Statement

Internet-facing Linux cloud hosts generate high volumes of noisy SSH authentication logs (`sshd` entries in `/var/log/auth.log` or `journalctl`). During initial incident triage, security and infrastructure engineers often spend valuable time manually grepping raw logs to distinguish routine background internet scanning from high-risk threats such as:

- Sustained brute-force bursts targeting privileged or default accounts
- Password-spraying / invalid-user enumeration
- **Suspicious credential compromise** (repeated failed logins immediately followed by an accepted login from the same IP)
- Off-hours root and administrative access attempts

`log-triage-security-ai` automates this first-pass triage into a repeatable CLI summary and machine-readable JSON incident report.

---

## Architecture

This project intentionally **separates deterministic security analytics from optional LLM-assisted executive summarization**:

```text
+-----------------------------------+
| Linux SSH / auth.log (raw text)   |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| 1. Deterministic Log Parser       |  src/parse_logs.py
|    Regex + dataclasses (stdlib)   |  -> AuthEvent(timestamp, status, user,
+-----------------+-----------------+     source_ip, port, auth_method)
                  |
                  v
+-----------------------------------+
| 2. Rule-Based Detection Engine    |  src/triage_summary.py
|    - Brute-force source scoring   |  -> Exact counts, evidence windows,
|    - Failure-to-success detection |     severity (LOW / MEDIUM / HIGH),
|    - Off-hours privileged alerts  |     prioritized SOC recommendations
|    - Top targeted usernames       |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| 3. Optional Briefing Layer        |  generate_ai_briefing(report_dict)
|    - If OPENAI_API_KEY is set:    |  -> Concise executive Markdown via LLM
|      sends compact JSON summary   |
|    - Otherwise (default):         |  -> Offline deterministic Markdown
|      zero network calls, zero     |     fallback (100% reproducible)
|      external dependencies        |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| CLI Table + Structured JSON File  |  outputs/example_triage_report.json
+-----------------------------------+
```

**Why separate parsing/detection from AI?**
- **Accuracy & auditability:** Counts, source IPs, timestamps, and severity classifications are computed deterministically—never hallucinated by an LLM.
- **Offline reliability:** Runs cleanly in air-gapped or restricted incident response environments with standard Python 3.10+.
- **Data minimization:** When an LLM is enabled via `OPENAI_API_KEY`, only structured aggregate findings are formatted into the prompt rather than raw log dumps.

---

## Repository Structure

```text
log-triage-security-ai/
├── README.md                            # Project overview, architecture, usage, and limitations
├── requirements.txt                     # Dependency notes (Python 3.10+ stdlib only)
├── .env.example                         # Placeholder env vars for optional LLM briefing
├── .gitignore                           # Excludes .env, caches, and ad-hoc logs/reports
├── sample_data/
│   └── synthetic_auth_ssh.log           # 60 synthetic sshd lines (RFC 5737 IPs only)
├── src/
│   ├── __init__.py
│   ├── parse_logs.py                    # Stdlib sshd parser (re, datetime, collections, dataclasses)
│   ├── triage_summary.py                # Deterministic anomaly engine + optional AI briefing helper
│   └── main.py                          # CLI entrypoint for table output & JSON export
└── outputs/
    └── example_triage_report.json       # Generated triage report from synthetic_auth_ssh.log
```

---

## Running Locally

Requires **Python 3.10+** (no `pip install` needed for core functionality).

```bash
# Run against the bundled synthetic SSH auth log (offline deterministic mode)
python3 src/main.py

# Analyze a custom log file and write to a custom JSON path
python3 src/main.py \
  --log-file /path/to/auth.log \
  --output outputs/custom_triage_report.json \
  --brute-force-threshold 5
```

### Optional: Enable LLM-Assisted Executive Briefing

Copy `.env.example` to `.env` or export `OPENAI_API_KEY` in your shell before running `src/main.py`:

```bash
export OPENAI_API_KEY="your_real_api_key"
export OPENAI_MODEL="gpt-4o-mini"
python3 src/main.py
```

If `OPENAI_API_KEY` is unset (or left as the placeholder `your_api_key_here`), `generate_ai_briefing()` automatically falls back to a deterministic Markdown summary with zero network requests.

---

## Sample CLI Output

Running `python3 src/main.py` against `sample_data/synthetic_auth_ssh.log` produces:

```text
==============================================================================
  LOG TRIAGE SECURITY AI - DETERMINISTIC SSH AUTH TRIAGE REPORT
==============================================================================
Source Log       : sample_data/synthetic_auth_ssh.log
Lines Processed  : 60 total (56 auth events, 4 skipped)
Event Summary    : 13 accepted | 43 failed | 8 unique IPs
Overall Severity : HIGH
Briefing Mode    : deterministic_fallback

--- DETECTED ANOMALIES ---
  SEV      CATEGORY                          SOURCE IP        SUMMARY
  -------- --------------------------------- ---------------- ----------------------------------------
  HIGH     BRUTE_FORCE_CANDIDATE             198.51.100.42    198.51.100.42 generated 21 failed SSH attempts across 9 username(s) within 48049s.
  HIGH     BRUTE_FORCE_CANDIDATE             198.51.100.88    198.51.100.88 generated 7 failed SSH attempts across 3 username(s) within 75877s.
  HIGH     BRUTE_FORCE_CANDIDATE             203.0.113.19     203.0.113.19 generated 5 failed SSH attempts across 5 username(s) within 62999s.
  HIGH     SUSPICIOUS_CREDENTIAL_COMPROMISE  203.0.113.77     Account 'carlos.dev' accepted via password from 203.0.113.77 immediately after 6 failed attempts.
  MEDIUM   BRUTE_FORCE_CANDIDATE             203.0.113.77     203.0.113.77 generated 6 failed SSH attempts across 1 username(s) within 42s.
  MEDIUM   OFF_HOURS_PRIVILEGED_ACCESS       198.51.100.88    5 off-hours privileged login attempt(s) targeting admin, root from 198.51.100.88 (UTC 00:00-06:00).

--- TOP TARGETED USERNAMES (FAILED ATTEMPTS) ---
  USERNAME         FAILURES   INVALID_USER   HIGH_VALUE
  ---------------- ---------- -------------- ----------
  root             12         0              YES
  admin            6          6              YES
  carlos.dev       6          0              no
  ubuntu           5          1              YES
  support          1          1              no
  backup           1          1              no

--- RECOMMENDED SOC / INFRASTRUCTURE ACTIONS ---
  [P1 - IMMEDIATE] Lock or rotate credentials for potentially compromised account(s) (carlos.dev), terminate active SSH sessions from 203.0.113.77, and audit shell history, cron jobs, and authorized_keys for persistence.
  [P1 - HIGH] Disable SSH password authentication ('PasswordAuthentication no') in /etc/ssh/sshd_config and enforce public-key authentication only.
  [P2 - HIGH] Block or rate-limit high-frequency offending source IP(s) (198.51.100.42, 198.51.100.88, 203.0.113.77, 203.0.113.19) at the host firewall (nftables) or cloud security group, and verify fail2ban/crowdsec coverage.
  [P2 - MEDIUM] Confirm 'PermitRootLogin no' is enforced in sshd_config and restrict SSH ingress to approved bastion/VPN management subnets.

==============================================================================
JSON triage report saved to: outputs/example_triage_report.json
==============================================================================
```

---

## Limitations & Scope

- **Not a replacement for a SIEM, EDR, or full forensic investigation:** This tool accelerates initial single-host SSH log triage. Production environments require centralized, tamper-resistant log aggregation (e.g., Elastic/Wazuh/Splunk/Sentinel), endpoint telemetry, correlation across hosts, and formal DFIR procedures.
- **Log scope:** Parsing is scoped to OpenSSH (`sshd`) authentication events (`Accepted`, `Failed`, `Invalid user`). Post-authentication activity (sudo escalation, lateral movement, reverse shells, persistence) requires `auditd`, PAM, process, and network telemetry.
- **Threshold tuning:** Default thresholds (e.g., 5 failed attempts, UTC `00:00–06:00` off-hours window) are baseline heuristics and should be tuned to your organization's operating hours and threat profile.
- **Privacy when using an external LLM:** Never send real production logs containing sensitive user/host data to a third-party LLM API without verifying your organization's data governance and approval policies.
- **Synthetic dataset:** All log entries in `sample_data/synthetic_auth_ssh.log` use strictly fictional accounts and RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
