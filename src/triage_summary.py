"""Deterministic security anomaly detection and optional LLM executive briefing.

Separates rule-based security analytics from optional LLM-assisted reporting so
every finding, count, and severity score is reproducible and auditable offline.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

try:
    from src.parse_logs import AuthEvent, summarize_event_counts
except ModuleNotFoundError:
    from parse_logs import AuthEvent, summarize_event_counts


HIGH_VALUE_USERS = frozenset(
    {"root", "admin", "administrator", "ubuntu", "ec2-user", "postgres", "oracle", "deploy"}
)
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _is_failed(event: AuthEvent) -> bool:
    return event.status in {"FAILED", "INVALID_USER"}


def _max_severity(levels: list[str]) -> str:
    if not levels:
        return "LOW"
    return max(levels, key=lambda lvl: SEVERITY_RANK.get(lvl, 0))


def build_triage_report(
    events: list[AuthEvent],
    source_file: str,
    line_stats: dict[str, int],
    *,
    brute_force_threshold: int = 5,
    compromise_min_failures: int = 3,
    off_hours_start: int = 0,
    off_hours_end: int = 6,
) -> dict[str, Any]:
    """Run deterministic security detections over parsed SSH auth events."""
    sorted_events = sorted(events, key=lambda e: e.timestamp)
    counts = summarize_event_counts(sorted_events)

    failed_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    events_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    failed_by_user: Counter[str] = Counter()
    invalid_user_attempts: Counter[str] = Counter()
    off_hours_privileged: list[AuthEvent] = []

    for event in sorted_events:
        events_by_ip[event.source_ip].append(event)
        if _is_failed(event):
            failed_by_ip[event.source_ip].append(event)
            failed_by_user[event.user] += 1
            if event.invalid_user:
                invalid_user_attempts[event.user] += 1

        if (
            event.user in {"root", "admin", "administrator"}
            and off_hours_start <= event.timestamp.hour < off_hours_end
        ):
            off_hours_privileged.append(event)

    findings: list[dict[str, Any]] = []

    # 1. Detect high-frequency failed login sources (brute-force candidates)
    brute_force_sources: list[dict[str, Any]] = []
    for ip, ip_failures in sorted(
        failed_by_ip.items(), key=lambda item: len(item[1]), reverse=True
    ):
        failure_count = len(ip_failures)
        if failure_count < brute_force_threshold:
            continue

        targeted_users = sorted({ev.user for ev in ip_failures})
        first_seen = ip_failures[0].timestamp
        last_seen = ip_failures[-1].timestamp
        duration_sec = int((last_seen - first_seen).total_seconds())
        targets_privileged = any(u in {"root", "admin", "ubuntu"} for u in targeted_users)

        severity = "HIGH" if (failure_count >= 10 or (failure_count >= brute_force_threshold and targets_privileged)) else "MEDIUM"
        detail = {
            "source_ip": ip,
            "failed_attempts": failure_count,
            "unique_usernames_targeted": len(targeted_users),
            "targeted_usernames": targeted_users,
            "first_seen": first_seen.isoformat(),
            "last_seen": last_seen.isoformat(),
            "window_seconds": duration_sec,
            "severity": severity,
        }
        brute_force_sources.append(detail)
        findings.append(
            {
                "id": f"SSH-BF-{ip}",
                "category": "BRUTE_FORCE_CANDIDATE",
                "severity": severity,
                "source_ip": ip,
                "summary": (
                    f"{ip} generated {failure_count} failed SSH attempts across "
                    f"{len(targeted_users)} username(s) within {duration_sec}s."
                ),
                "evidence": detail,
            }
        )

    # 2. Detect compromised credential patterns (multiple failures followed by acceptance)
    compromised_patterns: list[dict[str, Any]] = []
    for ip, ip_events in sorted(events_by_ip.items()):
        consecutive_failures: list[AuthEvent] = []
        for event in ip_events:
            if _is_failed(event):
                consecutive_failures.append(event)
            elif event.status == "ACCEPTED":
                if len(consecutive_failures) >= compromise_min_failures:
                    same_user_failures = [
                        ev for ev in consecutive_failures if ev.user == event.user
                    ]
                    detail = {
                        "source_ip": ip,
                        "compromised_user": event.user,
                        "auth_method": event.auth_method,
                        "preceding_failed_attempts": len(consecutive_failures),
                        "preceding_same_user_failures": len(same_user_failures),
                        "first_failure": consecutive_failures[0].timestamp.isoformat(),
                        "accepted_at": event.timestamp.isoformat(),
                        "severity": "HIGH",
                    }
                    compromised_patterns.append(detail)
                    findings.append(
                        {
                            "id": f"SSH-COMP-{ip}-{event.user}",
                            "category": "SUSPICIOUS_CREDENTIAL_COMPROMISE",
                            "severity": "HIGH",
                            "source_ip": ip,
                            "summary": (
                                f"Account '{event.user}' accepted via {event.auth_method} from {ip} "
                                f"immediately after {len(consecutive_failures)} failed attempts."
                            ),
                            "evidence": detail,
                        }
                    )
                consecutive_failures = []

    # 3. Detect off-hours privileged account login attempts (e.g., root/admin between 00:00-06:00 UTC)
    off_hours_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in off_hours_privileged:
        off_hours_by_ip[event.source_ip].append(event)

    off_hours_alerts: list[dict[str, Any]] = []
    for ip, priv_events in sorted(off_hours_by_ip.items()):
        accepted_any = any(ev.status == "ACCEPTED" for ev in priv_events)
        severity = "HIGH" if accepted_any else "MEDIUM"
        targeted = sorted({ev.user for ev in priv_events})
        detail = {
            "source_ip": ip,
            "attempt_count": len(priv_events),
            "targeted_users": targeted,
            "any_accepted": accepted_any,
            "first_seen": priv_events[0].timestamp.isoformat(),
            "last_seen": priv_events[-1].timestamp.isoformat(),
            "severity": severity,
        }
        off_hours_alerts.append(detail)
        findings.append(
            {
                "id": f"SSH-OFFHOURS-{ip}",
                "category": "OFF_HOURS_PRIVILEGED_ACCESS",
                "severity": severity,
                "source_ip": ip,
                "summary": (
                    f"{len(priv_events)} off-hours privileged login attempt(s) targeting "
                    f"{', '.join(targeted)} from {ip} (UTC {off_hours_start:02d}:00-{off_hours_end:02d}:00)."
                ),
                "evidence": detail,
            }
        )

    # 4. Top targeted usernames across failed attempts
    targeted_usernames = [
        {
            "username": user,
            "failed_attempts": count,
            "invalid_user_flags": invalid_user_attempts.get(user, 0),
            "high_value_account": user in HIGH_VALUE_USERS,
        }
        for user, count in failed_by_user.most_common(10)
    ]

    # Sort findings by severity descending, then ID
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["id"]))
    overall_severity = _max_severity([f["severity"] for f in findings])

    recommendations = _build_recommendations(
        brute_force_sources=brute_force_sources,
        compromised_patterns=compromised_patterns,
        off_hours_alerts=off_hours_alerts,
        events=sorted_events,
    )

    time_range = {
        "start": sorted_events[0].timestamp.isoformat() if sorted_events else None,
        "end": sorted_events[-1].timestamp.isoformat() if sorted_events else None,
    }

    return {
        "metadata": {
            "tool": "log-triage-security-ai",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_file": source_file,
            "line_stats": line_stats,
            "event_time_range": time_range,
            "detection_thresholds": {
                "brute_force_threshold": brute_force_threshold,
                "compromise_min_failures": compromise_min_failures,
                "off_hours_utc_window": f"{off_hours_start:02d}:00-{off_hours_end:02d}:00",
            },
        },
        "overall_severity": overall_severity,
        "summary_counts": {
            "total_auth_events": len(sorted_events),
            "accepted_logins": counts["by_status"].get("ACCEPTED", 0),
            "failed_attempts": (
                counts["by_status"].get("FAILED", 0)
                + counts["by_status"].get("INVALID_USER", 0)
            ),
            "unique_source_ips": len(counts["by_source_ip"]),
            "total_findings": len(findings),
            "by_auth_method": counts["by_auth_method"],
        },
        "targeted_usernames": targeted_usernames,
        "detections": {
            "brute_force_sources": brute_force_sources,
            "compromised_credential_patterns": compromised_patterns,
            "off_hours_privileged_attempts": off_hours_alerts,
        },
        "findings": findings,
        "recommended_actions": recommendations,
    }


def _build_recommendations(
    *,
    brute_force_sources: list[dict[str, Any]],
    compromised_patterns: list[dict[str, Any]],
    off_hours_alerts: list[dict[str, Any]],
    events: list[AuthEvent],
) -> list[dict[str, str]]:
    """Generate actionable, prioritized SOC/Infrastructure response recommendations."""
    actions: list[dict[str, str]] = []

    if compromised_patterns:
        users = ", ".join(sorted({p["compromised_user"] for p in compromised_patterns}))
        ips = ", ".join(sorted({p["source_ip"] for p in compromised_patterns}))
        actions.append(
            {
                "priority": "P1 - IMMEDIATE",
                "action": (
                    f"Lock or rotate credentials for potentially compromised account(s) ({users}), "
                    f"terminate active SSH sessions from {ips}, and audit shell history, cron jobs, "
                    "and authorized_keys for persistence."
                ),
            }
        )

    if any(ev.status == "ACCEPTED" and ev.auth_method == "password" for ev in events):
        actions.append(
            {
                "priority": "P1 - HIGH",
                "action": (
                    "Disable SSH password authentication ('PasswordAuthentication no') in "
                    "/etc/ssh/sshd_config and enforce public-key authentication only."
                ),
            }
        )

    if brute_force_sources:
        ips = ", ".join(item["source_ip"] for item in brute_force_sources)
        actions.append(
            {
                "priority": "P2 - HIGH",
                "action": (
                    f"Block or rate-limit high-frequency offending source IP(s) ({ips}) at the "
                    "host firewall (nftables) or cloud security group, and verify fail2ban/crowdsec coverage."
                ),
            }
        )

    if off_hours_alerts:
        actions.append(
            {
                "priority": "P2 - MEDIUM",
                "action": (
                    "Confirm 'PermitRootLogin no' is enforced in sshd_config and restrict SSH ingress "
                    "to approved bastion/VPN management subnets."
                ),
            }
        )

    if not actions:
        actions.append(
            {
                "priority": "P3 - LOW",
                "action": (
                    "No high-risk authentication anomalies detected. Maintain baseline SSH hardening "
                    "and continue forwarding auth logs to centralized monitoring."
                ),
            }
        )

    return actions


def _build_llm_prompt(report_dict: dict[str, Any]) -> str:
    """Construct a structured, data-minimized prompt for optional LLM summarization."""
    compact_payload = {
        "overall_severity": report_dict.get("overall_severity"),
        "summary_counts": report_dict.get("summary_counts"),
        "findings": [
            {
                "id": f["id"],
                "category": f["category"],
                "severity": f["severity"],
                "source_ip": f["source_ip"],
                "summary": f["summary"],
            }
            for f in report_dict.get("findings", [])
        ],
        "top_targeted_usernames": report_dict.get("targeted_usernames", [])[:5],
        "recommended_actions": report_dict.get("recommended_actions", []),
    }
    return (
        "You are a SOC Incident Triage Analyst. Summarize the deterministic SSH security "
        "triage findings below in concise Markdown with three short sections: "
        "Executive Assessment, Priority Findings, and Immediate Containment Steps. "
        "Do not invent indicators not present in the JSON.\n\n"
        f"```json\n{json.dumps(compact_payload, indent=2)}\n```"
    )


def _deterministic_markdown_briefing(report_dict: dict[str, Any]) -> str:
    """Render an offline, deterministic Markdown incident triage briefing."""
    counts = report_dict.get("summary_counts", {})
    severity = report_dict.get("overall_severity", "LOW")
    findings = report_dict.get("findings", [])
    actions = report_dict.get("recommended_actions", [])

    lines = [
        f"### Incident Triage Briefing (Overall Severity: {severity})",
        "",
        (
            f"Analyzed **{counts.get('total_auth_events', 0)}** parsed SSH authentication events "
            f"(**{counts.get('accepted_logins', 0)}** accepted, **{counts.get('failed_attempts', 0)}** failed) "
            f"across **{counts.get('unique_source_ips', 0)}** unique source IP(s), producing "
            f"**{counts.get('total_findings', 0)}** deterministic alert(s)."
        ),
        "",
        "#### Priority Findings",
    ]

    if findings:
        for finding in findings:
            lines.append(f"- **[{finding['severity']}] {finding['category']}** (`{finding['id']}`): {finding['summary']}")
    else:
        lines.append("- No anomalous authentication patterns exceeded detection thresholds.")

    lines.extend(["", "#### Immediate Next Steps"])
    for item in actions:
        lines.append(f"- **{item['priority']}**: {item['action']}")

    return "\n".join(lines)


def generate_ai_briefing(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Generate an executive triage briefing via OpenAI API if configured, else deterministic fallback.

    Runs 100% offline with zero external dependencies when OPENAI_API_KEY is absent
    or set to a placeholder value.
    """
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    prompt = _build_llm_prompt(report_dict)

    if not api_key or api_key == "your_api_key_here":
        return {
            "mode": "deterministic_fallback",
            "model": None,
            "reason": "OPENAI_API_KEY not configured; generated offline deterministic summary.",
            "markdown": _deterministic_markdown_briefing(report_dict),
        }

    payload = json.dumps(
        {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {
                    "role": "system",
                    "content": "You produce concise, accurate SOC incident triage briefings from structured JSON.",
                },
                {"role": "user", "content": prompt},
            ],
        }
    ).encode("utf-8")

    req = urllib_request.Request(
        url="https://api.openai.com/v1/chat/completions",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib_request.urlopen(req, timeout=20) as response:
            body = json.loads(response.read().decode("utf-8"))
        content = body["choices"][0]["message"]["content"].strip()
        return {
            "mode": "openai_api",
            "model": model,
            "reason": "Generated via OpenAI Chat Completions API from deterministic triage JSON.",
            "markdown": content,
        }
    except (urllib_error.URLError, KeyError, IndexError, ValueError, TimeoutError) as exc:
        return {
            "mode": "deterministic_fallback",
            "model": model,
            "reason": f"LLM API unavailable ({type(exc).__name__}); fell back to offline deterministic summary.",
            "markdown": _deterministic_markdown_briefing(report_dict),
        }
