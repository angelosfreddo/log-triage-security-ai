"""Deterministic parser for Linux OpenSSH (sshd) authentication logs.

Extracts structured authentication events from standard syslog/auth.log lines
using only the Python standard library.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Iterable


# Matches traditional syslog timestamps ("Nov 15 02:14:03") or ISO-8601 timestamps
_TIMESTAMP_PATTERN = (
    r"(?P<timestamp>"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r")"
)

_ACCEPTED_RE = re.compile(
    rf"^{_TIMESTAMP_PATTERN}\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted\s+(?P<auth_method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)\b"
)

_FAILED_RE = re.compile(
    rf"^{_TIMESTAMP_PATTERN}\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed\s+(?P<auth_method>\S+)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)\b"
)

_INVALID_USER_RE = re.compile(
    rf"^{_TIMESTAMP_PATTERN}\s+\S+\s+sshd\[\d+\]:\s+"
    r"Invalid user\s+(?P<user>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)\b"
)


@dataclass(frozen=True)
class AuthEvent:
    """Structured representation of a single parsed sshd authentication event."""

    timestamp: datetime
    status: str
    user: str
    source_ip: str
    port: int
    auth_method: str
    invalid_user: bool = False

    def to_dict(self) -> dict[str, object]:
        """Serialize the event to a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "status": self.status,
            "user": self.user,
            "source_ip": self.source_ip,
            "port": self.port,
            "auth_method": self.auth_method,
            "invalid_user": self.invalid_user,
        }


def _parse_timestamp(raw_ts: str, default_year: int) -> datetime:
    """Parse either ISO-8601 or classic syslog month-day-time timestamps into UTC."""
    normalized = raw_ts.strip()
    if normalized[0].isdigit():
        iso_candidate = normalized.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    # Classic syslog lacks year; attach default_year and treat as UTC
    cleaned = re.sub(r"\s+", " ", normalized)
    dt = datetime.strptime(f"{default_year} {cleaned}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def parse_log_line(line: str, default_year: int | None = None) -> AuthEvent | None:
    """Parse a single sshd log line into an AuthEvent, or return None for non-auth lines."""
    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    stripped = line.strip()
    if not stripped or "sshd[" not in stripped:
        return None

    match = _ACCEPTED_RE.match(stripped)
    if match:
        return AuthEvent(
            timestamp=_parse_timestamp(match.group("timestamp"), year),
            status="ACCEPTED",
            user=match.group("user"),
            source_ip=match.group("source_ip"),
            port=int(match.group("port")),
            auth_method=match.group("auth_method"),
            invalid_user=False,
        )

    match = _FAILED_RE.match(stripped)
    if match:
        is_invalid = bool(match.group("invalid"))
        return AuthEvent(
            timestamp=_parse_timestamp(match.group("timestamp"), year),
            status="FAILED",
            user=match.group("user"),
            source_ip=match.group("source_ip"),
            port=int(match.group("port")),
            auth_method=match.group("auth_method"),
            invalid_user=is_invalid,
        )

    match = _INVALID_USER_RE.match(stripped)
    if match:
        return AuthEvent(
            timestamp=_parse_timestamp(match.group("timestamp"), year),
            status="INVALID_USER",
            user=match.group("user"),
            source_ip=match.group("source_ip"),
            port=int(match.group("port")),
            auth_method="unknown",
            invalid_user=True,
        )

    return None


def parse_log_file(
    log_path: str | Path,
    default_year: int | None = None,
) -> tuple[list[AuthEvent], dict[str, int]]:
    """Read and parse all authentication events from a log file.

    Returns:
        A tuple of (parsed_events, line_stats) where line_stats tracks total,
        parsed, and skipped (non-authentication) line counts.
    """
    path = Path(log_path)
    events: list[AuthEvent] = []
    total_lines = 0
    skipped_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            total_lines += 1
            event = parse_log_line(line, default_year=default_year)
            if event is not None:
                events.append(event)
            else:
                skipped_lines += 1

    stats = {
        "total_lines": total_lines,
        "parsed_events": len(events),
        "skipped_lines": skipped_lines,
    }
    return events, stats


def summarize_event_counts(events: Iterable[AuthEvent]) -> dict[str, dict[str, int]]:
    """Aggregate parsed events by status, auth method, user, and source IP."""
    status_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    ip_counts: Counter[str] = Counter()

    for event in events:
        status_counts[event.status] += 1
        method_counts[event.auth_method] += 1
        user_counts[event.user] += 1
        ip_counts[event.source_ip] += 1

    return {
        "by_status": dict(status_counts.most_common()),
        "by_auth_method": dict(method_counts.most_common()),
        "by_user": dict(user_counts.most_common()),
        "by_source_ip": dict(ip_counts.most_common()),
    }
