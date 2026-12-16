import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any


MAX_RECORDS = 10_000

_IP_FIELDS = ("source_ip", "src_ip", "client_ip", "remote_addr", "ip", "ip_address")
_USER_FIELDS = ("username", "user", "account", "user_name", "principal")
_TIME_FIELDS = ("timestamp", "time", "datetime", "date", "created_at")
_EVENT_FIELDS = ("event", "action", "message", "description", "event_type", "type")
_FAILURE_TERMS = ("failed", "failure", "denied", "invalid password", "authentication error")


def parse_log_file(filename: str, content: bytes) -> list[dict[str, Any]]:
    """Parse bounded JSON or CSV security logs without executing uploaded content."""
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("Files must be 5 MB or smaller.")

    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("The file must use UTF-8 text encoding.") from exc

    if extension == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON: {exc.msg}.") from exc
        if isinstance(data, dict):
            data = next(
                (data[key] for key in ("events", "logs", "records") if key in data),
                [data],
            )
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise ValueError("JSON must contain an array of log objects or a single log object.")
        rows = data
    elif extension == "csv":
        try:
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames:
                raise ValueError("CSV must include a header row.")
            rows = [dict(row) for row in reader]
        except csv.Error as exc:
            raise ValueError(f"Invalid CSV: {exc}.") from exc
    else:
        raise ValueError("Upload a .json or .csv log file.")

    if not rows:
        raise ValueError("The file does not contain any log records.")
    if len(rows) > MAX_RECORDS:
        raise ValueError(f"Files may contain at most {MAX_RECORDS:,} records.")
    return rows


def analyze_records(rows: list[dict[str, Any]], filename: str = "security-logs") -> dict[str, Any]:
    if not rows:
        raise ValueError("Add at least one log record to analyze.")
    failures_by_ip: Counter[str] = Counter()
    for row in rows:
        message = _event_text(row).lower()
        ip = _field(row, _IP_FIELDS) or "unknown source"
        if any(term in message for term in _FAILURE_TERMS):
            failures_by_ip[ip] += 1

    findings = []
    for row in rows:
        event = _event_text(row)
        normalized = event.lower()
        ip = _field(row, _IP_FIELDS) or "Unknown"
        user = _field(row, _USER_FIELDS) or "Unknown"
        timestamp = _field(row, _TIME_FIELDS) or "Not provided"
        severity, title, reason, action = _classify(normalized, failures_by_ip[ip])
        if severity:
            findings.append({
                "id": f"finding-{len(findings) + 1}",
                "severity": severity,
                "title": title,
                "reason": reason,
                "recommendation": action,
                "source_ip": ip,
                "user": user,
                "timestamp": timestamp,
                "event": event[:500],
            })

    counts = Counter(item["severity"] for item in findings)
    return {
        "filename": filename,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "scanned_records": len(rows),
        "findings_count": len(findings),
        "severity_counts": {
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
        },
        "findings": findings,
        "summary": _summary(len(rows), counts),
    }


def _field(row: dict[str, Any], names: tuple[str, ...]) -> str:
    lowered = {str(key).lower(): value for key, value in row.items()}
    for name in names:
        value = lowered.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()[:200]
    return ""


def _event_text(row: dict[str, Any]) -> str:
    event = _field(row, _EVENT_FIELDS)
    if event:
        return event
    return json.dumps(row, ensure_ascii=False, default=str)[:1000]


def _classify(message: str, failures_for_source: int) -> tuple[str, str, str, str]:
    if re.search(r"\b(ransomware|data exfiltration|exfiltrated|command.and.control|c2 beacon)\b", message):
        return (
            "critical",
            "Potential active compromise",
            "The event contains a known indicator of malicious execution, command-and-control activity, or data exfiltration.",
            "Isolate the affected host using your incident-response process, preserve relevant evidence, and escalate to your security team.",
        )
    if re.search(r"\b(malware detected|trojan detected|credential dump|privilege escalation)\b", message):
        return (
            "high",
            "Malware or privilege-risk indicator",
            "The event describes malware detection, credential access, or an unexpected privilege change.",
            "Verify the detection on the endpoint, restrict the affected account or host as appropriate, and review related events.",
        )
    if re.search(r"\b(port scan|port scanning|brute.force|impossible travel|unauthorized access|multiple countries)\b", message):
        return (
            "high",
            "Suspicious access pattern",
            "The event matches a common access-abuse pattern that warrants investigation.",
            "Review the source, account, and neighboring authentication events; apply access restrictions according to policy.",
        )
    if any(term in message for term in _FAILURE_TERMS):
        if failures_for_source >= 5:
            return (
                "high",
                "Repeated authentication failures",
                f"This source is associated with {failures_for_source} failed or denied authentication events in the uploaded logs.",
                "Check whether the activity is expected, apply rate limits or temporary account protections, and review successful logins from this source.",
            )
        return (
            "medium",
            "Authentication failure",
            "A failed or denied authentication can be benign, but may be a precursor to account abuse.",
            "Confirm whether the user recognizes the attempt and look for repeated failures or a subsequent successful login.",
        )
    if re.search(r"\b(unusual login|new device|new location|policy violation|suspicious)\b", message):
        return (
            "medium",
            "Unusual activity needs review",
            "The event is marked unusual or policy-related; surrounding context is needed to determine whether it is malicious.",
            "Validate the activity with the account owner and compare it with normal access patterns.",
        )
    return "", "", "", ""


def _summary(total: int, counts: Counter[str]) -> str:
    if not counts:
        return f"Reviewed {total:,} records. No events matched the built-in suspicious-activity rules."
    ranked = [f"{counts[level]} {level}" for level in ("critical", "high", "medium", "low") if counts[level]]
    return f"Reviewed {total:,} records and identified {sum(counts.values()):,} event(s) for review: {', '.join(ranked)}."


def explain_findings(question: str, findings: list[dict[str, Any]]) -> str:
    if not findings:
        return (
            "No suspicious events were identified in the current results. This does not prove that the environment is "
            "safe: check that the uploaded logs cover the right systems and time range, and continue monitoring."
        )
    counts = Counter(str(item.get("severity", "unknown")).lower() for item in findings)
    levels = ", ".join(f"{counts[level]} {level}" for level in ("critical", "high", "medium") if counts[level])
    top = findings[:3]
    details = " ".join(
        f"{item.get('title', 'Finding')} ({item.get('severity', 'unknown')}): "
        f"{item.get('reason', 'Review this event.')}"
        for item in top
    )
    if any(word in question.lower() for word in ("what should", "recommend", "next step", "action")):
        actions = " ".join(str(item.get("recommendation", "")) for item in top if item.get("recommendation"))
        return f"The results contain {levels}. Recommended next steps: {actions}"
    return (
        f"The analysis identified {len(findings)} event(s) for review ({levels}). "
        f"Severity is a prioritization aid, not proof of compromise. {details} "
        "Validate the source and account, correlate with surrounding logs, and follow your incident-response process."
    )
