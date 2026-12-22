
import json
import os
import re
import smtplib
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage


LOKI_URL = os.environ.get(
    "LOKI_URL",
    "http://loki.monitoring.svc.cluster.local:3100",
)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def _http_request(url, headers=None, data=None, timeout=30):
    req = urllib.request.Request(
        url,
        data=data,
        headers=headers or {},
        method="POST" if data is not None else "GET",
    )

    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _redact_logs(logs):
    # Keep useful security evidence while removing common sensitive values.
    logs = re.sub(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        "[REDACTED_EMAIL]",
        logs,
    )
    logs = re.sub(
        r"(?i)(password|passwd|token|secret|api_key)\s*[=:]\s*\S+",
        r"\1=[REDACTED]",
        logs,
    )
    return logs[:6000]


def retrieve_failed_login_logs():
    end = time.time()
    start = end - 300

    query = '{namespace="helpdesk", container="app"} |= "Failed login"'

    params = urllib.parse.urlencode({
        "query": query,
        "start": str(int(start * 1_000_000_000)),
        "end": str(int(end * 1_000_000_000)),
        "limit": "100",
        "direction": "backward",
    })

    result = _http_request(
        f"{LOKI_URL}/loki/api/v1/query_range?{params}",
        timeout=15,
    )

    lines = []

    for stream in result.get("data", {}).get("result", []):
        for entry in stream.get("values", []):
            if len(entry) >= 2:
                lines.append(entry[1])

    return _redact_logs("\n".join(lines))


def generate_incident_report(alert, logs):
    api_key = os.environ.get("GROQ_API_KEY")
    model = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")

    if not api_key:
        raise RuntimeError("GROQ_API_KEY is not configured.")

    labels = alert.get("labels", {})
    annotations = alert.get("annotations", {})

    evidence = logs if logs else "No matching application log entries were returned by Loki."

    prompt = f"""
Analyze this Grafana security alert as a SOC analyst.

Alert name: {labels.get("alertname", "Unknown")}
Severity: {labels.get("severity", "Not specified")}
Status: {alert.get("status", "Unknown")}
Summary: {annotations.get("summary", "Not provided")}
Description: {annotations.get("description", "Not provided")}

Application log evidence:
{evidence}

Write a concise incident report with:
1. Incident summary
2. Observed evidence
3. Potential risks
4. Recommended investigation and response

STRICT RULES:
- Use only facts present in the alert and supplied logs.
- Never invent account names, IP addresses, timestamps, attack sources,
  subnet information, or successful compromises.
- Clearly distinguish observed facts from potential risks.
- If evidence is missing, explicitly say it is unavailable.
- Do not claim that an account was compromised based only on failed logins.
- Do not recommend automatic account blocking or remediation.
"""

    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a careful cybersecurity SOC analyst. "
                    "Produce accurate, evidence-based incident reports."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "max_completion_tokens": 800,
        "temperature": 0.2,
    }

    result = _http_request(
        GROQ_URL,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "HelpDesk-DevSecOps/1.0",
        },
        data=json.dumps(payload).encode("utf-8"),
        timeout=45,
    )

    return result["choices"][0]["message"]["content"]


def send_incident_email(alert, report):
    message = EmailMessage()

    alert_name = alert.get("labels", {}).get("alertname", "Security Alert")

    message["Subject"] = f"[HelpDesk SOC] Incident Report - {alert_name}"
    message["From"] = os.environ["SMTP_FROM"]
    message["To"] = os.environ["SMTP_RECIPIENT"]

    message.set_content(
        f"""HelpDesk DevSecOps - AI Incident Report

Alert: {alert_name}
Status: {alert.get("status", "Unknown")}

{report}

---
Generated automatically by the HelpDesk SOC platform.
AI-generated analysis must be reviewed by a security analyst.
"""
    )

    with smtplib.SMTP(
        os.environ["SMTP_HOST"],
        int(os.environ.get("SMTP_PORT", "587")),
        timeout=20,
    ) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(
            os.environ["SMTP_USER"],
            os.environ["SMTP_PASSWORD"],
        )
        smtp.send_message(message)


def process_grafana_alert(alert):
    logs = retrieve_failed_login_logs()
    report = generate_incident_report(alert, logs)
    send_incident_email(alert, report)

    return {
        "status": "processed",
        "alert": alert.get("labels", {}).get("alertname", "Unknown"),
        "log_entries_found": bool(logs),
    }
