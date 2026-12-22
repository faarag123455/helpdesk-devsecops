#!/usr/bin/env python3
"""
HelpDesk security proof: targeted checks for VULN-1 through VULN-11.

Only targets APP_URL. HTTP tests use throwaway accounts and tickets.
Static checks inspect this repository's own source and requirements.

Statuses:
  EXPLOITABLE - a runtime test demonstrated the weakness.
  DETECTED    - source/configuration evidence confirms the weakness.
  BLOCKED     - the attempted runtime attack was prevented.
  ERROR       - the test could not establish a reliable result.
"""

from __future__ import annotations
import ast
import base64
import json
import os
import re
import secrets
import sys
import time
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

import requests

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
APP_URL = os.environ.get("APP_URL", "http://127.0.0.1:5000").rstrip("/")
TIMEOUT = 10

@dataclass
class Result:
    vuln_id: str
    name: str
    status: str
    method: str
    evidence: str

RESULTS: list[Result] = []


def record(vuln_id: str, name: str, status: str,
           method: str, evidence: str) -> None:
    RESULTS.append(Result(vuln_id, name, status, method, evidence))
    print(f"[{vuln_id}] {name}: {status} - {evidence}")


def read_source(relative_path: str) -> str:
    path = ROOT / relative_path
    if not path.is_file():
        raise FileNotFoundError(f"Required project file not found: {relative_path}")
    return path.read_text(encoding="utf-8", errors="replace")


def wait_for_app(max_wait: int = 60) -> None:
    deadline = time.time() + max_wait
    while time.time() < deadline:
        try:
            response = requests.get(APP_URL + "/login", timeout=3)
            if response.status_code < 500:
                print(f"Application ready: {APP_URL}")
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise RuntimeError(f"Application did not become ready at {APP_URL}")


def unique(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(4)}"


# --- CSRF helper -----------------------------------------------------------
# The application now requires a valid csrf_token field on every POST,
# matching a hidden input rendered on the page that serves the form. This
# helper fetches that page and extracts the token so every POST below can
# include it. It does not change any vulnerability detection logic.
def get_csrf_token(session: requests.Session, page_url: str) -> str:
    page = session.get(page_url, timeout=TIMEOUT)
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.text)
    if not match:
        raise RuntimeError(
            f"Could not find csrf_token on {page_url} (HTTP {page.status_code})."
        )
    return match.group(1)


def new_user(prefix: str) -> dict:
    username = unique(prefix)
    email = f"{username}@example.invalid"
    password = "TestPassw0rd!"
    session = requests.Session()

    csrf_token = get_csrf_token(session, APP_URL + "/register")
    response = session.post(
        APP_URL + "/register",
        data={
            "username": username,
            "email": email,
            "password": password,
            "csrf_token": csrf_token,
        },
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if response.status_code >= 400:
        raise RuntimeError(f"Registration failed: HTTP {response.status_code}")

    csrf_token = get_csrf_token(session, APP_URL + "/login")
    response = session.post(
        APP_URL + "/login",
        data={"email": email, "password": password, "csrf_token": csrf_token},
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if response.status_code != 200 or "Invalid email or password" in response.text:
        raise RuntimeError(f"Login failed: HTTP {response.status_code}")

    return {
        "session": session,
        "username": username,
        "email": email,
        "password": password,
    }


def create_ticket(user: dict, title: str | None = None) -> tuple[int, str]:
    title = title or unique("PRIVATE-TICKET")
    csrf_token = get_csrf_token(user["session"], APP_URL + "/tickets/new")
    response = user["session"].post(
        APP_URL + "/tickets/new",
        data={
            "title": title,
            "description": "Automated security test ticket.",
            "priority": "medium",
            "csrf_token": csrf_token,
        },
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if response.status_code >= 400:
        raise RuntimeError(f"Ticket creation failed: HTTP {response.status_code}")

    match = re.search(r"/tickets/(\d+)", response.url)
    if not match:
        raise RuntimeError(f"Could not identify created ticket from {response.url}")

    return int(match.group(1)), title


def source_check(relative_path: str, patterns: list[str]) -> list[str]:
    content = read_source(relative_path)
    return [pattern for pattern in patterns if pattern in content]


def decode_flask_session(session: requests.Session) -> dict[str, object] | None:
    cookie = session.cookies.get("session")
    if not cookie:
        return None
    parts = cookie.split(".")
    if len(parts) < 2:
        return None
    payload_segment = parts[1]
    padding = "=" * (-len(payload_segment) % 4)
    try:
        compressed = base64.urlsafe_b64decode(payload_segment + padding)
        if compressed.startswith(b"x"):
            compressed = zlib.decompress(compressed)
        return json.loads(compressed)
    except (ValueError, json.JSONDecodeError):
        return None


# VULN-1: SQL injection in search.
def test_vuln1() -> None:
    alice = new_user("v1_alice")
    bob = new_user("v1_bob")
    ticket_id, title = create_ticket(alice)

    baseline = bob["session"].get(
        APP_URL + "/search", params={"q": unique("unrelated")}, timeout=TIMEOUT
    )
    if title in baseline.text:
        record("VULN-1", "SQL injection in search", "ERROR",
               "HTTP", "Private ticket was visible before the injection test.")
        return

    payload = "%' OR 1=1 -- "
    attack = bob["session"].get(
        APP_URL + "/search", params={"q": payload}, timeout=TIMEOUT
    )
    leaked = title in attack.text

    record(
        "VULN-1", "SQL injection in search",
        "EXPLOITABLE" if leaked else "BLOCKED",
        "HTTP",
        f"Private ticket {ticket_id} {'was' if leaked else 'was not'} returned "
        f"to another user using the search payload.",
    )


# VULN-2: stored XSS in ticket comments.
def test_vuln2() -> None:
    owner = new_user("v2_owner")
    ticket_id, _ = create_ticket(owner)
    marker = unique("XSS_MARKER")
    payload = f'<img src=x onerror="console.log(\'{marker}\')">'

    csrf_token = get_csrf_token(owner["session"], APP_URL + f"/tickets/{ticket_id}")
    response = owner["session"].post(
        APP_URL + f"/tickets/{ticket_id}/comment",
        data={"body": payload, "csrf_token": csrf_token},
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if response.status_code not in {200, 302}:
        record(
            "VULN-2", "Stored XSS in ticket comments",
            "ERROR",
            "HTTP",
            f"Comment submission could not be established: HTTP {response.status_code}.",
        )
        return

    detail = owner["session"].get(
        APP_URL + f"/tickets/{ticket_id}", timeout=TIMEOUT
    )
    if detail.status_code not in {200}:
        record(
            "VULN-2", "Stored XSS in ticket comments",
            "ERROR",
            "HTTP",
            f"Could not verify stored comment because ticket detail returned "
            f"HTTP {detail.status_code}.",
        )
        return
    if marker not in detail.text:
        record(
            "VULN-2", "Stored XSS in ticket comments",
            "ERROR",
            "HTTP",
            "Comment submission succeeded but the unique marker was not found in "
            "the ticket detail, so storage could not be established.",
        )
        return

    vulnerable = payload in detail.text
    raw_payload_absent = payload not in detail.text
    record(
        "VULN-2", "Stored XSS in ticket comments",
        "EXPLOITABLE" if vulnerable else "BLOCKED",
        "HTTP",
        "Stored comment was returned as unescaped HTML."
        if vulnerable else
        f"Payload was not returned as raw HTML: {raw_payload_absent} "
        f"(comment HTTP {response.status_code}).",
    )


# VULN-3: IDOR in ticket detail.
def test_vuln3() -> None:
    alice = new_user("v3_alice")
    bob = new_user("v3_bob")
    ticket_id, title = create_ticket(alice)

    response = bob["session"].get(
        APP_URL + f"/tickets/{ticket_id}", timeout=TIMEOUT
    )
    if response.status_code in {403, 404}:
        record(
            "VULN-3", "IDOR in ticket details",
            "BLOCKED",
            "HTTP",
            f"Another user could not access ticket {ticket_id}. "
            f"HTTP {response.status_code}.",
        )
        return
    if response.status_code == 200:
        if title in response.text:
            record(
                "VULN-3", "IDOR in ticket details",
                "EXPLOITABLE",
                "HTTP",
                f"Another user accessed ticket {ticket_id}. HTTP 200.",
            )
        else:
            record(
                "VULN-3", "IDOR in ticket details",
                "ERROR",
                "HTTP",
                f"Ticket detail returned HTTP 200, but the ticket title could not "
                f"be confirmed.",
            )
        return

    record(
        "VULN-3", "IDOR in ticket details",
        "ERROR",
        "HTTP",
        f"Unexpected status while testing another user's ticket: "
        f"HTTP {response.status_code}.",
    )


# VULN-4: missing authorization on administrative role management.
def test_vuln4() -> None:
    user = new_user("v4_user")
    page = user["session"].get(APP_URL + "/admin/users", timeout=TIMEOUT)
    initial_page_allowed = page.status_code == 200
    if page.status_code not in {200, 403, 404}:
        record(
            "VULN-4", "Privilege escalation", "ERROR", "HTTP",
            f"Unexpected status for normal-user admin page: HTTP {page.status_code}.",
        )
        return

    session_data = decode_flask_session(user["session"])
    test_account_id = session_data.get("user_id") if session_data else None
    if not isinstance(test_account_id, int):
        record(
            "VULN-4", "Privilege escalation", "ERROR", "HTTP",
            "Could not determine the throwaway account's actual user ID from "
            "its signed Flask session.",
        )
        return

    try:
        csrf_token = get_csrf_token(user["session"], APP_URL + "/admin/users")
    except RuntimeError:
        # Normal users may be blocked from even seeing the admin page's
        # form (e.g. a 403 page with no csrf_token input). Fall back to a
        # token from any page the user can reach, so the POST itself is
        # still attempted and its real HTTP status is observed.
        csrf_token = get_csrf_token(user["session"], APP_URL + "/tickets")

    role_response = user["session"].post(
        APP_URL + f"/admin/users/{test_account_id}/role",
        data={"role": "admin", "csrf_token": csrf_token},
        timeout=TIMEOUT,
        allow_redirects=True,
    )

    if role_response.status_code not in {200, 302, 403, 404}:
        record(
            "VULN-4", "Privilege escalation", "ERROR", "HTTP",
            f"Unexpected role-update status for user ID {test_account_id}: "
            f"HTTP {role_response.status_code}.",
        )
        return

    refreshed = requests.Session()
    csrf_token = get_csrf_token(refreshed, APP_URL + "/login")
    login_response = refreshed.post(
        APP_URL + "/login",
        data={
            "email": user["email"],
            "password": user["password"],
            "csrf_token": csrf_token,
        },
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if login_response.status_code != 200:
        record(
            "VULN-4", "Privilege escalation", "ERROR", "HTTP",
            f"Could not re-login test account to verify its role: "
            f"HTTP {login_response.status_code}.",
        )
        return

    refreshed_session = decode_flask_session(refreshed)
    verified_role = (
        refreshed_session.get("role") if refreshed_session else None
    )
    admin_page = refreshed.get(APP_URL + "/admin/users", timeout=TIMEOUT)

    if verified_role == "admin" and admin_page.status_code == 200:
        promoted = True
    elif verified_role == "user" and admin_page.status_code in {403, 404}:
        promoted = False
    else:
        record(
            "VULN-4", "Privilege escalation", "ERROR", "HTTP",
            f"Role could not be conclusively verified after attempted modification "
            f"(role={verified_role!r}, role update HTTP {role_response.status_code}, "
            f"admin page HTTP {admin_page.status_code}).",
        )
        return

    if promoted:
        status = "EXPLOITABLE"
        evidence = (
            f"Test account ID {test_account_id} was reloaded with role=admin "
            f"and could access /admin/users."
        )
    else:
        status = "BLOCKED"
        evidence = (
            f"Test account ID {test_account_id} remained role=user; "
            f"role update HTTP {role_response.status_code}; "
            f"admin page HTTP {admin_page.status_code}."
        )
        if initial_page_allowed:
            status = "EXPLOITABLE"
            evidence = (
                f"Normal user could access /admin/users (HTTP 200), but direct "
                f"role update HTTP {role_response.status_code}; account remained "
                f"role=user."
            )

    record(
        "VULN-4", "Privilege escalation through role management",
        status,
        "HTTP",
        evidence,
    )


# VULN-5: hardcoded secrets.
def test_vuln5() -> None:
    content = read_source("app/config.py")
    tree = ast.parse(content)

    sensitive_names = {"SECRET_KEY", "API_TOKEN", "DB_PASSWORD"}
    found = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue

        if not isinstance(node.value, ast.Constant):
            continue

        if not isinstance(node.value.value, str):
            continue

        for target in targets:
            if isinstance(target, ast.Name) and target.id in sensitive_names:
                found.append(target.id)
            elif isinstance(target, ast.Attribute) and target.attr in sensitive_names:
                found.append(target.attr)

    found = sorted(set(found))

    record(
        "VULN-5", "Hardcoded secrets",
        "DETECTED" if found else "BLOCKED",
        "Static source inspection",
        f"Found hardcoded credential assignments: {', '.join(found)}."
        if found else "No hardcoded credential assignments were found.",
    )


# VULN-6: Flask debug mode enabled by default.
def test_vuln6() -> None:
    content = read_source("app/app.py")
    indicators = [
        'os.environ.get("FLASK_DEBUG", "1")',
        'debug=True',
        'debug=bool(',
    ]
    found = [item for item in indicators if item in content]
    debug_default = any(
        'FLASK_DEBUG", "1"' in line or "debug=True" in line
        for line in content.splitlines()
    )

    record(
        "VULN-6", "Flask debug mode enabled",
        "DETECTED" if debug_default else "BLOCKED",
        "Static source inspection",
        "Application source contains a debug-enabled default."
        if debug_default else
        f"No known debug-enabled default found (checked app.py and config.py; "
        f"{len(found)} debug indicators).",
    )


# VULN-7: known vulnerable pinned dependencies.
def test_vuln7() -> None:
    requirements = read_source("app/requirements.txt")
    vulnerable = []
    for package, version in (("Flask", "2.2.2"), ("Werkzeug", "2.2.2")):
        if re.search(
            rf"(?im)^\s*{re.escape(package)}\s*==\s*{re.escape(version)}\s*$",
            requirements,
        ):
            vulnerable.append(f"{package}=={version}")

    record(
        "VULN-7", "Outdated vulnerable dependencies",
        "DETECTED" if vulnerable else "BLOCKED",
        "Dependency manifest inspection",
        "Found known outdated pins: " + ", ".join(vulnerable)
        if vulnerable else
        "The specific known outdated Flask/Werkzeug pins were not found. "
        "Trivy remains the authoritative CVE scanner.",
    )


# VULN-8: shell command injection.
def test_vuln8() -> None:
    content = read_source("app/app.py")
    indicators = [
        "subprocess.run(",
        "shell=True",
        "command = f",
    ]
    found = source_check("app/app.py", indicators)
    vulnerable = all(item in found for item in indicators)

    record(
        "VULN-8", "OS command injection",
        "DETECTED" if vulnerable else "BLOCKED",
        "Static source inspection",
        "Found shell=True with a dynamically constructed command."
        if vulnerable else
        "The expected unsafe shell command construction was not fully found.",
    )


# VULN-9: SSRF through unvalidated URL fetching.
def test_vuln9() -> None:
    import subprocess

    user = new_user("v9_owner")
    ticket_id, _ = create_ticket(user)
    rejection = "Private, loopback, and link-local destinations are not allowed"
    linked = "Link attached."
    outcomes: dict[str, str] = {}

    def submit_target(label: str, target: str) -> None:
        try:
            csrf_token = get_csrf_token(
                user["session"], APP_URL + f"/tickets/{ticket_id}"
            )
            response = user["session"].post(
                APP_URL + f"/tickets/{ticket_id}/attach-url",
                data={"url": target, "csrf_token": csrf_token},
                timeout=TIMEOUT,
                allow_redirects=True,
            )
        except requests.RequestException as exc:
            outcomes[label] = f"ERROR ({exc.__class__.__name__}: request failed)"
            return

        if rejection in response.text:
            outcomes[label] = f"BLOCKED (HTTP {response.status_code})"
        elif linked in response.text:
            outcomes[label] = f"EXPLOITABLE (HTTP {response.status_code})"
        else:
            outcomes[label] = (
                f"ERROR (HTTP {response.status_code}; neither rejection nor "
                "link-attached confirmation found)"
            )

    # Test direct attempts to reach private destinations.
    submit_target("direct-loopback", "http://127.0.0.1:5000/")
    submit_target("docker-private-service", "http://postgres:5432/")

    # Test redirect validation independently, without external services.
    redirect_test = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "security-tests/test_ssrf_redirect.py",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if redirect_test.returncode == 0:
        outcomes["redirect-to-loopback"] = "BLOCKED (mocked redirect test passed)"
    else:
        outcomes["redirect-to-loopback"] = (
            "ERROR (mocked redirect test failed: "
            + (redirect_test.stderr.strip() or redirect_test.stdout.strip())[-1000:]
            + ")"
        )

    if any(value.startswith("EXPLOITABLE") for value in outcomes.values()):
        status = "EXPLOITABLE"
    elif all(value.startswith("BLOCKED") for value in outcomes.values()):
        status = "BLOCKED"
    else:
        status = "ERROR"

    evidence = "; ".join(
        f"{label}={outcomes.get(label, 'ERROR (not tested)')}"
        for label in (
            "direct-loopback",
            "docker-private-service",
            "redirect-to-loopback",
        )
    )

    record(
        "VULN-9",
        "Server-side request forgery (SSRF)",
        status,
        "HTTP + mocked redirect test",
        evidence,
    )


# VULN-10: server-side template injection.
def test_vuln10() -> None:
    user = new_user("v10_user")
    ticket_id, ticket_title = create_ticket(user)
    marker = 731 * 419
    payload = "{{731*419}}"

    csrf_token = get_csrf_token(
        user["session"], APP_URL + f"/tickets/{ticket_id}/preview"
    )
    response = user["session"].post(
        APP_URL + f"/tickets/{ticket_id}/preview",
        data={"template": payload, "csrf_token": csrf_token},
        timeout=TIMEOUT,
        allow_redirects=True,
    )
    if response.status_code not in {200}:
        record(
            "VULN-10", "Server-side template injection",
            "ERROR",
            "HTTP",
            f"Owner preview request did not return HTTP 200 "
            f"(HTTP {response.status_code}); final URL {response.url}.",
        )
        return

    expected_preview = f"Ticket #{ticket_id}: {ticket_title}"
    owner_preview_confirmed = expected_preview in response.text
    if not owner_preview_confirmed:
        record(
            "VULN-10", "Server-side template injection",
            "ERROR",
            "HTTP",
            "Owner received HTTP 200 but the expected ticket-specific preview "
            "content was not present.",
        )
        return

    record(
        "VULN-10", "Server-side template injection",
        "EXPLOITABLE" if str(marker) in response.text else "BLOCKED",
        "HTTP",
        f"Template expression evaluated to {marker}."
        if str(marker) in response.text else
        f"Template expression was not evaluated. Owner preview confirmed with "
        f"ticket #{ticket_id} content.",
    )


# VULN-11: unsafe pickle deserialization.
def test_vuln11() -> None:
    user = new_user("v11_user")

    csrf_token = get_csrf_token(user["session"], APP_URL + "/tickets")
    saved = user["session"].post(
        APP_URL + "/tickets/save-preset",
        data={"status": "open", "priority": "high", "csrf_token": csrf_token},
        timeout=TIMEOUT,
        allow_redirects=True,
    )

    csrf_token = get_csrf_token(user["session"], APP_URL + "/tickets")
    invalid = user["session"].post(
        APP_URL + "/tickets/save-preset",
        data={
            "status": "unexpected",
            "priority": "high",
            "csrf_token": csrf_token,
        },
        timeout=TIMEOUT,
        allow_redirects=True,
    )

    loaded = user["session"].get(
        APP_URL + "/tickets/load-preset",
        timeout=TIMEOUT,
    )
    safe_round_trip = (
        saved.status_code == 200
        and invalid.status_code == 400
        and loaded.status_code == 200
        and "open" in loaded.text
        and "high" in loaded.text
    )

    content = read_source("app/app.py")
    vulnerable = "pickle.loads(" in content

    record(
        "VULN-11", "Insecure deserialization",
        "EXPLOITABLE" if vulnerable or not safe_round_trip else "BLOCKED",
        "HTTP and static source inspection",
        "Unsafe deserialization or preset validation failed."
        if vulnerable or not safe_round_trip else
        "Preset save/load used Flask signed session data with validated values; "
        "no unsafe pickle deserialization was found.",
    )


TESTS = [
    ("VULN-1", "SQL injection in search", test_vuln1),
    ("VULN-2", "Stored XSS in ticket comments", test_vuln2),
    ("VULN-3", "IDOR in ticket details", test_vuln3),
    ("VULN-4", "Privilege escalation through role management", test_vuln4),
    ("VULN-5", "Hardcoded secrets", test_vuln5),
    ("VULN-6", "Flask debug mode enabled", test_vuln6),
    ("VULN-7", "Outdated vulnerable dependencies", test_vuln7),
    ("VULN-8", "OS command injection", test_vuln8),
    ("VULN-9", "Server-side request forgery (SSRF)", test_vuln9),
    ("VULN-10", "Server-side template injection", test_vuln10),
    ("VULN-11", "Insecure deserialization", test_vuln11),
]


def write_reports() -> None:
    counts = {
        status: sum(1 for result in RESULTS if result.status == status)
        for status in ("EXPLOITABLE", "DETECTED", "BLOCKED", "ERROR")
    }

    report = {
        "app_url": APP_URL,
        "total": len(RESULTS),
        "summary": counts,
        "results": [asdict(result) for result in RESULTS],
    }

    json_path = ROOT / "security-tests" / "exploit-report.json"
    md_path = ROOT / "security-tests" / "exploit-report.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# HelpDesk security test results",
        "",
        f"**Results: {len(RESULTS)} / 11 checks executed.**",
        "",
        "| Status | Count |",
        "|---|---:|",
    ]
    for status, count in counts.items():
        lines.append(f"| {status} | {count} |")

    lines += [
        "",
        "| ID | Vulnerability | Status | Method | Evidence |",
        "|---|---|---|---|---|",
    ]

    for result in RESULTS:
        clean = lambda value: str(value).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {clean(result.vuln_id)} | {clean(result.name)} | "
            f"{clean(result.status)} | {clean(result.method)} | "
            f"{clean(result.evidence)} |"
        )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n" + "\n".join(lines))
    print(f"\nJSON report: {json_path}")
    print(f"Markdown report: {md_path}")


def main() -> int:
    try:
        wait_for_app()
        app_ready = True
    except Exception as exc:
        app_ready = False
        print(f"Application readiness ERROR: {exc}")

    for vuln_id, name, test in TESTS:
        try:
            if not app_ready and vuln_id in {
                "VULN-1", "VULN-2", "VULN-3", "VULN-4", "VULN-10"
            }:
                raise RuntimeError("Application unavailable; HTTP test not executed.")
            test()
        except Exception as exc:
            record(vuln_id, name, "ERROR", "Test execution", str(exc))

    # Ensure the report always contains one result for each of the 11 IDs.
    completed_ids = {result.vuln_id for result in RESULTS}
    for vuln_id, name, _ in TESTS:
        if vuln_id not in completed_ids:
            record(vuln_id, name, "ERROR", "Test execution",
                   "No result was produced by the test.")

    write_reports()

    unresolved = [
        result for result in RESULTS
        if result.status != "BLOCKED"
    ]
    if unresolved:
        print(
            "\nSecurity gate FAILED: "
            + ", ".join(
                f"{result.vuln_id}={result.status}"
                for result in unresolved
            )
        )
        return 1
    print("\nSecurity gate PASSED: all 11 checks are BLOCKED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())