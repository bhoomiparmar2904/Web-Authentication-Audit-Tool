# WebAuth Sentinel

**Web Authentication & Session Security Audit Platform**
Cyber Security Capstone Project — Bhoomi Ramesh Parmar

WebAuth Sentinel is an automated auditing tool that assesses the login and
session security of a web application. It runs a series of transport-layer,
header, and authentication/session checks against a target URL and produces
a scored, severity-ranked findings report through a simple web dashboard.

---

## Project Structure

```
WebAuth-Sentinel/
├── app.py             # Flask dashboard — accepts a target URL, runs the audit, displays results
├── audit_engine.py    # Core scanning logic — all security checks live here
├── demo_app.py         # Authorized local demo application used as the test target
└── README.md
```

| File | Purpose |
|---|---|
| `demo_app.py` | A minimal Flask app with login, session, and logout routes. Acts as the **authorized target** for testing. |
| `audit_engine.py` | Exposes `audit_target(url)` and `calculate_score(results)`. Contains all 8 security checks. |
| `app.py` | Web UI. Takes a target URL from the user, calls the audit engine, and renders the score + findings table. |

---

## Features / Security Checks Implemented

| ID | Category | Test | Description |
|---|---|---|---|
| AUTH-001 | Transport Security | HTTPS | Confirms the target is served over HTTPS |
| HDR-STR / HDR-CON / HDR-X-C / HDR-REF | Security Headers | HSTS, CSP, X-Content-Type-Options, Referrer-Policy | Checks for standard hardening headers |
| AUTH-002 | Session Security | Session Cookies | Inspects cookies returned on the initial request |
| AUTH-003 | Authentication | Password Input | Detects a login form on the target |
| AUTH-004 | Session Security | Session Fixation | Confirms the session identifier changes after login |
| AUTH-005 | Session Security | Cookie HttpOnly Flag | Checks the session cookie for the `HttpOnly` attribute |
| AUTH-006 | Session Security | Cookie SameSite Flag | Checks the session cookie for the `SameSite` attribute |
| AUTH-007 | Authentication | Brute-Force / Lockout Protection | Submits repeated failed logins and checks for rate-limiting/lockout |
| AUTH-008 | Session Security | Logout Session Invalidation | Confirms a session cannot be reused after logout |

Each finding includes an **ID, category, test name, status (PASS/WARN/FAIL/INFO), severity (HIGH/MEDIUM/LOW/INFO), evidence, and a remediation recommendation.**

---

## Requirements

- Python 3.10+
- pip

### Python packages
```
flask
requests
beautifulsoup4
```

---

## Installation

```bash
# 1. Clone / unzip the project
cd WebAuth-Sentinel

# 2. Create a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS/Linux

# 3. Install dependencies
pip install flask requests beautifulsoup4
```

---

## Running the Project

WebAuth Sentinel requires **two components running at the same time**: the
demo target application, and the audit dashboard.

**Terminal 1 — start the authorized demo target:**
```bash
python demo_app.py
```
This runs on `http://127.0.0.1:5001`.

**Terminal 2 — start the audit dashboard:**
```bash
python app.py
```
This runs on `http://127.0.0.1:5000`.

**Then:**
1. Open `http://127.0.0.1:5000` in your browser.
2. Enter `http://127.0.0.1:5001` as the target URL.
3. Click **Start Authentication Audit**.
4. Review the composite score and the detailed findings table.

---

## Demo Credentials (for the authorized target only)

```
Username: admin
Password: admin123
```

These credentials are hardcoded into `demo_app.py` for testing purposes only
and are not used anywhere else.

---

## Scoring

The audit starts at a baseline of **100** and deducts points per finding based
on severity:

| Severity | Deduction |
|---|---|
| HIGH | -20 |
| MEDIUM | -10 |
| LOW | -5 |
| INFO | 0 |

---

## Scope & Ethical Use

This tool is intended **only** for authorized, self-owned, or explicitly
permitted targets. It was developed and tested exclusively against a local
demo application built for this project. Do not point this tool at any
system you do not own or have explicit written authorization to test.

---

## Known Limitations

- Black-box, application-layer testing only — no static source code analysis or infrastructure-level testing.
- The session fixation check is tailored to Flask's signed client-side session cookie model.
- Brute-force detection relies on HTTP 429 responses or lockout-related keywords; silent rate-limiting may not be detected.
- CSRF token presence is not yet automated and is currently a manual/reported observation.

---

## Full Report

See `WebAuth_Sentinel_Audit_Report.docx` for the complete audit report,
including methodology, risk analysis, and remediation roadmap.
