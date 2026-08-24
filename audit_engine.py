import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse


def audit_target(url):
    results = []

    # Make sure a scheme exists
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # -------------------------------------------------
    # TEST 1: HTTPS
    # -------------------------------------------------
    parsed = urlparse(url)

    if parsed.scheme == "https":
        results.append({
            "id": "AUTH-001",
            "category": "Transport Security",
            "test": "HTTPS",
            "status": "PASS",
            "severity": "INFO",
            "evidence": "Target is accessed using HTTPS.",
            "recommendation": "No action required."
        })
    else:
        results.append({
            "id": "AUTH-001",
            "category": "Transport Security",
            "test": "HTTPS",
            "status": "FAIL",
            "severity": "HIGH",
            "evidence": "Target is accessed using HTTP.",
            "recommendation": "Use HTTPS to protect authentication and session data."
        })

    # -------------------------------------------------
    # REQUEST TARGET
    # -------------------------------------------------
    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "WebAuth-Sentinel/1.0"
            }
        )

    except requests.RequestException as error:
        results.append({
            "id": "AUTH-000",
            "category": "Connectivity",
            "test": "Target Availability",
            "status": "FAIL",
            "severity": "HIGH",
            "evidence": str(error),
            "recommendation": "Verify that the authorized target is reachable."
        })

        return results

    # -------------------------------------------------
    # TEST 2: SECURITY HEADERS
    # -------------------------------------------------
    security_headers = {
        "Strict-Transport-Security": "HSTS",
        "Content-Security-Policy": "Content Security Policy",
        "X-Content-Type-Options": "X-Content-Type-Options",
        "Referrer-Policy": "Referrer Policy"
    }

    for header, display_name in security_headers.items():

        if header in response.headers:
            results.append({
                "id": "HDR-" + header[:3].upper(),
                "category": "Security Headers",
                "test": display_name,
                "status": "PASS",
                "severity": "INFO",
                "evidence": f"{header} is present.",
                "recommendation": "No action required."
            })

        else:
            results.append({
                "id": "HDR-" + header[:3].upper(),
                "category": "Security Headers",
                "test": display_name,
                "status": "WARN",
                "severity": "LOW",
                "evidence": f"{header} was not detected in the response.",
                "recommendation": f"Consider configuring {header} appropriately."
            })

    # -------------------------------------------------
    # TEST 3: COOKIE SECURITY
    # -------------------------------------------------
    cookies = response.cookies

    if not cookies:
        results.append({
            "id": "AUTH-002",
            "category": "Session Security",
            "test": "Session Cookies",
            "status": "INFO",
            "severity": "INFO",
            "evidence": "No cookies were returned by the initial request.",
            "recommendation": "Perform an authenticated session audit for deeper analysis."
        })

    else:
        for cookie in cookies:

            secure = cookie.secure

            if secure:
                status = "PASS"
                severity = "INFO"
                recommendation = "No action required."
            else:
                status = "WARN"
                severity = "MEDIUM"
                recommendation = (
                    "Ensure authentication/session cookies use the Secure attribute "
                    "when transmitted over HTTPS."
                )

            results.append({
                "id": "COOKIE-001",
                "category": "Session Security",
                "test": f"Cookie: {cookie.name}",
                "status": status,
                "severity": severity,
                "evidence": f"Secure attribute = {secure}",
                "recommendation": recommendation
            })

    # -------------------------------------------------
    # TEST 4: LOGIN PAGE INDICATOR
    # -------------------------------------------------
    soup = BeautifulSoup(response.text, "html.parser")

    password_fields = soup.find_all(
        "input",
        {"type": "password"}
    )

    if password_fields:
        results.append({
            "id": "AUTH-003",
            "category": "Authentication",
            "test": "Password Input",
            "status": "PASS",
            "severity": "INFO",
            "evidence": "A password input field was detected.",
            "recommendation": "Continue using secure authentication controls."
        })
    else:
        results.append({
            "id": "AUTH-003",
            "category": "Authentication",
            "test": "Password Input",
            "status": "INFO",
            "severity": "INFO",
            "evidence": "No password field was detected on the initial page.",
            "recommendation": "If authentication occurs elsewhere, provide the appropriate authorized login page."
        })
    # -------------------------------------------------
    # TEST 5: SESSION FIXATION (AUTHENTICATED CHECK)
    # -------------------------------------------------
    login_url = url.rstrip("/") + "/login"

    try:
        auth_session = requests.Session()

        # Step 1: hit login page before authenticating
        auth_session.get(login_url, timeout=10)
        cookie_before = auth_session.cookies.get_dict()

        # Step 2: attempt login with known authorized test credentials
        post_login = auth_session.post(
            login_url,
            data={"username": "admin", "password": "admin123"},
            timeout=10,
            allow_redirects=True
        )
        cookie_after = auth_session.cookies.get_dict()

        session_cookie_name = next(iter(cookie_after), None)

        if session_cookie_name is None:
            results.append({
                "id": "AUTH-004",
                "category": "Session Security",
                "test": "Session Fixation",
                "status": "INFO",
                "severity": "INFO",
                "evidence": "No session cookie was set after login attempt.",
                "recommendation": "Verify login credentials/endpoint used for authenticated testing."
            })
        else:
            before_value = cookie_before.get(session_cookie_name)
            after_value = cookie_after.get(session_cookie_name)

            if before_value and before_value == after_value:
                results.append({
                    "id": "AUTH-004",
                    "category": "Session Security",
                    "test": "Session Fixation",
                    "status": "FAIL",
                    "severity": "HIGH",
                    "evidence": "Session cookie value did not change after authentication.",
                    "recommendation": "Regenerate the session identifier upon successful login to prevent session fixation attacks."
                })
            else:
                results.append({
                    "id": "AUTH-004",
                    "category": "Session Security",
                    "test": "Session Fixation",
                    "status": "PASS",
                    "severity": "INFO",
                    "evidence": "Session cookie value changed after authentication.",
                    "recommendation": "No action required."
                })

        # -------------------------------------------------
        # TEST 6: COOKIE FLAGS (POST-LOGIN)
        # -------------------------------------------------
        raw_cookie_header = post_login.headers.get("Set-Cookie", "")

        if "HttpOnly" in raw_cookie_header:
            results.append({
                "id": "AUTH-005",
                "category": "Session Security",
                "test": "Cookie HttpOnly Flag",
                "status": "PASS",
                "severity": "INFO",
                "evidence": "Session cookie includes the HttpOnly attribute.",
                "recommendation": "No action required."
            })
        else:
            results.append({
                "id": "AUTH-005",
                "category": "Session Security",
                "test": "Cookie HttpOnly Flag",
                "status": "WARN",
                "severity": "MEDIUM",
                "evidence": "Session cookie is missing the HttpOnly attribute.",
                "recommendation": "Set HttpOnly on session cookies to prevent access via client-side JavaScript (XSS mitigation)."
            })

        if "SameSite" in raw_cookie_header:
            results.append({
                "id": "AUTH-006",
                "category": "Session Security",
                "test": "Cookie SameSite Flag",
                "status": "PASS",
                "severity": "INFO",
                "evidence": "Session cookie includes the SameSite attribute.",
                "recommendation": "No action required."
            })
        else:
            results.append({
                "id": "AUTH-006",
                "category": "Session Security",
                "test": "Cookie SameSite Flag",
                "status": "WARN",
                "severity": "LOW",
                "evidence": "Session cookie is missing the SameSite attribute.",
                "recommendation": "Set SameSite=Lax or Strict on session cookies to reduce CSRF risk."
            })

    except requests.RequestException as error:
        results.append({
            "id": "AUTH-004",
            "category": "Session Security",
            "test": "Session Fixation",
            "status": "INFO",
            "severity": "INFO",
            "evidence": f"Could not perform authenticated test: {error}",
            "recommendation": "Verify the login endpoint is reachable and uses expected field names."
        })
            # -------------------------------------------------
    # TEST 7: BRUTE-FORCE / LOCKOUT PROTECTION
    # -------------------------------------------------
    try:
        brute_session = requests.Session()
        attempts = 6
        blocked = False

        for i in range(attempts):
            attempt_response = brute_session.post(
                login_url,
                data={"username": "admin", "password": f"wrongpass{i}"},
                timeout=10
            )

            # crude check: if status code changes to 429 (Too Many Requests)
            # or a lockout-related keyword appears, treat as protected
            body_lower = attempt_response.text.lower()

            if attempt_response.status_code == 429 or "locked" in body_lower or "too many" in body_lower:
                blocked = True
                break

        if blocked:
            results.append({
                "id": "AUTH-007",
                "category": "Authentication",
                "test": "Brute-Force / Lockout Protection",
                "status": "PASS",
                "severity": "INFO",
                "evidence": f"Login attempts were blocked/limited after {i+1} failed tries.",
                "recommendation": "No action required."
            })
        else:
            results.append({
                "id": "AUTH-007",
                "category": "Authentication",
                "test": "Brute-Force / Lockout Protection",
                "status": "FAIL",
                "severity": "HIGH",
                "evidence": f"No lockout, rate-limiting, or CAPTCHA triggered after {attempts} consecutive failed login attempts.",
                "recommendation": "Implement account lockout, exponential backoff, rate-limiting, or CAPTCHA after repeated failed login attempts to mitigate brute-force attacks."
            })

    except requests.RequestException as error:
        results.append({
            "id": "AUTH-007",
            "category": "Authentication",
            "test": "Brute-Force / Lockout Protection",
            "status": "INFO",
            "severity": "INFO",
            "evidence": f"Could not perform brute-force test: {error}",
            "recommendation": "Verify the login endpoint is reachable."
        }) 
            # -------------------------------------------------
    # TEST 8: LOGOUT SESSION INVALIDATION
    # -------------------------------------------------
    logout_url = url.rstrip("/") + "/logout"
    home_url = url.rstrip("/") + "/"

    try:
        logout_test_session = requests.Session()

        # Log in first
        logout_test_session.post(
            login_url,
            data={"username": "admin", "password": "admin123"},
            timeout=10
        )

        # Confirm we're authenticated by checking the home page
        pre_logout_check = logout_test_session.get(home_url, timeout=10)
        was_authenticated = "authenticated user" in pre_logout_check.text.lower()

        # Now log out
        logout_test_session.get(logout_url, timeout=10)

        # Try accessing the home page again using the SAME session/cookies
        post_logout_check = logout_test_session.get(home_url, timeout=10)
        still_authenticated = "authenticated user" in post_logout_check.text.lower()

        if not was_authenticated:
            results.append({
                "id": "AUTH-008",
                "category": "Session Security",
                "test": "Logout Session Invalidation",
                "status": "INFO",
                "severity": "INFO",
                "evidence": "Could not confirm authenticated state before logout; test inconclusive.",
                "recommendation": "Verify login credentials/flow for authenticated testing."
            })
        elif still_authenticated:
            results.append({
                "id": "AUTH-008",
                "category": "Session Security",
                "test": "Logout Session Invalidation",
                "status": "FAIL",
                "severity": "HIGH",
                "evidence": "The session remained authenticated after logout using the same session cookie.",
                "recommendation": "Ensure logout invalidates the session server-side (not just client-side), preventing reuse of old session tokens."
            })
        else:
            results.append({
                "id": "AUTH-008",
                "category": "Session Security",
                "test": "Logout Session Invalidation",
                "status": "PASS",
                "severity": "INFO",
                "evidence": "The session was no longer authenticated after logout.",
                "recommendation": "No action required."
            })

    except requests.RequestException as error:
        results.append({
            "id": "AUTH-008",
            "category": "Session Security",
            "test": "Logout Session Invalidation",
            "status": "INFO",
            "severity": "INFO",
            "evidence": f"Could not perform logout test: {error}",
            "recommendation": "Verify the logout endpoint is reachable."
        })
    return results


def calculate_score(results):

    score = 100

    deductions = {
        "HIGH": 20,
        "MEDIUM": 10,
        "LOW": 5
    }

    for result in results:

        if result["status"] in ["FAIL", "WARN"]:
            score -= deductions.get(result["severity"], 0)

    return max(score, 0)