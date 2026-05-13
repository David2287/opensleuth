"""Email OSINT module.

Pipeline
--------
1. Format validation  — regex + RFC-5321 length limits
2. MX record check    — dnspython, returns the best-priority MX host
3. HIBP breach check  — HaveIBeenPwned API v3 (requires API key in config)
4. emailrep.io check  — reputation, suspicion flags, social accounts
5. SMTP existence     — optional RCPT-TO probe (config: smtp_check: true)

Public API
----------
run(email, config) -> dict
    validated   : bool
    mx_host     : str | None
    breaches    : list[str]          (BreachName values)
    emailrep    : dict | None
    smtp_exists : bool | None        (None = not checked / inconclusive)
    errors      : list[str]          (non-fatal warnings / skipped steps)
"""

from __future__ import annotations

import re
import smtplib
import socket
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
)
_HIBP_BREACH_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
_EMAILREP_URL = "https://emailrep.io/{email}"

# Ports tried in order for the SMTP existence probe
_SMTP_PORTS = [25, 587]

# Sender used in SMTP MAIL FROM / RCPT TO probes (RFC-5321 permits a null path)
_SMTP_PROBE_SENDER = "probe@opensleuth.invalid"


# ---------------------------------------------------------------------------
# HTTP session with retry
# ---------------------------------------------------------------------------

def _build_session(user_agent: str) -> requests.Session:
    """Return a requests.Session with retry logic (2 retries, backoff)."""
    session = requests.Session()
    retry = Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": user_agent})
    return session


# ---------------------------------------------------------------------------
# Step 1 — Format validation
# ---------------------------------------------------------------------------

def _validate_format(email: str) -> bool:
    """Return True if *email* matches basic RFC-5321 shape."""
    local, _, domain = email.partition("@")
    if not domain:
        return False
    if len(local) > 64 or len(email) > 254:
        return False
    return bool(_EMAIL_RE.match(email))


# ---------------------------------------------------------------------------
# Step 2 — MX record lookup
# ---------------------------------------------------------------------------

def _resolve_mx(domain: str, timeout: int) -> str | None:
    """Return the highest-priority MX hostname for *domain*, or None."""
    try:
        import dns.resolver  # type: ignore[import]
    except ImportError:
        logger.warning("dnspython not installed — skipping MX check")
        return None

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = float(timeout)
        answers = resolver.resolve(domain, "MX")
        best = sorted(answers, key=lambda r: r.preference)[0]
        host = str(best.exchange).rstrip(".")
        logger.debug("MX for %s → %s (preference %d)", domain, host, best.preference)
        return host
    except dns.resolver.NXDOMAIN:
        logger.info("No MX record — domain %s does not exist", domain)
        return None
    except dns.resolver.NoAnswer:
        logger.info("No MX record found for %s", domain)
        return None
    except dns.exception.Timeout:
        logger.warning("MX lookup timed out for %s", domain)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("MX lookup error for %s: %s", domain, exc)
        return None


# ---------------------------------------------------------------------------
# Step 3 — HaveIBeenPwned
# ---------------------------------------------------------------------------

def _check_hibp(
    email: str,
    api_key: str,
    session: requests.Session,
    timeout: int,
) -> list[str]:
    """Return a list of breach names from HIBP, or raise on hard failure."""
    url = _HIBP_BREACH_URL.format(email=email)
    headers = {
        "hibp-api-key": api_key,
        "Accept": "application/json",
    }
    logger.debug("HIBP request → %s", url)

    try:
        resp = session.get(url, headers=headers, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        logger.warning("HIBP request failed: %s", exc)
        return []

    if resp.status_code == 404:
        logger.info("HIBP: no breaches found for %s", email)
        return []
    if resp.status_code == 401:
        logger.warning("HIBP: invalid API key")
        return []
    if resp.status_code == 429:
        logger.warning("HIBP: rate-limited (retry after %s)", resp.headers.get("Retry-After"))
        return []

    resp.raise_for_status()

    breaches: list[str] = [item["Name"] for item in resp.json() if "Name" in item]
    logger.info("HIBP: %d breach(es) found for %s", len(breaches), email)
    return breaches


# ---------------------------------------------------------------------------
# Step 4 — emailrep.io
# ---------------------------------------------------------------------------

def _check_emailrep(
    email: str,
    api_key: str | None,
    session: requests.Session,
    timeout: int,
) -> dict[str, Any] | None:
    """Return the emailrep.io summary dict, or None on error."""
    url = _EMAILREP_URL.format(email=email)
    headers: dict[str, str] = {"Accept": "application/json"}
    if api_key:
        headers["Key"] = api_key

    logger.debug("emailrep request → %s", url)

    try:
        resp = session.get(url, headers=headers, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        logger.warning("emailrep request failed: %s", exc)
        return None

    if resp.status_code == 400:
        logger.warning("emailrep: invalid email address")
        return None
    if resp.status_code == 401:
        logger.warning("emailrep: bad API key")
        return None
    if resp.status_code == 429:
        logger.warning("emailrep: rate-limited")
        return None

    try:
        resp.raise_for_status()
    except requests.exceptions.HTTPError as exc:
        logger.warning("emailrep HTTP error: %s", exc)
        return None

    raw: dict[str, Any] = resp.json()

    # Extract the fields we care about
    result: dict[str, Any] = {
        "reputation": raw.get("reputation"),
        "suspicious": raw.get("suspicious"),
        "references": raw.get("references"),
        "blacklisted": raw.get("details", {}).get("blacklisted"),
        "malicious_activity": raw.get("details", {}).get("malicious_activity"),
        "credentials_leaked": raw.get("details", {}).get("credentials_leaked"),
        "data_breach": raw.get("details", {}).get("data_breach"),
        "days_since_domain_creation": raw.get("details", {}).get("days_since_domain_creation"),
        "spam": raw.get("details", {}).get("spam"),
        "free_provider": raw.get("details", {}).get("free_provider"),
        "disposable": raw.get("details", {}).get("disposable"),
        "profiles": raw.get("details", {}).get("profiles", []),
    }

    logger.info(
        "emailrep: reputation=%s suspicious=%s references=%s",
        result["reputation"],
        result["suspicious"],
        result["references"],
    )
    return result


# ---------------------------------------------------------------------------
# Step 5 — SMTP existence probe
# ---------------------------------------------------------------------------

def _smtp_exists(
    email: str,
    mx_host: str,
    timeout: int,
) -> bool | None:
    """Probe *mx_host* with SMTP RCPT TO to test whether *email* exists.

    Returns:
        True   — server accepted the RCPT TO (address likely exists)
        False  — server rejected with 5xx (address does not exist)
        None   — inconclusive (connection refused, server requires auth,
                 greylisting, or TLS-only)
    """
    for port in _SMTP_PORTS:
        logger.debug("SMTP probe %s:%d for %s", mx_host, port, email)
        try:
            with smtplib.SMTP(timeout=timeout) as smtp:
                smtp.connect(mx_host, port)
                smtp.ehlo_or_helo_if_needed()

                # Some servers demand STARTTLS — attempt it, but don't fail hard
                try:
                    smtp.starttls()
                    smtp.ehlo()
                except smtplib.SMTPException:
                    pass

                smtp.mail(_SMTP_PROBE_SENDER)
                code, _ = smtp.rcpt(email)

                if 200 <= code < 300:
                    logger.info("SMTP probe: %s ACCEPTED on port %d", email, port)
                    return True
                if 500 <= code < 600:
                    logger.info("SMTP probe: %s REJECTED (%d) on port %d", email, code, port)
                    return False

                # 4xx — greylisting / temporary failure
                logger.debug("SMTP probe: %d on port %d (inconclusive)", code, port)
                return None

        except smtplib.SMTPConnectError as exc:
            logger.debug("SMTP connect error on port %d: %s", port, exc)
            continue
        except smtplib.SMTPServerDisconnected as exc:
            logger.debug("SMTP disconnected on port %d: %s", port, exc)
            continue
        except smtplib.SMTPException as exc:
            logger.warning("SMTP error on port %d: %s", port, exc)
            return None
        except (socket.timeout, OSError) as exc:
            logger.debug("SMTP socket error on port %d: %s", port, exc)
            continue

    logger.info("SMTP probe inconclusive for %s — all ports failed/refused", email)
    return None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(email: str, config: dict[str, Any]) -> dict[str, Any]:
    """Run all email OSINT checks and return a unified result dict.

    Args:
        email:  The e-mail address to investigate.
        config: OpenSleuth config dict.

    Returns:
        {
            "validated":   bool,
            "mx_host":     str | None,
            "breaches":    list[str],
            "emailrep":    dict | None,
            "smtp_exists": bool | None,
            "errors":      list[str],
        }
    """
    email = email.strip().lower()
    timeout: int = int(config.get("timeout", 10))
    user_agent: str = str(config.get("user_agent", "OpenSleuth/1.0"))
    api_keys: dict[str, str] = config.get("api_keys", {})
    smtp_check: bool = bool(config.get("smtp_check", False))

    result: dict[str, Any] = {
        "validated": False,
        "mx_host": None,
        "breaches": [],
        "emailrep": None,
        "smtp_exists": None,
        "errors": [],
    }

    logger.info("Starting email investigation for: %s", email)

    # ------------------------------------------------------------------
    # 1. Format validation
    # ------------------------------------------------------------------
    if not _validate_format(email):
        msg = f"Invalid email format: {email}"
        logger.error(msg)
        result["errors"].append(msg)
        return result

    result["validated"] = True
    logger.info("Format validation passed for %s", email)

    # ------------------------------------------------------------------
    # 2. MX record check
    # ------------------------------------------------------------------
    domain = email.split("@")[1]
    mx_host = _resolve_mx(domain, timeout)
    result["mx_host"] = mx_host

    if mx_host is None:
        result["errors"].append(f"No MX record found for domain '{domain}'")

    # Shared HTTP session (retry-enabled)
    session = _build_session(user_agent)

    # ------------------------------------------------------------------
    # 3. HaveIBeenPwned
    # ------------------------------------------------------------------
    hibp_key: str = api_keys.get("haveibeenpwned", "").strip()
    if hibp_key:
        try:
            result["breaches"] = _check_hibp(email, hibp_key, session, timeout)
        except Exception as exc:  # noqa: BLE001
            msg = f"HIBP check failed: {exc}"
            logger.warning(msg)
            result["errors"].append(msg)
    else:
        msg = "HIBP API key not configured — breach check skipped"
        logger.warning(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # 4. emailrep.io
    # ------------------------------------------------------------------
    emailrep_key: str | None = api_keys.get("emailrep", "").strip() or None
    try:
        result["emailrep"] = _check_emailrep(email, emailrep_key, session, timeout)
    except Exception as exc:  # noqa: BLE001
        msg = f"emailrep check failed: {exc}"
        logger.warning(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # 5. SMTP existence probe (opt-in)
    # ------------------------------------------------------------------
    if smtp_check:
        if mx_host:
            try:
                result["smtp_exists"] = _smtp_exists(email, mx_host, timeout)
            except Exception as exc:  # noqa: BLE001
                msg = f"SMTP probe failed: {exc}"
                logger.warning(msg)
                result["errors"].append(msg)
        else:
            result["errors"].append("SMTP probe skipped — no MX host available")
    else:
        logger.debug("SMTP probe disabled (set smtp_check: true in config to enable)")

    logger.info(
        "Email investigation complete for %s — breaches=%d smtp_exists=%s",
        email,
        len(result["breaches"]),
        result["smtp_exists"],
    )
    return result
