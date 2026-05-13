"""Phone OSINT module.

Pipeline
--------
1. Parse & validate number via ``phonenumbers``.
   Accepts E.164 (+79001234567), local (9001234567), or national format.
   Defaults missing country to the configured ``phone_default_region`` (RU).
2. Scrape public reviews from whocallsme.ru — first 5 entries with category.
3. numverify.com API (requires free key in config) — carrier, location, line type.
4. Messenger manual-check links — WhatsApp click-to-chat, Telegram deep-link.
   No unofficial API calls are made; links are provided for manual inspection.

Public API
----------
run(phone, config) -> dict
    input        : str                 (original input)
    parsed       : dict | None
    reviews      : list[dict]
    numverify    : dict | None
    messengers   : dict[str, str]      (platform → URL)
    errors       : list[str]
"""

from __future__ import annotations

import re
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)

_NUMVERIFY_URL = "http://apilayer.net/api/validate"
_WHOCALLSME_URL = "https://whocallsme.ru/Phone.aspx?ph={number}"

# Maps phonenumbers.PhoneNumberType int values to readable strings.
# Defined as a plain dict so we don't require phonenumbers at import time.
_TYPE_LABELS: dict[int, str] = {
    0: "FIXED_LINE",
    1: "MOBILE",
    2: "FIXED_LINE_OR_MOBILE",
    3: "TOLL_FREE",
    4: "PREMIUM_RATE",
    5: "SHARED_COST",
    6: "VOIP",
    7: "PERSONAL_NUMBER",
    8: "PAGER",
    9: "UAN",
    10: "VOICEMAIL",
    -1: "UNKNOWN",
}


# ---------------------------------------------------------------------------
# HTTP session
# ---------------------------------------------------------------------------

def _build_session(user_agent: str) -> requests.Session:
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
    session.headers.update({
        "User-Agent": user_agent,
        "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.7",
    })
    return session


# ---------------------------------------------------------------------------
# Step 1 — Parse & validate
# ---------------------------------------------------------------------------

def _parse_number(raw: str, default_region: str) -> dict[str, Any] | None:
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone as pn_timezone
    except ImportError:
        logger.warning("phonenumbers not installed — phone parsing skipped")
        return None

    # Strip common visual separators before parsing
    cleaned = re.sub(r"[\s\-\(\).]", "", raw)

    # Try E.164 / international first; fall back to default_region
    number = None
    for attempt, region in [(cleaned, None), (cleaned, default_region)]:
        try:
            number = phonenumbers.parse(attempt, region)
            break
        except phonenumbers.NumberParseException:
            continue

    if number is None:
        logger.warning("Could not parse phone number: %s", raw)
        return None

    valid = phonenumbers.is_valid_number(number)
    possible = phonenumbers.is_possible_number(number)

    if not possible:
        logger.warning("Phone number not possible: %s", raw)

    e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    national = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL)
    international = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)

    num_type_int = int(phonenumbers.number_type(number))
    num_type_str = _TYPE_LABELS.get(num_type_int, "UNKNOWN")

    carrier_name = carrier.name_for_number(number, "en") or None
    geo_desc = geocoder.description_for_number(number, "en") or None
    timezones: list[str] = list(pn_timezone.time_zones_for_number(number))

    # ISO country code from region
    region_code = phonenumbers.region_code_for_number(number) or default_region

    # Map region code to country name via pycountry if available; else raw code
    country_name: str = region_code
    try:
        import pycountry  # type: ignore[import]
        c = pycountry.countries.get(alpha_2=region_code)
        if c:
            country_name = c.name
    except ImportError:
        pass

    result = {
        "valid": valid,
        "possible": possible,
        "e164": e164,
        "international": international,
        "national": national,
        "country_code": number.country_code,
        "national_number": str(number.national_number),
        "region": region_code,
        "country": country_name,
        "number_type": num_type_str,
        "carrier": carrier_name,
        "geo_description": geo_desc,
        "timezones": timezones,
    }

    logger.info(
        "Parsed %s → %s  type=%s  valid=%s  carrier=%s",
        raw, e164, num_type_str, valid, carrier_name or "unknown",
    )
    return result


# ---------------------------------------------------------------------------
# Step 2 — WhoCallsMe scraper
# ---------------------------------------------------------------------------

# Category patterns in Russian and their normalised English labels
_CATEGORY_MAP: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"спам|spam", re.I), "spam"),
    (re.compile(r"мошен|fraud|scam", re.I), "fraud/scam"),
    (re.compile(r"банк|bank", re.I), "bank"),
    (re.compile(r"коллект|collect|debt", re.I), "debt collection"),
    (re.compile(r"реклам|promo|adverti", re.I), "advertisement"),
    (re.compile(r"служб|support|сервис", re.I), "support service"),
    (re.compile(r"страхов|insur", re.I), "insurance"),
    (re.compile(r"микрозайм|micro.?loan|mfo", re.I), "microloan"),
    (re.compile(r"молч|silent|тишин", re.I), "silent call"),
    (re.compile(r"опрос|survey|anketa", re.I), "survey"),
]


def _normalise_category(raw_text: str) -> str:
    for pattern, label in _CATEGORY_MAP:
        if pattern.search(raw_text):
            return label
    return raw_text.strip() or "unknown"


def _whocallsme_reviews(
    e164: str,
    session: requests.Session,
    timeout: int,
) -> list[dict[str, Any]]:
    """Scrape up to 5 public reviews from whocallsme.ru for *e164*."""
    try:
        from bs4 import BeautifulSoup  # type: ignore[import]
    except ImportError:
        logger.warning("beautifulsoup4 not installed — WhoCallsMe scraping skipped")
        return []

    # Strip leading '+' for the URL; keep country code
    number_digits = e164.lstrip("+")
    url = _WHOCALLSME_URL.format(number=number_digits)
    logger.debug("WhoCallsMe request → %s", url)

    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
    except requests.exceptions.Timeout:
        logger.warning("WhoCallsMe request timed out")
        return []
    except requests.exceptions.RequestException as exc:
        logger.warning("WhoCallsMe request failed: %s", exc)
        return []

    soup = BeautifulSoup(resp.text, "html.parser")
    reviews: list[dict[str, Any]] = []

    # Strategy A: look for elements with common review-block class patterns
    candidates = (
        soup.select(".comment-item, .review-item, .commentBlock, .comment_block, "
                    "[class*='comment'], [class*='review'], [class*='отзыв']")
    )

    for block in candidates[:10]:  # inspect up to 10 blocks, keep first 5 valid
        if len(reviews) >= 5:
            break

        # Extract category: first badge/label/tag inside the block
        cat_el = block.find(
            True,
            class_=re.compile(
                r"categ|badge|label|tag|тип|type|kind", re.I
            ),
        )
        raw_category = cat_el.get_text(strip=True) if cat_el else ""

        # Extract text body: first <p> or a div that looks like free text
        text_el = block.find("p") or block.find(
            True,
            class_=re.compile(r"text|body|content|message|описание", re.I),
        )
        raw_text = text_el.get_text(strip=True) if text_el else block.get_text(strip=True)
        raw_text = re.sub(r"\s+", " ", raw_text).strip()[:300]  # cap at 300 chars

        # Skip blocks that yielded no usable text
        if not raw_text or len(raw_text) < 5:
            continue

        # Extract date: look for time-like text (dd.mm.yyyy or dd/mm/yyyy)
        date_match = re.search(r"\d{1,2}[./]\d{1,2}[./]\d{4}", block.get_text())
        date_str = date_match.group(0) if date_match else None

        reviews.append({
            "category": _normalise_category(raw_category or raw_text),
            "text": raw_text,
            "date": date_str,
        })

    # Strategy B: if no structured blocks found, fall back to any text paragraphs
    if not reviews:
        for p in soup.select("p, .text, .content"):
            text = re.sub(r"\s+", " ", p.get_text(strip=True)).strip()
            if len(text) > 20:
                reviews.append({
                    "category": "unknown",
                    "text": text[:300],
                    "date": None,
                })
            if len(reviews) >= 5:
                break

    logger.info("WhoCallsMe: %d review(s) extracted for %s", len(reviews), e164)
    return reviews


# ---------------------------------------------------------------------------
# Step 3 — numverify.com API
# ---------------------------------------------------------------------------

def _numverify_lookup(
    e164: str,
    api_key: str,
    session: requests.Session,
    timeout: int,
) -> dict[str, Any] | None:
    params = {
        "access_key": api_key,
        "number": e164,
        "format": "1",
    }
    logger.debug("numverify request for %s", e164)

    try:
        resp = session.get(_NUMVERIFY_URL, params=params, timeout=timeout)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
    except requests.exceptions.RequestException as exc:
        logger.warning("numverify request failed: %s", exc)
        return None

    # numverify returns {"success": false, "error": {...}} on auth / quota issues
    if not data.get("valid") and "error" in data:
        err = data["error"]
        logger.warning(
            "numverify error %s: %s",
            err.get("code", "?"),
            err.get("info", "unknown"),
        )
        return None

    result = {
        "valid": data.get("valid"),
        "number": data.get("number"),
        "local_format": data.get("local_format"),
        "international_format": data.get("international_format"),
        "country_prefix": data.get("country_prefix"),
        "country_code": data.get("country_code"),
        "country_name": data.get("country_name"),
        "location": data.get("location") or None,
        "carrier": data.get("carrier") or None,
        "line_type": data.get("line_type") or None,
    }

    logger.info(
        "numverify: valid=%s  carrier=%s  line_type=%s  location=%s",
        result["valid"],
        result["carrier"],
        result["line_type"],
        result["location"],
    )
    return result


# ---------------------------------------------------------------------------
# Step 4 — Messenger manual-check links
# ---------------------------------------------------------------------------

def _messenger_links(e164: str) -> dict[str, str]:
    """Return click-to-check URLs for popular messengers.

    No API calls are made.  These are standard public deep-links that let
    the investigator open a chat / profile page manually in a browser or app.
    """
    digits = e164.lstrip("+")
    return {
        "whatsapp": f"https://wa.me/{digits}",
        "telegram": f"https://t.me/+{digits}",
        "viber": f"viber://chat?number=%2B{digits}",
        "signal": f"https://signal.me/#p/+{digits}",
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(phone: str, config: dict[str, Any]) -> dict[str, Any]:
    """Investigate *phone* and return a unified result dict.

    Args:
        phone:  Phone number in any common format.
        config: OpenSleuth config dict.

    Returns:
        {
            "input":      str,
            "parsed":     dict | None,
            "reviews":    list[dict],
            "numverify":  dict | None,
            "messengers": dict[str, str],
            "errors":     list[str],
        }
    """
    phone = phone.strip()
    timeout: int = int(config.get("timeout", 10))
    user_agent: str = str(config.get("user_agent", "OpenSleuth/1.0"))
    default_region: str = str(config.get("phone_default_region", "RU")).upper()
    api_keys: dict[str, str] = config.get("api_keys", {})

    result: dict[str, Any] = {
        "input": phone,
        "parsed": None,
        "reviews": [],
        "numverify": None,
        "messengers": {},
        "errors": [],
    }

    logger.info("Starting phone investigation for: %s (default_region=%s)", phone, default_region)

    # ------------------------------------------------------------------
    # 1. Parse
    # ------------------------------------------------------------------
    try:
        result["parsed"] = _parse_number(phone, default_region)
    except Exception as exc:  # noqa: BLE001
        msg = f"Phone parsing failed: {exc}"
        logger.warning(msg)
        result["errors"].append(msg)

    parsed = result["parsed"]
    if parsed is None:
        result["errors"].append(
            f"Could not parse '{phone}' — try E.164 format (e.g. +79001234567)"
        )
        return result

    if not parsed.get("valid"):
        result["errors"].append(
            f"Number {parsed.get('e164')} is not valid according to phonenumbers"
        )

    e164: str = parsed["e164"]
    session = _build_session(user_agent)

    # ------------------------------------------------------------------
    # 2. WhoCallsMe reviews
    # ------------------------------------------------------------------
    try:
        result["reviews"] = _whocallsme_reviews(e164, session, timeout)
    except Exception as exc:  # noqa: BLE001
        msg = f"WhoCallsMe scraping failed: {exc}"
        logger.warning(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # 3. numverify
    # ------------------------------------------------------------------
    numverify_key: str = api_keys.get("numverify", "").strip()
    if numverify_key:
        try:
            result["numverify"] = _numverify_lookup(e164, numverify_key, session, timeout)
        except Exception as exc:  # noqa: BLE001
            msg = f"numverify lookup failed: {exc}"
            logger.warning(msg)
            result["errors"].append(msg)
    else:
        msg = "numverify API key not configured — carrier lookup skipped"
        logger.info(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # 4. Messenger links (no network calls)
    # ------------------------------------------------------------------
    result["messengers"] = _messenger_links(e164)

    logger.info(
        "Phone investigation complete for %s — reviews=%d numverify=%s",
        e164,
        len(result["reviews"]),
        "ok" if result["numverify"] else "skipped",
    )
    return result
