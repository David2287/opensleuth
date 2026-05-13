"""Shared pytest fixtures for OpenSleuth test suite."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests


# ---------------------------------------------------------------------------
# Config fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def base_config() -> dict[str, Any]:
    """Minimal config with no API keys and a short timeout."""
    return {
        "timeout": 5,
        "user_agent": "OpenSleuth-Test/1.0",
        "smtp_check": False,
        "geoip_db": "",
        "phone_default_region": "RU",
        "api_keys": {},
        "reports": {},
    }


@pytest.fixture
def config_with_keys(base_config: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(base_config)
    cfg["api_keys"] = {
        "haveibeenpwned": "test-hibp-key",
        "emailrep": "test-emailrep-key",
        "numverify": "test-numverify-key",
    }
    return cfg


# ---------------------------------------------------------------------------
# HTTP response factory
# ---------------------------------------------------------------------------

@pytest.fixture
def make_response():
    """Return a factory that builds fake requests.Response objects."""
    def _make(
        status_code: int = 200,
        json_data: Any = None,
        text: str = "",
        raise_for_status: bool = False,
    ) -> MagicMock:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status_code
        resp.text = text if text else (json.dumps(json_data) if json_data else "")
        resp.json.return_value = json_data if json_data is not None else {}
        if raise_for_status or status_code >= 400:
            resp.raise_for_status.side_effect = requests.exceptions.HTTPError(
                response=resp
            )
        else:
            resp.raise_for_status.return_value = None
        return resp
    return _make


# ---------------------------------------------------------------------------
# Sample data envelopes
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_username_data() -> dict[str, Any]:
    return {
        "GitHub": True,
        "Reddit": False,
        "Twitter / X": None,
        "Instagram": True,
    }


@pytest.fixture
def sample_email_data() -> dict[str, Any]:
    return {
        "validated": True,
        "mx_host": "alt1.gmail-smtp-in.l.google.com",
        "breaches": ["Adobe", "LinkedIn"],
        "emailrep": {
            "reputation": "high",
            "suspicious": False,
            "references": 42,
            "disposable": False,
            "free_provider": True,
            "credentials_leaked": False,
            "spam": False,
            "profiles": ["twitter", "github"],
        },
        "smtp_exists": None,
        "errors": [],
    }


@pytest.fixture
def sample_domain_data() -> dict[str, Any]:
    return {
        "target": "example.com",
        "target_type": "domain",
        "whois": {
            "registrar": "IANA",
            "creation_date": "1995-08-14T04:00:00",
            "expiration_date": "2025-08-13T04:00:00",
            "updated_date": "2023-08-14T07:01:31",
            "name_servers": ["a.iana-servers.net", "b.iana-servers.net"],
            "emails": ["admin@example.com"],
            "org": "Internet Assigned Numbers Authority",
            "country": "US",
            "dnssec": "signedDelegation",
            "status": "clientDeleteProhibited",
        },
        "dns": {
            "A": ["93.184.216.34"],
            "NS": ["a.iana-servers.net", "b.iana-servers.net"],
            "MX": [],
            "TXT": ["v=spf1 -all"],
        },
        "ptr": None,
        "subdomains": ["www.example.com", "mail.example.com"],
        "geo": None,
        "errors": [],
    }


@pytest.fixture
def sample_phone_data() -> dict[str, Any]:
    return {
        "input": "+79001234567",
        "parsed": {
            "valid": True,
            "possible": True,
            "e164": "+79001234567",
            "international": "+7 900 123-45-67",
            "national": "8 (900) 123-45-67",
            "country_code": 7,
            "national_number": "9001234567",
            "region": "RU",
            "country": "Russia",
            "number_type": "MOBILE",
            "carrier": "MegaFon",
            "geo_description": "Russia",
            "timezones": ["Europe/Moscow"],
        },
        "reviews": [
            {"category": "spam", "text": "Spam call", "date": "01.01.2024"},
        ],
        "numverify": {
            "valid": True,
            "carrier": "MegaFon",
            "location": "Russia",
            "line_type": "mobile",
            "country_name": "Russia",
            "local_format": "9001234567",
        },
        "messengers": {
            "whatsapp": "https://wa.me/79001234567",
            "telegram": "https://t.me/+79001234567",
        },
        "errors": [],
    }


@pytest.fixture
def make_envelope():
    """Return a factory for result envelopes."""
    def _make(module: str, data: dict[str, Any], query: str = "testquery") -> dict[str, Any]:
        return {
            "module":    module,
            "query":     query,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data":      data,
        }
    return _make
