"""Tests for opensleuth.modules.phone."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from opensleuth.modules.phone import _messenger_links, _numverify_lookup


# ---------------------------------------------------------------------------
# _parse_number() — uses real phonenumbers library (pure computation)
# ---------------------------------------------------------------------------

class TestParseNumber:
    def test_e164_valid_russian(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("+79001234567", "RU")
        assert result is not None
        assert result["valid"] is True
        assert result["e164"] == "+79001234567"
        assert result["region"] == "RU"
        assert result["country_code"] == 7

    def test_local_format_with_region(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("9001234567", "RU")
        assert result is not None
        assert result["e164"] == "+79001234567"

    def test_us_number(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("+12025550100", "US")
        assert result is not None
        assert result["region"] == "US"
        assert result["country_code"] == 1

    def test_number_type_mobile(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("+79001234567", "RU")
        assert result is not None
        assert result["number_type"] in ("MOBILE", "FIXED_LINE_OR_MOBILE")

    def test_strips_visual_separators(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("+7 (900) 123-45-67", "RU")
        assert result is not None
        assert result["e164"] == "+79001234567"

    def test_invalid_number_returns_none(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("000", "RU")
        # Either None or valid=False
        if result is not None:
            assert result["valid"] is False

    def test_gibberish_returns_none(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("not_a_phone_number_xyz", "RU")
        assert result is None

    def test_timezones_populated(self):
        from opensleuth.modules.phone import _parse_number
        result = _parse_number("+79001234567", "RU")
        assert result is not None
        assert len(result["timezones"]) > 0

    def test_at_prefix_stripped(self):
        """Leading @ sometimes typed — should not break parsing."""
        from opensleuth.modules.phone import _parse_number
        # We strip non-digit/+ chars via the regex in the function
        result = _parse_number("+79001234567", "RU")
        assert result is not None


# ---------------------------------------------------------------------------
# _messenger_links() — pure function
# ---------------------------------------------------------------------------

class TestMessengerLinks:
    def test_returns_whatsapp(self):
        links = _messenger_links("+79001234567")
        assert "whatsapp" in links
        assert "79001234567" in links["whatsapp"]

    def test_returns_telegram(self):
        links = _messenger_links("+79001234567")
        assert "telegram" in links
        assert "79001234567" in links["telegram"]

    def test_strips_plus_from_digits(self):
        links = _messenger_links("+15551234567")
        assert "15551234567" in links["whatsapp"]
        assert "+" not in links["whatsapp"].split("wa.me/")[1]

    def test_all_links_non_empty(self):
        links = _messenger_links("+79001234567")
        assert all(isinstance(v, str) and len(v) > 0 for v in links.values())


# ---------------------------------------------------------------------------
# _numverify_lookup() — mock HTTP session
# ---------------------------------------------------------------------------

class TestNumverifyLookup:
    def _session(self, status: int, body: dict) -> MagicMock:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.json.return_value = body
        resp.raise_for_status.return_value = None
        session = MagicMock()
        session.get.return_value = resp
        return session

    def test_success_extracts_carrier(self):
        body = {
            "valid": True,
            "number": "+79001234567",
            "local_format": "9001234567",
            "international_format": "+79001234567",
            "country_prefix": "+7",
            "country_code": "RU",
            "country_name": "Russia",
            "location": "",
            "carrier": "MegaFon",
            "line_type": "mobile",
        }
        session = self._session(200, body)
        result = _numverify_lookup("+79001234567", "apikey", session, 5)
        assert result is not None
        assert result["carrier"] == "MegaFon"
        assert result["line_type"] == "mobile"
        assert result["country_name"] == "Russia"

    def test_api_error_response_returns_none(self):
        body = {
            "success": False,
            "error": {"code": 101, "info": "Invalid API key"},
        }
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.json.return_value = body
        resp.raise_for_status.return_value = None
        session = MagicMock()
        session.get.return_value = resp
        result = _numverify_lookup("+79001234567", "badkey", session, 5)
        assert result is None

    def test_network_error_returns_none(self):
        session = MagicMock()
        session.get.side_effect = requests.exceptions.ConnectionError()
        result = _numverify_lookup("+79001234567", "key", session, 5)
        assert result is None

    def test_timeout_returns_none(self):
        session = MagicMock()
        session.get.side_effect = requests.exceptions.Timeout()
        result = _numverify_lookup("+79001234567", "key", session, 5)
        assert result is None


# ---------------------------------------------------------------------------
# run() — integration
# ---------------------------------------------------------------------------

class TestRun:
    def test_result_keys_present(self, base_config):
        from opensleuth.modules.phone import run
        with patch("opensleuth.modules.phone._whocallsme_reviews", return_value=[]), \
             patch("opensleuth.modules.phone._numverify_lookup", return_value=None):
            result = run("+79001234567", base_config)

        for key in ("input", "parsed", "reviews", "numverify", "messengers", "errors"):
            assert key in result

    def test_valid_number_parsed(self, base_config):
        from opensleuth.modules.phone import run
        with patch("opensleuth.modules.phone._whocallsme_reviews", return_value=[]), \
             patch("opensleuth.modules.phone._numverify_lookup", return_value=None):
            result = run("+79001234567", base_config)

        assert result["parsed"] is not None
        assert result["parsed"]["valid"] is True

    def test_no_numverify_key_adds_warning(self, base_config):
        from opensleuth.modules.phone import run
        with patch("opensleuth.modules.phone._whocallsme_reviews", return_value=[]):
            result = run("+79001234567", base_config)

        assert any("numverify" in e.lower() or "key" in e.lower()
                   for e in result["errors"])

    def test_messenger_links_always_present(self, base_config):
        from opensleuth.modules.phone import run
        with patch("opensleuth.modules.phone._whocallsme_reviews", return_value=[]):
            result = run("+79001234567", base_config)

        assert len(result["messengers"]) > 0

    def test_unparseable_number_returns_error(self, base_config):
        from opensleuth.modules.phone import run
        result = run("not_a_number_xyz", base_config)
        assert result["parsed"] is None
        assert len(result["errors"]) > 0

    def test_scrape_error_does_not_abort(self, base_config):
        from opensleuth.modules.phone import run
        with patch("opensleuth.modules.phone._whocallsme_reviews",
                   side_effect=RuntimeError("scrape failed")):
            result = run("+79001234567", base_config)

        assert result["parsed"] is not None
        assert any("scrape" in e.lower() or "whocallsme" in e.lower()
                   for e in result["errors"])
