"""Tests for opensleuth.modules.email."""

from __future__ import annotations

import sys
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from opensleuth.modules.email import (
    _validate_format,
    _check_hibp,
    _check_emailrep,
    run,
)


# ---------------------------------------------------------------------------
# Format validation — pure function, no mocking needed
# ---------------------------------------------------------------------------

class TestValidateFormat:
    def test_valid_simple(self):
        assert _validate_format("user@example.com") is True

    def test_valid_subdomain(self):
        assert _validate_format("user@mail.example.co.uk") is True

    def test_valid_plus_alias(self):
        assert _validate_format("user+tag@example.com") is True

    def test_missing_at(self):
        assert _validate_format("userexample.com") is False

    def test_missing_domain(self):
        assert _validate_format("user@") is False

    def test_missing_tld(self):
        assert _validate_format("user@example") is False

    def test_empty_string(self):
        assert _validate_format("") is False

    def test_local_too_long(self):
        local = "a" * 65
        assert _validate_format(f"{local}@example.com") is False

    def test_total_too_long(self):
        domain = "a" * 250
        assert _validate_format(f"user@{domain}.com") is False

    def test_spaces_rejected(self):
        assert _validate_format("user name@example.com") is False


# ---------------------------------------------------------------------------
# MX lookup — mock dns.resolver via sys.modules
# ---------------------------------------------------------------------------

class TestResolveMX:
    def _mock_dns(self, hostname: str = "mail.example.com.", preference: int = 10):
        mock_rdata = MagicMock()
        mock_rdata.preference = preference
        mock_rdata.exchange = MagicMock()
        mock_rdata.exchange.__str__ = lambda self: hostname

        mock_resolver_inst = MagicMock()
        mock_resolver_inst.resolve.return_value = [mock_rdata]

        mock_dns_resolver = MagicMock()
        mock_dns_resolver.Resolver.return_value = mock_resolver_inst
        mock_dns_resolver.NXDOMAIN = Exception
        mock_dns_resolver.NoAnswer = Exception
        mock_dns_resolver.NoNameservers = Exception

        mock_dns_exception = MagicMock()
        mock_dns_exception.Timeout = Exception

        mock_dns = MagicMock()
        mock_dns.resolver = mock_dns_resolver
        mock_dns.exception = mock_dns_exception

        return mock_dns, mock_dns_resolver, mock_dns_exception

    def test_returns_hostname(self):
        from opensleuth.modules.email import _resolve_mx
        mock_dns, mock_dns_resolver, mock_dns_exc = self._mock_dns("mail.example.com.")
        with patch.dict(sys.modules, {
            "dns": mock_dns,
            "dns.resolver": mock_dns_resolver,
            "dns.exception": mock_dns_exc,
        }):
            result = _resolve_mx("example.com", 5)
        assert result == "mail.example.com"

    def test_strips_trailing_dot(self):
        from opensleuth.modules.email import _resolve_mx
        mock_dns, mock_dns_resolver, mock_dns_exc = self._mock_dns("mail.example.com.")
        with patch.dict(sys.modules, {
            "dns": mock_dns, "dns.resolver": mock_dns_resolver,
            "dns.exception": mock_dns_exc,
        }):
            result = _resolve_mx("example.com", 5)
        assert not result.endswith(".")

    def test_returns_none_on_nxdomain(self):
        from opensleuth.modules.email import _resolve_mx

        class _NXDOMAIN(Exception):
            pass

        mock_dns_resolver = MagicMock()
        mock_dns_resolver.Resolver.return_value.resolve.side_effect = _NXDOMAIN
        mock_dns_resolver.NXDOMAIN = _NXDOMAIN
        mock_dns_resolver.NoAnswer = Exception
        mock_dns_resolver.NoNameservers = Exception
        mock_dns_exception = MagicMock()
        mock_dns_exception.Timeout = Exception
        mock_dns = MagicMock()
        mock_dns.resolver = mock_dns_resolver
        mock_dns.exception = mock_dns_exception

        with patch.dict(sys.modules, {
            "dns": mock_dns, "dns.resolver": mock_dns_resolver,
            "dns.exception": mock_dns_exception,
        }):
            result = _resolve_mx("nonexistent.invalid", 5)
        assert result is None

    def test_missing_dnspython_returns_none(self):
        from opensleuth.modules.email import _resolve_mx
        with patch.dict(sys.modules, {"dns": None, "dns.resolver": None}):
            result = _resolve_mx("example.com", 5)
        assert result is None


# ---------------------------------------------------------------------------
# HIBP check — pass mock Session directly
# ---------------------------------------------------------------------------

class TestCheckHIBP:
    def _session(self, status: int, body: Any) -> MagicMock:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.json.return_value = body
        resp.raise_for_status.return_value = None
        session = MagicMock()
        session.get.return_value = resp
        return session

    def test_breaches_returned(self):
        body = [{"Name": "Adobe"}, {"Name": "LinkedIn"}]
        session = self._session(200, body)
        result = _check_hibp("user@example.com", "apikey", session, 5)
        assert result == ["Adobe", "LinkedIn"]

    def test_404_means_no_breaches(self):
        session = self._session(404, {})
        result = _check_hibp("clean@example.com", "apikey", session, 5)
        assert result == []

    def test_401_means_bad_key(self):
        session = self._session(401, {})
        result = _check_hibp("user@example.com", "badkey", session, 5)
        assert result == []

    def test_429_rate_limited(self):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 429
        resp.headers = {"Retry-After": "1500"}
        session = MagicMock()
        session.get.return_value = resp
        result = _check_hibp("user@example.com", "key", session, 5)
        assert result == []

    def test_network_error_returns_empty(self):
        session = MagicMock()
        session.get.side_effect = requests.exceptions.ConnectionError("conn refused")
        result = _check_hibp("user@example.com", "key", session, 5)
        assert result == []


# ---------------------------------------------------------------------------
# emailrep check
# ---------------------------------------------------------------------------

class TestCheckEmailrep:
    def _session(self, status: int, body: dict) -> MagicMock:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.json.return_value = body
        resp.raise_for_status.return_value = None
        session = MagicMock()
        session.get.return_value = resp
        return session

    def test_extracts_reputation(self):
        body = {
            "reputation": "high",
            "suspicious": False,
            "references": 10,
            "details": {
                "blacklisted": False,
                "malicious_activity": False,
                "credentials_leaked": False,
                "data_breach": False,
                "days_since_domain_creation": 3000,
                "spam": False,
                "free_provider": True,
                "disposable": False,
                "profiles": ["github"],
            },
        }
        session = self._session(200, body)
        result = _check_emailrep("user@example.com", None, session, 5)
        assert result is not None
        assert result["reputation"] == "high"
        assert result["suspicious"] is False
        assert result["profiles"] == ["github"]

    def test_400_returns_none(self):
        session = self._session(400, {})
        result = _check_emailrep("bad", None, session, 5)
        assert result is None

    def test_network_error_returns_none(self):
        session = MagicMock()
        session.get.side_effect = requests.exceptions.Timeout()
        result = _check_emailrep("user@example.com", None, session, 5)
        assert result is None


# ---------------------------------------------------------------------------
# run() — integration with all sub-functions mocked
# ---------------------------------------------------------------------------

class TestRun:
    def test_invalid_email_returns_not_validated(self, base_config):
        result = run("not-an-email", base_config)
        assert result["validated"] is False
        assert len(result["errors"]) > 0

    def test_valid_email_full_pipeline(self, base_config, config_with_keys):
        with patch("opensleuth.modules.email._resolve_mx", return_value="mx.example.com"), \
             patch("opensleuth.modules.email._check_hibp", return_value=["Adobe"]), \
             patch("opensleuth.modules.email._check_emailrep",
                   return_value={"reputation": "high", "suspicious": False,
                                 "references": 5, "profiles": []}):
            result = run("user@example.com", config_with_keys)

        assert result["validated"] is True
        assert result["mx_host"] == "mx.example.com"
        assert result["breaches"] == ["Adobe"]
        assert result["emailrep"]["reputation"] == "high"

    def test_no_hibp_key_adds_warning(self, base_config):
        with patch("opensleuth.modules.email._resolve_mx", return_value="mx.example.com"), \
             patch("opensleuth.modules.email._check_emailrep", return_value=None):
            result = run("user@example.com", base_config)

        assert any("hibp" in e.lower() or "breach" in e.lower() or "key" in e.lower()
                   for e in result["errors"])

    def test_mx_failure_recorded_in_errors(self, base_config, config_with_keys):
        with patch("opensleuth.modules.email._resolve_mx", return_value=None), \
             patch("opensleuth.modules.email._check_hibp", return_value=[]), \
             patch("opensleuth.modules.email._check_emailrep", return_value=None):
            result = run("user@example.com", config_with_keys)

        assert result["mx_host"] is None
        assert any("mx" in e.lower() for e in result["errors"])

    def test_result_keys_always_present(self, base_config):
        with patch("opensleuth.modules.email._resolve_mx", return_value=None), \
             patch("opensleuth.modules.email._check_emailrep", return_value=None):
            result = run("user@example.com", base_config)

        for key in ("validated", "mx_host", "breaches", "emailrep", "smtp_exists", "errors"):
            assert key in result
