"""Tests for opensleuth.modules.domain."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from opensleuth.modules.domain import _is_ip, _reverse_dns, _crtsh_subdomains


# ---------------------------------------------------------------------------
# _is_ip() — pure function
# ---------------------------------------------------------------------------

class TestIsIP:
    def test_ipv4(self):
        assert _is_ip("8.8.8.8") is True

    def test_ipv6(self):
        assert _is_ip("2001:4860:4860::8888") is True

    def test_domain_is_not_ip(self):
        assert _is_ip("example.com") is False

    def test_partial_ip_is_not_ip(self):
        assert _is_ip("192.168.1") is False

    def test_loopback(self):
        assert _is_ip("127.0.0.1") is True

    def test_empty_string(self):
        assert _is_ip("") is False


# ---------------------------------------------------------------------------
# WHOIS lookup — mock via sys.modules
# ---------------------------------------------------------------------------

class TestWhoisLookup:
    def _mock_whois_result(self) -> MagicMock:
        w = MagicMock()
        w.registrar = "Test Registrar Inc."
        w.creation_date = datetime(2000, 1, 1)
        w.expiration_date = datetime(2030, 1, 1)
        w.updated_date = datetime(2023, 6, 1)
        w.name_servers = {"ns1.example.com", "ns2.example.com"}
        w.emails = ["admin@example.com"]
        w.org = "Test Organization"
        w.country = "US"
        w.dnssec = "unsigned"
        w.status = "clientDeleteProhibited"
        return w

    def test_returns_registrar(self):
        from opensleuth.modules.domain import _whois_lookup
        mock_w = self._mock_whois_result()
        mock_whois = MagicMock()
        mock_whois.whois.return_value = mock_w
        with patch.dict(sys.modules, {"whois": mock_whois}):
            result = _whois_lookup("example.com")
        assert result is not None
        assert result["registrar"] == "Test Registrar Inc."

    def test_dates_serialised_to_iso(self):
        from opensleuth.modules.domain import _whois_lookup
        mock_w = self._mock_whois_result()
        mock_whois = MagicMock()
        mock_whois.whois.return_value = mock_w
        with patch.dict(sys.modules, {"whois": mock_whois}):
            result = _whois_lookup("example.com")
        assert result is not None
        # Should not contain datetime objects — must be serialisable
        json.dumps(result)  # raises if datetime remains

    def test_name_servers_normalised(self):
        from opensleuth.modules.domain import _whois_lookup
        mock_w = self._mock_whois_result()
        mock_w.name_servers = {"NS1.EXAMPLE.COM.", "NS2.EXAMPLE.COM."}
        mock_whois = MagicMock()
        mock_whois.whois.return_value = mock_w
        with patch.dict(sys.modules, {"whois": mock_whois}):
            result = _whois_lookup("example.com")
        assert result is not None
        for ns in result["name_servers"]:
            assert ns == ns.lower()
            assert not ns.endswith(".")

    def test_returns_none_on_exception(self):
        from opensleuth.modules.domain import _whois_lookup
        mock_whois = MagicMock()
        mock_whois.whois.side_effect = Exception("lookup failed")
        with patch.dict(sys.modules, {"whois": mock_whois}):
            result = _whois_lookup("broken.example")
        assert result is None

    def test_missing_library_returns_none(self):
        from opensleuth.modules.domain import _whois_lookup
        with patch.dict(sys.modules, {"whois": None}):
            result = _whois_lookup("example.com")
        assert result is None


# ---------------------------------------------------------------------------
# DNS records — mock dns.resolver
# ---------------------------------------------------------------------------

class TestDNSRecords:
    def _build_mock_dns(self, rtype_data: dict[str, list[str]]):
        """Build a mock dns module returning given records by type."""
        def _make_resolver():
            resolver_inst = MagicMock()

            def resolve(target, rtype):
                values = rtype_data.get(rtype)
                if values is None:
                    raise Exception("NoAnswer")
                records = []
                for v in values:
                    rd = MagicMock()
                    rd.to_text.return_value = v
                    records.append(rd)
                return records

            resolver_inst.resolve.side_effect = resolve
            return resolver_inst

        mock_dns_resolver = MagicMock()
        mock_dns_resolver.Resolver.side_effect = _make_resolver
        mock_dns_resolver.NoAnswer = Exception
        mock_dns_resolver.NXDOMAIN = Exception
        mock_dns_resolver.NoNameservers = Exception
        mock_dns_exception = MagicMock()
        mock_dns_exception.Timeout = Exception
        mock_dns = MagicMock()
        mock_dns.resolver = mock_dns_resolver
        mock_dns.exception = mock_dns_exception
        return mock_dns, mock_dns_resolver, mock_dns_exception

    def test_a_record_returned(self):
        from opensleuth.modules.domain import _dns_records
        mock_dns, mock_res, mock_exc = self._build_mock_dns({"A": ["93.184.216.34"]})
        with patch.dict(sys.modules, {
            "dns": mock_dns, "dns.resolver": mock_res,
            "dns.reversename": MagicMock(), "dns.exception": mock_exc,
        }):
            result = _dns_records("example.com", 5)
        assert "A" in result
        assert "93.184.216.34" in result["A"]

    def test_missing_record_type_omitted(self):
        from opensleuth.modules.domain import _dns_records
        mock_dns, mock_res, mock_exc = self._build_mock_dns({"A": ["1.2.3.4"]})
        with patch.dict(sys.modules, {
            "dns": mock_dns, "dns.resolver": mock_res,
            "dns.reversename": MagicMock(), "dns.exception": mock_exc,
        }):
            result = _dns_records("example.com", 5)
        # Only A should be present; others silently absent
        assert "A" in result
        # AAAA etc. not in result because they raised NoAnswer
        assert "AAAA" not in result

    def test_missing_dnspython_returns_empty(self):
        from opensleuth.modules.domain import _dns_records
        with patch.dict(sys.modules, {
            "dns": None, "dns.resolver": None,
            "dns.reversename": None, "dns.exception": None,
        }):
            result = _dns_records("example.com", 5)
        assert result == {}


# ---------------------------------------------------------------------------
# Reverse DNS
# ---------------------------------------------------------------------------

class TestReverseDNS:
    def test_returns_hostname(self):
        with patch("socket.gethostbyaddr", return_value=("dns.google", [], ["8.8.8.8"])):
            result = _reverse_dns("8.8.8.8")
        assert result == "dns.google"

    def test_herror_returns_none(self):
        import socket
        with patch("socket.gethostbyaddr", side_effect=socket.herror(1, "no PTR")):
            result = _reverse_dns("192.0.2.1")
        assert result is None


# ---------------------------------------------------------------------------
# crt.sh subdomain discovery
# ---------------------------------------------------------------------------

class TestCrtshSubdomains:
    def _make_session(self, status: int, body: Any) -> MagicMock:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.json.return_value = body
        resp.raise_for_status.return_value = None
        session = MagicMock()
        session.get.return_value = resp
        return session

    def test_extracts_unique_subdomains(self):
        crt_data = [
            {"name_value": "www.example.com\nmail.example.com"},
            {"name_value": "www.example.com"},  # duplicate
            {"name_value": "*.example.com"},     # wildcard stripped
        ]
        session = self._make_session(200, crt_data)
        result = _crtsh_subdomains("example.com", session, 10)
        assert "www.example.com" in result
        assert "mail.example.com" in result
        # No duplicates
        assert result.count("www.example.com") == 1
        # Wildcard removed
        assert "*.example.com" not in result

    def test_caps_at_max(self):
        from opensleuth.modules.domain import _SUBDOMAIN_MAX
        crt_data = [
            {"name_value": f"sub{i}.example.com"}
            for i in range(_SUBDOMAIN_MAX + 50)
        ]
        session = self._make_session(200, crt_data)
        result = _crtsh_subdomains("example.com", session, 10)
        assert len(result) <= _SUBDOMAIN_MAX

    def test_timeout_returns_empty(self):
        session = MagicMock()
        session.get.side_effect = requests.exceptions.Timeout()
        result = _crtsh_subdomains("example.com", session, 10)
        assert result == []

    def test_invalid_json_returns_empty(self):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        resp.json.side_effect = json.JSONDecodeError("bad json", "", 0)
        session = MagicMock()
        session.get.return_value = resp
        result = _crtsh_subdomains("example.com", session, 10)
        assert result == []


# ---------------------------------------------------------------------------
# run() — integration test
# ---------------------------------------------------------------------------

class TestRun:
    def test_domain_run_returns_expected_keys(self, base_config):
        from opensleuth.modules.domain import run
        with patch("opensleuth.modules.domain._whois_lookup", return_value=None), \
             patch("opensleuth.modules.domain._dns_records", return_value={}), \
             patch("opensleuth.modules.domain._crtsh_subdomains", return_value=["www.example.com"]):
            result = run("example.com", base_config)

        for key in ("target", "target_type", "whois", "dns", "subdomains", "errors"):
            assert key in result
        assert result["target_type"] == "domain"

    def test_ip_run_returns_geo_not_subdomains(self, base_config):
        from opensleuth.modules.domain import run
        with patch("opensleuth.modules.domain._whois_lookup", return_value=None), \
             patch("opensleuth.modules.domain._dns_records", return_value={}), \
             patch("opensleuth.modules.domain._reverse_dns", return_value="dns.google"), \
             patch("opensleuth.modules.domain._geoip",
                   return_value={"country": "US", "city": "Mountain View",
                                 "isp": "Google", "source": "ip-api.com"}):
            result = run("8.8.8.8", base_config)

        assert result["target_type"] == "ip"
        assert result["ptr"] == "dns.google"
        assert result["geo"]["country"] == "US"
        assert result["subdomains"] == []

    def test_errors_collected_not_raised(self, base_config):
        from opensleuth.modules.domain import run
        with patch("opensleuth.modules.domain._whois_lookup",
                   side_effect=RuntimeError("whois broken")), \
             patch("opensleuth.modules.domain._dns_records", return_value={}), \
             patch("opensleuth.modules.domain._crtsh_subdomains", return_value=[]):
            result = run("example.com", base_config)

        assert any("whois" in e.lower() for e in result["errors"])
