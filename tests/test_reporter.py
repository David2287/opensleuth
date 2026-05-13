"""Tests for opensleuth.utils.reporter."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from opensleuth.utils.reporter import Reporter, _ISOEncoder, _e


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _envelope(
    module: str = "username",
    query: str = "johndoe",
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "module":    module,
        "query":     query,
        "timestamp": "2024-01-15T12:00:00+00:00",
        "data":      data if data is not None else {},
    }


def _username_data() -> dict[str, Any]:
    return {"GitHub": True, "Twitter": False, "Instagram": None}


def _email_data() -> dict[str, Any]:
    return {
        "validated": True,
        "mx_host": "mx.example.com",
        "breaches": ["Adobe", "LinkedIn"],
        "emailrep": {
            "reputation": "high",
            "suspicious": False,
            "references": 10,
            "disposable": False,
            "free_provider": True,
            "credentials_leaked": False,
            "spam": False,
            "profiles": ["github"],
        },
        "smtp_exists": True,
        "errors": [],
    }


def _domain_data(is_ip: bool = False) -> dict[str, Any]:
    if is_ip:
        return {
            "target": "8.8.8.8",
            "target_type": "ip",
            "whois": None,
            "dns": {"A": ["8.8.8.8"]},
            "ptr": "dns.google",
            "geo": {"country": "US", "city": "Mountain View", "isp": "Google"},
            "subdomains": [],
            "errors": [],
        }
    return {
        "target": "example.com",
        "target_type": "domain",
        "whois": {
            "registrar": "IANA",
            "creation_date": "2000-01-01",
            "expiration_date": "2030-01-01",
            "name_servers": ["ns1.example.com"],
        },
        "dns": {"A": ["93.184.216.34"], "MX": ["mail.example.com"]},
        "subdomains": ["www.example.com", "mail.example.com"],
        "errors": [],
    }


def _phone_data() -> dict[str, Any]:
    return {
        "input": "+79001234567",
        "parsed": {
            "e164": "+79001234567",
            "international": "+7 900 123-45-67",
            "national": "8 900 123-45-67",
            "country": "Russia",
            "region": "RU",
            "number_type": "MOBILE",
            "carrier": "MegaFon",
            "geo_description": "",
            "timezones": ["Europe/Moscow"],
            "valid": True,
            "country_code": 7,
        },
        "numverify": None,
        "reviews": [],
        "messengers": {
            "whatsapp": "https://wa.me/79001234567",
            "telegram": "https://t.me/+79001234567",
        },
        "errors": [],
    }


# ---------------------------------------------------------------------------
# _ISOEncoder
# ---------------------------------------------------------------------------

class TestISOEncoder:
    def test_encodes_datetime(self):
        dt = datetime(2024, 1, 15, 12, 0, 0)
        result = json.dumps({"ts": dt}, cls=_ISOEncoder)
        assert "2024-01-15" in result

    def test_encodes_date(self):
        from datetime import date
        d = date(2024, 1, 15)
        result = json.dumps({"d": d}, cls=_ISOEncoder)
        assert "2024-01-15" in result

    def test_normal_types_unchanged(self):
        data = {"a": 1, "b": "hello", "c": True, "d": None}
        result = json.loads(json.dumps(data, cls=_ISOEncoder))
        assert result == data

    def test_non_serialisable_raises(self):
        with pytest.raises(TypeError):
            json.dumps({"x": object()}, cls=_ISOEncoder)


# ---------------------------------------------------------------------------
# _e() — HTML escape helper
# ---------------------------------------------------------------------------

class TestHTMLEscape:
    def test_escapes_lt_gt(self):
        assert "&lt;" in _e("<script>")
        assert "&gt;" in _e("</script>")

    def test_escapes_ampersand(self):
        assert "&amp;" in _e("A&B")

    def test_none_becomes_empty_string(self):
        assert _e(None) == ""

    def test_integer_to_string(self):
        assert _e(42) == "42"


# ---------------------------------------------------------------------------
# Reporter.to_json()
# ---------------------------------------------------------------------------

class TestToJSON:
    def test_valid_json(self):
        r = Reporter(_envelope())
        parsed = json.loads(r.to_json())
        assert parsed["module"] == "username"

    def test_contains_all_envelope_keys(self):
        r = Reporter(_envelope())
        parsed = json.loads(r.to_json())
        for key in ("module", "query", "timestamp", "data"):
            assert key in parsed

    def test_datetime_serialised(self):
        env = _envelope(data={"ts": datetime(2024, 1, 15, 12, 0, 0)})
        r = Reporter(env)
        # Should not raise
        json.loads(r.to_json())

    def test_indented(self):
        r = Reporter(_envelope())
        output = r.to_json()
        assert "\n" in output


# ---------------------------------------------------------------------------
# Reporter.to_text()
# ---------------------------------------------------------------------------

class TestToText:
    def test_header_contains_module(self):
        r = Reporter(_envelope("email", "user@example.com", _email_data()), fmt="text")
        out = r.to_text()
        assert "EMAIL" in out

    def test_header_contains_query(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="text")
        out = r.to_text()
        assert "johndoe" in out

    def test_header_banner(self):
        r = Reporter(_envelope(), fmt="text")
        out = r.to_text()
        assert "=" * 10 in out

    def test_username_shows_found(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="text")
        out = r.to_text()
        assert "FOUND" in out
        assert "NOT FOUND" in out

    def test_email_shows_validated(self):
        r = Reporter(_envelope("email", "u@e.com", _email_data()), fmt="text")
        out = r.to_text()
        assert "Validated" in out
        assert "yes" in out

    def test_email_shows_breaches(self):
        r = Reporter(_envelope("email", "u@e.com", _email_data()), fmt="text")
        out = r.to_text()
        assert "Adobe" in out
        assert "LinkedIn" in out

    def test_domain_shows_registrar(self):
        r = Reporter(_envelope("domain", "example.com", _domain_data()), fmt="text")
        out = r.to_text()
        assert "IANA" in out

    def test_phone_shows_e164(self):
        r = Reporter(_envelope("phone", "+79001234567", _phone_data()), fmt="text")
        out = r.to_text()
        assert "+79001234567" in out

    def test_unknown_module_falls_back_to_json(self):
        env = _envelope("unknown_module", "x", {"key": "value"})
        r = Reporter(env, fmt="text")
        out = r.to_text()
        assert "key" in out


# ---------------------------------------------------------------------------
# Reporter.to_html()
# ---------------------------------------------------------------------------

class TestToHTML:
    def test_contains_doctype(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="html")
        out = r.to_html()
        assert "<!doctype html>" in out.lower()

    def test_bootstrap_cdn_link(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="html")
        out = r.to_html()
        assert "bootstrap" in out.lower()
        assert "cdn.jsdelivr.net" in out

    def test_query_in_title(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="html")
        out = r.to_html()
        assert "johndoe" in out

    def test_xss_in_query_escaped(self):
        r = Reporter(_envelope("username", "<script>alert(1)</script>", {}), fmt="html")
        out = r.to_html()
        assert "<script>" not in out
        assert "&lt;script&gt;" in out

    def test_username_html_has_platform_table(self):
        r = Reporter(_envelope("username", "johndoe", _username_data()), fmt="html")
        out = r.to_html()
        assert "GitHub" in out
        assert "Twitter" in out

    def test_email_html_has_breach_section(self):
        r = Reporter(_envelope("email", "u@e.com", _email_data()), fmt="html")
        out = r.to_html()
        assert "Adobe" in out
        assert "LinkedIn" in out

    def test_email_html_has_emailrep_section(self):
        r = Reporter(_envelope("email", "u@e.com", _email_data()), fmt="html")
        out = r.to_html()
        assert "high" in out  # reputation

    def test_domain_html_shows_registrar(self):
        r = Reporter(_envelope("domain", "example.com", _domain_data()), fmt="html")
        out = r.to_html()
        assert "IANA" in out

    def test_domain_ip_shows_geo(self):
        r = Reporter(_envelope("domain", "8.8.8.8", _domain_data(is_ip=True)), fmt="html")
        out = r.to_html()
        assert "dns.google" in out
        assert "Mountain View" in out

    def test_phone_html_shows_carrier(self):
        r = Reporter(_envelope("phone", "+79001234567", _phone_data()), fmt="html")
        out = r.to_html()
        assert "MegaFon" in out

    def test_phone_html_has_messenger_links(self):
        r = Reporter(_envelope("phone", "+79001234567", _phone_data()), fmt="html")
        out = r.to_html()
        assert "wa.me" in out

    def test_unknown_module_generic_card(self):
        r = Reporter(_envelope("foobar", "x", {"custom": "value"}), fmt="html")
        out = r.to_html()
        assert "custom" in out


# ---------------------------------------------------------------------------
# Reporter.render()
# ---------------------------------------------------------------------------

class TestRender:
    def test_render_json_default(self):
        r = Reporter(_envelope())
        out = r.render()
        json.loads(out)  # must be valid JSON

    def test_render_text(self):
        r = Reporter(_envelope(), fmt="text")
        out = r.render()
        assert "=" in out

    def test_render_html(self):
        r = Reporter(_envelope(), fmt="html")
        out = r.render()
        assert "<html" in out.lower()

    def test_render_unknown_fmt_falls_back_to_json(self):
        r = Reporter(_envelope(), fmt="csv")
        out = r.render()
        json.loads(out)


# ---------------------------------------------------------------------------
# Reporter.save()
# ---------------------------------------------------------------------------

class TestSave:
    def test_creates_file(self, tmp_path):
        r = Reporter(_envelope(), fmt="json")
        dest = r.save(tmp_path / "report.json")
        assert dest.exists()

    def test_auto_extension_json(self, tmp_path):
        r = Reporter(_envelope(), fmt="json")
        dest = r.save(tmp_path / "report")
        assert dest.suffix == ".json"

    def test_auto_extension_html(self, tmp_path):
        r = Reporter(_envelope(), fmt="html")
        dest = r.save(tmp_path / "report")
        assert dest.suffix == ".html"

    def test_auto_extension_text(self, tmp_path):
        r = Reporter(_envelope(), fmt="text")
        dest = r.save(tmp_path / "report")
        assert dest.suffix == ".txt"

    def test_reports_dir_applied_for_bare_filename(self, tmp_path):
        r = Reporter(_envelope(), fmt="json")
        dest = r.save("report.json", reports_dir=str(tmp_path))
        assert dest.parent == tmp_path.resolve()

    def test_reports_dir_not_applied_when_path_has_parent(self, tmp_path):
        sub = tmp_path / "sub"
        sub.mkdir()
        r = Reporter(_envelope(), fmt="json")
        dest = r.save(sub / "report.json", reports_dir=str(tmp_path / "other"))
        assert dest.parent == sub.resolve()

    def test_creates_parent_dirs(self, tmp_path):
        r = Reporter(_envelope(), fmt="json")
        dest = r.save(tmp_path / "a" / "b" / "c" / "report.json")
        assert dest.exists()

    def test_file_content_is_valid_json(self, tmp_path):
        r = Reporter(_envelope(data={"ok": True}), fmt="json")
        dest = r.save(tmp_path / "out.json")
        json.loads(dest.read_text(encoding="utf-8"))

    def test_returns_absolute_path(self, tmp_path):
        r = Reporter(_envelope(), fmt="json")
        dest = r.save(tmp_path / "report.json")
        assert dest.is_absolute()
