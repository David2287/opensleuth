"""Tests for opensleuth.modules.username."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from opensleuth.modules.username import Platform, _check_platform


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _platform(
    name: str = "TestSite",
    url: str = "https://example.com/{username}",
    not_found: list[str] | None = None,
    needs_body: bool = True,
) -> Platform:
    return Platform(
        name=name,
        url_template=url,
        not_found_strings=not_found or [],
        needs_body=needs_body,
    )


def _mock_response(status: int = 200, body: str = "<html>profile</html>") -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status
    resp.text = body
    return resp


# ---------------------------------------------------------------------------
# _check_platform()
# ---------------------------------------------------------------------------

class TestCheckPlatform:
    _headers = {"User-Agent": "test"}

    def test_http_200_clean_body_is_found(self):
        with patch("requests.request", return_value=_mock_response(200)):
            name, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert name == "TestSite"
        assert result is True

    def test_http_404_is_not_found(self):
        with patch("requests.request", return_value=_mock_response(404)):
            name, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert result is False

    def test_http_410_is_not_found(self):
        with patch("requests.request", return_value=_mock_response(410)):
            _, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert result is False

    def test_false_positive_error_string(self):
        """HTTP 200 but body contains 'not found' marker → False."""
        p = _platform(not_found=["Page not found"])
        body = "<html>Page not found</html>"
        with patch("requests.request", return_value=_mock_response(200, body)):
            _, result = _check_platform(p, "nobody", 5, self._headers)
        assert result is False

    def test_error_string_case_insensitive(self):
        p = _platform(not_found=["page not found"])
        body = "<html>PAGE NOT FOUND</html>"
        with patch("requests.request", return_value=_mock_response(200, body)):
            _, result = _check_platform(p, "nobody", 5, self._headers)
        assert result is False

    def test_timeout_returns_none(self):
        with patch("requests.request", side_effect=requests.exceptions.Timeout()):
            _, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert result is None

    def test_connection_error_returns_none(self):
        with patch("requests.request", side_effect=requests.exceptions.ConnectionError()):
            _, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert result is None

    def test_non_2xx_non_404_returns_none(self):
        """E.g. 500 or 403 — inconclusive."""
        with patch("requests.request", return_value=_mock_response(500)):
            _, result = _check_platform(_platform(), "johndoe", 5, self._headers)
        assert result is None

    def test_url_contains_username(self):
        calls = []
        def capture(*args, **kwargs):
            calls.append(kwargs.get("url", args[1] if len(args) > 1 else ""))
            return _mock_response(200)

        with patch("requests.request", side_effect=capture):
            _check_platform(_platform(), "johndoe", 5, self._headers)
        assert "johndoe" in calls[0]

    def test_platform_name_returned_on_success(self):
        p = _platform(name="UniqueTestPlatform")
        with patch("requests.request", return_value=_mock_response(200)):
            name, _ = _check_platform(p, "user", 5, self._headers)
        assert name == "UniqueTestPlatform"


# ---------------------------------------------------------------------------
# run() — integration test (all platforms mocked)
# ---------------------------------------------------------------------------

class TestRun:
    def test_returns_dict_with_all_platforms(self, base_config):
        from opensleuth.modules.username import run, PLATFORMS
        with patch("requests.request", return_value=_mock_response(200)):
            results = run("testuser", base_config)
        assert isinstance(results, dict)
        assert len(results) == len(PLATFORMS)

    def test_strips_leading_at(self, base_config):
        from opensleuth.modules.username import run
        with patch("requests.request", return_value=_mock_response(404)):
            results = run("@johndoe", base_config)
        # Should not raise and should return results
        assert isinstance(results, dict)

    def test_all_found(self, base_config):
        from opensleuth.modules.username import run
        with patch("requests.request", return_value=_mock_response(200)):
            results = run("popular", base_config)
        assert all(v is True for v in results.values())

    def test_all_not_found(self, base_config):
        from opensleuth.modules.username import run
        with patch("requests.request", return_value=_mock_response(404)):
            results = run("nobody_unique_xyz", base_config)
        assert all(v is False for v in results.values())

    def test_timeout_gives_none(self, base_config):
        from opensleuth.modules.username import run
        with patch("requests.request",
                   side_effect=requests.exceptions.Timeout()):
            results = run("somebody", base_config)
        assert all(v is None for v in results.values())
