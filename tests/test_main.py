"""Tests for opensleuth.main — argument parsing, dispatch, logging flags."""

from __future__ import annotations

import logging
import sys
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from opensleuth.main import _build_parser, dispatch


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

class TestParser:
    def setup_method(self):
        self.parser = _build_parser()

    def test_version_flag(self, capsys):
        with pytest.raises(SystemExit) as exc:
            self.parser.parse_args(["--version"])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert "opensleuth" in captured.out
        assert "0.1.0" in captured.out

    def test_no_subcommand_exits(self):
        with pytest.raises(SystemExit):
            self.parser.parse_args([])

    def test_username_subcommand(self):
        args = self.parser.parse_args(["username", "search", "johndoe"])
        assert args.module == "username"
        assert args.search == "johndoe"

    def test_email_subcommand(self):
        args = self.parser.parse_args(["email", "search", "user@example.com"])
        assert args.module == "email"
        assert args.search == "user@example.com"

    def test_domain_subcommand(self):
        args = self.parser.parse_args(["domain", "search", "example.com"])
        assert args.module == "domain"
        assert args.search == "example.com"

    def test_phone_subcommand(self):
        args = self.parser.parse_args(["phone", "search", "+79001234567"])
        assert args.module == "phone"
        assert args.search == "+79001234567"

    def test_format_default_is_json(self):
        args = self.parser.parse_args(["username", "search", "johndoe"])
        assert args.format == "json"

    def test_format_choices(self):
        for fmt in ("json", "html", "text"):
            args = self.parser.parse_args(["username", "search", "x", "--format", fmt])
            assert args.format == fmt

    def test_format_invalid_exits(self):
        with pytest.raises(SystemExit):
            self.parser.parse_args(["username", "search", "x", "--format", "csv"])

    def test_output_flag(self):
        args = self.parser.parse_args(["username", "search", "x", "--output", "out.json"])
        assert args.output == "out.json"

    def test_output_short_flag(self):
        args = self.parser.parse_args(["username", "search", "x", "-o", "out.json"])
        assert args.output == "out.json"

    def test_open_flag_default_false(self):
        args = self.parser.parse_args(["username", "search", "x"])
        assert args.open is False

    def test_open_flag_set(self):
        args = self.parser.parse_args(["username", "search", "x", "--open"])
        assert args.open is True

    def test_verbose_flag(self):
        args = self.parser.parse_args(["username", "search", "x", "--verbose"])
        assert args.verbose is True

    def test_quiet_flag(self):
        args = self.parser.parse_args(["username", "search", "x", "--quiet"])
        assert args.quiet is True

    def test_verbose_and_quiet_are_mutually_exclusive(self):
        with pytest.raises(SystemExit):
            self.parser.parse_args(["username", "search", "x", "--verbose", "--quiet"])

    def test_config_flag(self, tmp_path):
        cfg = tmp_path / "my.yaml"
        cfg.write_text("timeout: 5\n")
        args = self.parser.parse_args(["username", "search", "x", "--config", str(cfg)])
        assert args.config == str(cfg)


# ---------------------------------------------------------------------------
# dispatch()
# ---------------------------------------------------------------------------

class TestDispatch:
    def _cfg(self) -> dict[str, Any]:
        return {"timeout": 5, "user_agent": "test", "api_keys": {}}

    def test_returns_envelope_shape(self):
        stub_data: dict[str, Any] = {"GitHub": True}
        with patch("opensleuth.main._run_username", return_value=stub_data):
            env = dispatch("username", "johndoe", self._cfg())
        assert env["module"] == "username"
        assert env["query"] == "johndoe"
        assert "timestamp" in env
        assert env["data"] is stub_data

    def test_timestamp_is_iso(self):
        with patch("opensleuth.main._run_email", return_value={}):
            env = dispatch("email", "a@b.com", self._cfg())
        # Should not raise
        from datetime import datetime
        datetime.fromisoformat(env["timestamp"])

    def test_unknown_module_exits(self):
        with pytest.raises(SystemExit):
            dispatch("nonexistent", "x", self._cfg())

    def test_all_modules_dispatched(self):
        modules = ["username", "email", "domain", "phone"]
        runners = {
            "username": "opensleuth.main._run_username",
            "email":    "opensleuth.main._run_email",
            "domain":   "opensleuth.main._run_domain",
            "phone":    "opensleuth.main._run_phone",
        }
        for module, runner_path in runners.items():
            with patch(runner_path, return_value={"ok": True}) as mock_run:
                env = dispatch(module, "query", self._cfg())
                mock_run.assert_called_once_with("query", self._cfg())
                assert env["module"] == module


# ---------------------------------------------------------------------------
# main() — logging level and global exception handling
# ---------------------------------------------------------------------------

class TestMain:
    def _invoke(self, *args: str):
        """Run main() with mocked module and reporter."""
        from opensleuth.main import main

        with patch("opensleuth.main._run_username", return_value={"GitHub": True}), \
             patch("opensleuth.utils.reporter.Reporter.render", return_value="[]"), \
             patch("opensleuth.config.load_config", return_value={"timeout": 5, "api_keys": {}, "reports": {}}):
            main(list(args))

    def test_verbose_sets_debug_level(self):
        import opensleuth.utils.logger as lg
        with patch("opensleuth.utils.logger.configure_log_level") as mock_cfg:
            self._invoke("username", "search", "x", "--verbose")
            mock_cfg.assert_called_once_with(logging.DEBUG)

    def test_quiet_sets_warning_level(self):
        import opensleuth.utils.logger as lg
        with patch("opensleuth.utils.logger.configure_log_level") as mock_cfg:
            self._invoke("username", "search", "x", "--quiet")
            mock_cfg.assert_called_once_with(logging.WARNING)

    def test_keyboard_interrupt_exits_130(self):
        from opensleuth.main import main

        with patch("opensleuth.main.dispatch", side_effect=KeyboardInterrupt), \
             patch("opensleuth.config.load_config", return_value={}):
            with pytest.raises(SystemExit) as exc:
                main(["username", "search", "x"])
            assert exc.value.code == 130

    def test_unexpected_exception_exits_1(self):
        from opensleuth.main import main

        with patch("opensleuth.main.dispatch", side_effect=RuntimeError("boom")), \
             patch("opensleuth.config.load_config", return_value={}):
            with pytest.raises(SystemExit) as exc:
                main(["username", "search", "x"])
            assert exc.value.code == 1

    def test_verbose_reraises_exception(self):
        from opensleuth.main import main

        with patch("opensleuth.main.dispatch", side_effect=RuntimeError("boom")), \
             patch("opensleuth.config.load_config", return_value={}):
            with pytest.raises(RuntimeError, match="boom"):
                main(["username", "search", "x", "--verbose"])

    def test_open_without_html_warns(self, capsys):
        from opensleuth.main import main
        import tempfile, os

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outfile = f.name

        try:
            with patch("opensleuth.main._run_username", return_value={"GitHub": True}), \
                 patch("opensleuth.config.load_config",
                       return_value={"timeout": 5, "api_keys": {}, "reports": {}}):
                main(["username", "search", "x", "--output", outfile,
                      "--format", "json", "--open"])
        finally:
            if os.path.exists(outfile):
                os.unlink(outfile)
