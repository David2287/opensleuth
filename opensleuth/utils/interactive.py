"""OpenSleuth — guided interactive console session.

Launched automatically when the tool is invoked with no arguments, or
explicitly with the ``--interactive`` flag.

All module logic is delegated to the same ``dispatch()`` function used by the
normal CLI — no duplication.
"""

from __future__ import annotations

import logging
import sys
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any

from opensleuth import __version__

# ---------------------------------------------------------------------------
# Terminal colour helpers
# ---------------------------------------------------------------------------
# Use ANSI escape codes directly.  On Windows 10+ (and Windows 11) the
# virtual-terminal sequences are enabled automatically; colorama is used when
# available to ensure compatibility with older Windows terminals.

try:
    import colorama  # type: ignore
    colorama.init(autoreset=False)
except ImportError:
    pass

_USE_COLOR: bool = sys.stdout.isatty()


def _c(text: str, *codes: str) -> str:
    """Wrap *text* in ANSI *codes* and append a reset, if colour is enabled."""
    if not _USE_COLOR or not codes:
        return text
    return "".join(codes) + text + _R


_R  = "\033[0m"
_BD = "\033[1m"
_DM = "\033[2m"
_RD = "\033[91m"
_GR = "\033[92m"
_YL = "\033[93m"
_BL = "\033[94m"
_MG = "\033[95m"
_CY = "\033[96m"


def _hr(char: str = "─", width: int = 62, colour: str = _DM) -> str:
    return _c(char * width, colour)


# ---------------------------------------------------------------------------
# InteractiveSession
# ---------------------------------------------------------------------------

class InteractiveSession:
    """Drive a full guided search session in the terminal.

    Args:
        config: The loaded config dict (same shape as ``load_config()`` returns).
    """

    _MODULES: list[tuple[str, str, str]] = [
        ("username", "Username",    "Search across 17 social platforms"),
        ("email",    "Email",       "Breaches · reputation · MX validation"),
        ("domain",   "Domain / IP", "WHOIS · DNS · crt.sh subdomains · GeoIP"),
        ("phone",    "Phone",       "Parsing · carrier · WhoCallsMe reviews"),
    ]

    def __init__(self, config: dict[str, Any]) -> None:
        self._config = config
        self._suppress_console_log()

    # ------------------------------------------------------------------
    # Logging — keep INFO going to the file, silence the console handler
    # ------------------------------------------------------------------

    @staticmethod
    def _suppress_console_log() -> None:
        """Reduce console noise during the interactive session.

        The file handler continues receiving INFO-level records so that the
        full log is preserved for later review.
        """
        root = logging.getLogger("opensleuth")
        for handler in root.handlers:
            if isinstance(handler, logging.FileHandler):
                continue
            if isinstance(handler, logging.StreamHandler):
                handler.setLevel(logging.WARNING)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Start the interactive loop; returns when the user chooses Exit."""
        self._banner()
        while True:
            try:
                module = self._menu()
                if module is None:
                    self._goodbye()
                    return

                query = self._prompt_query(module)
                envelope = self._run_module(module, query)
                if envelope is None:
                    continue  # aborted mid-search

                self._display_results(module, envelope["data"])
                self._save_prompt(envelope)

                print()
                again = self._ask("Run another search?", ["y", "n"], default="y")
                if again != "y":
                    self._goodbye()
                    return

            except KeyboardInterrupt:
                self._goodbye()
                return

    # ------------------------------------------------------------------
    # Banner
    # ------------------------------------------------------------------

    def _banner(self) -> None:
        logo_lines = [
            r"   ___                  ___  _           _   _    ",
            r"  / _ \ _ __  ___ _ _ / __|| | ___  _ _| |_| |_  ",
            r" | (_) | '_ \/ -_) ' \\__ \| |/ -_)| || |  _| ' \ ",
            r"  \___/| .__/\___|_||_|___/|_|\___||_,_|\__|_||_|",
            r"       |_|                                         ",
        ]
        print()
        for line in logo_lines:
            print(_c(line, _CY, _BD))
        print(
            _c(f"  Open-Source Intelligence Toolkit", _DM)
            + "  "
            + _c(f"v{__version__}", _DM)
        )
        print()

    # ------------------------------------------------------------------
    # Main menu
    # ------------------------------------------------------------------

    def _menu(self) -> str | None:
        """Display the main menu; return the chosen module key, or None for Exit."""
        print(_hr())
        print(_c("  What would you like to investigate?", _BD))
        print()
        for idx, (key, label, desc) in enumerate(self._MODULES, 1):
            num   = _c(f"  {idx}", _CY, _BD)
            lbl   = _c(f"  {label:<14}", _BD)
            dsc   = _c(desc, _DM)
            print(f"{num}{lbl}  {dsc}")
        print(f"  {_c('5', _YL, _BD)}  {_c('Exit', _BD)}")
        print()

        while True:
            raw = self._prompt_raw("Choice [1-5]").strip()
            if raw in ("5", "exit", "q", "quit", ""):
                return None
            if raw.isdigit() and 1 <= int(raw) <= 4:
                return self._MODULES[int(raw) - 1][0]
            self._warn("Please enter a number between 1 and 5.")

    # ------------------------------------------------------------------
    # Query prompting & per-module validation
    # ------------------------------------------------------------------

    _LABELS: dict[str, str] = {
        "username": "Username",
        "email":    "Email address",
        "domain":   "Domain or IP",
        "phone":    "Phone number",
    }
    _HINTS: dict[str, str] = {
        "username": "leading @ is stripped automatically",
        "email":    "standard format:  user@example.com",
        "domain":   "bare hostname (example.com) or IPv4/IPv6 address",
        "phone":    "E.164 recommended (+12025550100) — or local with region in config",
    }

    def _prompt_query(self, module: str) -> str:
        print()
        print(_c(f"  ── {self._LABELS[module]} Search ──", _BD))
        print(_c(f"     {self._HINTS[module]}", _DM))
        print()

        while True:
            raw = self._prompt_raw("Search target").strip()
            error = self._validate(module, raw)
            if error is None:
                return raw
            self._warn(error)

    @staticmethod
    def _validate(module: str, value: str) -> str | None:
        """Return a human-readable error, or None when the value is acceptable."""
        if not value:
            return "Search target cannot be empty."

        if module == "username":
            stripped = value.lstrip("@")
            if not stripped:
                return "Username cannot be just '@'."
            if " " in stripped:
                return "Username cannot contain spaces."

        elif module == "email":
            # Re-use the pure validation from the email module
            from opensleuth.modules.email import _validate_format
            if not _validate_format(value):
                return "That doesn't look like a valid e-mail address (expected user@domain.tld)."

        elif module == "domain":
            if " " in value:
                return "Domain or IP address cannot contain spaces."
            if not value.replace(".", "").replace(":", "").replace("-", "").replace("_", ""):
                return "That doesn't look like a valid domain or IP."

        elif module == "phone":
            digits = value.lstrip("+").replace(" ", "").replace("-", "").replace("(", "").replace(")", "")
            if not digits.isdigit():
                return "Phone number should contain only digits (optionally preceded by '+')."
            if len(digits) < 7:
                return "Phone number looks too short (minimum 7 digits)."

        return None

    # ------------------------------------------------------------------
    # Run the module via the shared dispatcher
    # ------------------------------------------------------------------

    def _run_module(self, module: str, query: str) -> dict[str, Any] | None:
        from opensleuth.main import dispatch

        print()
        print(
            _c("  Searching", _CY)
            + _c(f" {query}", _CY, _BD)
            + _c(" …  (Ctrl+C to abort)", _DM)
        )
        print(_hr("·", colour=_DM))

        try:
            envelope = dispatch(module, query, self._config)
        except KeyboardInterrupt:
            print()
            self._warn("Search aborted.")
            return None

        print(_hr("·", colour=_DM))
        return envelope

    # ------------------------------------------------------------------
    # Rich result display
    # ------------------------------------------------------------------

    def _display_results(self, module: str, data: dict[str, Any]) -> None:
        print()
        print(_c("  ── Results ──", _BD))
        print()
        {
            "username": self._show_username,
            "email":    self._show_email,
            "domain":   self._show_domain,
            "phone":    self._show_phone,
        }[module](data)

        errors: list[str] = data.get("errors") or []
        if errors:
            print()
            print(_c("  Warnings:", _YL, _BD))
            for msg in errors:
                print(f"    {_c('!', _YL)}  {msg}")

    def _show_username(self, data: dict[str, Any]) -> None:
        found   = sorted(k for k, v in data.items() if v is True)
        absent  = sorted(k for k, v in data.items() if v is False)
        unknown = sorted(k for k, v in data.items() if v is None)

        col = max((len(k) for k in data), default=12) + 2
        print(_c(f"  {'Platform':<{col}}  Status", _BD))
        print(_c("  " + "─" * (col + 14), _DM))

        for name in found:
            print(f"  {name:<{col}}  {_c('✓  FOUND', _GR, _BD)}")
        for name in absent:
            print(f"  {name:<{col}}  {_c('✗  not found', _DM)}")
        for name in unknown:
            print(f"  {name:<{col}}  {_c('?  error/timeout', _YL)}")

        print()
        print(f"  Platforms checked : {_c(str(len(data)), _BD)}")
        print(f"  Profiles found    : {_c(str(len(found)), _GR, _BD)}")
        if unknown:
            print(f"  Errors/timeouts   : {_c(str(len(unknown)), _YL)}")

    def _show_email(self, data: dict[str, Any]) -> None:
        valid = data.get("validated")
        ok    = _c("yes", _GR, _BD)
        nok   = _c("NO",  _RD, _BD)
        print(f"  Format valid   :  {ok if valid else nok}")

        mx = data.get("mx_host")
        print(f"  MX host        :  {_c(mx, _BD) if mx else _c('not found', _DM)}")

        breaches: list[str] = data.get("breaches") or []
        if breaches:
            print(f"  Breaches       :  {_c(str(len(breaches)), _RD, _BD)}")
            for b in breaches[:6]:
                print(f"    {_c('•', _RD)}  {b}")
            if len(breaches) > 6:
                print(f"    {_c(f'… and {len(breaches) - 6} more', _DM)}")
        else:
            print(f"  Breaches       :  {_c('none found  /  check skipped', _DM)}")

        rep = data.get("emailrep") or {}
        if rep:
            rep_str = str(rep.get("reputation", "n/a"))
            rep_col = {"high": _GR, "medium": _YL, "low": _RD}.get(rep_str.lower(), _DM)
            susp    = rep.get("suspicious")
            print(
                f"  Reputation     :  {_c(rep_str, rep_col, _BD)}"
                f"   suspicious={_c('yes', _RD) if susp else _c('no', _DM)}"
            )
            profiles: list[str] = rep.get("profiles") or []
            if profiles:
                print(f"  Profiles       :  {', '.join(profiles)}")
        else:
            print(f"  emailrep       :  {_c('n/a', _DM)}")

        smtp = data.get("smtp_exists")
        smtp_txt = {
            True:  _c("exists",         _GR),
            False: _c("does not exist", _RD),
            None:  _c("not checked",    _DM),
        }[smtp]
        print(f"  SMTP probe     :  {smtp_txt}")

    def _show_domain(self, data: dict[str, Any]) -> None:
        ttype = data.get("target_type", "?")
        tcolour = _CY if ttype == "domain" else _BL
        print(f"  Target type    :  {_c(ttype, tcolour, _BD)}")

        w = data.get("whois") or {}
        reg = w.get("registrar")
        print(f"  Registrar      :  {_c(reg, _BD) if reg else _c('n/a', _DM)}")
        print(f"  Expires        :  {w.get('expiration_date') or _c('n/a', _DM)}")

        dns: dict[str, list[str]] = data.get("dns") or {}
        if dns:
            print(f"  DNS types      :  {_c(', '.join(dns.keys()), _CY)}")
            for rtype, vals in dns.items():
                for v in vals[:3]:
                    print(f"    {_c(f'{rtype:<6}', _BD)}  {v}")
                if len(vals) > 3:
                    print(f"    {_c(f'… +{len(vals) - 3} more', _DM)}")
        else:
            print(f"  DNS records    :  {_c('none', _DM)}")

        if ttype == "ip":
            ptr = data.get("ptr")
            print(f"  PTR hostname   :  {_c(ptr, _BD) if ptr else _c('none', _DM)}")
            geo = data.get("geo") or {}
            if geo:
                city    = geo.get("city") or "?"
                country = geo.get("country") or "?"
                isp     = geo.get("isp") or geo.get("org") or "n/a"
                print(f"  Location       :  {city}, {country}")
                print(f"  ISP            :  {isp}")
        else:
            subs: list[str] = data.get("subdomains") or []
            sub_preview = (
                f"  ({', '.join(subs[:3])}{'…' if len(subs) > 3 else ''})"
                if subs else ""
            )
            print(f"  Subdomains     :  {_c(str(len(subs)), _BD)}{sub_preview}")

    def _show_phone(self, data: dict[str, Any]) -> None:
        p = data.get("parsed") or {}

        valid = p.get("valid")
        print(f"  Valid          :  {_c('yes', _GR, _BD) if valid else _c('NO', _RD, _BD)}")
        print(f"  E.164          :  {_c(p.get('e164', 'parse failed'), _BD)}")
        print(f"  International  :  {p.get('international', 'n/a')}")
        print(f"  Country        :  {p.get('country') or 'n/a'}  ({p.get('region') or '?'})")

        ntype = p.get("number_type", "n/a")
        type_col = {"MOBILE": _GR, "FIXED_LINE": _CY, "VOIP": _BL}.get(ntype, _DM)
        print(f"  Line type      :  {_c(ntype, type_col)}")

        carrier = p.get("carrier")
        print(f"  Carrier        :  {_c(carrier, _BD) if carrier else _c('n/a', _DM)}")

        tz = p.get("timezones") or []
        if tz:
            print(f"  Timezones      :  {', '.join(tz)}")

        nv = data.get("numverify") or {}
        if nv:
            print(f"  numverify      :  {nv.get('carrier') or 'n/a'}  /{nv.get('line_type') or 'n/a'}/")

        reviews: list[dict[str, Any]] = data.get("reviews") or []
        if reviews:
            print(f"  Reviews        :  {_c(str(len(reviews)), _BD)}")
            for r in reviews[:3]:
                cat     = r.get("category", "?")
                cat_col = _RD if cat in ("spam", "fraud/scam") else _YL
                snippet = (r.get("text") or "")[:60]
                print(f"    {_c(f'[{cat}]', cat_col)}  {snippet}")
        else:
            print(f"  Reviews        :  {_c('none found', _DM)}")

        messengers: dict[str, str] = data.get("messengers") or {}
        if messengers:
            print(f"  Messengers     :  {', '.join(messengers.keys())}")
            for plat, url in messengers.items():
                print(f"    {_c(plat, _DM):<14}  {url}")

    # ------------------------------------------------------------------
    # Save / browser prompt
    # ------------------------------------------------------------------

    def _save_prompt(self, envelope: dict[str, Any]) -> None:
        print()
        save = self._ask("Save full report?", ["y", "n"], default="n")
        if save != "y":
            return

        fmt = self._ask("Output format", ["json", "html", "text"], default="json")

        # Build a sensible default filename
        safe_q = (
            envelope["query"][:24]
            .replace("/", "_").replace("\\", "_")
            .replace("@", "").replace("+", "").replace(" ", "_")
        )
        ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"opensleuth_{envelope['module']}_{safe_q}_{ts}"

        raw_path = self._prompt_raw(
            f"Filename  (Enter = {default_name})"
        ).strip()
        if not raw_path:
            raw_path = default_name

        from opensleuth.utils.reporter import Reporter
        reporter = Reporter(envelope, fmt=fmt)

        reports_cfg: dict[str, Any] = self._config.get("reports", {})
        reports_dir: str | None = reports_cfg.get("default_dir") or None
        saved = reporter.save(raw_path, reports_dir=reports_dir)

        print(f"\n  {_c('✓', _GR, _BD)}  Report saved → {_c(str(saved), _BD)}")

        if fmt == "html":
            open_it = self._ask("Open in browser?", ["y", "n"], default="y")
            if open_it == "y":
                webbrowser.open(saved.as_uri())

    # ------------------------------------------------------------------
    # Exit message
    # ------------------------------------------------------------------

    def _goodbye(self) -> None:
        print()
        print(_c("  Goodbye.", _DM))
        print()

    # ------------------------------------------------------------------
    # Low-level I/O primitives
    # ------------------------------------------------------------------

    @staticmethod
    def _prompt_raw(label: str) -> str:
        """Read one line from stdin; return empty string on EOF."""
        try:
            return input(f"  {_c('›', _CY, _BD)} {_c(label, _BD)}: ")
        except EOFError:
            return ""

    @staticmethod
    def _warn(msg: str) -> None:
        print(f"  {_c('!', _YL, _BD)}  {msg}")

    def _ask(self, label: str, choices: list[str], default: str = "") -> str:
        """Prompt with a set of choices; accept abbreviations and Enter=default."""
        parts = []
        for c in choices:
            parts.append(_c(c.upper(), _BD) if c == default else c)
        choices_str = "/".join(parts)
        prompt = f"  {_c('›', _CY, _BD)} {_c(label, _BD)} [{choices_str}]: "

        while True:
            try:
                raw = input(prompt).strip().lower()
            except EOFError:
                return default

            if not raw:
                return default
            if raw in choices:
                return raw
            # Accept first letter of any choice
            for c in choices:
                if c.startswith(raw):
                    return c
            self._warn(f"Please enter one of: {', '.join(choices)}")
