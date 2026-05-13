"""OpenSleuth — CLI entry point.

Usage examples::

    # Interactive guided mode (no arguments, or forced with --interactive)
    python -m opensleuth.main
    python -m opensleuth.main --interactive

    # Direct CLI mode
    python -m opensleuth.main username search johndoe --output result.json
    python -m opensleuth.main email search user@example.com --format html --open
    python -m opensleuth.main domain search example.com --format text
    python -m opensleuth.main phone search +15551234567 --format html --output phone.html
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from opensleuth import __version__
from opensleuth.config import load_config
from opensleuth.utils import logger as _oslog
from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Module runners
# ---------------------------------------------------------------------------

def _run_username(query: str, config: dict[str, Any]) -> dict[str, Any]:
    from opensleuth.modules.username import run as _run
    return _run(query, config)


def _run_email(query: str, config: dict[str, Any]) -> dict[str, Any]:
    from opensleuth.modules.email import run as _run
    return _run(query, config)


def _run_domain(query: str, config: dict[str, Any]) -> dict[str, Any]:
    from opensleuth.modules.domain import run as _run
    return _run(query, config)


def _run_phone(query: str, config: dict[str, Any]) -> dict[str, Any]:
    from opensleuth.modules.phone import run as _run
    return _run(query, config)


# ---------------------------------------------------------------------------
# Dispatcher — returns the uniform envelope
# ---------------------------------------------------------------------------

def dispatch(module: str, query: str, config: dict[str, Any]) -> dict[str, Any]:
    """Run *module* against *query* and return the result wrapped in an envelope.

    Envelope shape::

        {
            "module":    str,
            "query":     str,
            "timestamp": str  (ISO-8601 UTC),
            "data":      dict,
        }
    """
    # Built at call time so that test patches of _run_* are picked up.
    _dispatch = {
        "username": _run_username,
        "email":    _run_email,
        "domain":   _run_domain,
        "phone":    _run_phone,
    }
    handler = _dispatch.get(module)
    if handler is None:
        logger.error("Unknown module: %s", module)
        sys.exit(1)

    logger.info("Dispatching query '%s' to module '%s'", query, module)
    data = handler(query, config)

    return {
        "module":    module,
        "query":     query,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data":      data,
    }


# ---------------------------------------------------------------------------
# Console summary  (printed when --output is used so the terminal isn't empty)
# ---------------------------------------------------------------------------

def _print_summary(module: str, query: str, data: dict[str, Any]) -> None:
    """Print a compact summary table to stdout."""
    print(f"\n[OpenSleuth] {module} search: '{query}'")
    print("─" * 52)

    if module == "username":
        found = sum(1 for v in data.values() if v is True)
        errs  = sum(1 for v in data.values() if v is None)
        print(f"  Platforms checked : {len(data)}")
        print(f"  Profiles found    : {found}")
        if errs:
            print(f"  Errors/timeouts   : {errs}")

    elif module == "email":
        print(f"  Validated    : {'yes' if data.get('validated') else 'NO'}")
        print(f"  MX host      : {data.get('mx_host') or 'not found'}")
        breaches: list[str] = data.get("breaches") or []
        preview = f"  ({', '.join(breaches[:3])}{'…' if len(breaches) > 3 else ''})" if breaches else ""
        print(f"  Breaches     : {len(breaches)}{preview}")
        rep = data.get("emailrep") or {}
        print(f"  Reputation   : {rep.get('reputation','n/a')}  "
              f"suspicious={rep.get('suspicious','n/a')}")
        smtp = data.get("smtp_exists")
        print(f"  SMTP check   : "
              f"{('exists' if smtp else 'does not exist') if smtp is not None else 'not checked'}")

    elif module == "domain":
        ttype = data.get("target_type", "?")
        print(f"  Type         : {ttype}")
        w = data.get("whois") or {}
        print(f"  Registrar    : {w.get('registrar') or 'n/a'}")
        print(f"  Expires      : {w.get('expiration_date') or 'n/a'}")
        dns_types = list((data.get("dns") or {}).keys())
        print(f"  DNS types    : {', '.join(dns_types) or 'none'}")
        if ttype == "ip":
            print(f"  PTR          : {data.get('ptr') or 'n/a'}")
            geo = data.get("geo") or {}
            print(f"  Location     : {geo.get('city') or 'n/a'}, {geo.get('country') or 'n/a'}")
        else:
            subs: list[str] = data.get("subdomains") or []
            print(f"  Subdomains   : {len(subs)}")

    elif module == "phone":
        p = data.get("parsed") or {}
        print(f"  E.164        : {p.get('e164') or 'parse failed'}")
        print(f"  Country      : {p.get('country') or 'n/a'} ({p.get('region') or '?'})")
        print(f"  Type         : {p.get('number_type') or 'n/a'}")
        print(f"  Carrier      : {p.get('carrier') or 'n/a'}")
        print(f"  Valid        : {'yes' if p.get('valid') else 'NO'}")
        reviews: list[Any] = data.get("reviews") or []
        cats = ", ".join(r.get("category", "?") for r in reviews[:3])
        print(f"  Reviews      : {len(reviews)}" + (f"  ({cats})" if cats else ""))

    errs_any: list[str] = data.get("errors") or []
    if errs_any:
        print(f"  Warnings     : {len(errs_any)}")

    print("─" * 52 + "\n")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opensleuth",
        description="OpenSleuth — open-source OSINT CLI toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="module", metavar="MODULE")
    subparsers.required = True

    # Shared flags on every subcommand
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--output", "-o",
        metavar="FILE",
        default=None,
        help="Write report to FILE (extension auto-added if omitted)",
    )
    shared.add_argument(
        "--format", "-f",
        choices=["json", "html", "text"],
        default="json",
        help="Output format (default: json)",
    )
    shared.add_argument(
        "--open",
        action="store_true",
        default=False,
        help="Open HTML report in default browser after saving (requires --format html)",
    )
    shared.add_argument(
        "--config",
        metavar="FILE",
        default=None,
        help="Path to a custom config.yaml",
    )

    verbosity = shared.add_mutually_exclusive_group()
    verbosity.add_argument(
        "--verbose",
        action="store_true",
        default=False,
        help="Enable debug-level logging",
    )
    verbosity.add_argument(
        "--quiet",
        action="store_true",
        default=False,
        help="Suppress informational output (warnings and above only)",
    )

    for name, help_text, search_help in [
        ("username", "Search by username across social platforms",    "Username to investigate"),
        ("email",    "Search by e-mail address",                      "E-mail address to investigate"),
        ("domain",   "Gather intelligence on a domain or IP address", "Domain name or IP to investigate"),
        ("phone",    "Search by phone number",                        "Phone number (E.164 preferred)"),
    ]:
        p = subparsers.add_parser(name, help=help_text)
        p_subs = p.add_subparsers(dest="_action", metavar="ACTION")
        p_subs.required = True
        s = p_subs.add_parser("search", parents=[shared], help=f"Run {name} search")
        s.add_argument("search", help=search_help)

    return parser


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _interactive_mode(argv: list[str]) -> None:
    """Start the guided interactive session, honouring any --config flag."""
    config_path: Path | None = None
    for i, arg in enumerate(argv):
        if arg in ("--config",) and i + 1 < len(argv):
            config_path = Path(argv[i + 1])

    config = load_config(config_path)

    from opensleuth.utils.interactive import InteractiveSession
    try:
        InteractiveSession(config).run()
    except KeyboardInterrupt:
        print("\n  Goodbye.", file=sys.stderr)
        sys.exit(0)


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, run the requested module, and render output."""
    # Resolve the effective argument list once so we can inspect it before
    # handing it to argparse (which would reject bare invocations due to
    # required subparsers).
    effective: list[str] = sys.argv[1:] if argv is None else list(argv)

    # --interactive flag or no arguments → guided interactive session
    if not effective or "--interactive" in effective:
        _interactive_mode(effective)
        return

    parser = _build_parser()
    args = parser.parse_args(effective)

    # Apply log level before anything else runs
    if args.verbose:
        _oslog.configure_log_level(logging.DEBUG)
    elif args.quiet:
        _oslog.configure_log_level(logging.WARNING)

    config_path = Path(args.config) if args.config else None
    config = load_config(config_path)

    try:
        # Run the module and get the envelope
        envelope = dispatch(args.module, args.search, config)

        # Lazy import so the rest of the tool works even without the reporter
        from opensleuth.utils.reporter import Reporter
        reporter = Reporter(envelope, fmt=args.format)

        if args.output:
            # Resolve the output path (apply reports dir for bare filenames)
            reports_cfg: dict[str, Any] = config.get("reports", {})
            reports_dir: str | None = reports_cfg.get("default_dir") or None

            saved_path = reporter.save(args.output, reports_dir=reports_dir)
            logger.info("Saved report → %s", saved_path)

            # Always print a short summary to the terminal so it isn't blank
            _print_summary(args.module, args.search, envelope["data"])
            print(f"Report saved → {saved_path}")

            # Optionally open HTML in browser
            if args.open:
                if args.format == "html":
                    import webbrowser
                    webbrowser.open(saved_path.as_uri())
                else:
                    logger.warning("--open has no effect unless --format html is used")
        else:
            # No output file — print directly to stdout
            print(reporter.render())

    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        sys.exit(130)

    except Exception as exc:  # noqa: BLE001
        if args.verbose:
            raise
        logger.error("Fatal error: %s", exc)
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
