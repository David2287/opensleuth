"""OpenSleuth report renderer.

``Reporter`` accepts the standard result envelope produced by ``main.dispatch()``
and renders it as JSON, Bootstrap-5 HTML, or plain text.

Envelope shape expected by this class::

    {
        "module":    "username" | "email" | "domain" | "phone",
        "query":     str,
        "timestamp": str  (ISO-8601),
        "data":      dict  (module-specific payload),
    }
"""

from __future__ import annotations

import html as _html_lib
import json
from datetime import date, datetime
from pathlib import Path
from typing import Any

from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# JSON encoder — converts datetime/date to ISO strings
# ---------------------------------------------------------------------------

class _ISOEncoder(json.JSONEncoder):
    def default(self, obj: Any) -> Any:
        if isinstance(obj, (datetime, date)):
            return obj.isoformat()
        return super().default(obj)


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------

_BS5_CSS = (
    '<link rel="stylesheet" '
    'href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">'
)


def _e(value: Any) -> str:
    """Return *value* HTML-escaped as a string."""
    return _html_lib.escape(str(value) if value is not None else "")


def _badge(text: str, colour: str = "secondary") -> str:
    return f"<span class='badge bg-{colour}'>{_e(text)}</span>"


def _bool_badge(value: bool | None, true_label: str = "Yes", false_label: str = "No") -> str:
    if value is True:
        return _badge(true_label, "success")
    if value is False:
        return _badge(false_label, "secondary")
    return _badge("n/a", "light text-dark")


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------

class Reporter:
    """Render an OpenSleuth result envelope in JSON, HTML, or plain text.

    Args:
        envelope: Dict with keys ``module``, ``query``, ``timestamp``, ``data``.
        fmt:      ``"json"``, ``"html"``, or ``"text"``.
    """

    def __init__(self, envelope: dict[str, Any], fmt: str = "json") -> None:
        self.module: str = envelope.get("module", "unknown")
        self.query: str = envelope.get("query", "")
        self.timestamp: str = envelope.get("timestamp", "")
        self.data: dict[str, Any] = envelope.get("data", {})
        self.fmt = fmt
        self._envelope = envelope

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def render(self) -> str:
        """Return the complete report as a string."""
        dispatch = {"json": self.to_json, "html": self.to_html, "text": self.to_text}
        return dispatch.get(self.fmt, self.to_json)()

    def to_json(self) -> str:
        """Serialise the full envelope to indented JSON with ISO-8601 dates."""
        return json.dumps(self._envelope, indent=2, ensure_ascii=False, cls=_ISOEncoder)

    def to_text(self) -> str:
        """Render a human-readable plain-text report."""
        header = "\n".join([
            "=" * 60,
            f"  OpenSleuth — {self.module.upper()} Report",
            f"  Query     : {self.query}",
            f"  Generated : {self.timestamp}",
            "=" * 60,
        ])
        renderer = {
            "username": self._text_username,
            "email":    self._text_email,
            "domain":   self._text_domain,
            "phone":    self._text_phone,
        }.get(self.module)
        body = renderer() if renderer else json.dumps(self.data, indent=2, cls=_ISOEncoder)
        return f"{header}\n{body}\n{'=' * 60}"

    def to_html(self) -> str:
        """Render a Bootstrap 5 HTML report."""
        renderer = {
            "username": self._html_username,
            "email":    self._html_email,
            "domain":   self._html_domain,
            "phone":    self._html_phone,
        }.get(self.module, self._html_generic)
        return self._page(renderer())

    def save(
        self,
        path: str | Path,
        reports_dir: str | Path | None = None,
    ) -> Path:
        """Write the rendered report to *path* and return the resolved ``Path``.

        If *path* has no parent directory and *reports_dir* is provided, the
        file is placed inside *reports_dir*.  The parent directory is created
        automatically if it does not exist.

        If *path* has no suffix, one is appended based on the current format:
        ``.json``, ``.html``, or ``.txt``.
        """
        dest = Path(path)

        # Auto-extension
        if not dest.suffix:
            dest = dest.with_suffix({"json": ".json", "html": ".html", "text": ".txt"}
                                    .get(self.fmt, ".txt"))

        # Apply reports_dir only when path has no directory component
        if reports_dir and dest.parent == Path("."):
            dest = Path(reports_dir) / dest

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(self.render(), encoding="utf-8")
        logger.info("Report written → %s", dest.resolve())
        return dest.resolve()

    # ------------------------------------------------------------------
    # HTML page shell
    # ------------------------------------------------------------------

    def _page(self, body: str) -> str:
        module_u = _e(self.module.upper())
        query_e  = _e(self.query)
        ts_e     = _e(self.timestamp)
        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>OpenSleuth — {module_u} — {query_e}</title>
  {_BS5_CSS}
  <style>
    body{{background:#f0f2f5}}
    .os-header{{background:linear-gradient(135deg,#1a1a2e 0%,#16213e 60%,#0f3460 100%)}}
    .card{{border:none;box-shadow:0 2px 8px rgba(0,0,0,.08)}}
    .card-header{{font-weight:600;letter-spacing:.03em}}
    .subdomain-box{{max-height:320px;overflow-y:auto;font-size:.82em}}
    .review-block{{border-left:4px solid #adb5bd;padding-left:.75rem;margin-bottom:.75rem}}
    pre.json-out{{background:#282c34;color:#abb2bf;border-radius:6px;
                  padding:1rem;font-size:.78em;overflow-x:auto}}
    .stat-number{{font-size:2rem;font-weight:700;line-height:1}}
  </style>
</head>
<body>
<header class="os-header text-white py-4 mb-4">
  <div class="container">
    <div class="row align-items-center g-2">
      <div class="col-auto"><span class="fs-3 fw-bold">&#128269; OpenSleuth</span></div>
      <div class="col">
        <span class="badge bg-primary fs-6 me-2">{module_u}</span>
        <span class="fs-5 fw-semibold">{query_e}</span>
      </div>
      <div class="col-auto text-end"><small class="text-secondary">{ts_e}</small></div>
    </div>
  </div>
</header>
<main class="container pb-5">
{body}
</main>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Card / table helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _card(title: str, body: str, colour: str = "primary", icon: str = "") -> str:
        icon_html = f"{icon}&nbsp;" if icon else ""
        return (
            f"<div class='card mb-4'>"
            f"<div class='card-header bg-{colour} {'text-white' if colour not in ('light','warning') else 'text-dark'}'>"
            f"{icon_html}{_e(title)}</div>"
            f"<div class='card-body'>{body}</div>"
            f"</div>"
        )

    @staticmethod
    def _kv_table(rows: list[tuple[str, str]]) -> str:
        """Build a two-column key/value Bootstrap table.

        Values that start with ``<`` are treated as pre-formatted HTML;
        all other values are HTML-escaped automatically.
        """
        trs = "".join(
            f"<tr>"
            f"<th scope='row' class='text-nowrap align-top' style='width:36%'>{_e(k)}</th>"
            f"<td class='align-top'>{v if (isinstance(v,str) and v.lstrip().startswith('<')) else _e(v)}</td>"
            f"</tr>"
            for k, v in rows
        )
        return (
            "<table class='table table-sm table-bordered table-striped mb-0'>"
            f"<tbody>{trs}</tbody></table>"
        )

    @staticmethod
    def _stat_row(stats: list[tuple[str, Any, str]]) -> str:
        """Render a row of stat cards: list of (label, value, Bootstrap colour)."""
        cols = "".join(
            f"<div class='col'><div class='card text-center bg-light'>"
            f"<div class='card-body py-2'>"
            f"<div class='stat-number text-{colour}'>{_e(value)}</div>"
            f"<small class='text-muted'>{_e(label)}</small>"
            f"</div></div></div>"
            for label, value, colour in stats
        )
        return f"<div class='row g-3 mb-4'>{cols}</div>"

    # ------------------------------------------------------------------
    # Username HTML
    # ------------------------------------------------------------------

    def _html_username(self) -> str:
        platforms: dict[str, bool | None] = self.data
        found   = sum(1 for v in platforms.values() if v is True)
        absent  = sum(1 for v in platforms.values() if v is False)
        errors  = sum(1 for v in platforms.values() if v is None)
        total   = len(platforms)

        stats = self._stat_row([
            ("Profiles found",   found,  "success"),
            ("Not found",        absent, "danger"),
            ("Errors/timeouts",  errors, "warning"),
            ("Total checked",    total,  "primary"),
        ])

        rows = ""
        for platform, result in sorted(platforms.items()):
            if result is True:
                badge = "<span class='badge bg-success'>&#10004; FOUND</span>"
            elif result is False:
                badge = "<span class='badge bg-danger'>&#10008; NOT FOUND</span>"
            else:
                badge = "<span class='badge bg-warning text-dark'>? ERROR</span>"
            rows += f"<tr><td>{_e(platform)}</td><td>{badge}</td></tr>"

        table = (
            "<table class='table table-sm table-hover mb-0'>"
            "<thead class='table-dark'><tr><th>Platform</th><th>Status</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
        return stats + self._card("Platform Results", table, colour="dark", icon="&#127760;")

    # ------------------------------------------------------------------
    # Email HTML
    # ------------------------------------------------------------------

    def _html_email(self) -> str:
        d = self.data
        parts: list[str] = []

        # Validation & infrastructure
        smtp      = d.get("smtp_exists")
        smtp_html = {True: _badge("exists", "success"),
                     False: _badge("does not exist", "danger"),
                     None:  _badge("not checked", "secondary")}[smtp]
        parts.append(self._card("Validation &amp; Infrastructure", self._kv_table([
            ("Format valid", _bool_badge(d.get("validated"), "Valid", "Invalid")),
            ("MX host",      d.get("mx_host") or "not found"),
            ("SMTP probe",   smtp_html),
        ]), colour="info", icon="&#128203;"))

        # Breach check
        breaches: list[str] = d.get("breaches") or []
        if breaches:
            rows = "".join(
                f"<tr><td>{_badge(b, 'danger')}</td></tr>"
                for b in breaches
            )
            breach_body = (
                f"<p class='text-danger fw-bold mb-2'>&#9888; Found in {len(breaches)} breach(es)</p>"
                f"<table class='table table-sm mb-0'><tbody>{rows}</tbody></table>"
            )
            breach_colour = "danger"
        else:
            breach_body = "<p class='text-success mb-0'>&#10003; No breaches found (or check skipped).</p>"
            breach_colour = "success"
        parts.append(self._card(
            f"HaveIBeenPwned — {len(breaches)} breach(es)",
            breach_body, colour=breach_colour, icon="&#128275;",
        ))

        # emailrep
        rep = d.get("emailrep") or {}
        if rep:
            rep_colour = {
                "high": "success", "medium": "warning",
                "low": "danger", "none": "secondary",
            }.get(str(rep.get("reputation", "")).lower(), "secondary")
            profiles: list[str] = rep.get("profiles") or []
            parts.append(self._card("emailrep.io — Reputation", self._kv_table([
                ("Reputation",         _badge(str(rep.get("reputation", "n/a")), rep_colour)),
                ("Suspicious",         _bool_badge(rep.get("suspicious"), "&#9888; Yes", "No")),
                ("References",         str(rep.get("references", "n/a"))),
                ("Disposable",         _bool_badge(rep.get("disposable"), "Yes", "No")),
                ("Free provider",      _bool_badge(rep.get("free_provider"), "Yes", "No")),
                ("Credentials leaked", _bool_badge(rep.get("credentials_leaked"), "&#9888; Yes", "No")),
                ("Spam",               _bool_badge(rep.get("spam"), "&#9888; Yes", "No")),
                ("Profiles",           ", ".join(_e(p) for p in profiles) or "none"),
            ]), colour="warning", icon="&#128269;"))
        else:
            parts.append(self._card(
                "emailrep.io",
                "<p class='text-muted mb-0'>No data available.</p>",
                colour="secondary", icon="&#128269;",
            ))

        # Warnings
        errs: list[str] = d.get("errors") or []
        if errs:
            li = "".join(f"<li>{_e(e)}</li>" for e in errs)
            parts.append(self._card("Warnings", f"<ul class='mb-0'>{li}</ul>",
                                    colour="warning", icon="&#9888;"))
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Domain HTML
    # ------------------------------------------------------------------

    def _html_domain(self) -> str:
        d = self.data
        parts: list[str] = []
        ttype = d.get("target_type", "?")

        # WHOIS card
        w = d.get("whois") or {}
        ns_list: list[str] = w.get("name_servers") or []
        w_emails: list[str] = w.get("emails") or []
        parts.append(self._card("WHOIS", self._kv_table([
            ("Target",       f"{_e(d.get('target','?'))} {_badge(ttype, 'secondary')}"),
            ("Registrar",    w.get("registrar") or "n/a"),
            ("Created",      w.get("creation_date") or "n/a"),
            ("Expires",      w.get("expiration_date") or "n/a"),
            ("Updated",      w.get("updated_date") or "n/a"),
            ("Name servers", "<br>".join(_e(ns) for ns in ns_list) or "n/a"),
            ("WHOIS emails", ", ".join(_e(em) for em in w_emails) or "n/a"),
            ("Org",          w.get("org") or "n/a"),
            ("Country",      w.get("country") or "n/a"),
            ("DNSSEC",       w.get("dnssec") or "n/a"),
        ]), colour="primary", icon="&#128221;"))

        # DNS records
        dns: dict[str, list[str]] = d.get("dns") or {}
        if dns:
            dns_rows = "".join(
                f"<tr><td class='text-nowrap'>{_badge(rtype,'dark')}</td>"
                f"<td><small class='font-monospace'>{'<br>'.join(_e(v) for v in vals)}</small></td></tr>"
                for rtype, vals in dns.items()
            )
            dns_body = (
                "<table class='table table-sm table-bordered mb-0'>"
                "<thead class='table-secondary'><tr><th>Type</th><th>Records</th></tr></thead>"
                f"<tbody>{dns_rows}</tbody></table>"
            )
        else:
            dns_body = "<p class='text-muted mb-0'>No DNS records retrieved.</p>"
        parts.append(self._card("DNS Records", dns_body, colour="dark", icon="&#127758;"))

        if ttype == "ip":
            geo = d.get("geo") or {}
            parts.append(self._card("Reverse DNS &amp; GeoIP", self._kv_table([
                ("PTR (hostname)", d.get("ptr") or "n/a"),
                ("Country",        geo.get("country") or "n/a"),
                ("Region",         geo.get("region") or "n/a"),
                ("City",           geo.get("city") or "n/a"),
                ("ISP",            geo.get("isp") or geo.get("org") or "n/a"),
                ("AS",             geo.get("as") or "n/a"),
                ("Source",         geo.get("source") or "n/a"),
            ]), colour="info", icon="&#127759;"))
        else:
            subs: list[str] = d.get("subdomains") or []
            if subs:
                items = "".join(
                    f"<li class='list-group-item py-1 px-2'>{_e(s)}</li>"
                    for s in subs
                )
                sub_body = (
                    f"<p class='text-muted mb-2'>{len(subs)} subdomain(s) via crt.sh</p>"
                    f"<ul class='list-group subdomain-box'>{items}</ul>"
                )
            else:
                sub_body = "<p class='text-muted mb-0'>No subdomains found.</p>"
            parts.append(self._card(
                f"Subdomains ({len(subs)})", sub_body,
                colour="success", icon="&#128279;",
            ))

        errs: list[str] = d.get("errors") or []
        if errs:
            li = "".join(f"<li>{_e(e)}</li>" for e in errs)
            parts.append(self._card("Warnings", f"<ul class='mb-0'>{li}</ul>",
                                    colour="warning", icon="&#9888;"))
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Phone HTML
    # ------------------------------------------------------------------

    def _html_phone(self) -> str:
        d = self.data
        parts: list[str] = []
        p  = d.get("parsed") or {}
        nv = d.get("numverify") or {}

        type_colour = {
            "MOBILE": "success", "FIXED_LINE": "primary",
            "VOIP": "info", "FIXED_LINE_OR_MOBILE": "primary",
        }.get(str(p.get("number_type", "")), "secondary")

        parts.append(self._card("Number Details", self._kv_table([
            ("Input",           _e(d.get("input", "?"))),
            ("E.164",           f"<strong>{_e(p.get('e164','n/a'))}</strong>"),
            ("International",   p.get("international", "n/a")),
            ("National",        p.get("national", "n/a")),
            ("Country",         f"{_e(p.get('country','n/a'))} ({_e(p.get('region','?'))})"),
            ("Type",            _badge(p.get("number_type","n/a"), type_colour)),
            ("Carrier",         p.get("carrier") or "n/a"),
            ("Geo description", p.get("geo_description") or "n/a"),
            ("Timezones",       ", ".join(p.get("timezones") or []) or "n/a"),
            ("Valid",           _bool_badge(p.get("valid"), "&#10004; Valid", "&#10008; Invalid")),
        ]), colour="primary", icon="&#128222;"))

        # numverify
        if nv:
            parts.append(self._card("numverify.com", self._kv_table([
                ("Carrier",      nv.get("carrier") or "n/a"),
                ("Location",     nv.get("location") or "n/a"),
                ("Line type",    nv.get("line_type") or "n/a"),
                ("Country",      nv.get("country_name") or "n/a"),
                ("Local format", nv.get("local_format") or "n/a"),
            ]), colour="info", icon="&#128225;"))
        else:
            parts.append(self._card(
                "numverify.com",
                "<p class='text-muted mb-0'>No data — API key not configured or request failed.</p>",
                colour="secondary", icon="&#128225;",
            ))

        # Reviews
        _CAT_COLOURS: dict[str, str] = {
            "spam": "danger", "fraud/scam": "danger",
            "bank": "primary", "advertisement": "warning",
            "debt collection": "secondary", "silent call": "light",
            "survey": "info", "support service": "info",
            "microloan": "secondary", "insurance": "info",
        }
        reviews: list[dict[str, Any]] = d.get("reviews") or []
        if reviews:
            blocks = ""
            for r in reviews:
                cat = r.get("category", "unknown")
                col = _CAT_COLOURS.get(cat, "secondary")
                date_part = (
                    f"&nbsp;<small class='text-muted'>{_e(r['date'])}</small>"
                    if r.get("date") else ""
                )
                blocks += (
                    f"<div class='review-block border-{col} mb-3'>"
                    f"{_badge(cat, col)}{date_part}"
                    f"<p class='mb-0 mt-1 small'>{_e(r.get('text',''))}</p>"
                    f"</div>"
                )
            review_body = blocks
        else:
            review_body = "<p class='text-muted mb-0'>No public reviews found.</p>"
        parts.append(self._card(
            f"Public Reviews ({len(reviews)})", review_body,
            colour="dark", icon="&#128172;",
        ))

        # Messenger links
        _M_ICONS = {"whatsapp": "&#128172;", "telegram": "&#9992;",
                    "viber": "&#128243;", "signal": "&#128274;"}
        messengers: dict[str, str] = d.get("messengers") or {}
        if messengers:
            btns = "".join(
                f"<a href='{_e(url)}' target='_blank' class='btn btn-outline-secondary me-2 mb-2'>"
                f"{_M_ICONS.get(plat,'&#128279;')} {_e(plat.capitalize())}</a>"
                for plat, url in messengers.items()
            )
            parts.append(self._card(
                "Messenger Check Links",
                f"<p class='text-muted small mb-2'>Open manually to verify presence — no API calls made.</p>{btns}",
                colour="success", icon="&#128172;",
            ))

        errs: list[str] = d.get("errors") or []
        if errs:
            li = "".join(f"<li>{_e(e)}</li>" for e in errs)
            parts.append(self._card("Warnings", f"<ul class='mb-0'>{li}</ul>",
                                    colour="warning", icon="&#9888;"))
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Generic HTML (unknown module)
    # ------------------------------------------------------------------

    def _html_generic(self) -> str:
        dumped = json.dumps(self.data, indent=2, ensure_ascii=False, cls=_ISOEncoder)
        return self._card(
            "Raw Data",
            f"<pre class='json-out mb-0'>{_e(dumped)}</pre>",
            colour="secondary",
        )

    # ------------------------------------------------------------------
    # Text renderers
    # ------------------------------------------------------------------

    def _text_username(self) -> str:
        platforms: dict[str, bool | None] = self.data
        col = max((len(k) for k in platforms), default=10) + 2
        lines = [f"  {'Platform':<{col}}  Status", "  " + "-" * (col + 12)]
        for platform, result in sorted(platforms.items()):
            label = "FOUND" if result is True else ("NOT FOUND" if result is False else "ERROR")
            lines.append(f"  {platform:<{col}}  {label}")
        found = sum(1 for v in platforms.values() if v is True)
        lines += [
            "",
            f"  Platforms checked : {len(platforms)}",
            f"  Profiles found    : {found}",
        ]
        return "\n".join(lines)

    def _text_email(self) -> str:
        d = self.data
        lines: list[str] = []
        lines.append(f"  Validated    : {'yes' if d.get('validated') else 'NO'}")
        lines.append(f"  MX host      : {d.get('mx_host') or 'not found'}")

        breaches: list[str] = d.get("breaches") or []
        if breaches:
            lines.append(f"  Breaches ({len(breaches)}):")
            for b in breaches:
                lines.append(f"    • {b}")
        else:
            lines.append("  Breaches     : none / not checked")

        rep = d.get("emailrep") or {}
        if rep:
            lines.append(f"  Reputation   : {rep.get('reputation', 'n/a')}")
            lines.append(f"  Suspicious   : {rep.get('suspicious', 'n/a')}")
            lines.append(f"  Disposable   : {rep.get('disposable', 'n/a')}")
            profiles: list[str] = rep.get("profiles") or []
            if profiles:
                lines.append(f"  Profiles     : {', '.join(profiles)}")
        else:
            lines.append("  emailrep     : not available")

        smtp = d.get("smtp_exists")
        lines.append(f"  SMTP check   : "
                     f"{({True: 'exists', False: 'does not exist', None: 'not checked'})[smtp]}")

        errs: list[str] = d.get("errors") or []
        if errs:
            lines += ["", "  Warnings:"] + [f"    ! {e}" for e in errs]
        return "\n".join(lines)

    def _text_domain(self) -> str:
        d = self.data
        lines: list[str] = []
        lines.append(f"  Target       : {d.get('target','?')}  ({d.get('target_type','?')})")
        w = d.get("whois") or {}
        lines.append(f"  Registrar    : {w.get('registrar') or 'n/a'}")
        lines.append(f"  Created      : {w.get('creation_date') or 'n/a'}")
        lines.append(f"  Expires      : {w.get('expiration_date') or 'n/a'}")
        ns: list[str] = w.get("name_servers") or []
        lines.append(f"  Name servers : {', '.join(ns) or 'n/a'}")

        dns: dict[str, list[str]] = d.get("dns") or {}
        if dns:
            lines.append("\n  DNS records:")
            for rtype, vals in dns.items():
                for v in vals:
                    lines.append(f"    {rtype:<6}  {v}")

        if d.get("target_type") == "ip":
            lines.append(f"\n  PTR          : {d.get('ptr') or 'n/a'}")
            geo = d.get("geo") or {}
            if geo:
                lines.append(f"  Country      : {geo.get('country') or 'n/a'}")
                lines.append(f"  City         : {geo.get('city') or 'n/a'}")
                lines.append(f"  ISP          : {geo.get('isp') or geo.get('org') or 'n/a'}")
        else:
            subs: list[str] = d.get("subdomains") or []
            if subs:
                lines.append(f"\n  Subdomains ({len(subs)}):")
                for s in subs[:50]:
                    lines.append(f"    • {s}")
                if len(subs) > 50:
                    lines.append(f"    … and {len(subs) - 50} more")

        errs: list[str] = d.get("errors") or []
        if errs:
            lines += ["", "  Warnings:"] + [f"    ! {e}" for e in errs]
        return "\n".join(lines)

    def _text_phone(self) -> str:
        d = self.data
        p = d.get("parsed") or {}
        lines: list[str] = [f"  Input        : {d.get('input','?')}"]
        if p:
            lines += [
                f"  E.164        : {p.get('e164','n/a')}",
                f"  International: {p.get('international','n/a')}",
                f"  Country      : {p.get('country','n/a')} ({p.get('region','?')})",
                f"  Type         : {p.get('number_type','n/a')}",
                f"  Carrier      : {p.get('carrier') or 'n/a'}",
                f"  Geo          : {p.get('geo_description') or 'n/a'}",
                f"  Valid        : {'yes' if p.get('valid') else 'NO'}",
            ]
            tz = p.get("timezones") or []
            if tz:
                lines.append(f"  Timezones    : {', '.join(tz)}")

        nv = d.get("numverify") or {}
        if nv:
            lines += [
                "",
                f"  numverify carrier   : {nv.get('carrier') or 'n/a'}",
                f"  numverify line type : {nv.get('line_type') or 'n/a'}",
                f"  numverify location  : {nv.get('location') or 'n/a'}",
            ]

        reviews: list[dict[str, Any]] = d.get("reviews") or []
        if reviews:
            lines.append(f"\n  Public reviews ({len(reviews)}):")
            for i, r in enumerate(reviews, 1):
                date_part = f"  [{r['date']}]" if r.get("date") else ""
                lines.append(f"    {i}. [{r.get('category','?')}]{date_part}")
                lines.append(f"       {r.get('text','')}")
        else:
            lines.append("\n  Public reviews: none found")

        messengers: dict[str, str] = d.get("messengers") or {}
        if messengers:
            lines.append("\n  Messenger check links:")
            for plat, url in messengers.items():
                lines.append(f"    {plat:<10} {url}")

        errs: list[str] = d.get("errors") or []
        if errs:
            lines += ["", "  Warnings:"] + [f"    ! {e}" for e in errs]
        return "\n".join(lines)
