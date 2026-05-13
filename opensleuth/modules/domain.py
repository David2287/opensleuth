"""Domain / IP OSINT module.

Auto-detects whether *target* is a routable IP address or a domain name,
then runs all applicable checks:

  Domain  → WHOIS · DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA) · crt.sh subdomains
  IP      → WHOIS · reverse DNS (PTR) · DNS records · GeoIP

Public API
----------
run(target, config) -> dict
    target_type  : "ip" | "domain"
    whois        : dict | None
    dns          : dict[record_type, list[str]]
    ptr          : str | None          (IP only)
    subdomains   : list[str]           (domain only, max 500)
    geo          : dict | None         (IP only)
    errors       : list[str]
"""

from __future__ import annotations

import ipaddress
import json as _json
import socket
from datetime import date, datetime
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)

_CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json"
_IPAPI_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,query"
_SUBDOMAIN_MAX = 500
_DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _build_session(user_agent: str) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers["User-Agent"] = user_agent
    return session


def _serialise(obj: Any) -> Any:
    """Recursively convert datetime/date objects to ISO strings for JSON safety."""
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, list):
        return [_serialise(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _serialise(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def _whois_lookup(target: str) -> dict[str, Any] | None:
    try:
        import whois  # type: ignore[import]  (python-whois)
    except ImportError:
        logger.warning("python-whois not installed — WHOIS check skipped")
        return None

    try:
        w = whois.whois(target)
    except Exception as exc:
        logger.warning("WHOIS lookup failed for %s: %s", target, exc)
        return None

    if w is None:
        return None

    raw: dict[str, Any] = {
        "registrar": w.registrar,
        "creation_date": w.creation_date,
        "expiration_date": w.expiration_date,
        "updated_date": w.updated_date,
        "name_servers": w.name_servers,
        "emails": w.emails,
        "org": w.org,
        "country": w.country,
        "dnssec": w.dnssec,
        "status": w.status,
    }

    # python-whois sometimes returns lists for dates; normalise to first entry
    for date_field in ("creation_date", "expiration_date", "updated_date"):
        val = raw[date_field]
        if isinstance(val, list) and val:
            raw[date_field] = val[0]

    # Normalise name_servers to a sorted de-duplicated list of lowercase strings
    ns = raw.get("name_servers")
    if isinstance(ns, (list, set)):
        raw["name_servers"] = sorted({str(s).lower().rstrip(".") for s in ns})
    elif isinstance(ns, str):
        raw["name_servers"] = [ns.lower().rstrip(".")]

    # Normalise emails
    emails = raw.get("emails")
    if isinstance(emails, str):
        raw["emails"] = [emails]

    result = _serialise(raw)
    logger.info(
        "WHOIS: registrar=%s  created=%s  expires=%s",
        result.get("registrar"),
        result.get("creation_date"),
        result.get("expiration_date"),
    )
    return result


# ---------------------------------------------------------------------------
# DNS records
# ---------------------------------------------------------------------------

def _dns_records(target: str, timeout: int) -> dict[str, list[str]]:
    try:
        import dns.resolver
        import dns.reversename
        import dns.exception
    except ImportError:
        logger.warning("dnspython not installed — DNS checks skipped")
        return {}

    resolver = dns.resolver.Resolver()
    resolver.lifetime = float(timeout)
    records: dict[str, list[str]] = {}

    for rtype in _DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(target, rtype)
            values: list[str] = []

            for rdata in answers:
                rstr = rdata.to_text()

                # MX: strip preference number, keep hostname only in secondary field
                if rtype == "MX":
                    parts = rstr.split()
                    values.append(f"priority={parts[0]} host={parts[1].rstrip('.')}" if len(parts) == 2 else rstr)
                elif rtype in ("NS", "CNAME"):
                    values.append(rstr.rstrip("."))
                elif rtype == "TXT":
                    # strip surrounding quotes that dnspython includes
                    values.append(rstr.strip('"'))
                else:
                    values.append(rstr)

            records[rtype] = values
            logger.debug("DNS %s for %s → %d record(s)", rtype, target, len(values))

        except dns.resolver.NoAnswer:
            logger.debug("DNS %s: no answer for %s", rtype, target)
        except dns.resolver.NXDOMAIN:
            logger.debug("DNS %s: NXDOMAIN for %s", rtype, target)
        except dns.resolver.NoNameservers:
            logger.debug("DNS %s: no nameservers for %s", rtype, target)
        except dns.exception.Timeout:
            logger.warning("DNS %s: timeout for %s", rtype, target)
        except Exception as exc:  # noqa: BLE001
            logger.warning("DNS %s error for %s: %s", rtype, target, exc)

    return records


# ---------------------------------------------------------------------------
# Reverse DNS (PTR)
# ---------------------------------------------------------------------------

def _reverse_dns(ip: str) -> str | None:
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        logger.info("PTR for %s → %s", ip, hostname)
        return hostname
    except socket.herror as exc:
        logger.debug("PTR lookup failed for %s: %s", ip, exc)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("PTR unexpected error for %s: %s", ip, exc)
        return None


# ---------------------------------------------------------------------------
# Subdomain discovery via crt.sh
# ---------------------------------------------------------------------------

def _crtsh_subdomains(
    domain: str, session: requests.Session, timeout: int
) -> list[str]:
    url = _CRTSH_URL.format(domain=domain)
    logger.debug("crt.sh request → %s", url)

    try:
        resp = session.get(url, timeout=timeout * 2)  # crt.sh can be slow
        resp.raise_for_status()
    except requests.exceptions.Timeout:
        logger.warning("crt.sh request timed out for %s", domain)
        return []
    except requests.exceptions.RequestException as exc:
        logger.warning("crt.sh request failed for %s: %s", domain, exc)
        return []

    try:
        entries: list[dict[str, Any]] = resp.json()
    except _json.JSONDecodeError as exc:
        logger.warning("crt.sh returned invalid JSON: %s", exc)
        return []

    seen: set[str] = set()
    subdomains: list[str] = []

    for entry in entries:
        name_value: str = entry.get("name_value", "")
        for name in name_value.splitlines():
            name = name.strip().lower().lstrip("*.")
            if name and name not in seen and name.endswith(domain):
                seen.add(name)
                subdomains.append(name)
                if len(subdomains) >= _SUBDOMAIN_MAX:
                    break
        if len(subdomains) >= _SUBDOMAIN_MAX:
            break

    subdomains.sort()
    logger.info("crt.sh: %d unique subdomain(s) found for %s", len(subdomains), domain)
    return subdomains


# ---------------------------------------------------------------------------
# GeoIP  (geoip2 primary, ip-api.com fallback)
# ---------------------------------------------------------------------------

def _geoip_geoip2(ip: str, db_path: str) -> dict[str, Any] | None:
    try:
        import geoip2.database  # type: ignore[import]
        import geoip2.errors
    except ImportError:
        return None

    try:
        with geoip2.database.Reader(db_path) as reader:
            city = reader.city(ip)
            result = {
                "country": city.country.name,
                "country_iso": city.country.iso_code,
                "region": city.subdivisions.most_specific.name,
                "city": city.city.name,
                "latitude": city.location.latitude,
                "longitude": city.location.longitude,
                "isp": None,   # City DB doesn't include ISP; ASN DB does
                "source": "GeoLite2",
            }
            logger.info(
                "GeoIP2: %s → %s, %s", ip, result["city"], result["country"]
            )
            return result
    except geoip2.errors.AddressNotFoundError:
        logger.debug("GeoIP2: address %s not in database", ip)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("GeoIP2 error for %s: %s", ip, exc)
        return None


def _geoip_ipapi(
    ip: str, session: requests.Session, timeout: int
) -> dict[str, Any] | None:
    url = _IPAPI_URL.format(ip=ip)
    logger.debug("ip-api.com request → %s", url)

    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
    except requests.exceptions.RequestException as exc:
        logger.warning("ip-api.com request failed: %s", exc)
        return None

    if data.get("status") != "success":
        logger.warning("ip-api.com: %s", data.get("message", "unknown error"))
        return None

    result = {
        "country": data.get("country"),
        "country_iso": None,
        "region": data.get("regionName"),
        "city": data.get("city"),
        "latitude": None,
        "longitude": None,
        "isp": data.get("isp"),
        "org": data.get("org"),
        "as": data.get("as"),
        "source": "ip-api.com",
    }
    logger.info("ip-api.com: %s → %s, %s", ip, result["city"], result["country"])
    return result


def _geoip(
    ip: str,
    config: dict[str, Any],
    session: requests.Session,
    timeout: int,
) -> dict[str, Any] | None:
    db_path: str = str(config.get("geoip_db", "")).strip()

    if db_path:
        from pathlib import Path
        if Path(db_path).exists():
            result = _geoip_geoip2(ip, db_path)
            if result:
                return result
            logger.info("GeoLite2 returned nothing for %s — falling back to ip-api.com", ip)
        else:
            logger.warning("GeoLite2 DB not found at '%s' — falling back to ip-api.com", db_path)
    else:
        logger.debug("geoip_db not configured — using ip-api.com")

    return _geoip_ipapi(ip, session, timeout)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(target: str, config: dict[str, Any]) -> dict[str, Any]:
    """Investigate *target* (domain or IP) and return a unified result dict.

    Args:
        target: A domain name (e.g. ``example.com``) or IP address.
        config: OpenSleuth config dict.

    Returns:
        {
            "target":       str,
            "target_type":  "ip" | "domain",
            "whois":        dict | None,
            "dns":          dict[str, list[str]],
            "ptr":          str | None,          # IP only
            "subdomains":   list[str],            # domain only
            "geo":          dict | None,          # IP only
            "errors":       list[str],
        }
    """
    target = target.strip().lower()
    timeout: int = int(config.get("timeout", 10))
    user_agent: str = str(config.get("user_agent", "OpenSleuth/1.0"))

    is_ip = _is_ip(target)
    target_type = "ip" if is_ip else "domain"

    result: dict[str, Any] = {
        "target": target,
        "target_type": target_type,
        "whois": None,
        "dns": {},
        "ptr": None,
        "subdomains": [],
        "geo": None,
        "errors": [],
    }

    logger.info("Starting domain/IP investigation: %s (type=%s)", target, target_type)
    session = _build_session(user_agent)

    # ------------------------------------------------------------------
    # WHOIS
    # ------------------------------------------------------------------
    try:
        result["whois"] = _whois_lookup(target)
    except Exception as exc:  # noqa: BLE001
        msg = f"WHOIS failed: {exc}"
        logger.warning(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # DNS records
    # ------------------------------------------------------------------
    try:
        result["dns"] = _dns_records(target, timeout)
    except Exception as exc:  # noqa: BLE001
        msg = f"DNS lookup failed: {exc}"
        logger.warning(msg)
        result["errors"].append(msg)

    # ------------------------------------------------------------------
    # IP-specific checks
    # ------------------------------------------------------------------
    if is_ip:
        # Reverse DNS
        try:
            result["ptr"] = _reverse_dns(target)
        except Exception as exc:  # noqa: BLE001
            msg = f"Reverse DNS failed: {exc}"
            logger.warning(msg)
            result["errors"].append(msg)

        # GeoIP
        try:
            result["geo"] = _geoip(target, config, session, timeout)
            if result["geo"] is None:
                result["errors"].append("GeoIP lookup returned no data")
        except Exception as exc:  # noqa: BLE001
            msg = f"GeoIP failed: {exc}"
            logger.warning(msg)
            result["errors"].append(msg)

    # ------------------------------------------------------------------
    # Domain-specific checks
    # ------------------------------------------------------------------
    else:
        try:
            result["subdomains"] = _crtsh_subdomains(target, session, timeout)
        except Exception as exc:  # noqa: BLE001
            msg = f"crt.sh subdomain lookup failed: {exc}"
            logger.warning(msg)
            result["errors"].append(msg)

    logger.info(
        "Investigation complete for %s — dns_types=%d subdomains=%d",
        target,
        len(result["dns"]),
        len(result["subdomains"]),
    )
    return result
