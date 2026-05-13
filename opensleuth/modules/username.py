"""Username OSINT module.

Checks whether a username exists across a large set of social platforms by
sending HTTP GET/HEAD requests and inspecting status codes, HTML body content,
or regex patterns.

Site definitions are loaded from a YAML file (``config/username_sites.yaml``
by default, overridable via ``config["username_sites"]``).  When the file is
absent or unreadable the module falls back to a comprehensive hardcoded list of
70+ platforms embedded in this file.

Public API
----------
run(username, config) -> dict[str, bool | None]
    True  — profile page found
    False — profile does not exist on that platform
    None  — connection / timeout / unknown error
"""

from __future__ import annotations

import concurrent.futures
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

from opensleuth.utils.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Platform definition
# ---------------------------------------------------------------------------

@dataclass
class Platform:
    """Describes how to probe one site for a username.

    Backward-compatible with the original two-field definition: code that
    constructs ``Platform(name=…, url_template=…, not_found_strings=[…],
    needs_body=True)`` continues to work unchanged.
    """

    name: str
    url_template: str

    # Detection method ─ one of "status_code" | "contains_string" | "regex"
    check_method: str = "contains_string"

    # Strings in the HTML body that indicate absence (contains_string method)
    not_found_strings: list[str] = field(default_factory=list)

    # HTTP status codes that mean "not found" (status_code method)
    status_not_found: list[int] = field(default_factory=lambda: [404, 410])

    # Regex pattern in body indicating absence (regex method)
    regex_not_found: str | None = None

    # True → GET request (body required); False → HEAD request
    needs_body: bool = True

    # Follow HTTP redirects (set False to check the raw first response)
    redirect_chain: bool = True

    # If the final URL after redirects matches this regex → treat as absent
    final_url_pattern: str | None = None


# ---------------------------------------------------------------------------
# Hardcoded fallback site list (~70 platforms, used when YAML is missing)
# ---------------------------------------------------------------------------

_FALLBACK: list[dict[str, Any]] = [
    # ── Major Social ─────────────────────────────────────────────────────────
    {"name": "GitHub",       "url_template": "https://github.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "GitLab",       "url_template": "https://gitlab.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Bitbucket",    "url_template": "https://bitbucket.org/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Twitter / X",  "url_template": "https://twitter.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["This account doesn't exist", "Hmm...this page doesn't exist"]},
    {"name": "Instagram",    "url_template": "https://www.instagram.com/{username}/",
     "check_method": "contains_string",
     "error_strings": ["Sorry, this page isn't available.", "The link you followed may be broken"],
     "final_url_pattern": "/login/"},
    {"name": "TikTok",       "url_template": "https://www.tiktok.com/@{username}",
     "check_method": "contains_string",
     "error_strings": ["Couldn't find this account", "Find friends on TikTok"]},
    {"name": "YouTube",      "url_template": "https://www.youtube.com/@{username}",
     "check_method": "contains_string",
     "error_strings": ["This page isn't available.", "This channel doesn't exist"]},
    {"name": "Twitch",       "url_template": "https://www.twitch.tv/{username}",
     "check_method": "contains_string",
     "error_strings": ["Sorry. Unless you've got a time machine", "doesn't exist, yet"]},
    {"name": "Pinterest",    "url_template": "https://www.pinterest.com/{username}/",
     "check_method": "contains_string",
     "error_strings": ["The resource you requested could not be found", "isn't available"]},
    {"name": "Reddit",       "url_template": "https://www.reddit.com/user/{username}",
     "check_method": "contains_string",
     "error_strings": ["Sorry, nobody on Reddit goes by that name.", "page not found"]},
    {"name": "VK",           "url_template": "https://vk.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["This page is not available"]},
    {"name": "LinkedIn",     "url_template": "https://www.linkedin.com/in/{username}",
     "check_method": "contains_string",
     "error_strings": ["Page not found", "This LinkedIn Page doesn't exist"],
     "final_url_pattern": "authwall"},
    {"name": "Snapchat",     "url_template": "https://www.snapchat.com/add/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Tumblr",       "url_template": "https://{username}.tumblr.com",
     "check_method": "contains_string",
     "error_strings": ["There's nothing here.", "page you're looking for doesn't exist"]},
    {"name": "Mastodon",     "url_template": "https://mastodon.social/@{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Threads",      "url_template": "https://www.threads.net/@{username}",
     "check_method": "contains_string",
     "error_strings": ["Sorry, this page isn't available"]},
    {"name": "Telegram",     "url_template": "https://t.me/{username}",
     "check_method": "contains_string",
     "error_strings": ["Sorry, this user doesn't seem to exist."]},
    {"name": "OK.ru",        "url_template": "https://ok.ru/{username}",
     "check_method": "contains_string",
     "error_strings": ["not found", "страница не найдена"]},
    {"name": "Myspace",      "url_template": "https://myspace.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["Page Not Found", "isn't here"]},
    {"name": "Ask.fm",       "url_template": "https://ask.fm/{username}",
     "check_method": "contains_string",
     "error_strings": ["This user doesn't exist", "Page not found"]},
    {"name": "Livejournal",  "url_template": "https://{username}.livejournal.com",
     "check_method": "contains_string",
     "error_strings": ["Journal not found", "No journal found"]},
    # ── Developer & Tech ──────────────────────────────────────────────────────
    {"name": "dev.to",       "url_template": "https://dev.to/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "HackerNews",   "url_template": "https://news.ycombinator.com/user?id={username}",
     "check_method": "contains_string",
     "error_strings": ["No such user."]},
    {"name": "ProductHunt",  "url_template": "https://www.producthunt.com/@{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Keybase",      "url_template": "https://keybase.io/{username}",
     "check_method": "contains_string",
     "error_strings": ['"them":[]', "Not found"]},
    {"name": "Steam",        "url_template": "https://steamcommunity.com/id/{username}",
     "check_method": "contains_string",
     "error_strings": ["The specified profile could not be found."]},
    {"name": "npm",          "url_template": "https://www.npmjs.com/~{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "PyPI",         "url_template": "https://pypi.org/user/{username}/",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "HuggingFace",  "url_template": "https://huggingface.co/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "DockerHub",    "url_template": "https://hub.docker.com/u/{username}/",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "CodePen",      "url_template": "https://codepen.io/{username}",
     "check_method": "contains_string",
     "error_strings": ["isn't a CodePen user", "404"]},
    {"name": "CodeWars",     "url_template": "https://www.codewars.com/users/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "LeetCode",     "url_template": "https://leetcode.com/{username}/",
     "check_method": "contains_string",
     "error_strings": ["does not exist", "user not found"]},
    {"name": "Kaggle",       "url_template": "https://www.kaggle.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Replit",       "url_template": "https://replit.com/@{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Speakerdeck",  "url_template": "https://speakerdeck.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Pastebin",     "url_template": "https://pastebin.com/u/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Music & Audio ─────────────────────────────────────────────────────────
    {"name": "SoundCloud",   "url_template": "https://soundcloud.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["We can't find that user.", "page doesn't exist"]},
    {"name": "Bandcamp",     "url_template": "https://bandcamp.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Mixcloud",     "url_template": "https://www.mixcloud.com/{username}/",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Last.fm",      "url_template": "https://www.last.fm/user/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Video ─────────────────────────────────────────────────────────────────
    {"name": "Vimeo",        "url_template": "https://vimeo.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Dailymotion",  "url_template": "https://www.dailymotion.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["page you're looking for doesn't exist", "Page not found"]},
    {"name": "Rumble",       "url_template": "https://rumble.com/user/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Photography & Art ─────────────────────────────────────────────────────
    {"name": "Flickr",       "url_template": "https://www.flickr.com/people/{username}",
     "check_method": "contains_string",
     "error_strings": ["That page doesn't exist", "Page Not Found"]},
    {"name": "DeviantArt",   "url_template": "https://www.deviantart.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "ArtStation",   "url_template": "https://www.artstation.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Behance",      "url_template": "https://www.behance.net/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Dribbble",     "url_template": "https://dribbble.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Unsplash",     "url_template": "https://unsplash.com/@{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Imgur",        "url_template": "https://imgur.com/user/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Blogging & Writing ────────────────────────────────────────────────────
    {"name": "Medium",       "url_template": "https://medium.com/@{username}",
     "check_method": "contains_string",
     "error_strings": ["Page not found", "404"]},
    {"name": "Substack",     "url_template": "https://substack.com/@{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Patreon",      "url_template": "https://www.patreon.com/{username}",
     "check_method": "contains_string",
     "error_strings": ["We couldn't find that page", "404"]},
    {"name": "About.me",     "url_template": "https://about.me/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "WordPress.com","url_template": "https://{username}.wordpress.com",
     "check_method": "contains_string",
     "error_strings": ["doesn't exist", "site you were looking for"]},
    {"name": "Gravatar",     "url_template": "https://en.gravatar.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Q&A ───────────────────────────────────────────────────────────────────
    {"name": "Quora",        "url_template": "https://www.quora.com/profile/{username}",
     "check_method": "contains_string",
     "error_strings": ["Page Not Found", "doesn't exist"]},
    # ── Gaming ────────────────────────────────────────────────────────────────
    {"name": "Chess.com",    "url_template": "https://www.chess.com/member/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Lichess",      "url_template": "https://lichess.org/@/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "osu!",         "url_template": "https://osu.ppy.sh/users/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "PSNProfiles",  "url_template": "https://psnprofiles.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Books & Film ──────────────────────────────────────────────────────────
    {"name": "Goodreads",    "url_template": "https://www.goodreads.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Letterboxd",   "url_template": "https://letterboxd.com/{username}/",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Trakt.tv",     "url_template": "https://trakt.tv/users/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Professional ─────────────────────────────────────────────────────────
    {"name": "AngelList",    "url_template": "https://wellfound.com/u/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Kickstarter",  "url_template": "https://www.kickstarter.com/profile/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Fiverr",       "url_template": "https://www.fiverr.com/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "SlideShare",   "url_template": "https://www.slideshare.net/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    # ── Fitness & Lifestyle ───────────────────────────────────────────────────
    {"name": "Duolingo",     "url_template": "https://www.duolingo.com/profile/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Untappd",      "url_template": "https://untappd.com/user/{username}",
     "check_method": "status_code", "status_not_found": [404]},
    {"name": "Etsy",         "url_template": "https://www.etsy.com/shop/{username}",
     "check_method": "status_code", "status_not_found": [404]},
]


# ---------------------------------------------------------------------------
# Conversion helpers
# ---------------------------------------------------------------------------

def _dict_to_platform(d: dict[str, Any]) -> Platform:
    """Convert one raw dict (from YAML or _FALLBACK) into a Platform object."""
    check_method: str = d.get("check_method", "contains_string")

    # YAML uses the key "error_strings"; the dataclass field is "not_found_strings"
    not_found: list[str] = d.get("not_found_strings") or d.get("error_strings") or []

    raw_status: list[Any] = d.get("status_not_found") or [404, 410]
    status_not_found: list[int] = [int(s) for s in raw_status]

    # Auto-infer needs_body unless the dict overrides it:
    # status_code method only needs the HEAD response; body methods need GET.
    explicit_body = d.get("needs_body")
    if explicit_body is None:
        needs_body = (check_method != "status_code")
    else:
        needs_body = bool(explicit_body)

    return Platform(
        name=str(d["name"]),
        url_template=str(d["url_template"]),
        check_method=check_method,
        not_found_strings=not_found,
        status_not_found=status_not_found,
        regex_not_found=d.get("regex_not_found"),
        needs_body=needs_body,
        redirect_chain=bool(d.get("redirect_chain", True)),
        final_url_pattern=d.get("final_url_pattern"),
    )


def _dicts_to_platforms(dicts: list[dict[str, Any]]) -> list[Platform]:
    platforms: list[Platform] = []
    seen: set[str] = set()
    for d in dicts:
        name = d.get("name", "")
        if name and name not in seen:
            seen.add(name)
            try:
                platforms.append(_dict_to_platform(d))
            except Exception as exc:
                logger.warning("Skipping malformed site entry '%s': %s", name, exc)
    return platforms


# Module-level list built from the fallback (kept for backward compatibility
# with code that does ``from opensleuth.modules.username import PLATFORMS``).
PLATFORMS: list[Platform] = _dicts_to_platforms(_FALLBACK)


# ---------------------------------------------------------------------------
# YAML loader
# ---------------------------------------------------------------------------

def _load_platforms_from_yaml(path: Path) -> list[Platform]:
    """Parse *path* and return the list of Platform objects defined there.

    Returns an empty list (triggering fallback) on any error.
    """
    try:
        import yaml  # type: ignore
    except ImportError:
        logger.warning("PyYAML not installed; falling back to hardcoded platform list")
        return []

    try:
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError:
        logger.debug("username_sites file not found: %s — using fallback", path)
        return []
    except Exception as exc:
        logger.warning("Failed to read %s (%s) — using fallback", path, exc)
        return []

    if not isinstance(data, dict) or "sites" not in data:
        logger.warning("%s has no 'sites' key — using fallback", path)
        return []

    raw_sites: list[dict[str, Any]] = data["sites"]
    if not isinstance(raw_sites, list):
        logger.warning("%s 'sites' is not a list — using fallback", path)
        return []

    platforms = _dicts_to_platforms(raw_sites)
    if not platforms:
        logger.warning("No valid sites loaded from %s — using fallback", path)
    return platforms


def _load_platforms(config: dict[str, Any]) -> list[Platform]:
    """Return the list of platforms to check, honouring config['username_sites'].

    Priority:
    1. config["username_sites"] path → parse YAML
    2. fallback: module-level PLATFORMS (hardcoded)
    """
    sites_path_str: str = str(config.get("username_sites", "")).strip()
    if sites_path_str:
        loaded = _load_platforms_from_yaml(Path(sites_path_str))
        if loaded:
            logger.debug("Loaded %d sites from %s", len(loaded), sites_path_str)
            return loaded

    logger.debug("Using hardcoded fallback list (%d platforms)", len(PLATFORMS))
    return PLATFORMS


# ---------------------------------------------------------------------------
# Single-platform probe
# ---------------------------------------------------------------------------

def _check_platform(
    platform: Platform,
    username: str,
    timeout: int,
    headers: dict[str, str],
) -> tuple[str, bool | None]:
    """Probe one platform and return ``(platform_name, result)``.

    result:
        True  — profile found
        False — profile absent
        None  — network / timeout / unexpected error
    """
    url = platform.url_template.format(username=username)
    logger.debug("%-24s  checking %s", platform.name, url)

    try:
        method = "GET" if platform.needs_body else "HEAD"
        response = requests.request(
            method,
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=platform.redirect_chain,
        )

        final_url: str = getattr(response, "url", url) or url
        logger.debug("%-24s  HTTP %d  final=%s",
                     platform.name, response.status_code, final_url)

        # ── Redirect / final-URL check ────────────────────────────────────
        if platform.final_url_pattern and re.search(
            platform.final_url_pattern, final_url, re.IGNORECASE
        ):
            logger.info("%-24s  NOT FOUND  (redirect → %s)", platform.name, final_url)
            return platform.name, False

        # ── status_code method ────────────────────────────────────────────
        if platform.check_method == "status_code":
            if response.status_code in platform.status_not_found:
                logger.info("%-24s  NOT FOUND  (HTTP %d)", platform.name, response.status_code)
                return platform.name, False
            if 200 <= response.status_code < 300:
                logger.info("%-24s  FOUND      (%s)", platform.name, url)
                return platform.name, True
            logger.info("%-24s  UNKNOWN    (HTTP %d)", platform.name, response.status_code)
            return platform.name, None

        # ── Body-based methods: hard 404/410 → absent ─────────────────────
        if response.status_code in (404, 410):
            logger.info("%-24s  NOT FOUND  (HTTP %d)", platform.name, response.status_code)
            return platform.name, False

        if not (200 <= response.status_code < 300):
            logger.info("%-24s  UNKNOWN    (HTTP %d)", platform.name, response.status_code)
            return platform.name, None

        # ── contains_string method ────────────────────────────────────────
        if platform.check_method == "contains_string" and platform.not_found_strings:
            body_lower = response.text.lower()
            for marker in platform.not_found_strings:
                if marker.lower() in body_lower:
                    logger.info("%-24s  NOT FOUND  (200 + %r)", platform.name, marker)
                    return platform.name, False

        # ── regex method ──────────────────────────────────────────────────
        elif platform.check_method == "regex" and platform.regex_not_found:
            if re.search(platform.regex_not_found, response.text, re.IGNORECASE):
                logger.info("%-24s  NOT FOUND  (200 + regex match)", platform.name)
                return platform.name, False

        logger.info("%-24s  FOUND      (%s)", platform.name, url)
        return platform.name, True

    except requests.exceptions.Timeout:
        logger.warning("%-24s  TIMEOUT    (url=%s)", platform.name, url)
        return platform.name, None
    except requests.exceptions.ConnectionError as exc:
        logger.warning("%-24s  CONN ERROR (%s)", platform.name, exc)
        return platform.name, None
    except requests.exceptions.RequestException as exc:
        logger.warning("%-24s  ERROR      (%s)", platform.name, exc)
        return platform.name, None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run(username: str, config: dict[str, Any]) -> dict[str, bool | None]:
    """Search *username* across all configured platforms concurrently.

    Args:
        username: The handle to look up (leading ``@`` is stripped).
        config:   OpenSleuth config dict.

    Returns:
        Mapping of ``platform_name → True | False | None``.
    """
    username = username.lstrip("@").strip()
    timeout: int    = int(config.get("timeout", 10))
    user_agent: str = str(config.get("user_agent", "OpenSleuth/1.0"))

    headers = {
        "User-Agent": user_agent,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    platforms = _load_platforms(config)

    logger.info(
        "Starting username search for '%s' across %d platforms (timeout=%ds)",
        username, len(platforms), timeout,
    )

    results: dict[str, bool | None] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {
            executor.submit(_check_platform, p, username, timeout, headers): p
            for p in platforms
        }
        for future in concurrent.futures.as_completed(futures):
            name, result = future.result()
            results[name] = result

    found = sum(1 for v in results.values() if v is True)
    logger.info(
        "Search complete for '%s': %d/%d platforms returned a match.",
        username, found, len(results),
    )
    return results
