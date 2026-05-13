"""Configuration loader for OpenSleuth.

Reads ``config.yaml`` from the current working directory when present;
falls back to built-in defaults so the tool is usable without any config
file.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

CONFIG_FILE = Path("config.yaml")

DEFAULTS: dict[str, Any] = {
    "timeout": 10,
    "user_agent": "OpenSleuth/1.0",
    "wordlists": {},
    "api_keys": {},
}


def _load_yaml(path: Path) -> dict[str, Any]:
    """Parse *path* as YAML and return the resulting mapping.

    Importing PyYAML is deferred so the rest of the tool still works
    (with defaults) even if the optional dependency is absent.
    """
    try:
        import yaml  # type: ignore[import]
    except ImportError as exc:
        raise ImportError(
            "PyYAML is required to load config.yaml — install it with: "
            "pip install pyyaml"
        ) from exc

    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)

    return data if isinstance(data, dict) else {}


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Return the merged configuration dictionary.

    Priority (highest → lowest):
    1. Environment variables prefixed with ``OPENSLEUTH_``
    2. Values from *config_path* (defaults to ``config.yaml``)
    3. Built-in :data:`DEFAULTS`
    """
    config: dict[str, Any] = dict(DEFAULTS)

    target = config_path or CONFIG_FILE
    if target.exists():
        file_config = _load_yaml(target)
        config.update(file_config)

    # Allow env-var overrides, e.g. OPENSLEUTH_TIMEOUT=30
    for key in list(DEFAULTS.keys()):
        env_key = f"OPENSLEUTH_{key.upper()}"
        env_val = os.environ.get(env_key)
        if env_val is not None:
            config[key] = env_val

    return config
