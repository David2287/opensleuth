"""Centralised logging configuration for OpenSleuth."""

import logging
import sys
from pathlib import Path

LOG_FILE = Path("opensleuth.log")
LOG_FORMAT = "%(asctime)s  %(levelname)-8s  %(name)s — %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def get_logger(name: str = "opensleuth") -> logging.Logger:
    """Return a logger that writes to both *stderr* and ``opensleuth.log``.

    Calling this function multiple times with the same *name* returns the
    same logger instance (standard Python behaviour), so handlers are only
    attached once.
    """
    logger = logging.getLogger(name)

    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)

    formatter = logging.Formatter(fmt=LOG_FORMAT, datefmt=DATE_FORMAT)

    # Console handler
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)

    # File handler
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger


def configure_log_level(level: int) -> None:
    """Set the effective level on the root *opensleuth* logger and its handlers."""
    root = logging.getLogger("opensleuth")
    root.setLevel(level)
    for handler in root.handlers:
        handler.setLevel(level)
