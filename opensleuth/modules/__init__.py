"""OSINT modules package.

Modules are registered here as they are implemented.
Each module exposes a single ``run(query: str) -> dict`` function.
"""

from opensleuth.modules import username  # noqa: F401
from opensleuth.modules import email  # noqa: F401
from opensleuth.modules import domain  # noqa: F401
from opensleuth.modules import phone  # noqa: F401
