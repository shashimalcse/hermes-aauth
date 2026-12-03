"""Directory-plugin entry for Hermes (``hermes plugins install shashimalcse/hermes-aauth``).

Hermes loads this file from the plugin folder and installs the ``pyproject.toml`` dependencies
into its own environment, but not this package itself, so the package is imported from ``src/``.
A pip install (entry point ``aauth`` in ``hermes_agent.plugins``) loads
``hermes_aauth.plugin`` directly instead.
"""

import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from hermes_aauth.plugin import register  # noqa: E402

__all__ = ["register"]
