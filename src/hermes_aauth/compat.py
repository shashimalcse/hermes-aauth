"""Workarounds for aauth-signing interop bugs.

aauth-signing 0.2.0 writes the Signature header's byte sequence with base64url and no
padding (``base64.urlsafe_b64encode(...).rstrip('=')`` in signature.build_signature_header),
and its own verifier reads it back the same way. RFC 9421 §4.2 makes the value an RFC 8941
Byte Sequence, which is standard base64 (``+`` ``/`` with ``=`` padding), so strict
verifiers such as aauth-go reject every such signature as ``invalid_signature``
(found 2026-12-02 by the Python-to-Go interop check). Fix: re-encode the value.
"""

from __future__ import annotations

import base64
import re

_SIG_ITEM = re.compile(r"^(?P<label>[a-z*][a-z0-9_.*-]*)=:(?P<value>[A-Za-z0-9+/_=-]*):$")


def standard_signature_header(value: str) -> str:
    """Re-encode a ``label=:<bytes>:`` Signature value with standard, padded base64."""
    m = _SIG_ITEM.match(value.strip())
    if not m:
        return value
    raw = m.group("value")
    if "-" not in raw and "_" not in raw and len(raw) % 4 == 0:
        return value  # already standard base64
    sig = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    return f"{m.group('label')}=:{base64.b64encode(sig).decode('ascii')}:"


def fix_signature_headers(headers: dict[str, str]) -> dict[str, str]:
    if "Signature" in headers:
        headers["Signature"] = standard_signature_header(headers["Signature"])
    return headers
