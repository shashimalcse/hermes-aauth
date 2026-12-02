"""Read an AAuth challenge and decide whether signing again can meet it.

* ``Signature-Error`` (signature-key draft): ``invalid_input`` with ``required_input``
  -> cover those components and retry; ``expired_jwt`` / ``revoked_jwt`` -> drop the
  cached agent token and retry; ``clock_skew`` -> retry.
* ``AAuth-Requirement`` (draft -11 §11.6): ``agent-token`` -> retry (every signature
  already presents it). ``person-token``, ``auth-token``, ``interaction``, ``approval``,
  ``clarification`` need a person server and are not supported yet.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

import http_sfv

RETRY = "retry"
FAIL = "fail"


@dataclass(frozen=True)
class Decision:
    action: str                       # "retry" or "fail"
    reason: str
    require: tuple[str, ...] = ()     # components to cover from now on
    drop_token: bool = False          # refresh the agent token before retrying
    requirement: str = ""             # the AAuth-Requirement value, if any
    params: Mapping[str, str] = field(default_factory=dict)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


def _dictionary(value: str) -> http_sfv.Dictionary:
    d = http_sfv.Dictionary()
    d.parse(value.encode("ascii"))
    return d


def decide(status: int, headers: Mapping[str, str]) -> Decision:
    sig_error = _header(headers, "Signature-Error")
    if sig_error:
        try:
            d = _dictionary(sig_error)
        except ValueError as exc:
            return Decision(FAIL, f"unparsable Signature-Error: {exc}")
        code = str(d["error"].value) if "error" in d else ""
        if code == "invalid_input":
            # required_input is an Inner List of String items: ("mcp-session-id" "@query")
            required = tuple(str(item.value) for item in d["required_input"]) if "required_input" in d else ()
            if not required:
                return Decision(FAIL, "invalid_input without required_input")
            return Decision(RETRY, "covering " + " ".join(required), require=required)
        if code in ("expired_jwt", "revoked_jwt"):
            return Decision(RETRY, f"{code} (refreshing the agent token)", drop_token=True)
        if code == "clock_skew":
            return Decision(RETRY, code)
        return Decision(FAIL, f"signature error {code or sig_error}")

    requirement = _header(headers, "AAuth-Requirement")
    if requirement:
        try:
            d = _dictionary(requirement)
            member = d["requirement"]
        except (ValueError, KeyError) as exc:
            return Decision(FAIL, f"unparsable AAuth-Requirement: {exc}")
        value = str(member.value)
        params = {str(k): str(v) for k, v in member.params.items()}
        if value == "agent-token":
            return Decision(RETRY, "agent-token", requirement=value, params=params)
        return Decision(FAIL, f"requirement={value} is not supported yet (agent identity only)",
                        requirement=value, params=params)

    return Decision(FAIL, f"status {status} is not an AAuth challenge")
