"""Hermes dashboard enrollment for the active profile."""

import json
import sys
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from hermes_cli.config import load_config_readonly
from hermes_constants import get_hermes_home

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from hermes_aauth import client
from hermes_aauth.cli import Context

router = APIRouter()
_setup_lock = Lock()


class Enrollment(BaseModel):
    invitation: str = Field(default="", max_length=4096)


def _context() -> Context:
    config = load_config_readonly()
    plugin = (config.get("plugins", {}).get("entries") or {}).get("aauth") or {}
    return Context(get_hermes_home(), plugin.get("settings") or {})


def _status(ctx: Context) -> dict:
    settings = ctx.s
    # Visiting the page should not install or download the signer.
    if not settings.agentkey or settings.via_npx:
        return {"state": "new"}
    report = json.loads(ctx.run("status", "--json"))
    for entry in report.get("identities") or []:
        aauth = entry.get("aauth") or {}
        if entry.get("name") == settings.identity and aauth.get("agent"):
            key = entry["keys"][aauth["durable_key"]]
            ready = client.CLIENT_NAME in entry.get("clients", []) and settings.token_file.is_file()
            return {
                "state": "ready" if ready else "resume",
                "agent": aauth["agent"],
                "key_store": "Secure Enclave" if key["hardware"] else "Local file",
            }
    return {"state": "new"}


def _invitation(value: str) -> tuple[str, str]:
    try:
        url = urlsplit(value.strip())
        codes = parse_qs(url.fragment).get("code", [])
        loopback = url.hostname in {"localhost", "127.0.0.1", "::1"}
        if (url.scheme == "https" or (url.scheme == "http" and loopback)) and (
            url.hostname and url.username is None and url.password is None
            and not url.query and len(codes) == 1
        ):
            return urlunsplit((url.scheme, url.netloc, url.path.rstrip("/"), "", "")), codes[0]
    except ValueError:
        pass
    raise HTTPException(400, "Paste the complete invitation link from your identity provider.")


@router.get("/status")
def status() -> dict:
    try:
        return _status(_context())
    except (client.AAuthError, ValueError, KeyError):
        raise HTTPException(503, "Hermes could not read the local signer status.") from None


@router.post("/enroll")
def enroll(request: Enrollment) -> dict:
    if not _setup_lock.acquire(blocking=False):
        raise HTTPException(409, "Identity setup is already running.")
    try:
        ctx = _context()
        current = _status(ctx)
        if current["state"] == "new":
            provider, code = _invitation(request.invitation)
            try:
                ctx.run("aauth", "enroll", ctx.s.identity, "--provider", provider, "--code", code)
            except client.AAuthError:
                # CLI errors can contain the one-time code in the command arguments.
                raise HTTPException(502, "Enrollment failed. Check your invitation and try again.") from None
            current = _status(ctx)
        if current["state"] == "resume":
            ctx.run("grant", ctx.s.identity, "--client", client.CLIENT_NAME, "--scope",
                    "aauth", "--out", str(ctx.s.token_file))
            current = _status(ctx)
        if current["state"] != "ready":
            raise HTTPException(503, "Hermes could not finish identity setup. Try again.")
        return current
    except (client.AAuthError, ValueError, KeyError):
        raise HTTPException(503, "Hermes could not finish identity setup. Try again.") from None
    finally:
        _setup_lock.release()
