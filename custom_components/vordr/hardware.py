"""The machine a host runs on, as its agent reports it (ADR-0291) and the hub passes it on with the host's device."""

from __future__ import annotations

from typing import Any

from homeassistant.const import MAX_LENGTH_STATE_STATE


def hardware(host: dict[str, Any] | None) -> dict[str, Any]:
    """The host's vendor, model, cpu and memory in bytes (ADR-0291), each only if the agent found it out."""
    told = ((host or {}).get("device") or {}).get("hardware")
    if not isinstance(told, dict):
        return {}
    return {key: told[key] for key in ("vendor", "model", "cpu", "memory") if told.get(key)}


def machine(host: dict[str, Any] | None) -> str | None:
    """The machine in one line: manufacturer and model, else the processor. A state holds MAX_LENGTH_STATE_STATE
    characters at most, and two facts can be longer together."""
    told = hardware(host)
    vendor, model = told.get("vendor", ""), told.get("model", "")
    name = model if model.lower().startswith(vendor.lower()) else f"{vendor} {model}"
    return (name.strip() or told.get("cpu") or "")[:MAX_LENGTH_STATE_STATE] or None
