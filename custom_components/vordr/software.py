"""Which containers and named services of a host run (ADR-0288), as the hub passes them on in the host view. The agent
judges what is down; here its report becomes one sensor per host. What could not be read is unknown, never zero."""

from __future__ import annotations

from typing import Any, Final

from .readings import code_text

NAMED: Final = 5  # entries a problem text names; "…" when there are more


def software(host: dict[str, Any] | None) -> dict[str, Any] | None:
    """The host's last report; None for a host that sends none."""
    report = (host or {}).get("software")
    return report if isinstance(report, dict) else None


def entries(host: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The containers and services, those that are down first (the agent's order)."""
    found = (software(host) or {}).get("entries")
    return [e for e in (found if isinstance(found, list) else []) if isinstance(e, dict) and e.get("name")]


def down(host: dict[str, Any] | None) -> list[str]:
    return [str(e["name"]) for e in entries(host) if e.get("down") is True]


def not_running(host: dict[str, Any] | None) -> int | None:
    """How many are down. None when none is known to be, but something could not be read, was left out, or only running
    containers can be seen."""
    report = software(host)
    if report is None:
        return None
    count = len(down(host))
    if count == 0 and (report.get("unread") or report.get("cut") or report.get("running_only")):
        return None
    return count


def attributes(host: dict[str, Any] | None) -> dict[str, Any]:
    report = software(host)
    if report is None:
        return {}
    attrs: dict[str, Any] = {"not_running": down(host), "software": entries(host), "read_at": report.get("read_at")}
    if unread := [u for u in report.get("unread") or [] if isinstance(u, dict)]:
        attrs["unread"] = {str(u.get("kind")): u.get("reason") for u in unread}
    for flag in ("cut", "running_only"):
        if report.get(flag) is True:
            attrs[flag] = True
    return attrs


def software_list(host: dict[str, Any] | None) -> str:
    """The names behind the problem software_not_running, for a text; "-" when there are none."""
    names = down(host)
    if not names:
        return "-"
    return ", ".join(f"`{code_text(n)}`" for n in names[:NAMED]) + (", …" if len(names) > NAMED else "")
