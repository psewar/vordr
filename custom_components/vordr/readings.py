"""What a host measures besides its updates (ADR-0237): free space per volume and the size of the folders its agent.yaml
names, as the hub passes them on in the host view. The agent judges them; here its codes become entities and repairs.
Nothing of it is an "Update problem": a full disk on one host holds nothing back on another."""

from __future__ import annotations

from typing import Any, Final, NamedTuple

from homeassistant.util import dt as dt_util

GIB: Final = 1 << 30
MIB: Final = 1 << 20

# The agent's codes (internal/readings). What is not measured is unknown, and so is a code a newer agent sends.
UNKNOWN: Final = "unknown"
LOW: Final = "low"
OVER_LIMIT: Final = "over_limit"
OVER_LIMIT_RECENT: Final = "over_limit_recent"  # over it even without the old files
VOLUME_STATES: Final = ("ok", LOW, UNKNOWN)
FOLDER_STATES: Final = ("ok", OVER_LIMIT, OVER_LIMIT_RECENT, UNKNOWN)
REASONS: Final = ("missing", "link", "not_local", "not_mounted", "unreadable", "timeout")

# The text keys of the repairs: one per state, and for over_limit whether agent.yaml says what counts as old.
ISSUE_LOW: Final = "storage_low"
ISSUE_OVER_LIMIT: Final = "storage_over_limit"
ISSUE_OVER_LIMIT_OLD: Final = "storage_over_limit_old"
ISSUE_OVER_LIMIT_RECENT: Final = "storage_over_limit_recent"
ISSUE_KEYS: Final = (ISSUE_LOW, ISSUE_OVER_LIMIT, ISSUE_OVER_LIMIT_OLD, ISSUE_OVER_LIMIT_RECENT)

LABEL_MAX: Final = 64  # characters of a path that still make a name


def _entries(host: dict[str, Any] | None, section: str) -> dict[str, dict[str, Any]]:
    readings = (host or {}).get("readings")
    entries = readings.get(section) if isinstance(readings, dict) else None
    return {
        e["id"]: e
        for e in (entries if isinstance(entries, list) else [])
        if isinstance(e, dict) and isinstance(e.get("id"), str) and e["id"]
    }


def volumes(host: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """The host's volumes by id, in the agent's order; empty for a host that measures none."""
    return _entries(host, "volumes")


def folders(host: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """The folders the host's agent.yaml names, by id."""
    return _entries(host, "folders")


def number(entry: dict[str, Any], key: str) -> int | None:
    value = entry.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def measured(entry: dict[str, Any], key: str) -> int | None:
    """A number of an entry that was measured; None for one that was not - never zero."""
    return None if entry.get("state") in (None, UNKNOWN) else number(entry, key)


def in_unit(value: int | None, unit: int) -> float | None:
    return None if value is None else round(value / unit, 2)


def volume_label(volume: dict[str, Any]) -> str:
    """How a volume is named: by where it is mounted ("C:", "/boot"), which reads the same in every language; by its id
    where that is too long."""
    path = str(volume.get("path") or "")
    if len(path) == 3 and path.endswith(":\\"):
        path = path[:2]
    return path if 0 < len(path) <= LABEL_MAX else str(volume["id"])


def folder_label(folder: dict[str, Any]) -> str:
    return str(folder.get("name") or folder["id"])


def storage_on(host: dict[str, Any] | None) -> bool | None:
    """Whether a volume is low or a folder is over its limit; None when neither is, but something was not measured."""
    states = [e.get("state") for e in (*volumes(host).values(), *folders(host).values())]
    if any(s in (LOW, OVER_LIMIT, OVER_LIMIT_RECENT) for s in states):
        return True
    return False if states and all(s == "ok" for s in states) else None


def storage_attributes(host: dict[str, Any] | None) -> dict[str, Any]:
    """Each volume and folder that is not ok, by its id and codes."""
    rows: dict[str, list[dict[str, Any]]] = {"problems": [], UNKNOWN: []}
    for kind, entries in (("volume", volumes(host)), ("folder", folders(host))):
        for ident, e in entries.items():
            state = e.get("state")
            if state == "ok":
                continue
            row = {kind: ident, "state": state, **({"reason": e["reason"]} if e.get("reason") else {})}
            rows["problems" if state in (LOW, OVER_LIMIT, OVER_LIMIT_RECENT) else UNKNOWN].append(row)
    readings = (host or {}).get("readings")
    return {**rows, "checked_at": readings.get("checked_at") if isinstance(readings, dict) else None}


def size_text(value: int | None) -> str:
    """A size for a text: MiB below one GiB, GiB from there on."""
    if value is None:
        return "?"
    return f"{value / GIB:.1f} GiB" if value >= GIB else f"{value / MIB:.1f} MiB"


def code_text(value: Any) -> str:
    """Text the operator of the host wrote, to be shown as code: on one line, and without what would end the code."""
    return " ".join(str(value or "-").replace("`", "'").split())


class StorageIssue(NamedTuple):
    key: str  # ISSUE_KEYS
    placeholders: dict[str, str]


def storage_issues(node: str, host: dict[str, Any] | None) -> dict[str, StorageIssue]:
    """The repairs for a host's space, by "volume:<id>" and "folder:<id>": one per low volume and per folder over its
    limit. A reading that did not see everything counts at least what it names ("≥")."""
    issues: dict[str, StorageIssue] = {}
    for ident, v in volumes(host).items():
        if v.get("state") == LOW:
            names = {"volume": code_text(volume_label(v)), "id": ident}
            sizes = {k: size_text(number(v, k)) for k in ("free", "size", "low")}
            issues[f"volume:{ident}"] = StorageIssue(ISSUE_LOW, {"node": node, **names, **sizes})
    for ident, f in folders(host).items():
        state = f.get("state")
        if state not in (OVER_LIMIT, OVER_LIMIT_RECENT):
            continue
        days = number(f, "older_than_days")
        key = ISSUE_OVER_LIMIT_RECENT
        if state == OVER_LIMIT:
            key = ISSUE_OVER_LIMIT_OLD if days else ISSUE_OVER_LIMIT
        at_least = "≥ " if f.get("reason") else ""
        issues[f"folder:{ident}"] = StorageIssue(
            key,
            {
                "node": node,
                "folder": code_text(folder_label(f)),
                "id": ident,
                "path": code_text(f.get("path")),
                "size": at_least + size_text(number(f, "size")),
                "max": size_text(number(f, "max")),
                "days": str(days or "-"),
                "old_size": at_least + size_text(number(f, "old_size")),
                "old_count": at_least + str(number(f, "old_count") or 0),
            },
        )
    return issues


def oldest(folder: dict[str, Any]) -> str | None:
    """The date of the folder's oldest file, in Home Assistant's time zone."""
    at = dt_util.parse_datetime(str(folder.get("oldest") or ""))
    return dt_util.as_local(at).isoformat(timespec="minutes") if at is not None else None
