"""State of one hub as Home Assistant sees it: pushed by the hub, never polled."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
import logging
import re
from typing import TYPE_CHECKING, Any
import unicodedata

from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv, device_registry as dr, issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator
from homeassistant.util import dt as dt_util
import voluptuous as vol

from . import protocol as p
from .access import require_admin
from .ai_explain import Explainer
from .client import Connection, VordrClient
from .const import (
    CODES,
    CONF_CA_PEM,
    CONF_NAME,
    CONF_PRIVATE_KEY,
    CONF_URL,
    DOMAIN,
    EVENT_PROBLEM,
    EVENT_RUN_FINISHED,
    REASON_REBOOT_PENDING,
    VERSION,
)
from .ha_updates_installer import HaUpdatesInstaller
from .ha_updates_tracker import HaUpdatesTracker
from .readings import storage_issues
from .texts import (
    PACKAGES_NAMED,
    TEXT_KEYS,
    Texts,
    can_reboot,
    placeholders,
    problem_key,
    reboot_key,
    reboot_names,
)

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import Context

_LOGGER = logging.getLogger(__name__)

HUB_DEVICE = (DOMAIN, "hub")
# The device of Home Assistant's own updates under Vördr's rules (ADR-0158): not below the hub, it does not need it.
HA_DEVICE = (DOMAIN, "home_assistant")

# ADR-0132: after a reboot asked for through the repair, the repair stays away this long while the host still reports
# "reboot required" - the reboot takes a moment. A finished reboot run ends the wait earlier.
REBOOT_ASKED_HOLD = timedelta(minutes=30)
# ADR-0148: how much of the failed install's detail the install-again repair names (the run's log excerpt).
DETAIL_MAX = 300

# The hub's refusals by its backup check (internal/hub/registry.go, prebackup.go): an install waits for a fresh
# backup. backup_host_*: the hypervisor's agent, which makes it right before the install, cannot - one code per state
# (ADR-0199); backup_host_unavailable is the one code of an older hub for all of them.
BACKUP_REFUSALS = (
    "backup_stale",
    "backup_missing",
    "backup_unreachable",
    "backup_unmapped",
    "backup_host_unknown",
    "backup_host_not_approved",
    "backup_host_no_guest_backup",
    "backup_host_offline",
    "backup_host_unavailable",
)


# A reason to run outside the window, as the hub takes it (protocol.ValidReason): at most this many bytes of UTF-8.
MAX_REASON_BYTES = 200

# ADR-0157: a key fingerprint as the hub shows it (hex SHA-256), and how much of a waiting host's own word about its
# system the repair shows.
FINGERPRINT_PATTERN = re.compile(r"[0-9a-f]{64}")
WAITING_OS_MAX = 64
# ADR-0192: the kind of the waiting host's repair while it is fixable, in the issue's data (repairs.py).
APPROVE_HOST_KIND = "approve_host"
# ADR-0203: the kind and the text key of the problem repair while its fix installs what a button takes.
STALE_INSTALL_KIND = "stale_install"
# ADR-0208: the kind and the text key of the problem repair while its fix holds a release in another branch.
HOLD_RELEASE_KIND = "hold_release"
# How much of the release's name the repair shows; the hub bounds it, this keeps the dialog readable.
RELEASE_MAX = 64
# ADR-0211: the kind and the text key of the problem repair while its fix refreshes dependencies with a finding.
REFRESH_DEPS_KIND = "refresh_dependencies"
# ADR-0292: an update a person decides on, as it brings vulnerabilities the location does not have, none worse.
ACCEPT_FINDINGS_KIND = "accept_findings"


def valid_reason(value: Any) -> str:
    """Service field "reason" (ADR-0087): text, not blank, at most MAX_REASON_BYTES bytes, no control characters."""
    text = cv.string(value).strip()
    if not text or len(text.encode()) > MAX_REASON_BYTES or any(unicodedata.category(c) == "Cc" for c in text):
        raise vol.Invalid(f"a reason of 1 to {MAX_REASON_BYTES} bytes, without line breaks or control characters")
    return text


def local_time(at: Any) -> str:
    """A time for people in Home Assistant's zone: the clock time today, with the date on another day; "?" unknown."""
    if at is None:
        return "?"
    local = dt_util.as_local(at)
    if local.date() == dt_util.now().date():
        return local.strftime("%H:%M")
    return local.strftime("%d.%m. %H:%M")


def refusal(node: str, host: dict[str, Any] | None, code: str) -> tuple[str, dict[str, str]]:
    """The hub's refusal of a command for node as a text key and its placeholders, decided on the code and filled from
    the host's state as the hub last sent it. A code the integration knows has its own text: the backup check says what
    is missing, the minimum interval from when it works again. Any other is command_refused with the code. The buttons
    raise it as an error (VordrCoordinator.refused), the repairs' fix dialogs abort with it."""
    host = host or {}
    if code in BACKUP_REFUSALS:
        backup = host.get("backup") or {}
        last = dt_util.parse_datetime(backup.get("last") or "")
        age = round((dt_util.utcnow() - last).total_seconds() / 3600) if last else "?"
        return f"command_refused_{code}", {
            "node": node,
            "group": str(backup.get("group") or "-"),
            "age": str(age),
            "max": str(backup.get("max_age_hours", "?")),
            "hypervisor": str(backup.get("before_install") or "-"),
        }
    if code == "role_forbids":  # this client's role at the hub does not allow the command
        return "command_refused_role_forbids", {"node": node}
    if code == "outside_window_unsupported":  # the host's agent is older than ADR-0087
        return "outside_window_unsupported", {"node": node}
    if code == "outside_window":  # closed window, and the agent takes no reason (ADR-0109)
        return "command_refused_outside_window", {"node": node}
    if code == "rate_limited":  # the agent's minimum interval has not passed (ADR-0110)
        nxt = dt_util.parse_datetime(host.get("next_install") or "")
        return "command_refused_rate_limited", {"node": node, "next": local_time(nxt)}
    return "command_refused", {"node": node, "code": code}


def next_reboot(host: dict[str, Any] | None) -> datetime | None:
    """While the host's reboot window is closed, when it opens (ADR-0187); None while a reboot can be asked for, and
    from a hub or agent that does not say - then the agent alone decides, as before."""
    nxt = dt_util.parse_datetime((host or {}).get("next_reboot") or "")
    if nxt is None or nxt <= dt_util.utcnow():
        return None
    return nxt


def reboot_held(node: str, host: dict[str, Any] | None, reason: bool = False) -> tuple[str, dict[str, str]] | None:
    """Why the host's reboot window would refuse a reboot of node asked for now, as a text key and its placeholders;
    None when it would not (ADR-0187). The reboot button and the reboot repair carry no reason, so a closed window holds
    them on every host. With a reason (vordr.press_outside_window) only a host with reboot.window_only holds it."""
    nxt = next_reboot(host)
    if nxt is None:
        return None
    window_only = bool(((host or {}).get("reboot_window") or {}).get("window_only"))
    if reason and not window_only:
        return None
    return ("reboot_window_only" if window_only else "reboot_window_closed"), {"node": node, "next": local_time(nxt)}


def reboot_required(host: dict[str, Any] | None) -> bool:
    """The host reports that it needs a reboot - True only for a definite yes, never for unknown."""
    return ((host or {}).get("reboot") or {}).get("required") is True


def problem_reasons(problem: dict[str, Any]) -> set[str]:
    """All reasons of a problem; older hubs send only "reason"."""
    return {str(r) for r in (problem.get("reasons") or [problem.get("reason")]) if r}


def only_reboot_pending(problem: dict[str, Any]) -> bool:
    return problem_reasons(problem) == {REASON_REBOOT_PENDING}


def failed_install(host: dict[str, Any] | None) -> dict[str, Any] | None:
    """The host's kept failed install of the system packages (ADR-0124); None without one."""
    return (host or {}).get("failed_install") or None


def install_again_offered(host: dict[str, Any] | None) -> bool:
    """A kept failed install the repair can clear: the hub offers the install for this host (ADR-0148)."""
    return failed_install(host) is not None and bool(((host or {}).get("capabilities") or {}).get("install"))


def only_failed_install(problem: dict[str, Any] | None, host: dict[str, Any] | None) -> bool:
    """The problem is nothing but the kept failed install: the install-again repair carries all of it."""
    failed = failed_install(host)
    return bool(problem) and failed is not None and problem_reasons(problem) == {str(failed.get("state", ""))}


def stale_install_command(problem: dict[str, Any] | None, host: dict[str, Any] | None) -> str:
    """ADR-0203: the command the fix of a stale problem sends - that of the button whose updates the hub counts as
    installable (ADR-0106): "install" where it offers the install button, else "install_security" where it offers the
    button for security updates. Empty where the fix does not apply: the problem is not stale alone, the hub sends no
    count (an older hub), or the button takes none of the pending updates."""
    if not problem or problem_reasons(problem) != {"stale"}:
        return ""
    installable = (host or {}).get("installable")
    if type(installable) is not int or installable <= 0:
        return ""
    caps = (host or {}).get("capabilities") or {}
    if caps.get("install"):
        return "install"
    if caps.get("install_security"):
        return "install_security"
    return ""


def stale_install_names(host: dict[str, Any] | None) -> dict[str, str]:
    """What the fix dialog of a stale problem names: how many pending updates the button takes, of how many; "?" while
    the host's state is not known right now."""
    host = host or {}
    return {"installable": str(host.get("installable", "?")), "pending": str(host.get("pending", "?"))}


def stale_hold_release(problem: dict[str, Any] | None, host: dict[str, Any] | None) -> str:
    """ADR-0208: the release the fix of a stale problem holds - the one the host offers only in another branch, as the
    hub names it (other_branch). Empty where the fix does not apply: the problem is not stale alone, not every pending
    update is that release (problem_key is not stale_other_branch), or the hub names none (an older hub, more than one
    such release) or one too long to show."""
    if not problem or problem_reasons(problem) != {"stale"} or host is None:
        return ""
    if problem_key(problem, True, host) != "stale_other_branch":
        return ""
    release = host.get("other_branch")
    if not isinstance(release, str) or not release or len(release) > RELEASE_MAX or not release.isprintable():
        return ""
    return release


def refresh_packages(problem: dict[str, Any] | None, host: dict[str, Any] | None) -> dict[str, list[str]]:
    """ADR-0211: what the fix of a vulnerable_package problem can refresh - for each location the hub offers the
    refresh of dependencies for (capabilities.dependency_refresh, ADR-0104), the findings it says a refresh reaches
    (reach "refresh", ADR-0129), as "name version", locations and findings in the hub's order. Empty where the fix does
    not apply: the problem is not vulnerable_package alone, the hub names no reach (an older hub), or no finding is
    one a refresh the host offers would reach."""
    if not problem or problem_reasons(problem) != {"vulnerable_package"} or host is None:
        return {}
    offered = (host.get("capabilities") or {}).get("dependency_refresh") or []
    found: dict[str, list[str]] = {}
    for finding in (host.get("packages") or {}).get("findings") or []:
        location = finding.get("location")
        if finding.get("malicious") or finding.get("reach") != "refresh":
            continue
        if not isinstance(location, str) or location not in offered:
            continue
        found.setdefault(location, []).append(f"{finding.get('name')} {finding.get('version')}")
    return found


def refresh_location(problem: dict[str, Any] | None, host: dict[str, Any] | None) -> str:
    """ADR-0211: the location the fix refreshes - one run takes one location, so the first with such a finding; the
    repair stays for the next. Empty where the fix does not apply (refresh_packages)."""
    return next(iter(refresh_packages(problem, host)), "")


def refresh_names(host: dict[str, Any] | None, location: str) -> dict[str, str]:
    """What the fix dialog of a refresh names: the location and the findings there a refresh reaches, at most
    PACKAGES_NAMED of them; "?" for the findings while the host's state is not known right now or names none."""
    named = refresh_packages((host or {}).get("problem"), host).get(location) or []
    more = ", …" if len(named) > PACKAGES_NAMED else ""
    return {"location": location or "?", "packages": (", ".join(named[:PACKAGES_NAMED]) + more) if named else "?"}


def open_decisions(host: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """ADR-0292: the updates of a host the hub asks a person about, by the id that stands for exactly their new
    findings."""
    out: dict[str, dict[str, Any]] = {}
    for decision in ((host or {}).get("packages") or {}).get("decisions") or []:
        if isinstance(decision, dict) and isinstance(ident := decision.get("id"), str) and ident:
            out[ident] = decision
    return out


def _rated(finding: dict[str, Any]) -> str:
    """A rating and an EPSS score as the source and the hub gave them: "HIGH, EPSS 1.5 %"; "?" for what is missing."""
    score = finding.get("epss")
    return f"{finding.get('severity') or '?'}, EPSS " + (f"{score * 100:.2g} %" if score is not None else "?")


def decision_names(host: dict[str, Any] | None, ident: str) -> dict[str, str]:
    """What the fix dialog of a decision names: what would be updated, what the update closes and brings, and the worst
    that is installed now; "?" while the hub does not ask (any more)."""
    decision = open_decisions(host).get(ident)
    if decision is None:
        return dict.fromkeys(("update", "installed", "worst", "closed", "count", "new"), "?")
    installed = decision.get("installed") or {}
    brings = decision.get("new") or []
    total = decision.get("new_total", len(brings))
    named = [f"{n.get('name')} {n.get('version')} ({n.get('advisory')}: {_rated(n)})" for n in brings[:PACKAGES_NAMED]]
    package = decision.get("package")
    return {
        "update": f"{decision.get('location')}/{package}" if package else str(decision.get("location") or "?"),
        "installed": str(installed.get("vulnerabilities", "?")),
        "worst": _rated(installed),
        "closed": str(decision.get("closed", "?")),
        "count": str(total),
        "new": "; ".join(named) + ("; …" if total > len(named) else ""),
    }


def failed_install_names(host: dict[str, Any] | None) -> dict[str, str]:
    """How the install-again repair names the failed install: its code and the run's log excerpt on one line, at most
    DETAIL_MAX characters; "-" for what is missing."""
    failed = failed_install(host) or {}
    detail = " ".join(str(failed.get("log_excerpt") or "").split())
    return {"code": str(failed.get("state") or "-"), "detail": detail[:DETAIL_MAX] or "-"}


def waiting_hosts(hub: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    """The hosts waiting for approval at the hub as it last said, by node, as the placeholders of their repair
    (ADR-0157). Only entries whose node and fingerprint a command can carry as they are; anything else stays in the
    sensor's attributes only. The system is what the not yet approved host says about itself: one line without
    backticks, shortened, for the repair to show as code."""
    out: dict[str, dict[str, str]] = {}
    for w in (hub or {}).get("waiting") or []:
        if not isinstance(w, dict):
            continue
        node, fp = w.get("node"), w.get("fingerprint")
        if not (
            isinstance(node, str)
            and p.NAME_PATTERN.fullmatch(node)
            and isinstance(fp, str)
            and FINGERPRINT_PATTERN.fullmatch(fp)
        ):
            continue
        system = " ".join(str(w.get("os") or "").replace("`", "'").split())[:WAITING_OS_MAX]
        out[node] = {
            "node": node,
            "fingerprint": fp,
            "os": system or "?",
            "command": f"vordr-hub approve {node} --fingerprint {fp}",
        }
    return out


def host_device(node: str) -> tuple[str, str]:
    """Device identifier of a host."""
    return (DOMAIN, f"host:{node}")


@dataclass(frozen=True)
class VordrData:
    """Everything the entities show. hosts maps node -> HostView as the hub sent it."""

    connection: Connection = Connection.CONNECTING
    reason: str = ""
    hub: dict[str, Any] | None = None
    hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    # A snapshot arrived on the current connection: hosts is complete, entities may be added and removed.
    synced: bool = False


class VordrCoordinator(DataUpdateCoordinator[VordrData]):
    """Holds the hub's views and tells entities, events and repairs about changes."""

    config_entry: ConfigEntry

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=DOMAIN, update_interval=None)
        self.data = VordrData()
        self._problems: dict[str, dict[str, Any] | None] = {}
        self._runs: dict[str, tuple[str, str]] = {}  # node -> (job_id, state) of the last run seen
        self._packages: dict[str, str | None] = {}  # node -> the packages its problem names (placeholder)
        self._reboot_asked: dict[str, datetime] = {}  # node -> when a reboot was asked for through the repair
        # node -> whether the install-again repair carries the whole problem (its own repair is gone then)
        self._carried: dict[str, bool] = {}
        # node -> the text key of its problem's repair: the same problem gets another text when what the host lets
        # Vördr do changes (reboot, install; ADR-0197)
        self._text_keys: dict[str, str | None] = {}
        self._waiting: set[str] = set()  # nodes with a repair "waits for approval" (ADR-0157)
        self._waiting_fixable = False  # whether those repairs were made fixable (ADR-0192)
        self._hold_fixable = False  # whether the hub's status named hold_release when the repairs were made (ADR-0208)
        self.hub_device_id = ""  # set at setup; host devices hang below it
        self.texts = Texts(hass)  # loaded at setup, before the first message
        # Home Assistant's own updates under Vördr's rules (ADR-0158): held here, but independent of the hub.
        self.ha_updates = HaUpdatesTracker(hass, entry)
        # ... and installed by Vördr only once the options switch it on (ADR-0162).
        self.ha_updates_installer = HaUpdatesInstaller(hass, entry, self.ha_updates)
        # Optional AI explanations of failed runs (ADR-0166): advisory, shown on the last-run sensor and as an event.
        self.ai = Explainer(hass, entry, lambda: set(self.data.hosts), self.async_update_listeners)
        self.client = VordrClient(
            hass,
            entry.data[CONF_URL],
            entry.data.get(CONF_CA_PEM, ""),
            entry.data[CONF_NAME],
            p.load_private_key(entry.data[CONF_PRIVATE_KEY]),
            VERSION,
            self._on_message,
            self._on_connection,
        )

    async def _async_update_data(self) -> VordrData:
        return self.data  # pushed only; a refresh has nothing to fetch

    @property
    def connected(self) -> bool:
        """Approved, connected and holding a complete view."""
        return self.data.connection == Connection.APPROVED and self.data.synced

    async def command(self, node: str, command: str, *, by: Context | None) -> str:
        """Send a command; returns the hub's code (ok or the reason for refusing).

        by: the context of the call that asks for it, so that a signed-in user who is no administrator is refused
        before anything is sent (ADR-0279); None only where Home Assistant itself lets no one else in. A check is
        open to every user: it changes nothing on the host (ADR-0202).
        """
        if command != "check":
            await require_admin(self.hass, by)
        result = await self.client.command(node, command)
        return str(result.get("code", ""))

    async def hold_release(self, node: str, release: str) -> str:
        """Hold the release node offers only in another branch (ADR-0208); returns the hub's code (ok or the reason for
        refusing) or one of the client's."""
        return await self.client.hold_release(node, release)

    async def command_outside_window(self, node: str, command: str, reason: str, *, by: Context | None) -> None:
        """Send an install or reboot command that may run outside the host's window, with the person's reason
        (ADR-0087). Only where the hub offers it: an older hub would drop the reason, an older agent refuse the job.
        by: as for command; none of these is a check."""
        await require_admin(self.hass, by)
        if not ((self.data.hosts.get(node) or {}).get("capabilities") or {}).get("outside_window"):
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="outside_window_unsupported",
                translation_placeholders={"node": node},
            )
        result = await self.client.command(node, command, reason)
        code = str(result.get("code", ""))
        if code != "ok":
            raise self.refused(node, code)

    def refused(self, node: str, code: str) -> HomeAssistantError:
        """The hub's refusal as an error for people (see refusal)."""
        key, names = refusal(node, self.data.hosts.get(node), code)
        return HomeAssistantError(translation_domain=DOMAIN, translation_key=key, translation_placeholders=names)

    # --- from the client

    @callback
    def _on_connection(self, state: Connection, reason: str) -> None:
        synced = self.data.synced and state == Connection.APPROVED
        self._connection_issues(state, reason)
        if self.client.offers_host_approval != self._waiting_fixable:
            # The hub's status named approve_host or no longer does (a role change, a connection that ended or came):
            # the waiting hosts' repairs follow now, not with the next change of the hub's view (ADR-0192).
            self._waiting_issues(self.data.hub)
        if self.client.offers_release_hold != self._hold_fixable:
            # The hub's status named hold_release or no longer does (a role change, a connection that ended or came):
            # a repair whose fix holds a release follows now (ADR-0208).
            self._hold_fixable = self.client.offers_release_hold
            limits = (self.data.hub or {}).get("limits")
            for node, host in self.data.hosts.items():
                self._track(node, host, limits, False)
        if state == self.data.connection and reason == self.data.reason and synced == self.data.synced:
            return
        self.async_set_updated_data(replace(self.data, connection=state, reason=reason, synced=synced))

    @callback
    def _on_message(self, msg: dict[str, Any]) -> None:
        t = msg["t"]
        hosts, hub, synced = dict(self.data.hosts), self.data.hub, self.data.synced
        changed: set[str] = set()
        removed: set[str] = set()
        if t == p.T_SNAPSHOT:
            hub, synced = msg.get("hub"), True
            new = {h["node"]: h for h in msg.get("hosts") or [] if isinstance(h, dict) and "node" in h}
            removed = set(hosts) - set(new)
            changed = set(new)
            hosts = new
        elif t == p.T_HOST and isinstance(msg.get("host"), dict) and "node" in msg["host"]:
            host = msg["host"]
            hosts[host["node"]] = host
            changed = {host["node"]}
        elif t == p.T_HOST_REMOVED:
            node = str(msg.get("node", ""))
            if hosts.pop(node, None) is not None:
                removed = {node}
        elif t == p.T_HUB:
            hub = msg.get("hub")
        else:
            _LOGGER.debug("ignoring message type %s", t)
            return
        limits = (hub or {}).get("limits")
        for node in changed:
            self._track(node, hosts[node], limits, t == p.T_SNAPSHOT)
        for node in removed:
            self._forget(node)
        self.async_set_updated_data(replace(self.data, hub=hub, hosts=hosts, synced=synced))
        if t == p.T_SNAPSHOT:
            self._remove_stale_devices(set(hosts))
        if t in (p.T_SNAPSHOT, p.T_HUB):
            self._waiting_issues(hub)
        self._hub_version((hub or {}).get("version"))

    def _hub_version(self, version: str | None) -> None:
        """The hub device is created before the first connection; its version arrives with the hub's view."""
        reg = dr.async_get(self.hass)
        dev = reg.async_get(self.hub_device_id) if self.hub_device_id else None
        if dev and version and dev.sw_version != version:
            reg.async_update_device(dev.id, sw_version=version)

    # --- events, repairs, devices

    def _track(self, node: str, host: dict[str, Any], limits: dict[str, Any] | None, snapshot: bool) -> None:
        problem = host.get("problem")
        old = self._problems.get(node, _UNSEEN)
        # A package problem is also new when other packages are behind it (another malicious version turned up).
        packages = placeholders(node, problem, limits, host)["packages"] if problem else None
        changed = old is _UNSEEN or _problem_key(old) != _problem_key(problem) or packages != self._packages.get(node)
        reboot = can_reboot(host)
        if changed and (problem or old not in (_UNSEEN, None)):
            # A new or changed problem, or one that ended; after a restart only the problems still there.
            self.hass.bus.async_fire(EVENT_PROBLEM, self._problem_event(node, problem, limits, reboot, host))
        carried = only_failed_install(problem, host) and install_again_offered(host)
        text_key = problem_key(problem, reboot, host) if problem else None
        if text_key is not None and stale_install_command(problem, host):
            text_key = STALE_INSTALL_KIND  # the repair has a fix now, and with it another text (ADR-0203)
        elif text_key is not None and self._hold_offered(problem, host):
            text_key = (
                f"{HOLD_RELEASE_KIND}:{stale_hold_release(problem, host)}"  # its fix holds this release (ADR-0208)
            )
        elif text_key is not None and (location := refresh_location(problem, host)):
            text_key = f"{REFRESH_DEPS_KIND}:{location}"  # its fix refreshes this location (ADR-0211)
        if changed or snapshot or carried != self._carried.get(node, False) or text_key != self._text_keys.get(node):
            # After a reconnect too: the hub's limits, which the repair names, may have changed. And when the
            # install-again repair starts or stops carrying the problem (capability or failed install changed), or the
            # same problem needs another text or gains or loses its fix (the host's reboot or install offer changed; no
            # event for that).
            self._problem_issue(node, problem, limits, reboot, host)
        self._problems[node] = problem
        self._packages[node] = packages
        self._carried[node] = carried
        self._text_keys[node] = text_key
        self._install_again_issue(node, host)

        run = host.get("last_run") or {}
        seen = (str(run.get("job_id", "")), str(run.get("state", "")))
        before = self._runs.get(node)
        if run and seen[1] in CODES and before is not None and before != seen:
            state = seen[1]
            key = problem_key({"reason": state}, reboot)
            self.hass.bus.async_fire(
                EVENT_RUN_FINISHED,
                {
                    "node": node,
                    "job_id": seen[0],
                    "verb": run.get("verb"),
                    "scope": run.get("scope", ""),
                    "by": run.get("by", ""),  # who started it: ha:<client>, admin, rollout
                    "state": state,
                    # What it means and what to do, in every shipped language; none for plain ok.
                    "message": self.texts.messages(key, placeholders(node, {"reason": state}, limits))
                    if state in TEXT_KEYS
                    else {},
                    "summary": run.get("summary") or {},
                },
            )
            self.ai.run_finished(node, run)  # a failed run: explained by AI if switched on, advice only
            if run.get("verb") == "reboot":  # the asked-for reboot ran: from now on the host's report decides
                self._reboot_asked.pop(node, None)
            # Home Assistant removes a repair once its fix dialog is confirmed. A run that ended without ending the
            # problem changes nothing the checks above look at, so the repair is made again here (ADR-0211).
            self._problem_issue(node, problem, limits, reboot, host)
        self._runs[node] = seen
        self._reboot_issue(node, host, problem)
        self._storage_issues(node, host)
        self._decision_issues(node, host)

        device = host.get("device") or {}
        reg = dr.async_get(self.hass)
        entry = reg.async_get_device_by_identifier(host_device(node), self.config_entry.entry_id)
        if entry and (entry.sw_version != device.get("agent_version") or entry.model != device.get("model")):
            reg.async_update_device(entry.id, sw_version=device.get("agent_version"), model=device.get("model"))

    def _problem_event(
        self,
        node: str,
        problem: dict[str, Any] | None,
        limits: dict[str, Any] | None,
        reboot: bool = True,
        host: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Codes for automations, plus the repair text in every shipped language (message.de, message.en, ...)."""
        if not problem:
            return {
                "node": node,
                "active": False,
                "reason": None,
                "reasons": [],
                "check_failed_code": None,
                "message": {},
            }
        return {
            "node": node,
            "active": True,
            "reason": problem.get("reason"),
            "reasons": problem.get("reasons") or [],
            "check_failed_code": problem.get("check_failed_code"),
            "message": self.texts.messages(
                problem_key(problem, reboot, host), placeholders(node, problem, limits, host)
            ),
        }

    def _forget(self, node: str) -> None:
        if self._problems.get(node):
            self.hass.bus.async_fire(EVENT_PROBLEM, self._problem_event(node, None, None))
        self._problems.pop(node, None)
        self._packages.pop(node, None)
        self._text_keys.pop(node, None)
        self._runs.pop(node, None)
        self._reboot_asked.pop(node, None)
        self._carried.pop(node, None)
        self.ai.forget(node)
        ir.async_delete_issue(self.hass, DOMAIN, f"problem_{node}")
        ir.async_delete_issue(self.hass, DOMAIN, f"reboot_{node}")
        ir.async_delete_issue(self.hass, DOMAIN, f"install_again_{node}")
        self._storage_issues(node, None)
        self._decision_issues(node, None)
        reg = dr.async_get(self.hass)
        if entry := reg.async_get_device_by_identifier(host_device(node), self.config_entry.entry_id):
            reg.async_remove_device(entry.id)

    def _remove_stale_devices(self, nodes: set[str]) -> None:
        """After a snapshot: devices of hosts the hub no longer has (forgotten while HA was down) go too."""
        reg = dr.async_get(self.hass)
        for entry in dr.async_entries_for_config_entry(reg, self.config_entry.entry_id):
            for domain, ident in entry.identifiers:
                if domain == DOMAIN and ident.startswith("host:") and ident[5:] not in nodes:
                    reg.async_remove_device(entry.id)

    def _hold_offered(self, problem: dict[str, Any] | None, host: dict[str, Any] | None) -> bool:
        """ADR-0208: the problem repair's fix holds a release in another branch - the fix applies and the hub's status
        names hold_release."""
        return self.client.offers_release_hold and bool(stale_hold_release(problem, host))

    def _problem_issue(
        self,
        node: str,
        problem: dict[str, Any] | None,
        limits: dict[str, Any] | None,
        reboot: bool,
        host: dict[str, Any] | None = None,
    ) -> None:
        """One text per problem key, so that the frontend shows all of it in the reader's language."""
        issue_id = f"problem_{node}"
        if (
            not problem
            or (only_reboot_pending(problem) and reboot_required(host))
            or (only_failed_install(problem, host) and install_again_offered(host))
        ):
            # A problem that is nothing but the long-pending reboot shows in the host's reboot repair (ADR-0132), one
            # that is nothing but a kept failed install in the install-again repair (ADR-0148); both can also act.
            # The problem sensor and event stay as they are.
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
            return
        if stale_install_command(problem, host):
            # ADR-0203: updates pending too long that a button takes - the fix installs them, as that button would. A
            # fixable repair shows its text in the fix dialog (hassfest allows a description or a fix flow, not both),
            # which names the counts when it opens. The problem sensor and event keep the stale text.
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                issue_id,
                is_fixable=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=STALE_INSTALL_KIND,
                translation_placeholders={"node": node, **stale_install_names(host)},
                data={"entry_id": self.config_entry.entry_id, "node": node, "kind": STALE_INSTALL_KIND},
            )
            return
        if self._hold_offered(problem, host):
            # ADR-0208: every pending update is a release the host offers only in another branch - the fix holds it,
            # so that it no longer counts as pending too long while the device stays on its branch. Its text is in the
            # fix dialog, as for stale_install.
            release = stale_hold_release(problem, host)
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                issue_id,
                is_fixable=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=HOLD_RELEASE_KIND,
                translation_placeholders={"node": node, "release": release},
                data={
                    "entry_id": self.config_entry.entry_id,
                    "node": node,
                    "kind": HOLD_RELEASE_KIND,
                    "release": release,
                },
            )
            return
        if location := refresh_location(problem, host):
            # ADR-0211: vulnerable packages a refresh of a location's dependencies reaches - the fix sends that
            # refresh, as the service vordr.refresh_dependencies would. Its text is in the fix dialog, as for
            # stale_install; the problem sensor and event keep naming every finding with something to do.
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                issue_id,
                is_fixable=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=REFRESH_DEPS_KIND,
                translation_placeholders={"node": node, **refresh_names(host, location)},
                data={
                    "entry_id": self.config_entry.entry_id,
                    "node": node,
                    "kind": REFRESH_DEPS_KIND,
                    "location": location,
                },
            )
            return
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            issue_id,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key=f"problem_{problem_key(problem, reboot, host)}",
            translation_placeholders=placeholders(node, problem, limits, host),
        )

    def reboot_asked(self, node: str) -> None:
        """The repair's fix sent a reboot the hub accepted: keep the repair away until it ran (REBOOT_ASKED_HOLD)."""
        self._reboot_asked[node] = dt_util.utcnow()

    def _install_again_issue(self, node: str, host: dict[str, Any]) -> None:
        """ADR-0148: a kept failed install (ADR-0124) stays a problem until an install goes through. Where the hub
        offers the install, it is a fixable repair whose fix installs again - after the cause was fixed by hand, a run
        with nothing left to install clears it. Gone once the hub no longer keeps the failure."""
        issue_id = f"install_again_{node}"
        failed = failed_install(host)
        if failed is None or not install_again_offered(host):
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
            return
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            issue_id,
            is_fixable=True,
            severity=ir.IssueSeverity.WARNING,
            translation_key="install_again",
            # A fixable repair shows its text in the fix dialog (hassfest allows a description or a fix flow, not both):
            # the flow names code and detail from the host's state when it opens; here they only travel along.
            translation_placeholders={"node": node, **failed_install_names(host)},
            data={"entry_id": self.config_entry.entry_id, "node": node, "kind": "install_again"},
        )

    def _reboot_issue(self, node: str, host: dict[str, Any], problem: dict[str, Any] | None) -> None:
        """ADR-0132: a host that needs a reboot is a repair from its first report on, until the host reports it no
        longer needs one. Fixable where the hub offers the reboot; a warning that turns into an error once the hub
        calls it a problem (reboot_pending, ADR-0014)."""
        issue_id = f"reboot_{node}"
        if not reboot_required(host):  # no, or unknown (no signal answered): nothing to claim
            self._reboot_asked.pop(node, None)
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
            return
        asked = self._reboot_asked.get(node)
        if asked is not None and dt_util.utcnow() - asked < REBOOT_ASKED_HOLD:
            return
        self._reboot_asked.pop(node, None)
        fixable = can_reboot(host)
        overdue = bool(problem) and REASON_REBOOT_PENDING in problem_reasons(problem)
        since = (host.get("reboot") or {}).get("since")
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            issue_id,
            is_fixable=fixable,
            severity=ir.IssueSeverity.ERROR if overdue else ir.IssueSeverity.WARNING,
            # The reason and what it names (ADR-0201); a change of either makes the repair again, like any change.
            translation_key=reboot_key(host),
            translation_placeholders={
                "node": node,
                "since": local_time(dt_util.parse_datetime(since) if since else None),
                **reboot_names(host),
            },
            data={"entry_id": self.config_entry.entry_id, "node": node},
        )

    def _storage_issues(self, node: str, host: dict[str, Any] | None) -> None:
        """ADR-0237: a repair for each volume that is low and each watched folder over its limit, gone once the host
        measures otherwise or its agent.yaml no longer names it; None: the host is gone. A warning without a fix: Vördr
        deletes nothing. What is there to take away comes from the issue registry, so a repair from before a reload of
        the entry goes too; a node has no colon."""
        prefix = f"storage_{node}:"
        wanted = {f"{prefix}{key}": issue for key, issue in storage_issues(node, host).items()}
        for domain, issue_id in list(ir.async_get(self.hass).issues):
            if domain == DOMAIN and issue_id.startswith(prefix) and issue_id not in wanted:
                ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        for issue_id, issue in wanted.items():
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                issue_id,
                is_fixable=False,
                severity=ir.IssueSeverity.WARNING,
                translation_key=issue.key,
                translation_placeholders=issue.placeholders,
            )

    def _decision_issues(self, node: str, host: dict[str, Any] | None) -> None:
        """ADR-0292: a fixable repair for each update the hub asks a person about; its fix installs it. Gone once the
        hub no longer asks: installed, weighed otherwise, or the location changed. None: the host is gone. What is there
        to take away comes from the issue registry, as for the storage repairs."""
        prefix = f"decide_{node}:"
        open_now = open_decisions(host)
        for domain, issue_id in list(ir.async_get(self.hass).issues):
            if domain == DOMAIN and issue_id.startswith(prefix) and issue_id.removeprefix(prefix) not in open_now:
                ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        for ident in open_now:
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                f"{prefix}{ident}",
                is_fixable=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=ACCEPT_FINDINGS_KIND,
                translation_placeholders={"node": node, **decision_names(host, ident)},
                data={
                    "entry_id": self.config_entry.entry_id,
                    "node": node,
                    "kind": ACCEPT_FINDINGS_KIND,
                    "decision": ident,
                },
            )

    def _waiting_issues(self, hub: dict[str, Any] | None) -> None:
        """ADR-0157: a host waiting for approval at the hub is a repair that shows the fingerprint the hub saw and the
        command that approves it, to be run at the hub after comparing with the host's own `vordr-agent identity`. A
        warning, because a new host is news, not an alarm. Gone as soon as the hub no longer lists the host as waiting:
        approved, rejected or forgotten. ADR-0192: while the hub's status names approve_host, the repair is fixable,
        with a text of its own; its fix asks for the fingerprint the host printed (repairs.ApproveHostFlow)."""
        waiting = waiting_hosts(hub)
        fixable = self.client.offers_host_approval
        for node in self._waiting - set(waiting):
            ir.async_delete_issue(self.hass, DOMAIN, f"waiting_{node}")
        for node, names in waiting.items():
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                f"waiting_{node}",
                is_fixable=fixable,
                severity=ir.IssueSeverity.WARNING,
                translation_key="waiting_host_approve" if fixable else "waiting_host",
                translation_placeholders=names,
                data={"kind": APPROVE_HOST_KIND, "entry_id": self.config_entry.entry_id, "node": node}
                if fixable
                else None,
            )
        self._waiting, self._waiting_fixable = set(waiting), fixable

    def _connection_issues(self, state: Connection, reason: str) -> None:
        if state == Connection.REJECTED and reason == p.REASON_PROTOCOL_MISMATCH:
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                "protocol_mismatch",
                is_fixable=False,
                severity=ir.IssueSeverity.ERROR,
                translation_key="protocol_mismatch",
                translation_placeholders={"protocol": str(p.PROTOCOL)},
            )
        elif state == Connection.REJECTED:
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                "client_rejected",
                is_fixable=False,
                severity=ir.IssueSeverity.ERROR,
                translation_key="client_rejected",
                translation_placeholders={
                    "reason": reason or "-",
                    "name": self.config_entry.data[CONF_NAME],
                    "fingerprint": self.client.fingerprint,
                },
            )
        elif state == Connection.APPROVED:
            ir.async_delete_issue(self.hass, DOMAIN, "protocol_mismatch")
            ir.async_delete_issue(self.hass, DOMAIN, "client_rejected")


_UNSEEN: Any = object()


def _problem_key(problem: dict[str, Any] | None) -> tuple[Any, ...] | None:
    if not problem:
        return None
    return (problem.get("reason"), tuple(problem.get("reasons") or ()), problem.get("check_failed_code"))
