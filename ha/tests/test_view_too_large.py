"""A host whose view the hub cut to its size (ADR-0278) - against the fake hub."""

from __future__ import annotations

from homeassistant.const import STATE_ON, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry, async_capture_events

from custom_components.vordr.const import DOMAIN, EVENT_PROBLEM

from .conftest import FakeHub, host_view, wait_until

CAPS = {"check": True, "install": True, "install_security": False, "reboot": True, "agent_update": False}
# What the hub sends in place of a view above its size: who the host is, what it may be asked to do, no report.
CUT = {
    "problem": {"reason": "view_too_large", "reasons": ["view_too_large", "stale"]},
    "pending": None,
    "security": None,
    "installable": None,
    "system": None,
    "reboot": {"required": None, "checked": []},
    "last_report": None,
    "capabilities": CAPS,
}
KEPT = (
    "sensor.vordr_h_pending_updates",
    "sensor.vordr_h_security_updates",
    "update.vordr_h_system",
    "button.vordr_h_reboot",
    "button.vordr_h_check",
)


async def test_a_cut_view_is_a_problem_with_its_own_text_and_removes_no_entity(
    hass: HomeAssistant, entry: MockConfigEntry, fake_hub: FakeHub
) -> None:
    """The cut view names the problem view_too_large: a repair and an event with its own text in both languages. The
    host's entities stay - what depends on a report is unknown, not gone - and come back with the next whole view."""
    fake_hub.hosts["h"] = host_view("h", capabilities=CAPS)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected)
    await hass.async_block_till_done()
    registry = er.async_get(hass)
    assert all(registry.async_get(entity_id) for entity_id in KEPT)
    assert hass.states.get("sensor.vordr_h_pending_updates").state == "2"

    events = async_capture_events(hass, EVENT_PROBLEM)
    await fake_hub.push_host(host_view("h", **CUT))
    await wait_until(lambda: hass.states.get("binary_sensor.vordr_h_problem").state == STATE_ON)
    await hass.async_block_till_done()
    problem = hass.states.get("binary_sensor.vordr_h_problem")
    assert problem.attributes["reason"] == "view_too_large" and problem.attributes["next_step"] == "view_too_large"
    issue = ir.async_get(hass).async_get_issue(DOMAIN, "problem_h")
    assert issue is not None and issue.translation_key == "problem_view_too_large"
    assert events[-1].data["reason"] == "view_too_large" and events[-1].data["reasons"] == ["view_too_large", "stale"]
    assert "host_view_cut" in events[-1].data["message"]["en"] and "host_view_cut" in events[-1].data["message"]["de"]
    assert all(registry.async_get(entity_id) for entity_id in KEPT)
    assert hass.states.get("sensor.vordr_h_pending_updates").state == STATE_UNKNOWN

    await fake_hub.push_host(host_view("h", capabilities=CAPS))
    await wait_until(lambda: hass.states.get("sensor.vordr_h_pending_updates").state == "2")
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, "problem_h") is None
    assert events[-1].data["active"] is False
