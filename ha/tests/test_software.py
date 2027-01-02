"""Containers and named services of a host (ADR-0288): one sensor per host that counts what is down and lists all. What
could not be read is unknown, never zero. A problem only where the hub says so."""

from __future__ import annotations

import json
from typing import Any

from homeassistant.const import STATE_OFF, STATE_ON, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er, issue_registry as ir
import pytest
from pytest_homeassistant.common import MockConfigEntry, async_capture_events

from custom_components.vordr.const import DOMAIN, EVENT_PROBLEM
from custom_components.vordr.diagnostics import async_get_config_entry_diagnostics
from custom_components.vordr.software import software_list

from .conftest import FakeHub, host_view, wait_until

SENSOR = "sensor.vordr_web_software_not_running"
PROBLEM = "binary_sensor.vordr_web_problem"
WORKER = {
    "kind": "service",
    "name": "worker",
    "description": "Example",
    "state": "failed",
    "start": "auto",
    "down": True,
}
SHOP = {
    "kind": "container",
    "name": "shop-web-1",
    "project": "shop",
    "service": "web",
    "image": "registry.example.org/shop:1",
    "state": "running",
    "health": "healthy",
    "since": "2026-10-01T06:00:00Z",
    "start": "auto",
}


def view(*entries: dict[str, Any], problem: dict[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    report = {"read_at": "2026-10-29T00:00:00Z", "kinds": ["container", "service"], "entries": list(entries), **over}
    return host_view("web", software=report, problem=problem)


async def setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected)
    await hass.async_block_till_done()


async def test_one_sensor_counts_and_lists(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    """The count of what is down and the whole list, which stays out of the recorder. By itself it is no problem. A host
    that sends no list has no sensor."""
    fake_hub.hosts["web"] = view(WORKER, SHOP)
    fake_hub.hosts["plain"] = host_view("plain")
    await setup(hass, entry)
    state = hass.states.get(SENSOR)
    assert state.state == "1" and state.attributes["friendly_name"] == "Vördr web Software not running"
    assert state.attributes["not_running"] == ["worker"] and state.attributes["software"] == [WORKER, SHOP]
    assert state.attributes["read_at"] == "2026-10-29T00:00:00Z"
    assert not {"unread", "cut", "running_only"} & set(state.attributes)
    assert {"software", "not_running"} <= state.state_info["unrecorded_attributes"]
    assert hass.states.get(PROBLEM).state == STATE_OFF
    assert er.async_get(hass).async_get("sensor.vordr_plain_software_not_running") is None

    await fake_hub.push_host(view(SHOP))
    await wait_until(lambda: hass.states.get(SENSOR).state == "0")
    # agent.yaml no longer asks for it: the sensor goes
    await fake_hub.push_host(host_view("web"))
    await wait_until(lambda: er.async_get(hass).async_get(SENSOR) is None)


@pytest.mark.parametrize(
    ("over", "shown"),
    [
        ({"unread": [{"kind": "container", "reason": "engine_unreachable"}]}, {"container": "engine_unreachable"}),
        ({"cut": True}, True),
        ({"running_only": True}, True),
    ],
)
async def test_what_cannot_be_told_is_not_zero(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry, over: dict[str, Any], shown: Any
) -> None:
    fake_hub.hosts["web"] = view(SHOP, **over)
    await setup(hass, entry)
    state = hass.states.get(SENSOR)
    assert state.state == STATE_UNKNOWN and state.attributes[next(iter(over))] == shown
    await fake_hub.push_host(view(WORKER, SHOP, **over))  # what is known to be down counts all the same
    await wait_until(lambda: hass.states.get(SENSOR).state == "1")


async def test_a_problem_where_the_hub_says_so(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    """The repair and the event name what is down, in both languages."""
    fake_hub.hosts["web"] = view(SHOP)
    await setup(hass, entry)
    events = async_capture_events(hass, EVENT_PROBLEM)
    reason = {"reason": "software_not_running", "reasons": ["software_not_running"]}
    await fake_hub.push_host(view(WORKER, SHOP, problem=reason))
    await wait_until(lambda: hass.states.get(PROBLEM).state == STATE_ON)
    await hass.async_block_till_done()
    assert hass.states.get(PROBLEM).attributes["next_step"] == "software_not_running"
    issue = ir.async_get(hass).async_get_issue(DOMAIN, "problem_web")
    assert issue is not None and issue.translation_key == "problem_software_not_running"
    assert "worker" in issue.translation_placeholders["software"]
    assert "worker" in events[-1].data["message"]["en"] and "worker" in events[-1].data["message"]["de"]


def test_the_list_in_a_text() -> None:
    many = [{**WORKER, "name": f"w{i}"} for i in range(7)]
    assert software_list(view(*many)) == "`w0`, `w1`, `w2`, `w3`, `w4`, …"
    assert software_list(view(SHOP)) == software_list(None) == software_list({"software": "?"}) == "-"


async def test_diagnostics_name_no_software(hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry) -> None:
    fake_hub.hosts["web"] = view(WORKER, SHOP)
    await setup(hass, entry)
    data = await async_get_config_entry_diagnostics(hass, entry)
    report = next(iter(data["hosts"].values()))["software"]
    assert [(e["name"], e["state"]) for e in report["entries"]] == [("service-1", "failed"), ("container-2", "running")]
    text = json.dumps(report)
    assert not [name for name in ("worker", "shop", "Example", "registry") if name in text]
