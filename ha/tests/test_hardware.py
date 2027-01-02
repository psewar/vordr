"""The machine a host runs on (ADR-0291): one diagnostic sensor, only where the agent found something out."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
import pytest
from pytest_homeassistant.common import MockConfigEntry

from custom_components.vordr.hardware import hardware, machine

from .conftest import FakeHub, host_view, wait_until

SENSOR = "sensor.vordr_web_hardware"
SERVER = {"vendor": "Example Corp", "model": "Server 100", "cpu": "Example CPU 6100", "memory": 64 << 30}


def view(told: Any, **over: Any) -> dict[str, Any]:
    host = host_view("web", **over)
    return {**host, "device": {**host["device"], "hardware": told}}


async def setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected)
    await hass.async_block_till_done()


async def test_one_sensor_where_there_is_something(
    hass: HomeAssistant, fake_hub: FakeHub, entry: MockConfigEntry
) -> None:
    fake_hub.hosts["web"] = view(SERVER)
    fake_hub.hosts["plain"] = host_view("plain")
    await setup(hass, entry)
    registry = er.async_get(hass)
    state = hass.states.get(SENSOR)
    assert state.state == "Example Corp Server 100"
    assert {key: state.attributes[key] for key in SERVER} == SERVER
    assert registry.async_get("sensor.vordr_plain_hardware") is None

    await fake_hub.push_host(view({**SERVER, "memory": 128 << 30}))  # more memory after a restart of the agent
    await wait_until(lambda: hass.states.get(SENSOR).attributes["memory"] == 128 << 30)
    # a view without a report decides nothing; one with a report and without hardware does
    await fake_hub.push_host(view(None, last_report=None, pending=None, security=None, online=False))
    await wait_until(lambda: "memory" not in hass.states.get(SENSOR).attributes)
    assert registry.async_get(SENSOR) is not None
    await fake_hub.push_host(host_view("web"))
    await wait_until(lambda: registry.async_get(SENSOR) is None)


@pytest.mark.parametrize(
    ("told", "shown"),
    [
        ({"vendor": "Example", "model": "Example Board 4"}, "Example Board 4"),  # it names its maker already
        ({"model": "Board 4"}, "Board 4"),
        ({"vendor": "Example Corp"}, "Example Corp"),
        ({"cpu": "Example CPU"}, "Example CPU"),
        ({"memory": 1 << 30}, None),
        ({"vendor": "v" * 250, "model": "m" * 250}, "v" * 250 + " mmmm"),  # a state has room for 255 characters
        ({}, None),
        ("a text", None),
        (None, None),
    ],
)
def test_the_machine_in_one_line(told: Any, shown: str | None) -> None:
    assert machine(view(told)) == shown


def test_only_what_is_known() -> None:
    assert hardware(view({"model": "Board 4", "memory": 0, "serial": "1"})) == {"model": "Board 4"}
    assert hardware(None) == {}
