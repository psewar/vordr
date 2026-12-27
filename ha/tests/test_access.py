"""Who may start what changes a host (ADR-0279) - against the fake hub."""

from __future__ import annotations

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import ServiceValidationError, Unauthorized
import pytest
from pytest_homeassistant.common import MockConfigEntry

from custom_components.vordr.access import require_admin
from custom_components.vordr.const import DOMAIN

from .conftest import FakeHub, host_view, wait_until

CAPS = {
    "check": True,
    "install": True,
    "install_security": True,
    "reboot": True,
    "agent_update": False,
    "outside_window": True,
    "default_scope": "all",
    "apps": [{"id": "gitlab", "name": "GitLab"}],
    "package_updates": ["npm-global"],
}
REBOOT = {"entity_id": "button.vordr_h_reboot"}
SYSTEM = {"entity_id": "update.vordr_h_system"}
PACKAGES = {"entity_id": "update.vordr_h_packages_npm_global"}
# Every way from an entity to a command that changes the host.
CHANGING = [
    ("button", "press", REBOOT),
    ("button", "press", {"entity_id": "button.vordr_h_install_security"}),
    ("button", "press", {"entity_id": "button.vordr_h_install_app_gitlab"}),
    ("update", "install", SYSTEM),
    (DOMAIN, "press_outside_window", {**REBOOT, "reason": "now"}),
    (DOMAIN, "install_outside_window", {**SYSTEM, "reason": "now"}),
    (DOMAIN, "update_package", {**PACKAGES, "package": "debug"}),
    (DOMAIN, "update_package", {**PACKAGES, "package": "debug", "reason": "now"}),
    (DOMAIN, "install_outside_window", {**PACKAGES, "reason": "now"}),
]
PAUSE = {"entity_id": "switch.vordr_ha_updates_paused"}


async def setup(hass: HomeAssistant, entry: MockConfigEntry, fake_hub: FakeHub) -> None:
    fake_hub.hosts["h"] = host_view("h", capabilities=CAPS)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await wait_until(lambda: entry.runtime_data.connected)
    await hass.async_block_till_done()
    for _, _, data in CHANGING:
        assert hass.states.get(data["entity_id"]) is not None, data["entity_id"]


async def test_a_user_who_is_no_administrator_changes_no_host(
    hass: HomeAssistant, entry: MockConfigEntry, fake_hub: FakeHub
) -> None:
    """Home Assistant lets every signed-in user call every entity's actions. A user who is no administrator gets a
    refusal for each one that changes a host, and nothing reaches the hub; a check stays open, it changes nothing."""
    await setup(hass, entry, fake_hub)
    await hass.auth.async_create_user("owner", group_ids=[GROUP_ID_ADMIN])  # the first user owns Home Assistant
    someone = await hass.auth.async_create_user("someone", group_ids=[GROUP_ID_USER])
    assert not someone.is_admin
    by = Context(user_id=someone.id)
    for domain, service, data in CHANGING:
        if (domain, service) == ("update", "install"):
            # Home Assistant itself asks for an administrator there, before the entity is reached.
            with pytest.raises(Unauthorized):
                await hass.services.async_call(domain, service, data, blocking=True, context=by)
            continue
        with pytest.raises(ServiceValidationError) as err:
            await hass.services.async_call(domain, service, data, blocking=True, context=by)
        assert err.value.translation_domain == DOMAIN and err.value.translation_key == "needs_admin", (service, data)
    # The install of an update entity holds by the integration's own check as well, whatever the action in front of it
    # asks for.
    for entity_id in (SYSTEM["entity_id"], PACKAGES["entity_id"]):
        entity = hass.data["update"].get_entity(entity_id)
        entity.async_set_context(by)
        with pytest.raises(ServiceValidationError) as err:
            await entity.async_install(None, False)
        assert err.value.translation_key == "needs_admin", entity_id
    assert fake_hub.commands == []

    await hass.services.async_call("button", "press", {"entity_id": "button.vordr_h_check"}, blocking=True, context=by)
    assert [c["command"] for c in fake_hub.commands] == ["check"]

    # A user Home Assistant no longer knows is no administrator either.
    await hass.auth.async_remove_user(someone)
    with pytest.raises(ServiceValidationError) as err:
        await require_admin(hass, by)
    assert err.value.translation_key == "needs_admin"
    await require_admin(hass, Context())
    await require_admin(hass, None)


async def test_an_administrator_and_an_automation_are_taken(
    hass: HomeAssistant, entry: MockConfigEntry, fake_hub: FakeHub
) -> None:
    """An administrator starts every one of them, and so does a call without a user: an automation, which Home
    Assistant runs in a context of its own."""
    await setup(hass, entry, fake_hub)
    admin = await hass.auth.async_create_user("administrator", group_ids=[GROUP_ID_ADMIN])
    for by in (Context(user_id=admin.id), Context(), None):
        fake_hub.commands.clear()
        for domain, service, data in CHANGING:
            await hass.services.async_call(domain, service, data, blocking=True, context=by)
        assert [c["command"] for c in fake_hub.commands] == [
            "reboot",
            "install_security",
            "install_app:gitlab",
            "install",
            "reboot",
            "install",
            "install_pkg:npm-global/debug",
            "install_pkg:npm-global/debug",
            "install_pkg:npm-global",
        ]


async def test_only_an_administrator_pauses_the_installs_of_home_assistants_own_updates(
    hass: HomeAssistant, entry: MockConfigEntry, fake_hub: FakeHub
) -> None:
    """The pause holds back every automatic install of Home Assistant's own updates: not for every user to set."""
    await setup(hass, entry, fake_hub)
    await hass.auth.async_create_user("owner", group_ids=[GROUP_ID_ADMIN])  # the first user owns Home Assistant
    someone = await hass.auth.async_create_user("someone", group_ids=[GROUP_ID_USER])
    assert not someone.is_admin
    admin = await hass.auth.async_create_user("administrator", group_ids=[GROUP_ID_ADMIN])
    assert hass.states.get(PAUSE["entity_id"]).state == STATE_OFF
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call("switch", "turn_on", PAUSE, blocking=True, context=Context(user_id=someone.id))
    assert err.value.translation_key == "needs_admin" and hass.states.get(PAUSE["entity_id"]).state == STATE_OFF

    await hass.services.async_call("switch", "turn_on", PAUSE, blocking=True, context=Context(user_id=admin.id))
    assert hass.states.get(PAUSE["entity_id"]).state == STATE_ON
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call("switch", "turn_off", PAUSE, blocking=True, context=Context(user_id=someone.id))
    assert hass.states.get(PAUSE["entity_id"]).state == STATE_ON
    await hass.services.async_call("switch", "turn_off", PAUSE, blocking=True)  # an automation
    assert hass.states.get(PAUSE["entity_id"]).state == STATE_OFF
