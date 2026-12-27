"""Who may start what changes a host (ADR-0279).

Home Assistant lets every signed-in user call the actions of every entity. For lamps that is right; for an action that
installs packages on a host or reboots it, it is not: the hub sees only this Home Assistant and its role, not the
person. So the integration asks before it sends anything.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from homeassistant.exceptions import ServiceValidationError

from .const import DOMAIN

if TYPE_CHECKING:
    from homeassistant.core import Context, HomeAssistant


async def require_admin(hass: HomeAssistant, by: Context | None) -> None:
    """Refuse an action a signed-in user started unless that user is an administrator of Home Assistant.

    by is the context of the call, read before the caller's first await: Home Assistant sets it on the entity right
    before the entity's method runs. A context without a user is taken: an automation runs without one (Home
    Assistant gives its runs a context of their own), and automations are written by administrators. A user Home
    Assistant no longer knows is no administrator.
    """
    if by is None or by.user_id is None:
        return
    user = await hass.auth.async_get_user(by.user_id)
    if user is None or not user.is_admin:
        raise ServiceValidationError(translation_domain=DOMAIN, translation_key="needs_admin")
