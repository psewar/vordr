---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# What changes a host needs an administrator of Home Assistant

Written as number 0269 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Extends the roles of [ADR-0039](0039-ha-client-roles.md), which limit what one Home Assistant may ask of the hub, by
who inside that Home Assistant may ask.

## Context and Problem Statement

The hub knows a Home Assistant by its key and its role (ADR-0039): `observe`, `operate` or `admin`. It does not know
the people who use that Home Assistant, and the event log names the client, `ha:<client>`, not a person.

Home Assistant gives every signed-in user the right to call the actions of every entity. For a lamp that is the
point. The integration's entities start installs, reboots, package updates and the removal of programs on hosts, and
one of its switches holds back the automatic install of Home Assistant's own updates. Home Assistant itself asks for
an administrator at `update.install`; at `button.press`, at the integration's own actions (`press_outside_window`,
`install_outside_window`, `update_package`, `refresh_dependencies`, `update_image`) and at a switch it does not. So an
account made for a wall tablet or for a guest, or a session someone took over from it, could reboot every host the
hub lets this Home Assistant reboot.

Who inside Home Assistant may start what changes a host?

## Decision Drivers

* What changes a host is for the people who administer Home Assistant, as its own updates and settings are.
* One check that every way from an entity to a command passes, so that an action added later cannot miss it.
* Automations keep working: they are how installs and reboots are planned.
* The refusal comes before anything is sent, with a text that says why.
* No new configuration to keep right.

## Considered Options

* Leave it to Home Assistant's permissions.
* Register the integration's own actions for administrators only, and leave the buttons as they are.
* Check in the integration, before a command is sent, that a signed-in user who started it is an administrator.
* Send the user to the hub and let the hub decide by person.

## Decision Outcome

Chosen option: "Check in the integration", because every command passes one function there, whatever entity or action
started it and whatever Home Assistant version runs. Home Assistant's permissions have no setting that takes one
integration's buttons from ordinary users. Registering actions for administrators leaves `button.press`. Deciding by
person at the hub would make the hub trust what a client says about its users, which is exactly what the role is
there not to do.

* **The rule:** an action a signed-in user starts is taken only if that user is an administrator of Home Assistant.
  It holds for every command to a host except `check`, and for the switch that pauses the install of Home Assistant's
  own updates, in both directions.
* **`check` stays open** to every user: it refreshes Vördr's view and changes nothing on the host
  ([ADR-0202](0202-entities-carry-a-category-by-their-role.md)).
* **A call without a user is taken.** An automation runs in a context of its own, without a user, whoever triggered
  it; so does whatever else an administrator set up to act for them. Writing automations is an administrator's right
  in Home Assistant.
* **A repair's fix** is not asked again: Home Assistant lets only administrators into a repair flow.
* **In one place:** `VordrCoordinator.command` and `command_outside_window` take the call's context as an argument
  they cannot be called without, and ask `require_admin` (`custom_components/vordr/access.py`) before anything is
  sent. The entity hands over the context Home Assistant set on it for this call.
* **The refusal** is the error `needs_admin` with a text in each language; nothing reaches the hub, so its event log
  has no line.
* **The hub's roles stay** as they are: they bound what a Home Assistant that was taken over as a whole can make the
  hub sign. This rule bounds what one of its users can.

### Consequences

* Good, because an account without administrator rights, or a session taken from one, starts nothing on a host.
* Good, because a new action that sends a command cannot be written without saying whose call it is.
* Bad, because a household that let non-administrators press these buttons has to make them administrators or give
  them an automation to trigger. A script does not do: it runs in the context of the user who starts it. That is a
  change of behaviour.
* Bad, because the hub's event log still names the client and not the person; who it was is in Home Assistant's own
  log of the action.
* Neutral, because an automation an administrator wrote can still be triggered by any user: what it does is what the
  administrator decided.

### Confirmation

`ha/tests/test_access.py`, against the fake hub: a user who is no administrator is refused at every way from an entity
to a command that changes a host - buttons, the integration's own actions, the install of both kinds of update entity
- with nothing sent, while `check` goes through; an administrator and a call without a user start each of them; the
pause switch takes an administrator and an automation and refuses another user in both directions; a user Home
Assistant no longer knows is refused. The tests fail without the check. A call site that passes no context does not
run at all, which the existing tests of every action would show.
