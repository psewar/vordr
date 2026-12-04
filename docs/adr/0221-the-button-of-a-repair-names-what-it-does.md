---
status: proposed
date: 2026-12-04
decision-makers: kay (2026-12-04, on a repair that asked "Reboot now?" and offered only "Submit"); proposed by Claude
---

# The button of a repair names what it does

Follows the repairs that act: [ADR-0132](0132-a-needed-reboot-is-a-repair-from-the-first-report.md),
[ADR-0148](0148-a-kept-failed-install-is-a-repair-that-installs-again.md),
[ADR-0203](0203-the-stale-repair-installs-what-a-button-takes.md),
[ADR-0208](0208-a-release-in-another-branch-can-be-held-from-home-assistant.md) and
[ADR-0211](0211-the-repair-of-vulnerable-packages-refreshes-dependencies.md).

## Context and Problem Statement

A repair that Vördr can fix opens a dialog with one step: a question as its title ("Reboot the host now?"), a text
that says what happens, and one button. The integration gave that button no label, so Home Assistant showed its
general one, "Submit". Under a question, "Submit" does not say that it is the yes: the operator looks for "Reboot",
finds only "Submit", and cannot tell whether pressing it reboots the host or only sends a form on to a next step.
The actions behind these buttons restart hosts and install updates.

How does the operator see what the one button of a repair does?

## Decision Drivers

* A button that restarts a host or installs something says so.
* Texts the operator sees come from the translations, in every shipped language
  ([ADR-0143](0143-every-document-in-english-and-german.md)).
* No second way to start an action: the dialog stays what Home Assistant's repairs offer.
* A new repair cannot forget it.

## Considered Options

1. Every step of a repair's dialog labels its button in the translations, with the action it starts.
2. A menu step with two entries, the action and "not now".
3. Leave the general label and say in the text "Submit starts the reboot".

## Decision Outcome

Chosen option: **1**.

* Each step of a `fix_flow` has `submit` in `strings.json` and in every translation: the verb of the action, as the
  matching button of the host says it where there is one ("Reboot", "Install again", "Install", "Refresh",
  "Approve", "Stay on this branch").
* The same action has the same label in every repair that starts it: the three reasons for a reboot share one, and so
  do the repairs that install again.
* A general word is not a label: "Submit", "OK", "Next", "Yes" and their translations are refused by the test.
* Only the label changes. What the button sends, and when the fix refuses, stays as each repair's ADR says.

Option 2 adds a click and a second step to every repair, and closing the dialog already is "not now". Option 3 keeps
the wrong word on the button and explains it in a text that is longer than the label would be; the general label is
also translated by Home Assistant, so the text would have to follow a word the integration does not own.

### Consequences

* Good, because the button under "Reboot now?" says "Reboot".
* Good, because the label is in the integration's own translations and reads the same as the host's button.
* Bad, because the label is shown only by a Home Assistant whose dialog reads `submit` of a repair's step; an older
  one keeps showing "Submit". Nothing else changes there.
* Bad, because a new repair needs one more text in each language.

### Confirmation

`test_the_button_of_a_repair_names_what_it_does` in `ha/tests/test_texts.py` checks in every language that each step
of each repair's dialog has a label, that it is no general word, that it is short, and that the reboot repairs share
one. `test_every_language_has_every_text` keeps the languages complete, and `test_strings_json_is_the_english_file`
keeps `strings.json` equal to the English file.
