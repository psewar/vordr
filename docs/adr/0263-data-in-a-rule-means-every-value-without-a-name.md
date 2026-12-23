---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, accepted with the merge); proposed by Claude
---

# Data in a rule means every value without a name

Extends the rule engine of [ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md).

## Context and Problem Statement

Classic event providers log values without names. In the catalog these are the events 400, 403, 600 and 800 of the log
`Windows PowerShell`, with three values each: two short ones and a text with the details, or for 800 the command line, the
context and the details. The agent forwards them as `Data1`, `Data2`, `Data3`.

Sigma rules look for their texts in the field `Data`, for example `Data|contains: 'HostName=ConsoleHost'`. No event has a
field of that name, so such a rule never matched, although the hub counted it as loaded. A rule with only a `not` on
`Data` matched every event instead.

What does `Data` mean in a rule, and what does the hub keep of a match?

## Decision Drivers

* A rule matches by the meaning its author wrote, also with lists, `all` and `not`.
* Agents already installed profit without an update.
* A person sees in the match what the rule looked at.

## Considered Options

1. The hub reads `Data` as every value without a name; a condition holds when one of them matches.
2. The hub joins the values into one text and calls it `Data`.
3. The agent sends the values joined as `Data`.
4. The hub splits the details into named fields such as `HostApplication`.

## Decision Outcome

Chosen: **option 1**.

* **One of them.** A value of the rule matches when one of the event's values without a name matches it, whatever the
  modifier.
* **Lists and `all`.** Each entry is looked for on its own. With `all` every entry must be found, not all of them in the
  same value: `all` links conditions with *and*, and two conditions on `Data` in one selection mean the same.
* **`not`** is the opposite of the whole: none of the values matches.
* **`exists`** asks whether the event has a value without a name, even an empty one.
* **`null`** means that no value without a name has text. One empty value among others does not make the event empty.
* **Events that name a value `Data`** keep that meaning; the values without a name are then not looked at. `Data1` and so on
  still name one value by its place. On Security 4688, whose names are mapped to those of Sysmon, `Data` stays absent.
* **A match** keeps all values without a name, as `Data1`, `Data2`, ..., each cut to 512 bytes like every field.

Not chosen:

* **Options 2 and 3,** because `startswith`, `endswith` and an exact value would look at the joined text, and a pattern could
  run from one value into the next. Option 3 also needs an update of every agent and sends the text twice.
* **Option 4,** because the rules look for the text of the details, not for such fields, and PowerShell translates the
  names in it with the language of Windows.

### Consequences

* Good, because the rules for the classic PowerShell log work, with every agent that reads events.
* Good, because the same holds for any other event without names that the catalog may take up.
* Bad, because a rule cannot ask that two texts stand in the same value.
* Bad, because the view shows the start of each value, not the place the rule matched.
* Neutral: rules can match now that never did. A call of these events has no `id` and cannot be marked as known (ADR-0259).
* Neutral: rules of the category `ps_module` that look for `Payload` or `ContextInfo` still do not match. Those are fields of
  another event (4103), which is not in the catalog.
* Neutral: only the hub changes.

### Confirmation

* `internal/sigma`: `TestDataIsEveryValueWithoutAName` (400, 600 and 800, with lists, `all`, `not`, `exists` and `null`),
  `TestFieldsNameTheValuesWithoutAName`.
* `internal/hub`: `TestAMatchShowsTheValuesWithoutAName`.
* `internal/winevents`: `TestARuleOnDataSeesTheValuesWithoutAName`, from the XML of an event to the rule.
