---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for fewer false alarms and chose this; accepted with the merge); proposed by Claude
---

# A PowerShell script Microsoft signed is known by its signature

Changes [ADR-0260](0260-a-powershell-script-is-known-by-its-whole-text.md) in one point: it left signatures out because the event
does not say who signed a script. The event does say it for a script that carries its signature in its own text. Marks by a
person stay as they are ([ADR-0267](0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md)).

## Context and Problem Statement

Rules for PowerShell search for words in the text of a script. When a program loads a module, Windows logs all of its text, and a
rule matches because the module *contains* a command, not because it *ran*. Management and protection tools of Microsoft load
such modules on every host every day, some rules rate that high, and each update of a module brings a new text that somebody has to
judge again. Nobody reads a text of thousands of lines to do so; the question a person asks is whether it is Microsoft's.

How does Vördr answer that question itself, in a way that cannot be imitated?

## Decision Drivers

* A path, a file name or a time can be imitated; a signature cannot.
* Nothing disappears: what is explained stays visible (ADR-0259).
* The agent opens no connection for it, and the host pays little.
* What cannot be told stays open.

## Considered Options

1. The agent has Windows check the signature in the text of the event, and the hub calls the script known.
2. The agent checks the file the script came from.
3. The hub checks the signature itself.
4. Any valid signature counts.
5. Exceptions for the folders of such tools.

## Decision Outcome

Chosen: **option 1**, for Microsoft as the first publisher.

* **What is checked.** Only a script the agent read completely, and only its text as logged: Windows checks it as it would check
  the file. What has become of the file since does not matter. The agent tries the encodings a script is saved in (UTF-8 with and
  without a mark, UTF-16), since the signature covers the bytes and the event has only the characters.
* **Who counts as Microsoft.** The certificate names the organization `Microsoft Corporation`, and it leads to a root that
  Windows itself holds for Microsoft's. The list of roots the computer trusts does not matter, so a root somebody added does not
  pass, nor does a certificate that Microsoft issues to others.
* **Nothing beside it.** The text has to end with one signature, whose lines are nothing but comments, and hold no other. So
  nothing runs that the signature does not cover.
* **What the hub does.** The event carries `signer` with the code `microsoft`. The hub calls such a call known, under every rule
  and on every host: `known` with `by` `hub`, and `signer` for clients that have a text of their own. It is counted and shown like
  any known call. A person's mark on it comes first.
* **Bounds.** The agent checks one script after the other, at most 50 for one message, and remembers the result by the SHA-256 of
  the script; a refusal for an hour. A check that takes longer than 10 seconds is the last one until the agent starts again.
  Events go on arriving in the meantime. Whatever is not checked stays open.
* **Another publisher** is another code with a check of its own, decided one by one.

Not chosen:

* **Option 2,** because the file can change between the run and the check.
* **Option 3,** because the hub would need its own implementation of the signature format, of time stamps and of the chain of
  certificates. It would trust the host less, but whoever controls the agent can also leave the event out.
* **Option 4,** because anybody can buy a certificate, and stolen ones are in use.
* **Option 5,** because whoever can write to such a folder would no longer be seen.

### Consequences

* Good, because scripts of Microsoft raise no alarm, also after an update of their module.
* Good, because a single changed character is reported as before.
* Bad, because an attacker can use an unchanged script of Microsoft. The call of it, with its arguments, is a script or a process
  start of its own and stays open.
* Bad, because nobody checks whether the certificate was revoked: the agent would have to ask the internet.
* Bad, because an administrator of the host can replace the part of Windows that checks signatures. Whoever can do that can also
  stop the agent.
* Neutral: modules signed by a catalog, as most that come with Windows, and texts Windows generates have no signature in the
  event. They stay open until a person marks them. So do scripts that PowerShell 7 read as UTF-8 without a mark and that hold
  characters beyond ASCII.
* Neutral: an older hub ignores `signer`; from an older agent scripts stay open as before.

### Confirmation

* `internal/winevents`: `TestASignedScriptNamesItsSigner`, `TestOnlyAWholeScriptHasASigner`,
  `TestNothingHidesInOrBehindTheSignature`, `TestAScriptIsCheckedOnce`, `TestChecksAreBounded`,
  `TestACheckDoesNotHoldUpTheEvents`, and on Windows with a module of PowerShell 7 `TestWindowsChecksTheSignature` and
  `TestARealSignedScriptHasItsSigner`.
* `internal/hub`: `TestASignedScriptIsKnown`, `TestASignatureCountsOnlyForANamedScript`.
