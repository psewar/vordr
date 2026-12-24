---
status: accepted
date: 2026-12-24
decision-makers: maintainer (2026-12-24, asked for fewer false alarms; accepted with the merge); proposed by Claude
---

# The signature of a script that PowerShell 7 read without a mark counts

Extends [ADR-0268](0268-a-powershell-script-microsoft-signed-is-known-by-its-signature.md). Its consequence that scripts stay open
which PowerShell 7 read as UTF-8 without a mark and which hold characters beyond ASCII no longer holds.

## Context and Problem Statement

The agent has Windows check the signature in the text of a script, and tries the encodings a script is saved in. One kind of file
fails in all of them: UTF-8 without a mark, with a character beyond ASCII. Windows takes such a file for text in the ANSI code page
when it is signed, so the signature covers `Ã¤` where the author wrote `ä`.

* Windows PowerShell reads the file the same way and logs `Ã¤`: the signature matches.
* PowerShell 7 reads it as UTF-8 and logs `ä`: no encoding of that text matches, although the file is what Microsoft signed.

One such character is enough, and management tools of Microsoft run their modules in PowerShell 7. How does the agent recognize them?

## Considered Options

1. The agent also tries the text as Windows reads the file: its UTF-8 bytes, taken as ANSI.
2. The agent reads the file the script came from.
3. A person marks such scripts.

## Decision Outcome

Chosen: **option 1**. When the other encodings fail, the agent writes the text as UTF-8, reads each byte as a character of the code
page 1252, and has Windows check that.

It lets nothing else pass. Each byte has a character of its own, so two texts never have the same reading: the reading that is
signed belongs to the one file that holds exactly the text PowerShell logged. What ADR-0268 asks of a script stays: all of it read,
one signature at its end, Microsoft as the publisher.

Not chosen:

* **Option 2,** because the file can change between the run and the check (ADR-0268).
* **Option 3,** because each update of a module brings a new text, which is what ADR-0268 ends.

### Consequences

* Good, because it no longer matters which PowerShell loads a signed module.
* Bad, because a script nobody signed validly costs one more check, once an hour.
* Neutral: the code page is fixed to 1252, whatever the host uses, because the publisher's counts. A script signed under another
  one stays open.

### Confirmation

* `internal/winevents`: `TestASignedScriptNamesItsSigner`, `TestReadAsANSI`, and on Windows with a module of PowerShell 7
  `TestAScriptPowerShell7ReadHasItsSigner`.
