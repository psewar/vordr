# Vördr – Live-Erkennung und Untersuchungen

[English](security-monitoring.md) · Deutsch

> **Stand:** Gebaut. Entscheide:
> [ADR-0251](../docs/adr/0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md) (Live-Erkennung)
> und [ADR-0252](../docs/adr/0252-the-investigate-verb-runs-pinned-tools-on-request.md) (Untersuchungen). Der Rest des
> Entwurfs: [architecture.de.md](architecture.de.md).

## 1. Überblick

Zwei Ergänzungen sagen, ob ein Host angegriffen wird und was auf ihm geschah:

- **Live-Erkennung** (Windows): Der Agent leitet einen festen Katalog von Windows-Ereignissen weiter, die Leitstelle
  wertet Sigma-Regeln darauf aus und behält nur die Treffer.
- **Untersuchungen** auf Anfrage: Ein Knopf an der Leitstelle startet ein Werkzeug, das `agent.yaml` festlegt – einen
  Webshell-Scan, eine Durchsicht der gespeicherten Ereignisprotokolle, eine Sammlung von Spuren –, mit niedriger
  Priorität, und die Leitstelle zeigt das Ergebnis.

Beides ist aus, bis `agent.yaml` und `hub.yaml` es einschalten. Vördr enthält weder die Werkzeuge noch Regelsätze: Der
Betreiber installiert und aktualisiert sie.

## 2. Live-Erkennung

### 2.1 Am Host

`agent.yaml`:

```yaml
detection:
  enabled: true                       # nur Windows; check-config lehnt es sonst ab
  max_events_per_minute: 600          # 1..10000, alle Kanäle zusammen
```

Der Agent abonniert jeden Kanal von `internal/detection.Catalog` mit einem XPath-Filter auf die Ereignis-IDs des
Katalogs, sodass Windows jedes andere Ereignis verwirft. Er liest nur Ereignisse, die nach seinem Start kommen. Über
dem Budget einer Minute werden Ereignisse nicht aufbereitet, sondern als verworfen gezählt; höchstens 1000 warten auf
den nächsten Stapel. Alle 30 Sekunden schickt er, solange er mit einer Leitstelle verbunden ist, die `detection`
angekündigt hat, eine Nachricht `events`: die Ereignisse (höchstens 500, je höchstens 64 Felder), die Zahl der
verworfenen und den Zustand jedes Kanals (`ok`, `missing`, `denied`, `failed`). Eine Nachricht hat höchstens 2 MiB; was
nicht passt, wartet auf die nächste.

PowerShell teilt ein langes Skript auf mehrere Ereignisse auf (4104), jedes Mal an anderen Stellen. Der Agent setzt sie
zusammen und schickt ein Ereignis mit dem ganzen Text, damit die Regeln alles davon sehen
([ADR-0261](../docs/adr/0261-the-rules-see-the-whole-text-of-a-powershell-script.md)):

- Der Text (`ScriptBlockText`) darf bis 256 KiB lang sein. Ein längerer kommt in Stücken dieser Grösse, von denen jedes
  das letzte Viertel des vorigen wiederholt.
- Dazu kommen der SHA-256 des ganzen Skripts und die SID, unter der es lief
  ([ADR-0260](../docs/adr/0260-a-powershell-script-is-known-by-its-whole-text.md)). Ein Skript, das der Agent nicht
  vollständig gelesen hat, bleibt ohne diese Angaben; die Teile, die er nacheinander gelesen hat, bleiben beisammen.
- Hat Microsoft das Skript in seinem eigenen Text signiert, sagt es `signer`
  ([ADR-0268](../docs/adr/0268-a-powershell-script-microsoft-signed-is-known-by-its-signature.md)). Windows prüft den
  protokollierten Text; der Agent öffnet dafür keine Verbindung. Ein Modul, das über einen Katalog signiert ist, wie die
  meisten, die Windows mitbringt, hat keinen `signer`.
- Warten 8 MiB Skripttext, zählen weitere Skripte als verworfen. Andere Ereignisse kommen weiterhin.
- An eine Leitstelle, die `script_text` nicht angekündigt hat, geht der Text in überlappenden Stücken zu höchstens 4096
  Bytes.

Jeder andere Wert darf bis 96 KiB lang sein; das fasst die längste Befehlszeile von Windows
([ADR-0262](../docs/adr/0262-the-rules-see-a-command-line-of-any-length.md)):

- Warten 4 MiB in Werten von mehr als 4096 Bytes, kommen weitere Ereignisse mit auf 4096 Bytes gekürzten Werten und
  zählen als verworfen, weil die Regeln nicht alles davon sehen.
- Für eine Leitstelle, die `long_fields` nicht angekündigt hat, wird jeder Wert auf 4096 Bytes gekürzt.

Der Agentendienst liest Security nur mit den Rechten, die er als Dienst hat; Sysmon wird gelesen, wo es installiert
ist.

Ein Kanal kann erscheinen oder verschwinden, während der Agent läuft, weil ein Programm installiert, aktualisiert oder
entfernt wird. Der Agent abonniert einen Kanal, der `missing` oder `failed` ist, jede Minute neu und liest, was ab dann
protokolliert wird; ein Neustart ist nicht nötig
([ADR-0266](../docs/adr/0266-the-agent-subscribes-again-to-a-channel-it-cannot-read.md)). Ereignisse zwischen dem Verlust
eines Kanals und dem nächsten Versuch werden nicht gelesen. Einen Kanal, der `denied` ist, versucht er erst bei seinem
nächsten Start wieder; erst dann bekommt sein Dienst auch neue Rechte.

Regeln der Kategorie `ps_module` sehen die Aufrufe von Cmdlets an (4103). Windows protokolliert sie, wo die Richtlinie
*Modulprotokollierung aktivieren* eingeschaltet ist, sonst nur wenige, etwa `Add-Type`. Es schreibt jeden Aufruf auch in
das klassische Protokoll (800); ein Aufruf braucht also zwei Ereignisse des Budgets
([ADR-0264](../docs/adr/0264-rules-for-module-logging-read-the-event-that-has-their-fields.md)).

PowerShell 7 (`pwsh.exe`) schreibt ihre Skripte und Aufrufe in ein eigenes Protokoll, `PowerShellCore/Operational`. Der
Agent liest es wie das von Windows PowerShell, und die Regeln der Kategorien `ps_script` und `ps_module` sehen beide an
([ADR-0265](../docs/adr/0265-the-rules-for-powershell-see-powershell-7.md)). Damit die Regeln dort etwas sehen:

- **Das Protokoll registrieren.** Das MSI-Paket von PowerShell 7 tut das, wenn man es nicht abwählt. Bei einem ZIP- oder
  MSIX-Paket `$PSHOME\RegisterManifest.ps1` als Administrator ausführen. Sonst ist das Protokoll `missing`, obwohl
  PowerShell 7 läuft. Der Agent liest das Protokoll innert einer Minute, nachdem es registriert ist.
- **Die Richtlinien einschalten.** PowerShell 7 hat eigene, *Turn on PowerShell Script Block Logging* und *Turn on Module
  Logging* unter *PowerShell Core*. Die von Windows PowerShell gelten für sie nur, wo die eigenen das sagen (*Use Windows
  PowerShell Policy setting*). `$PSHOME\InstallPSCorePolicyDefinitions.ps1` installiert die Vorlagen. Ohne die Richtlinien
  protokolliert PowerShell 7 nur Skripte, die sie für verdächtig hält, und wenige Aufrufe.

In das klassische Protokoll schreibt PowerShell 7 nichts. An eine Leitstelle, die `powershell_7` nicht angekündigt hat,
sendet der Agent nichts aus deren Protokoll.

### 2.2 An der Leitstelle

`hub.yaml`:

```yaml
detection:
  rules: /etc/vordr-hub/sigma         # ein Ordner mit Sigma-Regeln, samt Unterordnern gelesen
  min_level: medium
  keep_days: 30
  reload_hours: 24
```

Die Leitstelle lädt die Regeln beim Start und alle `reload_hours`. Regeln, die sie nicht genau auswerten kann –
Aggregationen, Korrelationen, unbekannte Modifikatoren, ein regulärer Ausdruck, den Go nicht nimmt, eine Logquelle
ausserhalb des Katalogs –, bleiben weg und werden nach Grund in der Ansicht der Leitstelle gezählt
(`detection.skipped`). Eine Nachricht `events` ausserhalb ihrer Grenzen wird ganz abgelehnt und als `events_refused`
protokolliert.

Klassische Ereignisanbieter protokollieren Werte ohne Namen; im Katalog ist das das Protokoll `Windows PowerShell`. Der
Agent schickt sie als `Data1`, `Data2`, ... in ihrer Reihenfolge, und eine Regel meint mit `Data` jeden davon: Eine
Bedingung gilt, wenn einer der Werte passt, `not`, wenn keiner passt
([ADR-0263](../docs/adr/0263-data-in-a-rule-means-every-value-without-a-name.md)). Ein Treffer zeigt alle.

Zu jedem Treffer behält die Leitstelle pro Host und Regel: Titel, Stufe, die Tags `attack.*`, Autor und Pfad der Regel,
die Anzahl, das erste und letzte Mal und vom letzten passenden Ereignis nur die Felder, die die Regel ansieht, auf 512
Bytes gekürzt. Bei einem Skript ist das sein Anfang, nicht die Stelle, die passte. Die Stücke eines langen Skripts in
einer Nachricht zählen einmal. Höchstens 100 Regeln pro Host, die neuesten zuerst; eine Regel, deren letzter Treffer älter als
`keep_days` ist, verschwindet. Das Ereignisprotokoll erhält pro Stapel eine Zeile `detection` mit Regel-IDs, Stufen
und Anzahlen.

Von einem Prozessstart (Security 4688, Sysmon 1) behält die Leitstelle auch Programm, Befehlszeile, Elternprozess und
Benutzer, von einem PowerShell-Skript die Datei (`Path`) und die SID (`UserID`). Sie teilt die Treffer einer Regel in
`calls` auf ([ADR-0259](../docs/adr/0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md)):

- mit einer `id`: ein genauer Prozessstart oder ein genaues Skript. Ein Client darf ihn mit einer Begründung als bekannt
  markieren (`known_call`, Rollen operate und admin). Die Markierung gilt bei einem Start für Programm, Befehlszeile,
  Elternprozess und Benutzer, bei einem Skript für den ganzen Text, die Datei und den Benutzer, sonst für nichts.
- ohne `id`: der Rest, etwa andere Ereignisse, Starts mit einem Wert von mehr als 4092 Bytes, der gekürzt sein kann
  (ADR-0262), oder Skripte von einem Agenten vor ADR-0260. Auch ihn darf ein Client markieren, und zwar für so viele Treffer, wie
  die Person gesehen hat: Der nächste öffnet ihn wieder
  ([ADR-0270](../docs/adr/0270-matches-nobody-can-tell-apart-are-known-until-another-one-comes.md)).

Die Markierung eines Aufrufs mit `id` gilt auf jedem Host, und zwar für die Regeln, die der Aufruf ausgelöst hatte, als sie gesetzt wurde
([ADR-0267](../docs/adr/0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md)):

- Eine Regel, die erst später auf den Aufruf passt, zeigt ihn wieder als offen.
- Wer die Markierung zurücknimmt, beendet sie auf jedem Host. Sie endet auch, wenn kein Host den Aufruf `keep_days` lang
  ausgeführt hat.
- Zufällige Dateinamen in Ordnern `Temp`, GUIDs im Pfad eines Skripts und der Name des Computerkontos gehören nicht zur
  `id`, damit dasselbe ein einziger Aufruf ist. Die Ansichten zeigen sie wie protokolliert.
- Die Markierungen stehen in `<state_dir>/detection-known.json`, höchstens 500.

Ein Skript mit `signer` ist ohne Markierung bekannt, bei jeder Regel: `known` hat dann `by` `hub`.

Höchstens 100 Aufrufe mit `id` pro Host, davon 50 bekannte. Darüber werden die ältesten bekannten nur noch gezählt, und die
ältesten offenen zählen zum Rest.

### 2.3 Ansichten

Die Host-Ansicht trägt `detection`: `last_events`, `channels`, `dropped_at` und `dropped` (letzte 24 Stunden) und
`matches`, je mit ihren `calls`. Die Ansicht der Leitstelle trägt `detection` mit der Zahl der Regeln, wann sie
geladen wurden, und `skipped`. Ein Kanal, der `missing` ist, ist kein Fehler, wo sein Programm nicht installiert ist, etwa
Sysmon oder PowerShell 7; `denied` und `failed` sind es immer. Die Erkennung wird gezeigt, ist aber kein Problem der Updates eines Hosts: Die Leitstelle kann einen
Angriff nicht von gewöhnlicher Administration unterscheiden. Ein Client entscheidet, welche Stufen er meldet;
ein Aufruf, der nicht bekannt ist, braucht einen Menschen.

## 3. Untersuchungen

### 3.1 Am Host

`agent.yaml` nennt pro Art einen Abschnitt und ein Werkzeug mit seiner SHA-256; siehe `agent.example.yaml`:

| Art | Scope | Werkzeug | Was es tut |
|---|---|---|---|
| `webshells` | `webshells` | YARA-X (`yr`) mit Webshell-Regeln | prüft die neuen und geänderten Dateien der Ordner und jene, die zuvor trafen; nach einer Änderung der Regeln oder von `yr` alle |
| `eventlogs` | `eventlogs:<1..720>` | Chainsaw mit Sigma-Regeln (Windows) | durchsucht die gespeicherten Ereignisprotokolle der letzten Stunden |
| `traces` | `traces` | der Offline-Collector von Velociraptor oder UAC unter Linux | packt die Spuren des Hosts in ein Archiv |

Vor einem Lauf prüft der Agent in dieser Reihenfolge: Die Art ist genannt, auf diesem System möglich, die Job-ID ist
brauchbar, auf `output` ist mindestens `min_free_mb` frei, und die Datei des Werkzeugs hat ihre festgelegte SHA-256.
Jeder Job erhält `<output>/investigate-<Job-ID>` mit der Ausgabe des Werkzeugs und `tool.log`; Ordner älter als
`keep_days` werden gelöscht. Es läuft eine Untersuchung zur Zeit; eine zweite erhält `rejected_busy`.

Wer was lesen und ändern kann:

- **Der Ordner des Jobs** ist nur für SYSTEM, die Administratoren und das Konto des Agenten offen (Linux: Modus 0700),
  was auch immer der Ordner darüber erlaubt. `output` legt der Agent ebenso an, wenn es fehlt; ein bestehendes lässt er,
  wie es ist.
- **Das Werkzeug** läuft als Kopie im Ordner des Jobs, dort gegen seine SHA-256 geprüft. Nach dem Lauf wird die Kopie
  gelöscht. Ein Virenscanner kann sie einige Sekunden aufhalten, und `output` darf nicht auf einem mit `noexec`
  eingehängten Laufwerk liegen.
- **UAC** läuft aus seinem eigenen Ordner, der mehr enthält als das festgelegte Skript. Kann dort jemand ausser root und
  dem Konto des Agenten etwas ändern, endet der Job mit `precheck_hash_mismatch`, und das Log des Agenten nennt die
  Datei. Nach dem Entpacken: `chown -R root:root` und `chmod -R go-w`.
- **Regeln und Mapping** sind nicht festgelegt: Sie gehören in einen Ordner, den nur Administratoren ändern können.
  Unter `C:\` darf jeder Benutzer in einen neuen Ordner Dateien legen, solange dessen Rechte nicht gesetzt sind.
- **Was ein Webshell-Scan gesehen hat**, steht in `webshells-state.json` im `state_dir` des Agenten. Wer die Datei löscht,
  lässt alles neu prüfen.

### 3.2 Niedrige Priorität

- Windows: Das Werkzeug startet angehalten mit Priorität unter normal, in einem Job-Objekt mit hartem CPU-Deckel von
  `cpu_percent`, das beim Schliessen den ganzen Prozessbaum beendet; erst dann läuft es.
- Linux: `nice -n 19 ionice -c 3`, in einer eigenen Prozessgruppe.
- Nach `max_minutes` werden das Werkzeug und seine Kinder gestoppt: `timeout`. Ein Werkzeug, das fehlschlägt oder
  nichts Lesbares schreibt: `failed_tool`.

### 3.3 Ergebnis und Ansicht

Der Status des Jobs trägt `investigation`: Art, Beginn und Ende, Ausgabeordner, die SHA-256 des Werkzeugs und je nach
Art die Dateien mit ihren Regeln (höchstens 100, je bis 10 Regeln), die Erkennungen (höchstens 200, mit Regel, Stufe,
Autoren, Anzahl, erstem und letztem Mal) oder Pfad, Grösse und SHA-256 des Archivs. Mehr wird gekürzt und als
`truncated` markiert.

Die Leitstelle behält das letzte Ergebnis jeder Art pro Host in `<state_dir>/investigations`. Die Host-Ansicht trägt
`investigations` (mit `running`, solange eine läuft) und `capabilities.investigate`, die Arten, die `agent.yaml`
erlaubt. Ein Client startet eine mit dem Befehl `investigate:<scope>` (Rolle `operate` oder `admin`); die Leitstelle
lehnt eine Art ab, die der Host nicht genannt hat.

## 4. Last auf den Hosts

| Funktion | Wann | Obergrenze |
|---|---|---|
| Live-Erkennung | immer, solange eingeschaltet | Budget pro Minute, 1000 gepufferte Ereignisse mit 8 MiB Skripttext, signierte Skripte doppelt, bis sie geprüft sind, und 4 MiB anderer langer Werte, eine Nachricht von 2 MiB und 50 Signaturen alle 30 s |
| Webshell-Scan | per Knopf | CPU-Deckel, `max_minutes`, nach dem ersten Lauf nur neue und geänderte Dateien |
| Durchsicht der Ereignisprotokolle | per Knopf | CPU-Deckel, `max_minutes`, nur die verlangten Stunden |
| Spuren | per Knopf | CPU-Deckel, `max_minutes`, `min_free_mb` vor dem Start |

Die Live-Erkennung wie eine Agenten-Version ausrollen: zuerst ein Kanarienvogel-Host, dann der Rest.

## 5. Werkzeuge und Lizenzen

Vördr startet die Werkzeuge als eigene Programme und bindet keines ein.

| Werkzeug | Lizenz |
|---|---|
| YARA-X | BSD-3-Clause |
| Chainsaw | GPL-3.0 |
| Velociraptor | AGPL-3.0 |
| UAC | Apache-2.0 |
| Sigma-Regeln (SigmaHQ) | Detection Rule License 1.1: Die Autoren bleiben genannt, wie in den Ansichten der Leitstelle |
