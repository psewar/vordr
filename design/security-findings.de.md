# Vördr – Sicherheitsfunde auf Windows-Servern

[English](security-findings.md) · Deutsch

> **Stand:** Gebaut sind die Stufen 1 und 3: das Sicherheitsinventar des Agenten und die Prüfung einer Fundliste als
> Befehl am Host (`vordr-agent inventory`, Abschnitt 3.2), und dieselbe Prüfung an der Leitstelle, aus dem Inventar,
> das der Agent schickt, und der Liste, die ihr ein Client gibt (Abschnitt 6). Alles andere hier ist der Plan,
> markiert mit „noch nicht gebaut“. Entscheidungen:
> [ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) bis
> [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md). Das übrige Design:
> [architecture.de.md](architecture.de.md).

Ein Schwachstellen-Scanner ausserhalb von Vördr meldet pro Host, was er gefunden hat: Software, Hersteller, Version,
CVE-Nummern und die Pfade, an denen er sie sah. Vördr prüft jeden Fund am Host – ist er noch da, woher kommt er, wer
braucht ihn – und nennt, was ihn behebt. Wo seine Grundsätze es erlauben, behebt ihn ein Knopf; den Rest übergibt es
Menschen, mit Grund.

## 1. Antwort

| Art des Funds | Was ihn behebt | Vördr |
|---|---|---|
| `winget-upgrade` | eine neuere Version des winget-Pakets, dem er gehört | gebaut: `install` mit `app:<id>` oder `all`, per Knopf (5.1) |
| `dotnet-update` | ein neuerer Patch eines unterstützten, gebrauchten .NET | gebaut, wo winget oder Windows Update ihn anbietet; welches Update ihn hat: noch nicht gebaut (5.2) |
| `microsoft-update` | ein Update von Windows oder einem anderen Microsoft-Produkt | gebaut: `install` mit `security` oder `all`, per Knopf; welches Update ihn hat: noch nicht gebaut (5.7) |
| `application-update` | das Update des Werkzeugs oder der Applikation, die ihn mitbringt | gebaut, wenn der Besitzer ein winget-Paket ist; sonst dessen eigener Weg, Vördr nennt ihn (5.5) |
| `dotnet-remove` | eine Runtime deinstallieren, die niemand braucht | ein neues Verb `remove`, noch nicht gebaut (5.3, 7) |
| `remove-candidate` | eine Datei ohne Besitzer und Nutzer wegräumen | ein neues Verb `remove`, noch nicht gebaut (5.6, 7) |
| `dotnet-migrate` | ein Build der Applikation auf einem unterstützten .NET | bewusst nicht: Vördr nennt die Applikationen (5.4) |
| `vendor-update-missing` | noch nichts: der Hersteller hat kein neueres Release | bewusst nicht: Vördr sagt es (5.8) |
| `manual` | ein Mensch | der Grund als Code (5.8) |

Ein Knopf behebt also heute Funde der ersten vier Arten, soweit eine Paketquelle die Behebung anbietet und das
`agent.yaml` des Hosts den Scope erlaubt. Mit dem Verb `remove` folgen die beiden Arten von Resten. Migrationen und
Funde ohne neueres Release bleiben bei Menschen; Vördr macht sie sichtbar.

„Automatisch“ heisst unter Windows: ein Befehl über die Leitstelle, von einem Knopf in Home Assistant oder von einem
freigegebenen Client mit Rolle `operate`, der denselben Befehl schickt. Windows hat kein `install.auto`
([ADR-0086](../docs/adr/0086-windows-update-source.md)) und kein Neustart-Verb (architecture.de.md 11.1); dabei
bleibt es.

## 2. Grundsätze, die es begrenzen

- **Geschlossene Verben, keine Shell, keine Namen von aussen**
  ([ADR-0005](../docs/adr/0005-closed-verbs-without-shell.md)): Ein Fund wählt nichts, was auf einem Host geschieht.
  Behebungen laufen über die vorhandenen Verben ([ADR-0217](../docs/adr/0217-remedies-go-through-the-verbs-that-exist.md)).
- **Die lokale Richtlinie entscheidet** ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)): Eine
  Behebung sagt, ob das `agent.yaml` des Hosts ihren Scope erlaubt; sie erweitert ihn nie.
- **Funde sind Daten** ([ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)):
  mit dem Inventar verglichen, nie ein Pfad, auf den der Agent handelt oder zu dem er sich verbindet.
- **Zustand als Tatsache** ([ADR-0007](../docs/adr/0007-fixed-codes-instead-of-error-texts.md)): Status,
  Bewertungen, Gründe und Warnungen sind feste Codes.
- **Nicht Sache von Vördr:** der Scanner, die Fundliste und ihre Aufgaben, die Update-Konfiguration des Hosts
  (Microsoft Update, WSUS), Aufschübe.

## 3. Das Sicherheitsinventar

### 3.1 Was es liest

In Go gelesen, ohne etwas zu starten, das es findet
([ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md)); der Code ist
`internal/secinv`.

- **.NET:** die Shared Frameworks unter `<ProgramFiles>\dotnet\shared` (x64) und `<ProgramFiles(x86)>\dotnet\shared`
  (x86). Für jede `*.runtimeconfig.json` ausserhalb davon das Release, das .NET der Applikation nach seinen
  Roll-forward-Regeln gäbe, mit dem Basis-Framework, das ein ASP.NET-Core-Release nennt. Pro Runtime: wer sie braucht,
  wer sie geladen hat, welches Produkt sie gebracht hat und ob ihre Hauptversion noch Korrekturen bekommt.
- **Starter:** IIS-Sites mit ihren Pools (`applicationHost.config`), Dienste (Registry) und geplante Aufgaben (die
  Dateien der Aufgabenplanung; die von Windows selbst ausgenommen). Eine Applikation im Ordner eines Starters läuft;
  eine ohne ist oft ein altes Deployment.
- **OpenSSL:** Bibliotheken und `openssl.exe` nach Namen, mit Versionsangabe, der eingebauten Version bei Builds ohne
  sie, SHA-256, Besitzer aus der Deinstallationsliste, Ordnern von Startern und Applikationen, ladenden Prozessen,
  identischen Kopien.
- **Produkte:** die Deinstallationsliste (64 und 32 Bit) und die Liste der installierten Pakete von winget mit den
  Versionen, die es anbietet.
- **Wo:** Programmordner, ProgramData und `inetpub` mit Unterordnern, die Ordner der Starter, die Ordner von
  `security_inventory.roots` im `agent.yaml` und von `--root` (jeder auf einer lokalen festen Platte), und ohne
  Unterordner `System32`, `SysWOW64` und die Ordner der Pfade eines Funds. Keine Junctions, keine
  Benutzerprofile, ausser ein Starter liegt dort.

### 3.2 Der Befehl am Host

```
vordr-agent inventory [--findings <datei>] [--root <ordner>]...
```

Nur Windows, als Administrator; ohne Administratorrechte liest er weniger und sagt es (`not_elevated`,
`tasks_unreadable`, `modules_unreadable`). Er gibt ein JSON-Dokument im gemeinsamen Format 1 der Skripte des
Betreibers aus: `host`, `scan`, `dotnet` (`runtimes`, `applications`), `openssl`, `winget`, `findings`, `warnings`,
und mit einer Liste `findingsList`. Exit 0 ausgegeben, 2 abgelehnt, bevor etwas gelesen wurde (`agent.yaml`, die
Liste, ein `--root`, der kein Ordner auf einer lokalen festen Platte ist, nicht Windows). Er fragt keine Leitstelle und
ändert nichts. Die Suche endet nach 15 Minuten; ein Bericht, dessen Suche abgebrochen wurde, sagt es
(`scan_incomplete`).

## 4. Funde prüfen

### 4.1 Die Liste

Eine neutrale Liste, Art `security-findings`, Format 1. Was sie erzeugt (der Export eines Scanners, ein Werkzeug,
das die Funde verwaltet), lässt alles über Personen weg.

```json
{ "format": 1, "kind": "security-findings", "exportedAt": "2026-12-02T07:30:00Z",
  "servers": [ { "server": "host-a.example.org",
    "findings": [ { "software": ".net", "vendor": "microsoft", "version": "9.0.12.0", "cveCount": 2,
      "cves": [ { "id": "CVE-2026-11149", "riskScore": 97.2 } ],
      "paths": [ "c:\\program files\\dotnet\\shared\\microsoft.netcore.app\\9.0.12\\.version" ],
      "taskIds": [ "task-1" ] } ] } ] }
```

Die Einträge für einen Host sind die, die wie sein Node oder sein Hostname heissen (ohne Domäne, Gross/klein egal).
Die Liste wird ganz genommen oder ganz abgelehnt, mit dem Feld und einem Code; die Grenzen stehen in ADR-0216.

### 4.2 Belege, Produkt und Status

- **Belege** pro Pfad: ob er existiert, seine Version, sein Besitzer, die Starter und Applikationen, in deren Ordner
  er liegt, die Prozesse, die ihn geladen haben – oder ein Code, warum er nicht geprüft wurde (`not_checked`,
  `not_local`, `no_version`).
- **Produkt:** die Runtime, in der der Pfad liegt (`dotnet-shared`), das installierte Produkt, in dessen Ordner er
  liegt oder das den Namen der Software trägt (`uninstall`), das winget-Paket (`winget`) oder die Datei selbst
  (`file`). Ein Produkt, das die Komponente unter anderem Namen mitbringt (ein Werkzeug mit eigenem OpenSSL), steht
  als Besitzer.
- **Status:** `present`, solange ein Pfad oder das Produkt noch die gemeldete oder eine ältere Version hat; `fixed`,
  wenn alles, was da ist, neuer ist; `not-found`, wenn weder ein Pfad noch das Produkt da ist; `unknown`, wenn der
  Host es nicht sagen kann, auch für einen Fund ohne Pfade, dessen Produkt nicht gefunden wird. Ein gemeldetes
  Runtime-Release, das weg ist, gilt als behoben, wenn ein neueres derselben Hauptversion da ist.
- **Behebung** für `present` und `unknown`: Art, Install-Scope, `automatable`, ein Grund-Code, ein Text für Menschen
  (Abschnitt 5). `taskIds` und `cveCount` gehen unverändert durch, damit ein Werkzeug schliessen kann, was behoben ist.

### 4.3 Pfade aus einer Liste

Zuerst mit dem Inventar verglichen. Ein Pfad, den es nicht abdeckt, wird nur gelesen, wenn er absolut auf einer
lokalen festen Platte liegt, ohne `..`, Stream, Platzhalter, Steuerzeichen, Gerätenamen (`CON`, `NUL`, `COM1`, … auch
mit Endung) oder einen Namen, der auf Punkt oder Leerzeichen endet, und nur für Metadaten; Registry-Pfade nur gegen
die Deinstallationsliste. Freigaben, Geräte- und Pipe-Namen werden nie geöffnet: Eine Freigabe brächte den Agenten
dazu, sich als Maschinenkonto zu verbinden. Gründe: ADR-0216.

## 5. Die Arten der Behebung einzeln

### 5.1 `winget-upgrade`

Das Produkt (oder das Produkt, das die Komponente mitbringt) ist ein winget-Paket mit neuerer Version. Der Scope ist
`app:<id>`, wenn `agent.yaml` dieses Paket als App führt und erlaubt, sonst `all`; keins erlaubt ist
`scope_not_allowed`. Voraussetzungen wie bei jedem winget-Lauf (architecture.de.md 11.1): das Modul, PowerShell 7
unter LocalSystem. Gebaut.

### 5.2 `dotnet-update`

Eine unterstützte .NET-Runtime in Gebrauch. Die winget-Pakete `Microsoft.DotNet.Runtime.<major>`, `AspNetCore`,
`DesktopRuntime` patchen sie, wenn ihre installierte Version die der Runtime ist: dann ist es ein `winget-upgrade`.
Sonst kommt der Patch über Microsoft Update – nur wenn der Host Updates für andere Microsoft-Produkte bekommt, oder
von einem WSUS-Server, der sie anbietet. Welches ausstehende Update ihn hat, ist noch nicht bekannt:
[ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md) (noch nicht gebaut) ordnet die
CVE-Nummern des Funds den ausstehenden Updates zu und nennt den Update-Dienst des Hosts. Ob der alte Patch-Ordner nach
einem Patch verschwindet, hängt vom Installer ab; das nächste Inventar sagt es.

### 5.3 `dotnet-remove`

Eine Runtime, die niemand braucht: keine gestartete Applikation nähme sie, kein Prozess hat sie geladen. Sie ist ein
Kandidat, kein Beweis. Entfernen braucht das Verb `remove` (Abschnitt 7, noch nicht gebaut); bis dahin nennt der
Bericht das Produkt, das sie gebracht hat (oft ein Hosting Bundle), und überlässt das Entfernen Menschen.

### 5.4 `dotnet-migrate`

Eine Runtime in Gebrauch, deren Hauptversion keine Korrekturen mehr bekommt. Nur ein Build der Applikationen auf
einer unterstützten Version hilft; Vördr baut keine Applikationen. Der Bericht nennt die Applikationen, was sie
startet und worauf sie sich auflösen (`support_ended`), oder dass nur Applikationen, die nichts startet, sie nähmen
(`only_unhosted`, oft alte Deployments, die weg können).

### 5.5 `application-update`

Die Komponente liegt im Ordner eines Produkts, einer Site, eines Diensts, einer Aufgabe oder einer Applikation und
kommt nur mit deren Update (Python und OpenSSL eines Kommandozeilen-Werkzeugs, OpenSSL im git eines Build-Agenten).
Ist der Besitzer ein winget-Paket mit neuerer Version, ist es ein `winget-upgrade` des Besitzers. Sonst der eigene
Updater des Besitzers oder seine Auslieferung; der Bericht nennt ihn (`owner_updates`). Ob das neueste Release des
Besitzers noch die gemeldete Version mitbringt, zeigt das nächste Inventar nach seinem Update.

### 5.6 `remove-candidate`

Eine Datei ohne Besitzer, ausserhalb jedes Starter- und Applikationsordners, nicht geladen: typischerweise
OpenSSL-Kopien, die ein Installer in seinem Ordner oder in `System32` liess. Identische Kopien anderswo werden
genannt. Dateien von Windows selbst sind keine Kandidaten, nur Bibliotheken, die das Inventar kennt und die dorthin
kopiert wurden. Entfernen: das Verb `remove`, durch Verschieben in eine Quarantäne (Abschnitt 7, noch nicht gebaut).

### 5.7 `microsoft-update`

Eine Datei von Windows oder einem Produkt, das Microsoft über Windows Update liefert. Die vorhandene Quelle
installiert es mit Scope `security` oder `all`, per Knopf (architecture.de.md 11.1). Vördr meldet Microsoft Update
nicht an und ändert keine WSUS-Einstellungen; es meldet den verwendeten Dienst, wenn ADR-0219 gebaut ist. Eine Datei,
die Windows beim nächsten Start ersetzt, bleibt bis dahin `present`; der Neustart selbst bleibt unter Windows
ausserhalb von Vördr.

### 5.8 `vendor-update-missing` und `manual`

`vendor-update-missing`: winget kennt das Paket und hat nichts Neueres (`no_newer_package`). Nichts zu installieren;
ein Aufschub ist der Prozess der Organisation. `manual` mit seinem Grund: Das Produkt ist installiert, aber keine
Paketquelle von Vördr kennt es (`no_package_source`, sein eigener Updater behebt es); nichts sagt, woher die Datei
kommt (`no_owner_found`); der Host kann es nicht sagen (`undecided`). Ohne Antwort von winget (`winget.state`) kann
ein `winget-upgrade` nicht genannt werden und wird `manual`.

## 6. Funde über die Leitstelle

Gebaut. Entschieden in
[ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md): Die Liste geht
nicht an den Agenten; die Leitstelle gleicht ab.

- **Agent → Leitstelle:** die Nachricht `system_inventory`: das Inventar aus 3.1 ohne Liste, mit der
  Deinstallationsliste, den Paketen von winget, wo Windows und .NET liegen und was `agent.yaml` einem Install erlaubt
  (`internal/secinv`, `Inventory`). Der Agent liest es nach jeder Prüfung, die die Leitstelle erreicht hat, im
  Hintergrund, eine Suche zur Zeit, und schickt es nur an eine Leitstelle, deren `status` das Feature
  `system_inventory` nennt ([ADR-0067](../docs/adr/0067-hub-announces-features.md)). Grösser als 1 MiB lässt er die
  Applikationen weg; noch grösser schickt er nichts und protokolliert es.
- **An der Leitstelle:** ganz genommen oder ganz verworfen (architecture.de.md 6.2,
  [ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)); verworfen behält der
  Host sein letztes Inventar, und das Ereignis `system_inventory_refused` nennt das Feld.
- **Client → Leitstelle:** Ein Client gibt der Leitstelle die Liste für einen Host: `/v1/ha`-Nachricht `findings`
  (`request_id`, `node`, die Funde wie in 4.1), beantwortet mit `findings_result` und einem Code
  ([ha-integration.de.md](ha-integration.de.md) 5). Die Leitstelle nennt `findings` im `status` jedes Clients; die Rolle
  entscheidet sie pro Liste – unter `operate` lautet die Antwort `role_forbids`. Höchstens 500 Funde, jeder mit
  höchstens 32 Pfaden, 200 CVEs und 32 Task-Ids, Texte und Pfade mit höchstens 1024 Zeichen; sonst `bad_request`, nie
  halb genommen. Die Leitstelle liest die Liste erst, wenn Client und Host geprüft sind, und hört nach dem 501. Fund
  auf: Ein Client, der keine Liste geben darf, lässt sie nichts davon halten. Eine leere Liste löscht die Liste des
  Hosts.
- **Abgleich:** Die Leitstelle behält pro Host das letzte Inventar und die letzte Liste in
  `<state_dir>/security/<node>.json` und gleicht sie mit der Funktion des Befehls ab (`secinv.Match`), nach jeder
  neuen Liste und jedem neuen Inventar. Sie liest nichts auf dem Host: Ein Pfad, den das Inventar nicht abdeckt, ist
  `not_checked` und sein Fund `unknown` statt geraten; ein Pfad in einem Release-Ordner unter dem `shared`-Ordner einer
  .NET-Installation, den das Inventar nicht listet, ist weg, wie am Host.
- **Leitstelle → Clients:** Die Host-Sicht bekommt `security_findings` (das Feld `security` bleibt die Zahl der
  ausstehenden Sicherheitsupdates): wann die Leitstelle Liste und Inventar genommen hat, die Zahlen pro Status, die
  Funde mit Status, Produkt und Behebung (höchstens 500, ohne die Belege, die an der Leitstelle bleiben) und die
  Runtimes mit ihrer Bewertung (höchstens 200, ohne Pfade und Installer, je höchstens 10 Nutzer und Prozesse), alles
  in höchstens 32 KiB: Jede Host-Sicht geht an jeden Client, Home Assistant eingeschlossen, und ein Snapshot aller
  Hosts muss in eine Nachricht passen. Eine grössere Sicht kürzt die Texte der Behebungen, dann die Nutzer der
  Runtimes, lässt dann die letzten Funde weg, dann die letzten Runtimes, und sagt es (`cut`); die Zahlen bleiben
  vollständig. Der Umfang `app:<id>` einer Behebung nennt die App aus `agent.yaml`, ein Client schickt dafür
  `install_app:<id>`. Home
  Assistant zeigt es noch nicht (noch nicht gebaut).

## 7. Entfernen: das Verb `remove`

Noch nicht gebaut; vorgeschlagen in
[ADR-0218](../docs/adr/0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md).

- `remove` mit `app:<id>`: deinstalliert das winget-Paket eines App-Eintrags mit `remove: true` (zum Beispiel
  `Microsoft.DotNet.Runtime.8`), nachdem der Agent erneut geprüft hat, dass kein Release, das es bringt, gebraucht
  oder geladen wird.
- `remove` mit `file:<id>`: verschiebt eine Datei, die das Inventar als Kandidat gemeldet hat, wenn ein Muster unter
  `remove.files` im `agent.yaml` sie abdeckt und ihr Hash unverändert ist, nach `<state_dir>\quarantine\<job_id>\`
  mit einem Manifest. Der Weg zurück ist `vordr-agent quarantine restore <job_id>` am Host.
- Nur per Knopf, Rolle `admin`, im Install-Fenster oder mit Grund, Mindestabstand, ein Lauf zur Zeit.

## 8. Neue Felder und Nachrichten

| Wo | Was | Stufe |
|---|---|---|
| Befehl am Host | `vordr-agent inventory [--findings <datei>] [--root <ordner>]...` | 1, gebaut |
| `report` (Agent → Leitstelle) | pro Windows-Update `cves`; Fakt `windows_update_service` | 2 |
| neue Nachricht `system_inventory` (Agent → Leitstelle) | das Inventar aus 3.1, hinter einem Feature der Leitstelle | 3, gebaut |
| `/v1/ha` `findings` / `findings_result` | ein Client gibt der Leitstelle die Liste eines Hosts | 3, gebaut |
| `HostView.security_findings` | Zahlen pro Status, Funde mit Behebung, Runtimes | 3, gebaut |
| `agent.yaml` | `security_inventory.roots` (3, gebaut); `remove.files`; `remove: true` bei einer App | 3, 4 |
| Verb `remove`, Codes `rejected_in_use`, `rejected_changed` | Entfernen mit den Prüfungen aus Abschnitt 7 | 4 |
| `HostView.capabilities` | `remove_app:<id>`, `remove_file` | 4 |

## 9. Bedrohungsmodell

Ergänzungen zu architecture.de.md 5:

| Angreifer hat … | kann | kann nicht |
|---|---|---|
| eine Fundliste (Stufe 1, am Host) | das Inventar Metadaten lokaler Dateien auf festen Platten lesen und ihre Ordner auflisten lassen | eine Freigabe, ein Gerät oder eine Pipe öffnen; den Agenten etwas ändern, starten oder sich verbinden lassen |
| die Leitstelle übernommen (Stufe 3) | lesen, welcher Host welchen Fund hat, und Funde in den Sichten als behoben zeigen | einen Agenten einen Pfad lesen, auf eine Liste handeln oder über die Richtlinien hinaus installieren lassen |
| einen freigegebenen Client mit Rolle `operate` (Stufe 3) | der Leitstelle eine Liste geben, die nur die Sichten ändert | mehr als heute mit Rolle `operate` |
| die Leitstelle übernommen (Stufe 4, `remove`) | entfernen, was `agent.yaml` erlaubt und die eigene Prüfung des Agenten ungebraucht findet – was eine Applikation brechen kann, von der niemand wusste | sonst etwas entfernen, eine Datei löschen, die Quarantäne leeren |

## 10. Stufen

| Stufe | Inhalt | Stand |
|---|---|---|
| 1 | Inventar und Prüfung einer Liste als Befehl am Host (ADR-0215, ADR-0216, ADR-0217) | gebaut |
| 2 | Windows Update nennt die CVEs ausstehender Updates und den Update-Dienst (ADR-0219) | noch nicht gebaut |
| 3 | Inventar an die Leitstelle, Liste von einem Client, Abgleich an der Leitstelle, Host-Sicht (ADR-0216) | gebaut; Anzeige in Home Assistant: noch nicht gebaut |
| 4 | das Verb `remove` mit Quarantäne und Weg zurück (ADR-0218) | noch nicht gebaut |

Stufe 2 kommt zuerst: Sie ist klein und macht die häufigsten Funde (.NET-Patches) genau. Stufe 3 braucht die
Leitstelle vor den Agenten, wie jede neue Nachricht.

## 11. Grenzen

- „Keine Nutzung gefunden“ ist ein Kandidat: Eine Applikation, die selten läuft, auf anderem Weg startet oder eine
  Bibliothek selbst lädt, sieht das Inventar nicht. Zwei Inventare im Abstand einiger Tage fangen mehr geladene
  Module.
- Eine runtimeconfig sagt nicht, ob 32 oder 64 Bit; jede Architektur löst sie unter ihren eigenen Releases auf, und
  eine Applikation zählt für das, was sie in jeder nähme.
- Ein maschinenweites `DOTNET_ROLL_FORWARD` ist eine Warnung; die Auflösung wendet es nicht an.
- Die Enddaten des .NET-Supports sind eine Tabelle im Code, nachgeführt mit jeder Hauptversion; eine Version, die sie
  nicht kennt, ist `unknown`.
- Der Name eines Produkts wird über die Wörter von Software und Hersteller des Funds zugeordnet; sagt kein Pfad etwas,
  kann die Zuordnung ein Produkt mit anderem Namen verfehlen.
- An der Leitstelle wird ein Pfad, den das Inventar nicht abdeckt (ein Programm wie `chrome.exe`), nicht gelesen: Sein
  Fund ist `present`, solange das Produkt die gemeldete Version hat, und `unknown`, sobald es neuer ist – `fixed` nur am
  Host. Funde zu .NET-Runtimes, OpenSSL-Bibliotheken, Deinstallationseinträgen und Funde ohne Pfade bekommen die
  Antwort des Hosts.
