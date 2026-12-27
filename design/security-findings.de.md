# Vördr – Sicherheitsfunde auf Windows-Servern

[English](security-findings.md) · Deutsch

> **Stand:** Gebaut sind die Stufen 1 und 3: das Sicherheitsinventar des Agenten und die Prüfung einer Fundliste als
> Befehl am Host (`vordr-agent inventory`, Abschnitt 3.2), und dieselbe Prüfung an der Leitstelle, aus dem Inventar,
> das der Agent schickt, und der Liste, die ihr ein Client gibt (Abschnitt 6); und von Stufe 4 das Entfernen von
> .NET-Paketen, die niemand braucht (Abschnitt 7.1). Alles andere hier ist der Plan, markiert mit „noch nicht gebaut“.
> Entscheidungen:
> [ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) bis
> [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md) und
> [ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md). Das übrige Design:
> [architecture.de.md](architecture.de.md).

Ein Schwachstellen-Scanner ausserhalb von Vördr meldet pro Host, was er gefunden hat: Software, Hersteller, Version,
CVE-Nummern und die Pfade, an denen er sie sah. Vördr prüft jeden Fund am Host – ist er noch da, woher kommt er, wer
braucht ihn – und nennt, was ihn behebt. Wo seine Grundsätze es erlauben, behebt ihn ein Knopf; den Rest übergibt es
Menschen, mit Grund.

## 1. Antwort

| Art des Funds | Was ihn behebt | Vördr |
|---|---|---|
| `winget-upgrade` | eine neuere Version des winget-Pakets, dem er gehört | gebaut: `install` mit `app:<id>`, `programs` oder `all`, per Knopf (5.1) |
| `dotnet-update` | ein neuerer Patch eines unterstützten, gebrauchten .NET | gebaut, wo winget oder Windows Update ihn anbietet; welches Update ihn hat: noch nicht gebaut (5.2) |
| `microsoft-update` | ein Update von Windows oder einem anderen Microsoft-Produkt | gebaut: `install` mit `security` oder `all`, per Knopf; welches Update ihn hat: noch nicht gebaut (5.7) |
| `application-update` | das Update des Werkzeugs oder der Applikation, die ihn mitbringt | gebaut, wenn der Besitzer ein winget-Paket ist; sonst dessen eigener Weg, Vördr nennt ihn (5.5) |
| `dotnet-remove` | ein .NET-Paket deinstallieren, das niemand braucht | gebaut: `remove` mit `dotnet:<paket>`, per Knopf (5.3, 7.1) |
| `remove-candidate` | eine Version wegräumen, die das Update eines Runners liess, oder eine Datei ohne Besitzer und Nutzer | gebaut für die Version eines Runners: `remove` mit `runner:<schlüssel>`, per Knopf (5.6, 7.3); eine einzelne Datei: noch nicht gebaut (7.4) |
| `dotnet-migrate` | ein Build der Applikation auf einem unterstützten .NET | bewusst nicht: Vördr nennt die Applikationen (5.4) |
| `vendor-update-missing` | noch nichts: der Hersteller hat kein neueres Release | bewusst nicht: Vördr sagt es (5.8) |
| `manual` | ein Mensch | der Grund als Code (5.8) |

Ein Knopf behebt also heute Funde der ersten fünf Arten, soweit eine Paketquelle die Behebung anbietet und das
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
  identischen Kopien. Ein Starter in einem Ordner `bin` steht für den Ordner darüber. Eine Bibliothek, die sonst
  niemandem gehört, gehört zu den Programmen in ihrem Ordner
  ([ADR-0234](../docs/adr/0234-a-library-beside-the-programs-that-may-load-it-is-no-leftover.md)).
- **Produkte:** die Deinstallationsliste (64 und 32 Bit) und die Liste der installierten Pakete von winget mit den
  Versionen, die es anbietet. Von einem Produkt, dessen Installationsordner auf einer lokalen festen Disk liegt, die
  Namen in diesem Ordner, die Versionen sind (`versionFolders`, etwa `159.0.8154.113`): Programme, die sich selbst
  aktualisieren, legen jede Version in einen solchen Ordner. Keine, wenn der Ordner keine enthält, nicht lesbar ist
  oder mehr als 32 enthält ([ADR-0253](../docs/adr/0253-the-inventory-lists-a-products-version-folders-so-the-hub-knows-an-old-one-is-gone.md)).
- **Runner** der kontinuierlichen Integration, die sich selbst aktualisieren, gefunden über ihren Dienst
  (`AgentService.exe` oder `RunnerService.exe` in einem Ordner `bin`): die Version, auf die die Junctions `bin` und
  `externals` zeigen, und jede Version daneben samt der Angabe, ob sie wegkann (7.3,
  [ADR-0238](../docs/adr/0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md)). Eine Bibliothek
  in einer Version neben der aktuellen gehört nicht zum Dienst des Runners.
- **Wo:** Programmordner, ProgramData und `inetpub` mit Unterordnern, die Ordner der Starter, die Versionsordner der
  Runner, die Ordner von `security_inventory.roots` im `agent.yaml` und von `--root` (jeder auf einer lokalen festen
  Platte), und ohne Unterordner `System32`, `SysWOW64` und die Ordner der Pfade eines Funds. Keine Junctions, keine
  Benutzerprofile, ausser ein Starter liegt dort.
- **Überall:** `security_inventory.all_drives` im `agent.yaml` oder `--all-drives` durchsucht stattdessen jede lokale
  feste Platte samt den Benutzerprofilen. Der Ordner von Windows selbst bleibt draussen, ausser den Profilen der
  Konten, unter denen Dienste laufen
  ([ADR-0232](../docs/adr/0232-the-agent-searches-all-drives-where-agent-yaml-says-so.md)). `scan.method` sagt, wie gesucht
  wurde: `known-locations` oder `all-drives`.
- **Wo gesucht wurde:** `scan.searched` nennt jeden Ordner, in dem die Suche begann, mit oder ohne Unterordner;
  `scan.excluded`, was sie darunter auslässt; `scan.unsearched`, was sie nicht betreten hat – Junctions, Links, Ordner
  und Bibliotheken, die sie nicht lesen konnte –, höchstens 2000, darüber hinaus `scan.unsearchedCut`. Die Leitstelle
  braucht das, um eine Bibliothek, die weg ist, von einer zu unterscheiden, die die Suche nie sah (6,
  [ADR-0239](../docs/adr/0239-the-inventory-says-where-it-searched-so-the-hub-knows-a-library-is-gone.md)).
- **Kopien von .NET,** etwa eine Sicherung des Ordners `dotnet`, sind keine Applikationen: Ihre
  `runtimeconfig.json`-Dateien gehören zu den Frameworks und dem SDK daneben.

### 3.2 Der Befehl am Host

```
vordr-agent inventory [--findings <datei>] [--root <ordner>]... [--all-drives]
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

Unter `bin` oder `externals` eines Runners steht ein Pfad für dieselbe Datei in der Version, auf die sie zeigen. Ein
Pfad in einem Versionsordner eines Runners, den das Inventar nicht aufführt, ist weg, auch an der Leitstelle
(ADR-0238). Ebenso eine OpenSSL-Bibliothek in einem Ordner, den die Suche ganz durchging (3.1, ADR-0239), und ein
Pfad in einem Versionsordner des Installationsordners eines Produkts, den das Inventar nicht aufführt, ausser ein
Produkt der Deinstallationsliste liegt in diesem Ordner (ADR-0253).

## 5. Die Arten der Behebung einzeln

### 5.1 `winget-upgrade`

Das Produkt (oder das Produkt, das die Komponente mitbringt) ist ein winget-Paket mit neuerer Version. Der Scope ist
`app:<id>`, wenn `agent.yaml` dieses Paket als App führt und erlaubt, sonst `programs`, sonst `all`; keins erlaubt ist
`scope_not_allowed`, und ein Paket, das `agent.yaml` hält (`install.hold`), ist `held`
([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)).
Voraussetzungen wie bei jedem winget-Lauf (architecture.de.md 11.1): das Modul, PowerShell 7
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

Eine Runtime, die niemand braucht: keine gestartete Applikation nähme sie, kein Prozess hat sie geladen. Wegnehmen
lässt sich das Paket, das sie gebracht hat (ASP.NET Core, .NET oder Desktop Runtime, Hosting Bundle). Darum beurteilt
das Inventar jedes Paket mit allem, was es bringt (`dotnet.packages`):

- **`supersededBy`:** Neben jedem Release, das es bringt, ist ein neuerer Patch derselben Versionslinie installiert.
  .NET gibt jeder Applikation den neueren, also braucht niemand dieses Paket. Eine Applikation, die genau auf dem alten
  Patch besteht (`rollForward: Disable`), zählt als Nutzer.
- **`doubts`,** ohne neueren Patch daneben: was die Suche nicht sah, als Codes (`user_profiles`, `other_folders`,
  `directories_unreadable`, `processes_unreadable`). Die ersten beiden fallen weg, wenn alle Laufwerke durchsucht
  werden (3.1). Prozesse, die Windows schützt, also seine eigenen und die eines Virenschutzes, sind kein Zweifel: Sie
  laden kein installiertes .NET. Der Bericht zählt sie nur (`scan.protectedProcesses`,
  [ADR-0233](../docs/adr/0233-processes-windows-protects-are-no-doubt-about-dotnet.md)).
- **`blocked`:** warum es bleibt. `in_use` (mit den Applikationen, SDKs und Prozessen), `only_unhosted` (eine
  Applikation, die nichts startet, nähme es), `iis_module` (es bringt das IIS-Modul, das alle ASP.NET-Core-Sites
  brauchen), `dotnet_host` (es bringt die `dotnet.exe`, mit der die anderen Releases starten), `no_uninstaller`, oder
  was die Prüfung unvollständig liess.
- **`removable`:** Nichts spricht dagegen.

Ein entfernbares Paket behebt der Knopf (7.1), wenn `agent.yaml` es erlaubt (sonst `remove_not_allowed`); für eines,
das nicht entfernbar ist, nennt der Bericht den Grund (`still_needed`), und eine Runtime, die kein Paket gebracht hat
(`no_package`), etwa ein kopierter Ordner, bleibt Menschen überlassen. Wo winget eine neuere Version des Pakets selbst
hat, bleibt der Fund ein `winget-upgrade`.

### 5.4 `dotnet-migrate`

Eine Runtime in Gebrauch, deren Hauptversion keine Korrekturen mehr bekommt. Nur ein Build der Applikationen auf
einer unterstützten Version hilft; Vördr baut keine Applikationen. Der Bericht nennt die Applikationen, was sie
startet und worauf sie sich auflösen (`support_ended`), oder dass nur Applikationen, die nichts startet, sie nähmen
(`only_unhosted`, oft alte Deployments, die weg können).

### 5.5 `application-update`

Die Komponente liegt im Ordner eines Produkts, einer Site, eines Diensts, einer Aufgabe oder einer Applikation oder
neben Programmen, die ihre Bibliotheken von dort laden, und kommt nur mit deren Update (Python und OpenSSL eines
Kommandozeilen-Werkzeugs, OpenSSL im git eines Build-Agenten). Ist der Besitzer ein winget-Paket mit neuerer
Version, ist es ein `winget-upgrade` des Besitzers. Sonst der eigene Updater des Besitzers oder seine Auslieferung;
der Bericht nennt ihn (`owner_updates`). Ob das neueste Release des Besitzers noch die gemeldete Version mitbringt,
zeigt das nächste Inventar nach seinem Update.

### 5.6 `remove-candidate`

Eine Datei ohne Besitzer, ausserhalb jedes Starter- und Applikationsordners, nicht geladen, und bei einer Bibliothek
ohne andere Programme in ihrem Ordner: typischerweise OpenSSL-Kopien, die ein Installer in seinem Ordner oder in
`System32` liess. Aus `System32` kann jedes Programm sie laden; dass es keines tut, muss ein Mensch prüfen.
Identische Kopien anderswo werden genannt. Dateien von Windows selbst sind keine Kandidaten, nur Bibliotheken, die
das Inventar kennt und die dorthin kopiert wurden. Entfernen: das Verb `remove`, durch Verschieben in eine
Quarantäne (7.4, noch nicht gebaut).

Eine Bibliothek einer anderen Hauptversion als das installierte Produkt, in dessen Ordner sie liegt, ist ebenfalls ein
Kandidat, mit dem Grund `no_remove_verb`, solange kein Prozess sie geladen hat: OpenSSL 4 hat seine Bibliotheken
umbenannt, und sein Installer lässt die von OpenSSL 3 daneben liegen. Das Update des Produkts ersetzt sie nicht, also
ist es kein `winget-upgrade` (ADR-0239).

Auch eine Datei in einer Version, die das Update eines Runners neben der laufenden liess, ist ein Kandidat, mit dem Scope
`runner:<schlüssel>`: Die ganze Version geht (7.3). Wo sie nicht kann, ist der Grund `still_needed` mit den Gründen aus
7.3; wo die Richtlinie des Hosts es nicht erlaubt, `remove_not_allowed`.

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
kommt (`no_owner_found`); der Host kann es nicht sagen (`undecided`); der Host kann es nicht sagen, aber das Produkt
ist in einer neueren Version installiert, als der Scan meldete (`installed_newer`, vor jeder anderen Abhilfe eines
Funds `unknown`: Kein Update behebt, was schon aktualisiert ist, ADR-0253); die neuste Version ist neben dieser älteren
Kopie installiert, die nur ihre eigene Deinstallation entfernt (`newest_beside`,
[ADR-0235](../docs/adr/0235-an-older-copy-beside-the-newest-version-is-no-pending-update.md)); 7.2 sagt, wann der Agent
das kann; das Update ist ein MSIX-Paket, das der Dienst nicht installieren kann, ein angemeldeter Benutzer aber schon
(`msix_user_only`, [ADR-0275](../docs/adr/0275-the-windows-service-leaves-msix-packages-to-the-user.md)). Ohne Antwort von winget (`winget.state`) kann ein `winget-upgrade` nicht genannt werden und wird `manual`.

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
  .NET-Installation, den das Inventar nicht listet, ist weg, wie am Host. Ebenso eine OpenSSL-Bibliothek, die das
  Inventar nicht listet, in einem Ordner, den die Suche ganz durchging: unter einem Ordner in `scan.searched`, nicht
  unter einem, den sie ausliess oder nicht betrat, aus einer Suche, der die Zeit nicht ausging (ADR-0239). Ein Inventar
  ohne `scan.searched`, von einem Agenten davor, ergibt `not_checked`. Ebenso ein Pfad in einem Versionsordner des
  Installationsordners eines Produkts, den dessen `versionFolders` nicht nennen (3.1, ADR-0253); ein Produkt ohne sie,
  von einem Agenten davor, sagt nichts.
- **Leitstelle → Clients:** Die Host-Sicht bekommt `security_findings` (das Feld `security` bleibt die Zahl der
  ausstehenden Sicherheitsupdates): wann die Leitstelle Liste und Inventar genommen hat, die Zahlen pro Status, die
  Funde mit Status, Produkt und Behebung (höchstens 500, ohne die Belege, die an der Leitstelle bleiben), die
  Runtimes mit ihrer Bewertung (höchstens 200, ohne Pfade und Installer, je höchstens 10 Nutzer und Prozesse) und die
  .NET-Pakete (5.3, höchstens 100) mit dem Zeitpunkt, seit dem kein Inventar eine Nutzung fand (`unusedSince`), alles
  in höchstens 32 KiB: Jede Host-Sicht geht an jeden Client, Home Assistant eingeschlossen, und ein Snapshot aller
  Hosts muss in eine Nachricht passen. Eine grössere Sicht kürzt die Texte der Behebungen, dann die Nutzer der
  Runtimes und Pakete, lässt dann die letzten Funde weg, dann die letzten Runtimes, dann die letzten Pakete, und sagt
  es (`cut`); die Zahlen bleiben vollständig. Der Umfang `app:<id>` einer Behebung nennt die App aus `agent.yaml`, ein
  Client schickt dafür `install_app:<id>`, und für `dotnet:<paket>` schickt er `remove_dotnet:<paket>`. Home Assistant
  zeigt es noch nicht (noch nicht gebaut).
- **Bekannte Ausnutzung und Vorhersage:** Mit `kev:` oder `epss:` in `hub.yaml` (keiner braucht `osv:`) wird jeder
  Fund der Sicht aus den CVEs seines eigenen Listeneintrags markiert, wie ein Paket-Fund (architecture.de.md 11.2):
  `knownExploited`, `kevCves`, `kevAdded`, `kevRansomware`, und der höchste EPSS-Wert als `epss` mit `epssPercentile`
  und `epssCve`; sie fehlen, wenn keine CVE gelistet oder bewertet ist. Ein neuer Katalog oder neue Werte markieren
  die Sicht jedes Hosts neu
  ([ADR-0242](../docs/adr/0242-security-findings-carry-kev-and-epss-and-neither-needs-osv.md)).

## 7. Entfernen: das Verb `remove`

Nur per Knopf, in `install.window` oder mit Grund, im Rahmen von `install.min_interval_h` und `install.burst`, ein
Lauf zur Zeit.

### 7.1 .NET-Pakete

Gebaut; entschieden in [ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md).

```yaml
remove:
  unused_dotnet: true   # standardmässig aus; nur Windows
```

- **Angebot:** Mit diesem Schalter und Administratorrechten kündigt der Agent das Verb an. Die Host-Sicht nennt die
  Pakete, die das letzte Inventar `removable` nennt (`capabilities.remove_dotnet`); ein Client mit Rolle `operate`
  schickt `remove_dotnet:<paket>`, und die Leitstelle signiert `remove` mit dem Umfang `dotnet:<paket>`, zum Beispiel
  `dotnet:aspnetcore-8.0.31-x64`. Was das Inventar nicht anbietet, ist an der Leitstelle `not_allowed`.
- **Direkt davor:** Der Agent liest das Inventar neu, ohne winget, und sucht offene Dateien in den Ordnern der
  Releases des Pakets; das findet auch Prozesse, die ihre Module nicht zeigen. In Gebrauch ist `rejected_in_use` mit
  den Nutzern, weg oder nicht mehr sicher ist `rejected_changed`. Geändert wurde dann nichts, und es ist kein Problem
  des Hosts.
- **Das Entfernen:** der eigene Installer des Pakets aus `<ProgramData>\Package Cache\{GUID}\`, einem Ordner, in den nur
  Administratoren schreiben können, mit `/uninstall /quiet /norestart /log <datei>`. Vördr startet den Host dafür nie
  neu. Das Protokoll des Installers wird das Laufprotokoll.
- **Danach** entscheidet ein neues Inventar: weg ist `ok`, oder `ok_reboot_required`, wenn Windows für offene Dateien
  einen Neustart braucht; noch da ist `failed_verification`, oder `failed_package_manager` mit dem Exit-Code des
  Installers.
- **Der Weg zurück** ist, dieselbe Version wieder zu installieren.

### 7.2 Ältere Kopien neben der neusten Version

Gebaut; entschieden in [ADR-0236](../docs/adr/0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md).

```yaml
remove:
  older_copies: true   # standardmässig aus; nur Windows
```

- **Beurteilt im Inventar:** `olderCopies` hat jede Kopie, die winget getrennt von ihrer neusten Version führt, mit
  `removable`, den Gründen dagegen und dem, was sie benutzt. Sie kann gehen, wenn Windows Installer sie für die ganze
  Maschine installiert hat, jede Datei nennt, die mitgeht, und keine davon zu etwas anderem gehört.

  | Grund | Bedeutung |
  |---|---|
  | `entry_unclear` | winget sagt nicht, welcher Eintrag der Deinstallationsliste sie ist, oder zwei passen |
  | `not_windows_installer` | sie hat ein eigenes Deinstallationsprogramm |
  | `other_account` | für ein einzelnes Konto installiert; nur dieses Konto kann sie deinstallieren |
  | `files_unknown` | Windows Installer nennt nicht jede Datei, die mitginge |
  | `newest_unclear` | es ist nicht bekannt, welche Dateien die neuste Version hat |
  | `shared` | ihre Deinstallation nähme Dateien oder einen Dienst mit, die die neuste Version, ein anderes Programm oder Windows hat |
  | `in_use` | eine Site, ein Dienst, eine Aufgabe oder ein Prozess startet aus ihren Ordnern oder hat ihre Dateien geladen |
  | `not_elevated`, `iis_config_unreadable`, `tasks_unreadable` | die Prüfung ist unvollständig |

- **Was beide Versionen teilen,** bleibt, wenn Windows Installer es für beide zählt: Eine Datei unter einer Komponente
  geht erst mit der letzten Installation. Dieselbe Datei unter zwei Komponenten ist `shared`.
- **Angebot:** wie bei den .NET-Paketen, mit `capabilities.remove_older`, dem Befehl `remove_older:<paket>/<version>`
  und dem Umfang `older:<paket>/<version>`, zum Beispiel `older:Example.App/4.1.0`. `older_beside` der Ansicht trägt
  `removable`, `blocked` und `used_by`, auch wo die Richtlinie das Entfernen nicht erlaubt.
- **Direkt davor:** Der Agent fragt winget noch einmal, beurteilt die Kopie neu und sucht unter den Dateien, die gehen,
  offene Programme und Bibliotheken. In Gebrauch ist `rejected_in_use`, alles andere dagegen `rejected_changed`.
- **Das Entfernen:** `msiexec /x {ProductCode} /qn /norestart` mit Protokoll. Es schliesst kein Programm und startet den
  Host nie neu.
- **Danach** muss jede Datei, die die neuste Version hatte, noch da sein; eine verlorene ist `failed_verification` mit
  dem Rat, die neuste Version zu reparieren. Dann entscheidet die Deinstallationsliste wie in 7.1.
- **Nicht geprüft:** Einstellungen. Eine Umgebungsvariable, ein Skript oder eine Konfigurationsdatei kann den Ordner der
  alten Version noch nennen; der Client sagt das, bevor jemand bestätigt.

### 7.3 Ältere Versionen eines Runners

Gebaut; entschieden in [ADR-0238](../docs/adr/0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md) und
[ADR-0255](../docs/adr/0255-a-runners-own-service-is-restarted-when-it-still-runs-from-the-version-to-remove.md).

```yaml
remove:
  older_runner_versions: true    # standardmässig aus; nur Windows
  restart_runner_service: true   # standardmässig aus; nur mit older_runner_versions
```

- **Im Inventar beurteilt:** `runners` hat pro Runner seinen Ordner, seinen Dienst, die Version, auf die `bin` und
  `externals` zeigen (`current`), und jede Version daneben (`beside`) mit ihren Ordnern, `removable`, den Gründen
  dagegen und dem, was sie nutzt. Eine kann weg, wenn sie älter als die aktuelle ist und nichts sie nutzt.

  | Grund | Bedeutung |
  |---|---|
  | `current_unclear` | `bin` und `externals` sind keine Junctions oder zeigen nicht auf die Ordner einer Version daneben |
  | `not_older` | nicht älter als die aktuelle Version: Das Update des Runners läuft |
  | `in_use` | ein Dienst, eine Aufgabe oder eine Site startet aus ihren Ordnern, oder ein Prozess hat ihre Dateien geladen |
  | `not_elevated`, `iis_config_unreadable`, `tasks_unreadable` | die Prüfung ist unvollständig |

- **Angebot:** wie bei den .NET-Paketen, mit `capabilities.remove_runner`, dem Befehl `remove_runner:<schlüssel>` und dem
  Scope `runner:<schlüssel>`. Der Schlüssel sind zwölf Hexadezimalziffern eines Hashs des Runner-Ordners und die
  Version, etwa `runner:0123456789ab/4.273.0`; ein Fund in dieser Version nennt ihn als Scope seiner Behebung.
- **Direkt davor:** Der Agent liest die Runner neu und beurteilt die Version noch einmal. Eine Junction oder ein Link
  darin ist `rejected_changed`, ein offenes Programm oder eine offene Bibliothek `rejected_in_use`.
- **Der Dienst des Runners:** Das Update eines Runners ersetzt, was sein Dienst startet, aber der Prozess des Dienstes
  selbst läuft bis zu dessen Neustart aus der Version davor. Mit `restart_runner_service` startet der Agent zuerst diesen
  einen Dienst neu, wenn dessen Prozess aus einem Ordner der Version läuft und der Runner an keinem Job arbeitet; nach
  einem Job fragt er direkt vor dem Anhalten noch einmal. Danach sucht er wieder nach offenen Programmen und
  Bibliotheken. Was noch offen ist, ist `rejected_in_use`, ein Dienst, der nicht wieder läuft, `failed_health`; in beiden
  Fällen wurde nichts entfernt. Ohne den Schlüssel nennt ihn die Ablehnung.
- **Das Entfernen:** Jeder Ordner der Version wird beiseitegeschoben (`<ordner>.vordr-removing`) und danach gelöscht.
  Lässt sich einer nicht verschieben, weil Windows einen Ordner mit offener Datei an seinem Platz hält, kommen die
  anderen zurück, und das Ergebnis ist `rejected_in_use`. Es hält keinen Dienst an
  ausser dem des Runners und startet den Host nie neu. Das Protokoll des Laufs nennt jeden Schritt.
- **Danach** darf kein Ordner der Version übrig sein, sonst `failed_verification`. Das nächste Inventar zeigt die Funde
  darauf als behoben.
- **Kein Weg zurück:** Kein Runner kehrt zu einer Version zurück, die er verlassen hat, und sein nächstes Update löscht
  sie ohnehin.

### 7.4 Verwaiste Dateien

Noch nicht gebaut; vorgeschlagen in [ADR-0218](../docs/adr/0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md).

`remove` mit `file:<id>`, Rolle `admin`: verschiebt eine Datei, die das Inventar als Kandidat gemeldet hat, wenn ein
Muster unter `remove.files` im `agent.yaml` sie abdeckt und ihr Hash unverändert ist, nach
`<state_dir>\quarantine\<job_id>\` mit einem Manifest. Der Weg zurück ist `vordr-agent quarantine restore <job_id>` am
Host.

## 8. Neue Felder und Nachrichten

| Wo | Was | Stufe |
|---|---|---|
| Befehl am Host | `vordr-agent inventory [--findings <datei>] [--root <ordner>]... [--all-drives]` | 1, gebaut |
| `report` (Agent → Leitstelle) | pro Windows-Update `cves`; Fakt `windows_update_service` | 2 |
| neue Nachricht `system_inventory` (Agent → Leitstelle) | das Inventar aus 3.1, hinter einem Feature der Leitstelle | 3, gebaut |
| `/v1/ha` `findings` / `findings_result` | ein Client gibt der Leitstelle die Liste eines Hosts | 3, gebaut |
| `HostView.security_findings` | Zahlen pro Status, Funde mit Behebung, Runtimes, .NET-Pakete | 3, gebaut |
| `HostView.older_beside` | pro älterer Kopie `removable`, `blocked`, `used_by` | 4, gebaut |
| `system_inventory` `runners` | pro Runner seine aktuelle Version und die Versionen daneben mit `removable`, `blocked`, `usedBy` | 4, gebaut |
| `system_inventory` `scan.searched`, `excluded`, `unsearched`, `unsearchedCut` | wo die Suche war und was sie ausliess | 3, gebaut |
| `system_inventory` `products[].versionFolders` | die Versionsordner im Installationsordner eines Produkts | 3, gebaut |
| `agent.yaml` | `security_inventory.roots` und `all_drives` (3, gebaut); `remove.unused_dotnet`, `remove.older_copies`, `remove.older_runner_versions`, `remove.restart_runner_service` (4, gebaut); `remove.files` | 3, 4 |
| Verb `remove`, Codes `rejected_in_use`, `rejected_changed` | Entfernen mit den Prüfungen aus Abschnitt 7 | 4, gebaut für .NET-Pakete, ältere Kopien und Versionen von Runnern |
| `HostView.capabilities` | `remove_dotnet`, `remove_older`, `remove_runner` (gebaut); `remove_file` | 4 |

## 9. Bedrohungsmodell

Ergänzungen zu architecture.de.md 5:

| Angreifer hat … | kann | kann nicht |
|---|---|---|
| eine Fundliste (Stufe 1, am Host) | das Inventar Metadaten lokaler Dateien auf festen Platten lesen und ihre Ordner auflisten lassen | eine Freigabe, ein Gerät oder eine Pipe öffnen; den Agenten etwas ändern, starten oder sich verbinden lassen |
| die Leitstelle übernommen (Stufe 3) | lesen, welcher Host welchen Fund hat, und Funde in den Sichten als behoben zeigen | einen Agenten einen Pfad lesen, auf eine Liste handeln oder über die Richtlinien hinaus installieren lassen |
| einen freigegebenen Client mit Rolle `operate` (Stufe 3) | der Leitstelle eine Liste geben, die nur die Sichten ändert | mehr als heute mit Rolle `operate` |
| einen freigegebenen Client mit Rolle `operate` (Stufe 4, `remove`) | ein .NET-Paket, eine ältere Kopie oder die ältere Version eines Runners entfernen lassen, die das Inventar des Hosts anbietet und der Agent direkt davor ungebraucht findet | einen Pfad, einen Befehl oder ein Paket nennen, das der Host nicht gemeldet hat; die Version nehmen, die ein Runner ausführt; den Host neu starten |
| die Leitstelle übernommen (Stufe 4, `remove`) | entfernen, was `agent.yaml` erlaubt und die eigene Prüfung des Agenten ungebraucht findet – was eine Applikation brechen kann, von der niemand wusste | sonst etwas entfernen, eine Datei ausserhalb der älteren Version eines Runners löschen, die Quarantäne leeren |

## 10. Stufen

| Stufe | Inhalt | Stand |
|---|---|---|
| 1 | Inventar und Prüfung einer Liste als Befehl am Host (ADR-0215, ADR-0216, ADR-0217) | gebaut |
| 2 | Windows Update nennt die CVEs ausstehender Updates und den Update-Dienst (ADR-0219) | noch nicht gebaut |
| 3 | Inventar an die Leitstelle, Liste von einem Client, Abgleich an der Leitstelle, Host-Sicht (ADR-0216) | gebaut; Anzeige in Home Assistant: noch nicht gebaut |
| 4 | das Verb `remove`: .NET-Pakete, die niemand braucht (ADR-0228), ältere Kopien (ADR-0236), ältere Versionen von Runnern (ADR-0238); verwaiste Dateien mit Quarantäne und Weg zurück (ADR-0218) | gebaut, ausser Dateien |

Stufe 2 kommt zuerst: Sie ist klein und macht die häufigsten Funde (.NET-Patches) genau. Stufe 3 braucht die
Leitstelle vor den Agenten, wie jede neue Nachricht.

## 11. Grenzen

- „Keine Nutzung gefunden“ ist ein Kandidat: Eine Applikation, die selten läuft, auf anderem Weg startet oder eine
  Bibliothek selbst lädt, sieht das Inventar nicht. Zwei Inventare im Abstand einiger Tage fangen mehr geladene
  Module. Ist ein neuerer Patch daneben installiert, ist ein ungebrauchtes .NET-Paket kein Kandidat mehr, sondern
  sicher (5.3).
- Eine Applikation, die als einzelne Datei ausgeliefert ist, hat keine `runtimeconfig.json` und wird nur gesehen,
  solange sie läuft. Ein Volume, das nur in einem Ordner eingehängt ist, wird nicht durchsucht.
- Das neuste Hosting Bundle wird nie zum Entfernen angeboten, solange das IIS-Modul installiert ist, auch wenn keine
  Site es braucht.
- Eine runtimeconfig sagt nicht, ob 32 oder 64 Bit; jede Architektur löst sie unter ihren eigenen Releases auf, und
  eine Applikation zählt für das, was sie in jeder nähme.
- Ein maschinenweites `DOTNET_ROLL_FORWARD` ist eine Warnung; die Auflösung wendet es nicht an.
- Die Enddaten des .NET-Supports sind eine Tabelle im Code, nachgeführt mit jeder Hauptversion; eine Version, die sie
  nicht kennt, ist `unknown`.
- Der Name eines Produkts wird über die Wörter von Software und Hersteller des Funds zugeordnet; sagt kein Pfad etwas,
  kann die Zuordnung ein Produkt mit anderem Namen verfehlen.
- An der Leitstelle wird ein Pfad, den das Inventar nicht abdeckt (ein Programm wie `chrome.exe`), nicht gelesen: Sein
  Fund ist `present`, solange das Produkt die gemeldete Version hat, und `unknown`, sobald es neuer ist – `fixed` nur am
  Host. Funde zu .NET-Runtimes, OpenSSL-Bibliotheken, Deinstallationseinträgen, den Versionen eines Runners und Funde
  ohne Pfade bekommen die Antwort des Hosts. Eine OpenSSL-Bibliothek hinter einer Junction, in einem Ordner, den die
  Suche ausliess, oder auf einem Host, dessen Liste des Ausgelassenen ihre Grenze erreichte, bleibt dort `unknown`,
  wenn sie weg ist.
