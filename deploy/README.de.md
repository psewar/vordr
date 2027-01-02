# Einrichten

[English](README.md) · Deutsch

Leitstelle und Agenten laufen als systemd-Dienste. Beide Installationsskripte prüfen alles, bevor sie etwas ändern,
und lassen eine vorhandene Konfiguration nur stehen oder durch eine identische ersetzen: Eine lokale Richtlinie zu
ändern ist eine Entscheidung, keine Nebenwirkung eines Updates.

## Leitstelle

Voraussetzung: ein TLS-Zertifikat für den Namen, unter dem Agenten und Home Assistant die Leitstelle erreichen.

```bash
./build.sh                                               # dist/vordr-hub-linux-amd64
sudo deploy/install-hub.sh dist/vordr-hub-linux-amd64 hub.yaml
```

`install-hub.sh` legt den Systembenutzer `vordr-hub` an und prüft mit `check-config` **als dieser Benutzer**, ob er
`hub.yaml`, Zertifikat und Schlüssel lesen kann. Danach startet der Dienst; beim ersten Start erzeugt er
den Hub-Schlüssel (`/var/lib/vordr-hub/hub.key`, gehört `vordr-hub`). Das Skript zeigt zum Schluss den öffentlichen
Schlüssel für `hub.public_key` in jeder `agent.yaml`: den hybriden und den Ed25519-Schlüssel, beide gehen; ein Agent,
der den Ed25519-Schlüssel festhält, lernt den hybriden bei seiner ersten Anmeldung. `vordr-hub key` legt nie selbst einen Schlüssel an: Ein von root
erzeugter Schlüssel gehörte dem falschen Benutzer.

Ein erneuertes Zertifikat lädt die Leitstelle beim nächsten Verbindungsaufbau selbst nach; kein Neustart nötig.

Das Ereignisprotokoll `events.jsonl` wächst nur, solange `hub.yaml` keinen Abschnitt `event_log` hat (`hub.example.yaml`
hat ihn): Dann beginnt die Leitstelle bei `max_size_mb` eine neue Datei und behält `keep` volle (`events.jsonl.1` …).
Eine bestehende Leitstelle behält ihr ganzes Protokoll, bis der Abschnitt dazukommt; `check-config` sagt, was gilt. Was
`events.jsonl` anderswohin kopiert, kopiert die nummerierten Dateien mit.

Eine geänderte `hub.yaml` ersetzt `install-hub.sh` nur mit Begründung: `--replace-config "<grund>"`. Die alte Datei
bleibt als `hub.yaml.bak-<zeit>` liegen, die Abweichung wird angezeigt und der Grund im Systemlog vermerkt.

## Home Assistant

Integration über HACS installieren (benutzerdefiniertes Repository, Typ Integration; [ha/README.de.md](../ha/README.de.md))
oder `custom_components/vordr` nach `/config/custom_components/vordr` kopieren, HA neu starten, Integration „Vördr“
hinzufügen (Adresse `wss://<leitstelle>:8443/v1/ha`). Sie zeigt ihren Fingerprint; an der Leitstelle freigeben:

```bash
vordr-hub clients                                        # wartende und freigegebene HA-Clients
vordr-hub approve-client <name> --fingerprint <fp>       # nach Abgleich mit dem, was HA zeigt
```

Der kurze Weg zu einem Agenten auf einem neuen Linux-Host (systemd, apt) beginnt dann in Home Assistant: Mit der Rolle
`admin` (`vordr-hub client-role <name> --role admin`), einem signierten Agenten-Release auf der Leitstelle (unten,
„Agent-Releases signieren“) und dem in den Optionen der Integration eingegebenen Betreiberschlüssel (*Konfigurieren →
Betreiberschlüssel*) erreicht der Knopf *Host hinzufügen* auf der Seite der Integration den Host einmal über SSH, prüft
das Release und führt dort `vordr-agent install` aus; vom SSH-Zugang wird nichts gespeichert, und auch der Host wird in
Home Assistant nicht gespeichert ([ha/README.de.md](../ha/README.de.md),
[ADR-0161](../docs/adr/0161-home-assistant-installs-the-agent-once-over-ssh-and-keeps-no-credentials.md),
[ADR-0185](../docs/adr/0185-the-agent-install-starts-from-an-add-host-button-and-stores-no-subentry.md)). Danach
wartet der Host wie unten auf die Freigabe an der Leitstelle.

Hosts werden an der Leitstelle freigegeben. Soll auch Home Assistant sie freigeben dürfen, `ha_approves_hosts: true` in
der `hub.yaml` setzen (standardmässig aus; `check-config` nennt es) und dem Client die Rolle `admin` geben: Dann gibt
*Host hinzufügen* den neuen Host im selben Dialog frei, mit dem Fingerprint, den es über die SSH-Verbindung gelesen hat,
deren Host-Schlüssel die Person bestätigt hat, und der Reparaturhinweis jedes anderen wartenden Hosts gibt ihn mit dem
Fingerprint frei, den `vordr-agent identity` auf diesem Host ausgibt. Ablehnen und Vergessen von Hosts bleiben an der
Leitstelle
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).

## Agent

Der kurze Weg braucht nur die Binary für die Architektur des Hosts. Bevor sie als root läuft, ihren SHA-256 mit dem
vergleichen, den das signierte Release nennt: `sha256sum vordr-agent-linux-<arch>` auf dem Host, und den `sha256` von
`linux/<arch>` in `manifest.json` dieses Releases auf deinem Rechner (`release-<version>/manifest.json`, siehe
„Agent-Releases signieren“). Eine Binary, die abweicht, ist nicht deine: nicht ausführen. Dann auf dem Host, als root:

```bash
sudo ./vordr-agent-linux-<arch> install --hub wss://hub.example.org:8443/v1/tunnel --hub-key "<vordr-hub key>" \
  --operator-key "<vordr-release public-key>"     # optional: Selbst-Update mit Releases, die dieser Schlüssel signiert
```

`install` schreibt eine minimale `/etc/vordr/agent.yaml`: den Node (Vorgabe: der Hostname, sonst `--node <name>`),
die Leitstelle und mit `--operator-key` (und `--backup-operator-key`) das Selbst-Update. Alles andere behält die
strenge Vorgabe: Der Agent prüft und meldet, installiert aber keine Updates und startet nie neu, bis die `agent.yaml`
auf dem Host das erlaubt (die Schlüssel stehen in `agent.example.yaml`). Für eine Leitstelle mit eigener CA: die CA
dorthin legen, wo nur root sie ändern kann, z. B. `sudo install -D -m 0644 hub-ca.pem /etc/vordr/hub-ca.pem`, und
`--ca-file /etc/vordr/hub-ca.pem` angeben; die Datei bleibt dort. Eine CA-Datei, die andere ändern oder entfernen
könnten (in einem Home-Ordner, unter `/tmp`), wird mit `ca_file_unsafe` abgelehnt. Bevor `install` etwas ändert,
prüft es root, systemd, apt, die erzeugte `agent.yaml` wie `check-config`, eine schon installierte `agent.yaml` (eine
abweichende nur mit `--replace-config "<grund>"`) und ob dieser Host die Leitstelle erreicht. Dann installiert es mit
`install-agent.sh`, das die Binary mitbringt
([ADR-0169](../docs/adr/0169-the-linux-agent-installs-itself-from-one-binary-and-one-command.md)), aus einem privaten
Ordner unter `/run` und mit einer festen Umgebung. Exit 0 installiert, 2 abgelehnt (nichts geändert), 1 gescheitert
nach der ersten Änderung; die letzte Zeile sagt dasselbe für ein Programm, z. B.
`result=installed node=web-01 fingerprint=<hex>` oder `result=refused code=hub_unreachable stage=tls`. Ctrl-C oder
SIGTERM beenden es mit `code=interrupted`, als abgelehnt oder gescheitert, je nachdem, ob der Host schon verändert war.

Mit einer eigenen `agent.yaml`, aus dem Repository:

```bash
sudo deploy/install-agent.sh dist/vordr-agent-linux-<arch> agent.yaml
```

`install-agent.sh` prüft vorher `check-config` und mit `vordr-agent hub-check`, ob dieser Host die Leitstelle erreicht:
Namensauflösung, Verbindung, TLS-Kette, Tunnel, Challenge, und ob die Leitstelle ihre Challenge mit `hub.public_key`
aus der `agent.yaml` signiert. Scheitert eine Stufe, wird nichts installiert; ein falscher Hub-Schlüssel wird als solcher
benannt, mit dem nächsten Schritt: den Schlüssel von `vordr-hub key` an der Leitstelle übernehmen. Eine ältere
Leitstelle, die ihre Challenge nicht signiert, besteht, und `hub-check` sagt, dass der Schlüssel nicht geprüft ist,
ausser dieser Host hat diese Leitstelle schon signieren sehen: dann wird sie als Downgrade abgelehnt (Design 6.2).
`hub-check` zeigt auch, ob die Leitstelle mit ihrem hybriden Schlüssel signiert und welchen TLS-Schlüsselaustausch die
Verbindung benutzt hat. Seine
Exit-Codes sind die von `install`. Zum Schluss geben beide den Freigabe-Befehl für die Leitstelle aus:

```bash
vordr-hub approve <node> --fingerprint <fp>              # an der Leitstelle, nach Abgleich mit dem Host
```

Ein Linux-Laptop oder -Desktop, der schläft oder ausgeschaltet ist, ist kein Problem `offline`
([ADR-0286](../docs/adr/0286-a-linux-host-announces-its-sleep-through-logind.md)): Der Agent sagt es der Leitstelle
vorher. Er richtet sich nach `hostnamectl chassis`; ein Server oder eine virtuelle Maschine kündigt nur das Schlafen an,
damit das Ausschalten weiterhin gemeldet wird. `journalctl -u vordr-agent` zeigt, was angekündigt wird (`power: ...`).
Stimmt die Art des Geräts nicht, korrigiert sie `sudo hostnamectl set-chassis laptop` (oder `server`); danach den
Agenten neu starten.

## Agent unter Windows (Windows Update und winget)

Ein Windows-PC meldet die Programme, die winget aktualisieren würde, und aktualisiert sie auf Knopfdruck
(Design 11.1). Beispiel `agent.yaml`:

```yaml
node: pc-a
hub: {url: "wss://hub.example.org:8443/v1/tunnel", public_key: "<vordr-hub key>"}
apps:
  - {id: firefox, name: Firefox, source: winget-package, package: Mozilla.Firefox}
install:
  allowed_scopes: [security, all, "app:firefox"]
  default_scope: all
  timeout_min: 60
```

Nach einem Lauf, der etwas geändert hat, nimmt der Agent den nächsten erst `install.min_interval_h` später an (Standard
6). Um Programme nacheinander zu aktualisieren, trage `burst: 5` ein: fünf Läufe hintereinander, danach einer mehr pro
Abstand (höchstens 10, [ADR-0230](../docs/adr/0230-several-installs-in-a-row-one-comes-back-per-interval.md)).
Aktualisiere Leitstelle und Agent, bevor du den Schlüssel einträgst: Ein älterer Agent lehnt die Datei ab, und eine
ältere Leitstelle zählt weiter den blossen Abstand.

In einer PowerShell **als Administrator**:

```powershell
.\vordr-agent-windows-amd64.exe check-config --config .\agent.yaml
.\vordr-agent-windows-amd64.exe check --config .\agent.yaml       # was Windows Update und winget anbieten, als JSON
.\vordr-agent-windows-amd64.exe install-service --config .\agent.yaml
```

`install-service` prüft zuerst `agent.yaml`, die Ordner, die der Dienst liest, die Leitstelle und ihren Schlüssel (wie
`install-agent.sh`) und eine schon installierte `agent.yaml`; bis dahin ändert es nichts. Einen Ordner, der schon da
ist (`%ProgramData%\vordr`, `state_dir`, `%ProgramFiles%\Vordr`), übernimmt es nur, wenn er SYSTEM oder den
Administratoren gehört und kein anderes Konto ihn, etwas darin oder einen Ordner darüber ändern darf. Sonst lehnt es
mit `folder_not_safe` ab und nennt, was es gefunden hat: den Ordner wegschieben und `install-service` noch einmal
starten, es legt ihn selbst an; eine selbst hineingeschobene Datei kommt als Kopie zurück. Von Hand ergänzte Rechte in
`%ProgramData%\vordr` und `state_dir` entfernt jedes `install-service`. Danach erledigt es alles Weitere in einem
Schritt:
Binary nach `%ProgramFiles%\Vordr`, `agent.yaml` nach `%ProgramData%\vordr` (nur SYSTEM und Administratoren),
PowerShell 7 und das PowerShell-Modul `Microsoft.WinGet.Client` für alle Benutzer, Dienst `vordr-agent` unter
LocalSystem. PowerShell 7 braucht der Dienst, weil das Modul als LocalSystem nur dort läuft; die Store-Fassung im
Benutzerprofil zählt nicht, `install-service` installiert deshalb das MSI über winget. Eine andere
`agent.yaml`, die dort schon liegt, ersetzt es nur mit Grund, wie `install-agent.sh`:
`install-service --config .\agent.yaml --replace-config "<grund>"`. Die alte Datei bleibt als
`agent.yaml.bak-<zeit>` liegen, die Abweichung wird angezeigt und der Grund im `agent.log` vermerkt. Scheitert ein
Schritt, nachdem der Dienst angehalten ist, läuft er danach wieder mit der vorigen Binary und `agent.yaml` (Exit 3).
Am Ende druckt es den Fingerabdruck dieses PCs und den Befehl, ihn an der Leitstelle freizugeben, wie `install-agent.sh`.
Entfernen mit `vordr-agent uninstall-service`; Identität und `agent.yaml` bleiben.

Selbst-Update (ADR-0084): Mit `agent_update` in `agent.yaml` (wie unter Linux) holt sich der Dienst neue Versionen
über die Leitstelle. `install-service` legt dafür `rollback.cmd` neben die Binary und richtet die Wiederherstellung
des Dienstes ein: Neustart nach 10 s und 1 min, beim dritten Fehlschlag `rollback.cmd`. Das legt die alte Binary nur
zurück, solange ein Selbst-Update offen ist, und startet den Dienst wieder. Eine Installation von Hand entfernt eine
liegengebliebene Update-Markierung, wie `install-agent.sh`. Ein Selbst-Update schreibt `rollback.cmd` und die
Wiederherstellung nicht neu, das macht nur `install-service`.

Ein Programm, das auf seiner Version bleiben muss, z. B. ein Backup-Client, dessen Server nicht mehr aktualisiert wird,
kommt mit dem Grund unter `install.hold` in die `agent.yaml` ([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)):

```yaml
install:
  hold:
    - {source: winget-package, package: Example.BackupClient, reason: "ihr Server bleibt auf 2.x"}
```

Danach `check-config` und den Dienst `vordr-agent` neu starten. Kein Install nimmt das Paket mehr; in Home Assistant
bleibt es mit dem Grund sichtbar. Einen Eintrag, der kein installiertes Paket trifft, nennt `vordr-agent check` im Fakt
`winget_hold_not_installed`. `winget pin add` in der eigenen Shell leistet das nicht: winget führt Pins je Konto, und
der Dienst läuft unter LocalSystem. Für das eigene `winget upgrade`, das die `agent.yaml` nicht kennt, bleibt ein
solcher Pin sinnvoll.

Pakete des Stores (ADR-0275): Windows lässt keinen Dienst ein MSIX-Paket installieren, das Format des Microsoft Store.
Der Agent lässt solche Updates aus und nennt sie im Fakt `winget_msix_not_by_service` (`vordr-agent check`). Der Store
aktualisiert sie für jeden Benutzer, oder `winget upgrade` in der eigenen Shell des Benutzers.

Mit `install.msix_in_user_session: true` in der `agent.yaml` aktualisiert der Dienst sie selbst, in der Sitzung der
angemeldeten Person und mit deren Rechten (ADR-0276). Solange niemand angemeldet ist, warten sie. Eine offene App kann
durch ihr Update geschlossen werden. Der Fakt `winget_user_session` sagt, ob jemand angemeldet war und winget dort
geantwortet hat.

Windows Update (ADR-0086): Der Agent meldet auch die Software-Updates von Windows Update, ohne Treiber, Funktions-,
Definitions- (Defender holt sie selbst) und optionale Updates; Sicherheitsupdates zählen wie unter Linux. Der Knopf
spielt mit `security` nur die Sicherheitsupdates von Windows ein, mit `all` erst Windows Update, dann winget; dafür
gehört `security` in `allowed_scopes` wie im Beispiel. Automatisch spielt der Agent unter Windows nichts ein
(`install.auto: hub` lehnt er ab), und Neustarts bleiben von Hand. Die automatischen Updates von Windows laufen
weiter. `check` zeigt den Stand der Suche in den Fakten `windows_update_*`.

Nur Programme (ADR-0227): Kommen die Updates von Windows selbst von anderswo, etwa aus einer zentralen
Patch-Verwaltung, aktualisiert der Knopf mit `programs` alle Programme, die winget aktualisieren würde, und fasst
Windows Update nie an. Ausstehende Windows-Updates meldet der Host weiter.

```yaml
install:
  allowed_scopes: [programs]
  default_scope: programs
```

Ungebrauchte .NET-Pakete (ADR-0228): Ein Update von .NET lässt oft den älteren Patch liegen, und ein Scanner meldet ihn
weiter. Mit diesem Schalter kann ein Client den Agenten ein .NET-Paket deinstallieren lassen, das auf dem Host niemand
braucht:

```yaml
remove:
  unused_dotnet: true
```

Der Agent prüft direkt davor und lehnt ab, wenn etwas es braucht. Er startet den Host nie neu. Es gelten nur Fenster,
Mindestabstand und `burst` von `install`, nicht `allowed_scopes`. Aktualisiere den Agenten, bevor du den Schlüssel
einträgst: Ein älterer lehnt die Datei ab. `vordr-agent check-config` sagt, ob der Schalter an ist; der Weg zurück ist,
dieselbe Version wieder zu installieren.

Ältere Kopien eines Programms (ADR-0236): Manche Installer legen eine neue Version neben die alte, und kein Update
entfernt die alte Kopie. Mit diesem Schalter kann ein Client sie vom Agenten deinstallieren lassen:

```yaml
remove:
  older_copies: true
```

Der Agent deinstalliert nur, was Windows Installer für die ganze Maschine installiert hat, und nur, wenn das nichts
mitnimmt, was die neuste Version oder ein anderes Programm hat, und nichts daraus läuft. Alles andere bleibt ein Schritt
auf dem Host; `vordr-hub show` und die Clients nennen den Grund, zum Beispiel `other_account`: mit dem Konto anmelden,
das sie installiert hat, und sie dort deinstallieren. Einstellungen wie Umgebungsvariablen prüft er nicht: Sieh nach, ob
`PATH` oder ein Skript noch den Ordner der alten Version nennt. Es gelten Fenster, Mindestabstand und `burst` wie oben.

Ältere Versionen eines CI-Runners (ADR-0238): Der Azure-Pipelines-Agent und der GitHub-Actions-Runner behalten die
Version vor ihrem letzten Update neben der laufenden, und mit ihr die Schwachstellen ihrer Dateien. Mit diesem Schalter
kann ein Client sie vom Agenten wegräumen lassen:

```yaml
remove:
  older_runner_versions: true
```

Der Agent räumt nur eine Version weg, die älter ist als die, auf die `bin` und `externals` zeigen, und nur, wenn nichts
aus ihr startet oder ihre Dateien offen hat. Er schiebt alle ihre Ordner beiseite, bevor er sie löscht, oder keinen. Das
Update des Runners selbst fragt er nicht an: Das geschieht weiterhin im CI-System. Es gelten Fenster, Mindestabstand und
`burst` wie oben.

Nach einem Update läuft der Dienst des Runners selbst bis zu seinem Neustart noch aus der Version davor, und das
Wegräumen wird mit `rejected_in_use` abgelehnt. Mit einem zweiten Schalter startet der Agent diesen Dienst zuerst neu
(ADR-0255):

```yaml
remove:
  older_runner_versions: true
  restart_runner_service: true
```

Er startet nur den Dienst dieses Runners neu, nur wenn dieser Dienst die Version festhält, und nicht, während der Runner
an einem Job arbeitet. Ein Agent von vor diesem Schalter lehnt ein `agent.yaml` damit ab: zuerst den Agenten
aktualisieren.

## Welche Container und Dienste laufen (ADR-0288)

Ohne Angabe aus. In `agent.yaml`, Linux:

```yaml
software:
  containers: true
  services: [shop, 'worker@*']
```

Unter Windows gibt es nur Dienste, nach Name oder Anzeigename: `services: ['Example Shop*']`. Die eigenen nennen; ein
Eintrag nur aus `*` wird abgelehnt. Die Leitstelle bekommt Namen, Images, Zustände und Zustandsprüfungen, nie Umgebung,
Befehlszeile, Mounts oder Ports. `vordr-agent software` gibt sofort aus, was gemeldet wird, `vordr-agent check-config`
prüft den Abschnitt. Danach den Dienst neu starten.

Mit `problem: true` ist etwas, das laufen sollte und es nicht tut, auch ein Problem des Hosts, mit einem Reparaturhinweis
in Home Assistant. Auf einem Host des ersten Rings hält es die automatischen Installationen der späteren Ringe zurück, bis
es wieder läuft.

Vor dem Eintragen Leitstelle, Integration und Agenten aktualisieren: Ein älterer Agent lehnt die Datei ab, und eine ältere
Leitstelle bekommt keine Liste.

## Freier Platz und beobachtete Ordner (ADR-0237)

Jeder Agent meldet nach jeder Prüfung den freien Platz der eigenen Volumes des Hosts, ohne Eintrag: `/` und `/boot`, unter
Windows jedes lokale feste Laufwerk mit Buchstaben. Ordner, die endlos wachsen können, und weitere Volumes kommen in
`agent.yaml`. Windows:

```yaml
storage:
  folders:
    - {id: iis-logs, name: IIS-Logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 7}
    - {id: temp, name: Windows Temp, path: 'C:\Windows\Temp', max_mb: 5120, older_than_days: 30}
```

Linux:

```yaml
storage:
  volumes:
    - {id: data, path: /srv, low_mb: 20480}
  folders:
    - {id: web-logs, name: Webserver-Logs, path: /var/log/nginx, files: '*.log*', max_mb: 1024, older_than_days: 7}
```

`vordr-agent storage` gibt sofort aus, was gemessen wird, und nennt die grössten Unterordner; `vordr-agent check-config`
lehnt einen Eintrag ab, der sich nicht messen liesse, etwa einen Ordner auf einem Netzlaufwerk oder `/tmp`, von dem der
Dienst ein eigenes hat. Danach den Dienst neu starten. Die Messung löscht nichts; Muster und Alter sind dafür da, dass der
Reparaturhinweis in Home Assistant sagen kann, ob es reichte, die alten Dateien zu löschen.

Vor dem Eintragen Leitstelle, Integration und Agenten aktualisieren: Ein älterer Agent lehnt die Datei ab, und eine ältere
Leitstelle bekommt keine Messwerte.

### Alte Dateien per Knopf löschen (ADR-0248)

Unter Windows kann der Eintrag eines Ordners einem Client erlauben, seine alten Dateien zu löschen: die, die zu `files`
passen und älter als `older_than_days` sind. Ordner bleiben.

```yaml
storage:
  folders:
    - {id: iis-logs, name: IIS-Logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 30, remove_old: true}
```

- Das Alter so wählen, dass alles Ältere ohne Rückfrage gehen darf: Ein Client kann es nicht senken.
- Der Agent braucht Administratorrechte; ohne sie protokolliert er, dass Löschen aus ist, und die Leitstelle bietet nichts
  an.
- Die Leitstelle bietet den Befehl `remove_old_files:<id>` an, solange die letzte Messung alte Dateien zählt. Er läuft im
  Installationsfenster oder ausserhalb mit einem Grund; er wartet nicht auf den Mindestabstand und braucht kein Backup.
- Das Ergebnis zählt, was gelöscht wurde und was blieb (etwa ein Log, das der Server noch offen hat). Das Protokoll des
  Laufs in `<state_dir>\runs\<auftrags-id>.log` nennt die gelöschten Dateien; sie verlassen den Host nie.

Vor `remove_old` den Agenten aktualisieren: Ein älterer Agent lehnt die Datei ab.

### Alte Dateien jeden Tag löschen (ADR-0250)

Für einen Ordner, der jeden Tag wächst, etwa die Logs, die eine Anwendung pro Tag schreibt, kann die Leitstelle denselben
Lauf selbst starten. `auto_remove` braucht `remove_old` und ein `install.window`:

```yaml
storage:
  folders:
    - {id: app-logs, name: App-Logs, path: 'D:\Logs', files: '*.log', max_mb: 4096, older_than_days: 14, remove_old: true, auto_remove: true}
```

- Die Leitstelle startet ihn einmal am Tag im Installationsfenster, das der Agent meldet, solange die letzte Messung dort
  alte Dateien zählt. Der Lauf zeigt `by: auto` und endet wie ein Lauf per Knopf.
- `max_mb` so wählen, dass `older_than_days` an Dateien Platz hat: Dann bleibt der Ordner unter seiner Grenze, und die
  Überwachung meldet nichts. Ein Fenster an einem Wochentag löscht einmal pro Woche.
- Mit einem `install.window` gilt es auch für die Knöpfe zum Einspielen und Löschen; ausserhalb gibt die Leitstelle den
  Grund des Knopfs mit. Ohne Fenster lehnt `check-config` `auto_remove` ab.
- Solange die Leitstelle nicht läuft, wird nichts gelöscht. Einen Host, dessen Fenster die Leitstelle nicht lesen kann
  (keine oder eine unbekannte Zeitzone), protokolliert sie einmal als `auto_remove_unavailable`.

Vor `auto_remove` den Agenten aktualisieren, wie für `remove_old`.

## Stellvertreter für Appliances (ADR-0089)

Ein Gerät ohne eigenen Agenten (NAS, Firewall, …) bekommt eine **Instanz** des Agenten im Container des
Stellvertreters, je Gerät eine: systemd-Vorlage `vordr-agent@<gerät>`, Richtlinie `/etc/vordr/targets/<gerät>.yaml`,
Zugangsdatei `/etc/vordr/targets/<gerät>.cred` (`KEY=value`, 0600), Zustand `/var/lib/vordr/<gerät>` (Identität,
Journal, Konfigurationssicherungen). Der Knotenname ist der des Geräts.

```yaml
node: nas-a
state_dir: /var/lib/vordr/nas-a
hub: {url: "wss://hub.example.org:8443/v1/tunnel", public_key: "<vordr-hub key>"}
target:
  driver: synology-dsm
  address: https://192.0.2.10:5001
  server_name: nas-a.example.org            # oder fingerprint: <sha256 des Blattes>
  credentials: /etc/vordr/targets/nas-a.cred
config_backup: {keep: 30, max_age_h: 26}
```

```bash
sudo install -m 0644 deploy/systemd/vordr-agent@.service /etc/systemd/system/
vordr-agent check-config --config /etc/vordr/targets/nas-a.yaml
sudo systemctl daemon-reload && sudo systemctl enable --now vordr-agent@nas-a
vordr-agent identity --config /etc/vordr/targets/nas-a.yaml       # Fingerabdruck für vordr-hub approve
```

Im Zielmodus lehnt `check-config` alles ab, was den Container statt das Gerät meinen würde: Installieren, Neustart,
Selbst-Update (ausser für einen Agenten in einem Container auf seinem NAS, unten), Apps, Pakete und andere Gesundheitsprüfungen als http. Alle Instanzen teilen die Binary des Containers:
Sie aktualisiert der gewöhnliche Agent des Containers (`vordr-agent.service` mit `agent_update`, eingerichtet mit
`install-agent.sh`) per Selbst-Update, und nach seiner Bestätigung startet er die laufenden Instanzen neu.
`install-agent.sh` tut dasselbe, wenn es die Binary von Hand ersetzt: Es prüft zuerst die Richtlinie jeder laufenden
Instanz mit der neuen Binary und startet die Instanzen neu, sobald der neue Agent oben bleibt
(Design [Stellvertreter 4.3](../design/proxy-agent.de.md#43-selbst-update-der-instanzen)).

### Agent in einem Container auf einem NAS (ADR-0271)

Ein NAS mit DSM bekommt einen eigenen Agenten in einem Container auf dem NAS, ohne Konto und ohne dessen Passwort
([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)). Er liest, was
DSMs eigene Jobs schreiben, aus schreibgeschützt eingehängten Ordnern; die Images der Container kommen über einen
Allowlist-Proxy ([ADR-0272](../docs/adr/0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md)),
und der Agent aktualisiert sich selbst unter `vordr-agent supervise`
([ADR-0273](../docs/adr/0273-an-agent-in-a-container-updates-itself-under-a-supervisor.md)). Alles liegt in
`deploy/nas/`.

1. Auf dem NAS ein Ordner für das Projekt (z. B. `/volume1/docker/vordr`) mit `compose.yaml`, `haproxy.cfg` und
   `agent.yaml` (aus `agent.yaml.example`: Knoten, Leitstelle, Operator-Schlüssel). Ein leerer Ordner auf jedem Volume,
   dessen freier Platz gemeldet werden soll (`/volume1/vordr`), und eine Zeile dafür in `compose.yaml` und
   `storage.volumes`.
2. Das Image, aus der Binary eines signierten Releases für die Architektur des NAS, in einem eigenen Ordner:

   ```bash
   docker build --build-arg BINARY=vordr-agent-linux-amd64 -f deploy/nas/Dockerfile -t vordr-agent-nas <Ordner>
   ```

   Anderswo gebaut, kommt es mit `docker save` und `docker load` aufs NAS. Es wird einmal gebraucht: Der Agent
   aktualisiert sich in seinem Zustands-Volume selbst, und ein neueres Image bringt nur einen neuen Supervisor.
3. Konfiguration prüfen und starten, im Ordner des Projekts, als root auf dem NAS:

   ```bash
   docker compose run --rm --entrypoint /usr/local/bin/vordr-agent agent check-config
   docker compose up -d
   docker compose logs agent        # "placed <Version>", dann der Fingerabdruck für vordr-hub approve
   ```

Die Container haben keine Capability, keinen veröffentlichten Port und eine schreibgeschützte Wurzel; nur der Proxy
hält den Socket der Engine, in einem Netz allein mit dem Agenten. `check-config` lehnt für diesen Treiber ab, was das
NAS ändern oder über diese Dateien hinaus lesen würde: Installation, Neustart, Konfigurationssicherung, eine Adresse
oder Zugangsdaten, Apps, andere Gesundheitsprüfungen als http, Installationen von Images. Was die Dateien ergeben und
was nicht: Design [Stellvertreter](../design/proxy-agent.de.md#41-agentyaml-einer-instanz).

## Agent-Releases signieren

Agenten aktualisieren sich nur mit einem Release, das der Betreiber-Schlüssel aus ihrer eigenen `agent.yaml` signiert
hat ([ADR-0032](../docs/adr/0032-self-update-signed-by-operator.md),
[ADR-0139](../docs/adr/0139-the-release-signer-is-part-of-the-repository.md)). Signiert wird auf dem Rechner des
Betreibers, nie auf der Leitstelle:

```bash
vordr-release keygen operator.key                   # einmal: Schlüssel anlegen (0600), zeigt den öffentlichen Schlüssel
vordr-release public-key operator.key               # -> agent_update.public_key in agent.yaml und hub.yaml
                                                    #    (hybrid; --ed25519 zeigt den Ed25519-Schlüssel allein)
./build.sh 1.2.3                                    # Binaries mit genau dieser Version
vordr-release sign operator.key 1.2.3 dist release-1.2.3   # Binaries, manifest.sig, manifest.hybrid.sig,
                                                           # manifest.hybrid.key, manifest.json
```

Den Inhalt von `release-1.2.3` nach `<state_dir>/agent` der Leitstelle kopieren, `manifest.json` zuletzt. Eine Sicherung
des Schlüssels gehört getrennt von der Leitstelle aufbewahrt; ein Ersatzschlüssel (`backup_public_key`) getrennt vom
Hauptschlüssel ([ADR-0035](../docs/adr/0035-backup-operator-key.md)). Ein vorhandener Schlüssel wird nie ersetzt.

Der Schlüssel ist hybrid, Ed25519 und ML-DSA-65, abgeleitet aus derselben Schlüsseldatei; eine Schlüsseldatei von
früher behält ihren Ed25519-Schlüssel. `agent_update.public_key` darf jede der beiden Formen enthalten. Ein Agent,
der den Ed25519-Schlüssel festhält, lernt den hybriden Schlüssel aus dem ersten Release, das ihn trägt, und nimmt
danach nur noch Releases mit `manifest.hybrid.sig`; darum jedes Release mit einem `vordr-release` signieren, das
sie schreibt ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)).

## Abschottung der Dienste

| Dienst | Benutzer | Abschottung | `systemd-analyze security` |
|---|---|---|---|
| `vordr-hub` | `vordr-hub` | ohne Capabilities, System schreibgeschützt, nur eigenes State- und Runtime-Verzeichnis, Systemaufrufe auf `@system-service` begrenzt | 1,3 OK |
| `vordr-agent` | root | nur, was nie einen Paketlauf stört (eigenes `/tmp`, Adressfamilien, Echtzeit, Architektur) | 8,5 – bewusst |
| `vordr-agent@<gerät>` | root ohne Capabilities | System schreibgeschützt, kein `/home`, nur das eigene State-Verzeichnis, keine Geräte, kein W^X-Bruch, keine neuen Rechte | 3,7 OK |

Die Stellvertreter-Instanz installiert nichts auf ihrem Container; sie spricht nur mit ihrem Gerät und der Leitstelle.
Darum gilt für sie die enge Abschottung, die dem Host-Agenten Paketläufe brechen würde.

Der Agent läuft als root, weil apt es braucht: Er installiert Pakete und ersetzt beim Selbst-Update sich selbst.
`ProtectSystem`, `ProtectHome` oder `ProtectKernelModules` würden Paket-Installationen brechen: Maintainer-Skripte
schreiben nach `/usr`, `/etc`, `/home` und `/usr/lib/modules`. Seine Grenzen sind die lokale Richtlinie und die
geschlossene Verbmenge, nicht die Sandbox.

## Befehle aus Home Assistant

Befehle kommen nur über die authentifizierte Verbindung eines freigegebenen HA-Clients. Die Leitstelle prüft sie gegen
Verben und Richtlinie des Hosts, bevor sie signiert, und der Agent prüft jeden Auftrag noch einmal. Ein Client kann
nichts an den Richtlinien der Hosts ändern, und einen wartenden Host gibt er nur frei, wo `hub.yaml`
`ha_approves_hosts` setzt und er die Rolle `admin` hat, mit dem Fingerprint, den die Leitstelle führt; einen Host lehnt
er nie ab und vergisst ihn nie
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
`vordr-hub reject-client` / `forget-client` widerrufen ihn und trennen seine Verbindung sofort.
