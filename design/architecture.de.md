# Vördr – Entwurf

[English](architecture.md) · Deutsch

> **Stand:** Dieser Entwurf beschreibt den gebauten Stand: Agent für Linux (apt) und Windows (Windows Update, winget),
> Leitstelle mit Freigabe, signierten Aufträgen, Installieren, Neustart und Selbst-Update in Ringen, Bestand von pip,
> pipx, npm und Container-Images mit OSV-Abgleich, Backup vor dem Install. Home Assistant spricht als freigegebener
> Client über `/v1/ha` mit der Leitstelle ([ha-integration.de.md](ha-integration.de.md)); MQTT gibt es nicht mehr
> ([ADR-0026](../docs/adr/0026-remove-mqtt.md)). Appliances ohne eigenen Agenten: [proxy-agent.de.md](proxy-agent.de.md).
> Was noch nicht gebaut ist, steht an seiner Stelle als „noch nicht gebaut“. Technische Namen (Verben, Zustände,
> Konfigschlüssel, Entitäts-IDs) sind englisch, Anzeigenamen folgen der Systemsprache von Home Assistant
> ([ADR-0075](../docs/adr/0075-display-names-follow-system-language.md)). Beispiele verwenden Platzhalter
> (`example-host`, `vordr-hub.example`), keine echten Hostnamen.
>
> **Begründungen:** Die Entscheidungen hinter diesem Entwurf stehen als ADRs in [docs/adr](../docs/adr/README.md).

Vördr hält Rechner und Dienste aktuell und macht in Home Assistant sichtbar, wo das nicht gelingt: Ein Update lässt
sich nicht einspielen, ein Lauf ist gescheitert, Updates bleiben liegen oder ein Rechner meldet sich nicht mehr.
Bauteile: ein Agent pro Rechner (`vordr-agent`) und eine Leitstelle (`vordr-hub`), beide in Go
([ADR-0003](../docs/adr/0003-go.md)). Das Muster
(Ed25519-Identität mit Freigabe, ausgehender Tunnel, signiertes Selbst-Update mit Kanarienvogel) stammt aus einem
früheren Agenten (im Folgenden: das Vorbild-Projekt); die Sicherheitsgrenzen sind hier enger gezogen, weil Aufträge
als root wirken
([ADR-0002](../docs/adr/0002-own-project-following-an-earlier-agent.md)).

## 1. Anlass und Ziel

Home Assistant kennt mit der `update`-Entität und der Seite *Einstellungen → Updates* schon eine zentrale Sicht auf
Updates, aber nur für Geräte, die eine Integration mitbringen (HA selbst, Add-ons, HACS, ESPHome, NAS, Kameras …).
Es fehlen Linux-Server, VMs und LXC-Container, Proxmox-Hosts, Raspberry Pis, Windows-PCs und die Programme darauf.
Ausserdem kennt die `update`-Entität keinen Zustand „fehlgeschlagen“: Scheitert eine Installation, erscheint kurz
eine Fehlermeldung, gespeichert wird nichts.

Geprüfte Alternativen (Stand 2026-10; [ADR-0001](../docs/adr/0001-own-agent-instead-of-patchmon.md)):

| Werkzeug | Warum nicht |
|---|---|
| PatchMon | Zentrale root-Fernausführung auf allen Hosts und ein Browser-SSH-Terminal: Ein übernommener Server bedeutet root überall. Keine HA-Anbindung. |
| updates2mqtt | Nur Docker-Container. |
| LNXlink | Zählt ausstehende Updates, führt aber keine Läufe aus und meldet keine Fehlschläge. |
| HASS.Agent | Windows-Update-Sensor nur in der alten Version; ob der aktuelle Fork ihn hat, ist offen. |

Ziele:

1. Pro Rechner ein HA-Gerät mit seinen Update-Quellen und wichtigen Programmen, jeweils mit Update-Stand.
2. Updates aus HA anstossen (Knopf) oder automatisch im Wartungsfenster einspielen.
3. Jedes Problem als **gemeldeter Zustand** in HA: abgelehnt, gescheitert, hängt, Neustart nötig, Rechner stumm.

Nicht-Ziele ([ADR-0013](../docs/adr/0013-scope-limits.md)):

- Keine allgemeine Fernverwaltung: keine Shell, keine Dateiübertragung, keine Konfigurationsverwaltung. Ein Host kann
  erlauben, dass seine eigenen Dienste, App Pools und Websites gestartet und gestoppt werden
  ([ADR-0257](../docs/adr/0257-the-control-verb-starts-and-stops-only-what-agent-yaml-names.md)).
- Kein Metrik-Monitoring: Vördr will kein Monitoring-System ersetzen. Was es selbst misst, ist der Platz, den ein Update
  braucht, und was ihn aufbraucht (7.7). Seine Auslastung zeigt ein Host nur, solange jemand zuschaut, und niemand
  bewahrt sie auf ([ADR-0256](../docs/adr/0256-a-host-shows-its-load-and-its-services-while-someone-watches.md)).
- Geräte mit Hersteller-Firmware (Router, Firewall, NAS, Drucker, ESPHome-Geräte) bekommen keinen Agenten. Ihren
  Update-Stand liefern die HA-Integrationen; Vördr beobachtet sie nur über den HA-Blueprint (Abschnitt 8.5).
- Kubernetes-Workloads: Dort laufen Updates als Pull Requests (z. B. Renovate) über GitOps, nicht über einen Agenten.

## 2. Grundsätze

1. **Zustand melden statt aus Fehlern ableiten.** Jedes Ergebnis ist ein fester Code (Abschnitt 7). Fehlertexte
   gehen höchstens als Auszug für Menschen mit, nie in eine Entscheidung. Muss ein Fall unterschieden werden, bekommt
   er einen eigenen Code ([ADR-0007](../docs/adr/0007-fixed-codes-instead-of-error-texts.md)).
2. **Der Agent erledigt seinen Auftrag selbst, samt Prüfung.** Vor jeder Wirkung prüft er die Vorbedingungen. Stimmt
   etwas nicht, lehnt er ab und meldet Zustand und nächsten Schritt, statt halb zu handeln. Was sich ableiten lässt,
   leitet er ab (z. B. die Zeitzone des Hosts für sein Fenster).
3. **Die lokale Richtlinie hat das letzte Wort.** Was ein Host erlaubt (Verben, Umfang, Fenster, Neustart), steht in
   seiner eigenen Konfiguration. Die Leitstelle kann nur anfragen
   ([ADR-0006](../docs/adr/0006-local-policy-decides.md)). Einzige Ausnahme: Einen Lauf, den ein Mensch mit Grund
   verlangt, nimmt der Agent auch ausserhalb seines Fensters an
   ([ADR-0087](../docs/adr/0087-runs-outside-the-window-with-a-reason.md)). Drückt ein Mensch in HA auf Installieren,
   gibt die Leitstelle diesen Grund selbst mit
   ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)).
4. **Kleinste Angriffsfläche.** Geschlossene Verbmenge, keine Shell, keine Paketnamen von aussen, keine Weboberfläche
   in der Leitstelle. Agenten sprechen nur mit der Leitstelle, nie mit Home Assistant
   ([ADR-0005](../docs/adr/0005-closed-verbs-without-shell.md),
   [ADR-0010](../docs/adr/0010-administration-only-local.md), [ADR-0023](../docs/adr/0023-own-ha-integration.md),
   [ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
5. **Nur Entitäten, die hier etwas bedeuten**, und gelöscht wird nur auf eine sichere Auskunft hin (Lehre aus
   dem Vorbild-Projekt: sonst flackern Entitäten bei jedem Neustart).
6. **Sonderfälle nur ausdrücklich und mit Grund**, der im Protokoll und in HA sichtbar bleibt (z. B. ein Lauf
   ausserhalb des Fensters, 6.4), nie als stiller Schalter.

## 3. Überblick

```
┌───────────── je Rechner ─────────────┐
│ vordr-agent (Go, statische Binary)   │
│  ├─ Quellen: apt | winupdate | …     │
│  ├─ lokale Richtlinie (agent.yaml)   │
│  └─ hybride Identität                │
└──────────────────┬───────────────────┘
                   │ nur ausgehend: WebSocket über TLS
                   ▼
      vordr-hub (Leitstelle) ◀── wss /v1/ha ── Home Assistant (Integration „vordr“)
       ├─ Register + Freigabe                   Knöpfe → Befehle (prüfen, installieren, neu starten)
       ├─ signiert Aufträge
       ├─ Rollout in Ringen
       ├─ verteilt Agent-Binaries (signiert sie nicht)
       └─ Ereignisprotokoll

Betreiber-Schlüssel: signiert die Agent-Manifeste, nie auf der Leitstelle
```

| Teil | Läuft wo | Aufgabe |
|---|---|---|
| `vordr-agent` | auf jedem verwalteten Rechner, als systemd- bzw. Windows-Dienst | Quellen abfragen, Läufe prüfen und ausführen, Ergebnis melden, sich selbst aktualisieren |
| `vordr-hub` | auf einem Linux-Host oder in einem eigenen Container ([ADR-0054](../docs/adr/0054-hub-in-own-container.md)), als systemd-Dienst | Agenten anmelden und freigeben, Aufträge signieren und zustellen, Rollout in Ringen, Agent-Binaries verteilen, Zustand an HA geben |
| Home Assistant | die vorhandene Instanz, mit der Integration `custom_components/vordr` | einzige Oberfläche: Anzeige, Knöpfe, Benachrichtigungen |
| Signieren der Releases | beim Betreiber, nie auf der Leitstelle | Betreiber-Schlüssel, signiert das Manifest jeder Agent-Version (10.4) |

Verbindungen:

- **Agent → Hub:** nur ausgehend, WebSocket über TLS (`/v1/tunnel`), Anmeldung per Challenge, die der Hub mit seinem
  Schlüssel signiert (6.2). Auf den Hosts ist kein Port offen, Reconnect mit Backoff 1–30 s.
- **Home Assistant → Hub:** die Integration verbindet sich als freigegebener Client über `/v1/ha`, auf demselben Port
  und mit demselben Zertifikat ([ha-integration.de.md](ha-integration.de.md),
  [ADR-0023](../docs/adr/0023-own-ha-integration.md)). Die Leitstelle braucht keinen Weg zu HA.
- **Agent-Binaries:** Der Hub liefert sie per HTTPS mit Einmal-Token (15 min) aus. Ihre Echtheit sichert die
  Betreiber-Signatur, nicht der Hub.

## 4. Vertrauen und Schlüssel

| Schlüssel | Liegt | Wofür | Wer ihn stiehlt, kann |
|---|---|---|---|
| Agent-Identität (hybrid: Ed25519 und ML-DSA-65) | jeder Host; Linux als Datei mit 0600, Windows DPAPI-geschützt | Anmeldung am Hub | sich als dieser Host ausgeben und dessen Zustand fälschen |
| Hub-Schlüssel (hybrid) | Hub | signiert jeden Auftrag und seine Challenge an jeden Agenten; jeder Agent hat den öffentlichen Schlüssel fest in seiner Konfiguration | erlaubte Aufträge innerhalb der lokalen Richtlinien auslösen, mit Grund auch ausserhalb des Fensters |
| Betreiber-Schlüssel (hybrid) | beim Betreiber, nur für ihn lesbar; nie auf dem Hub. Der Ersatzschlüssel liegt getrennt davon (10.4) | signiert das Manifest der Agent-Binaries | Code auf alle Agenten bringen – darum nie auf dem Hub, dazu ein Ersatzschlüssel (10.4) |
| Code-Signing-Zertifikat (Authenticode) | keins ([ADR-0084](../docs/adr/0084-windows-self-update-without-code-signing.md)) | erst nötig, falls Smart App Control den Tausch der Windows-Binary blockt | nichts über die Manifest-Signatur hinaus |

**Warum Aufträge signiert werden, obwohl der Tunnel authentifiziert ist:** Im Vorbild-Projekt weist sich nur der Agent aus.
Hier wirken Aufträge als root, also muss der Agent wissen, dass ein Auftrag vom Hub stammt, auch wenn jemand DNS oder
das Netz umlenkt. Ein Auftrag trägt `job_id`, `node`, `verb`, `params`, `issued_at`, `expires_at` (höchstens 5 min nach
`issued_at`) und die Signatur. Der Agent verwirft Aufträge mit fremdem `node`, abgelaufene und bereits gesehene
`job_id` (Wiederholungsschutz) und meldet das als `rejected_invalid_job`
([ADR-0002](../docs/adr/0002-own-project-following-an-earlier-agent.md)).

**Warum der Hub auch seine Challenge signiert:** Damit ein falscher `hub.public_key` vor dem ersten Auftrag auffällt:
`hub-check` findet ihn, bevor eine Installation etwas ändert, und der Agent schickt nichts über seinen Host an einen
Hub, der mit einem anderen Schlüssel signiert (6.2,
[ADR-0170](../docs/adr/0170-the-hub-signs-its-challenge-and-the-agent-checks-its-key.md)). Hat der Agent seinen Hub
einmal signieren sehen, lehnt er auch eine unsignierte Challenge von derselben `hub.url` ab. Die Signaturen der
Aufträge ersetzt das nicht: Solange es ältere Hubs gibt, geht eine unsignierte Challenge beim allerersten Kontakt
durch.

**Warum die Schlüssel hybrid sind:** Jeder Schlüssel oben ist ein Seed mit zwei Hälften: Ed25519, das ein
Quantencomputer brechen würde, und ML-DSA-65, das er nicht bricht. Eine Signatur gilt nur, wenn beide Hälften gelten; eine Fälschung muss also
beide brechen ([ADR-0223](../docs/adr/0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md)). Die ML-DSA-Hälfte kommt aus demselben Seed: Schlüsseldateien bleiben, wie sie
sind, und ebenso die Fingerprints der Ed25519-Schlüssel ([ADR-0224](../docs/adr/0224-the-ml-dsa-key-is-derived-from-the-existing-seed.md)). Bestehende Pins und Freigaben
ziehen von selbst um: Ein Agent lernt den hybriden Schlüssel der Leitstelle und des Betreibers, sobald er ihn
zum ersten Mal beweist, das Register der Leitstelle übernimmt den hybriden Schlüssel eines bekannten Hosts oder
Clients, und danach wird Ed25519 allein abgelehnt ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md), 6.2).

TLS sichert die Vertraulichkeit. Zwischen Agent und Leitstelle ist sein Schlüsselaustausch gegen Quantencomputer
gesichert (X25519MLKEM768), ein Mitschnitt lässt sich also auch später nicht lesen; die Leitstelle schreibt den Austausch jeder
Verbindung ins Log ([ADR-0226](../docs/adr/0226-the-tls-key-exchange-is-post-quantum-and-reported.md)). Das Vertrauen in Aufträge und Binaries hängt an den Signaturen
([ADR-0032](../docs/adr/0032-self-update-signed-by-operator.md), [ADR-0035](../docs/adr/0035-backup-operator-key.md)).

## 5. Bedrohungsmodell

| Angreifer hat … | kann | kann nicht |
|---|---|---|
| den Tunnel-Endpunkt erreicht, ohne Freigabe | mit dem, was ein Hello fassen darf, einen der `max_pending` Plätze wartender Hosts belegen | danach ins Register oder ins Ereignisprotokoll schreiben, etwas mit dem Schlüssel der Leitstelle signieren lassen ([ADR-0277](../docs/adr/0277-a-host-speaks-only-for-itself-and-a-waiting-host-for-nothing.md)) |
| einen Host übernommen | dessen Zustand fälschen; mit Meldungen an ihren Grenzen diesen Host seine Sicht in Home Assistant kosten (12) | andere Hosts beeinflussen, Aufträge erzeugen, den Auftrag eines anderen Hosts abschliessen, einen anderen Host seine Sicht kosten |
| ein Konto ohne Root-Rechte auf einem Host | Dateien in seinen eigenen Ordnern ablegen, die das Paketinventar liest | die Prüfungen des Agenten mit einer Pipe, einem Gerät oder einer übergrossen Datei aufhalten oder beenden, wo das Inventar Metadaten erwartet ([ADR-0280](../docs/adr/0280-the-agent-reads-only-regular-files-and-waits-for-none.md)); ein Paket-Update per Knopf starten lassen, was es in einen Ort, ein Programm oder einen Ordner darüber gelegt hat, den es beschreiben darf, ausser `agent.yaml` nennt diesen Ort mit einem Grund (11.4, [ADR-0282](../docs/adr/0282-a-package-update-starts-nothing-that-another-account-can-change.md)) |
| den Stellvertreter-Container übernommen | die Geräte bedienen, deren Zugangsdaten er hält, und ihre Konfigurationssicherungen lesen ([proxy-agent.de.md](proxy-agent.de.md) 7); das Update des Herstellers auf der Firewall einreihen (ADR-0205) | einen Befehl auf die Firewall bringen (ein Auftrag trägt seine Art, den Namen eines Zusatzpakets und eine Kennung; der Wurzel-Job prüft ihn erneut), Pakete oder Quellen wählen |
| den Hub übernommen | den Bestand lesen, auch welcher Windows-Host welchen Fund hat (ADR-0216); erlaubte Aufträge auslösen, mit einem Grund auch ausserhalb des Fensters (ADR-0087); die HA-Anzeige fälschen | Befehle oder Code auf Hosts bringen, Pakete wählen, Umfang erweitern, Neustartverbot oder Mindestabstand umgehen, Agent-Binaries tauschen |
| ein freigegebenes Home Assistant | Prüfen und Installieren anstossen, mit Grund auch ausserhalb des Fensters, mit Rolle `admin` auch Neustarts (12) – über den Hub, also innerhalb der Richtlinien; mit Rolle `admin` die signierte Agent-Release für einen neuen Host holen, höchstens 4 Einmal-Downloads je 15 Minuten (10.4); wo `hub.yaml` `ha_approves_hosts` setzt, mit Rolle `admin` einen wartenden Host mit dem Fingerprint freigeben, den der Hub führt (10.1) | mehr als der Hub; eine Ablehnung aufheben, einen Host ablehnen oder vergessen, den Namen eines bekannten Hosts mit einem anderen Schlüssel übernehmen; einen Host neu starten, der es nicht braucht, erneut nach einem Neustart, der nicht gewirkt hat (ADR-0153), ausserhalb eines Fensters, das der Host geschlossen hält (ADR-0154), oder solange seine Leerlauf-Prüfung „beschäftigt“ sagt (ADR-0155) |
| einen Benutzer eines freigegebenen Home Assistant, der dort kein Administrator ist | die Entitäten sehen und `check` anstossen | anstossen, was einen Host ändert, oder das Installieren der Updates von Home Assistant selbst pausieren ([ADR-0279](../docs/adr/0279-what-changes-a-host-needs-an-administrator-of-home-assistant.md)) |
| einen freigegebenen Client mit Rolle `operate` | der Leitstelle die Fundliste eines Hosts geben, was nur die Ansichten ändert ([security-findings.de.md](security-findings.de.md) 9) | einen Agenten etwas aus der Liste lesen, öffnen oder ausführen lassen |
| das Netz (mitlesen, umlenken) | Verbindungen stören | Aufträge fälschen (Hub-Signatur), Binaries unterschieben (Betreiber-Signatur und SHA-256) |
| den Betreiber-Schlüssel | Code auf alle Agenten bringen | – darum nie auf dem Hub; Rotation über einen neuen öffentlichen Schlüssel in der Agent-Konfiguration |

Zum Vergleich: Bei einem zentralen Patch-Server mit Fernausführung bedeutet ein übernommener Server root auf allen
Hosts.

Weitere Bremsen im Agenten: höchstens ein Lauf gleichzeitig, Mindestabstand zwischen zwei Installationsläufen
(`install.min_interval_h`, mit `install.burst` erst nach mehreren hintereinander, 10.2), Neustart nur wenn nötig,
erlaubt und im Fenster (oder mit Grund, 6.4, ausser mit `reboot.window_only`), höchstens einmal pro Stunde, nicht erneut
nach einem Neustart, der nicht gewirkt hat, und nur wenn die Leerlauf-Prüfung des Hosts „frei“ sagt (10.2).

## 6. Verben

Die Verbmenge ist geschlossen. Was hier nicht steht, gibt es nicht
([ADR-0005](../docs/adr/0005-closed-verbs-without-shell.md)).

### 6.1 Aufträge vom Hub an den Agenten

| Verb | Parameter | Wirkung | Lokale Bedingung |
|---|---|---|---|
| `check` | – | Quellen neu abfragen (Paketlisten, Windows-Update-Suche) | immer erlaubt; höchstens alle 5 min |
| `install` | `scope`: `security`, `all`, `programs` (Windows, 11.1), `app:<id>`, `pkg:<ort>[/<name>]` (pip/npm, 11.4), `image:<projekt>/<dienst>` oder `images` (Container-Images, 11.5); `outside_window` (6.4) | Updates einspielen | Umfang steht in `install.allowed_scopes` (bei `pkg:` der Ort in `packages.update`; bei `images` jeder Dienst, den ein `image:`-Eintrag nennt), Fenster offen oder ein Grund, Vorbedingungen erfüllt |
| `remove` | `scope`: `dotnet:<paket>` (Windows); `outside_window` (6.4) | ein .NET-Paket deinstallieren, das auf dem Host niemand braucht ([security-findings.de.md](security-findings.de.md) 7.1) | `remove.unused_dotnet`, Fenster offen oder ein Grund, Mindestabstand, und die eigene Prüfung des Agenten direkt davor findet es ungebraucht |
| `remove` | `scope`: `older:<winget-paket>/<version>` (Windows); `outside_window` (6.4) | eine ältere Kopie eines Programms deinstallieren, dessen neuste Version daneben installiert ist ([security-findings.de.md](security-findings.de.md) 7.2) | `remove.older_copies`, Fenster offen oder Grund, Mindestabstand, und die eigene Prüfung des Agenten direkt davor ergibt, dass nur diese Kopie geht |
| `remove` | `scope`: `runner:<schlüssel>` (Windows); `outside_window` (6.4) | eine Version wegräumen, die das Update eines CI-Runners neben der laufenden liess ([security-findings.de.md](security-findings.de.md) 7.3) | `remove.older_runner_versions`, Fenster offen oder Grund, Mindestabstand, und die eigene Prüfung des Agenten direkt davor findet sie älter als die aktuelle Version und ungenutzt, oder nur vom Dienst des Runners selbst genutzt, den er mit `remove.restart_runner_service` neu starten darf, solange kein Job läuft |
| `reboot` | `outside_window` (6.4) | Neustart | `reboot.allowed`, Fenster offen oder ein Grund (nicht mit `reboot.window_only`), ein Neustart ist tatsächlich nötig, der letzte ist nicht gescheitert, und `reboot.idle_check` sagt „frei“ (10.2) |
| `agent_update` | signiertes Manifest, Einmal-Token | Agent tauscht sich selbst | `agent_update.enabled`; Manifest vom Betreiber signiert |
| `cancel` | `job_id` | Lauf abbrechen; **nicht gebaut** ([ADR-0193](../docs/adr/0193-the-cancel-verb-is-not-built-until-a-run-needs-stopping.md)): im Protokoll festgelegt, die Leitstelle sendet es nicht, und ein Agent beantwortet es mit `rejected_unsupported` | gälte nur bis zum Beginn der Paketinstallation; danach läuft der Paketmanager zu Ende, sonst bliebe das System halb aktualisiert |
| `backup` | `guest`: `vm/<id>` oder `ct/<id>` | nur der Agent des Hypervisors: ein Backup dieses Gastes nach PBS, direkt vor dessen Install (10.2) | `guest_backup` in der `agent.yaml`; der Gast liegt auf diesem Host; höchstens ein Backup je Gast in 10 min |
| `investigate` | `scope`: `webshells`, `eventlogs:<1..720>` oder `traces` | das Werkzeug, das `agent.yaml` für die Art festlegt, mit niedriger Priorität starten und zurückgeben, was es fand ([security-monitoring.de.md](security-monitoring.de.md) 3) | der Abschnitt der Art in `investigate`, die SHA-256 des Werkzeugs, freier Platz, eine Untersuchung zur Zeit |
| `control` | `scope`: `<aktion>:<art>:<schlüssel>` mit `start`, `stop`, `restart`, `disable` oder `enable` und `service`, `app_pool` oder `site` (Windows) | eine Einheit der Live-Ansicht starten oder stoppen; `disable` hält sie auch nach einem Neustart gestoppt ([ADR-0257](../docs/adr/0257-the-control-verb-starts-and-stops-only-what-agent-yaml-names.md)) | `live.control`; der Schlüssel gehört zu einer Einheit, die die Listen von `live` nennen, nicht in `live.protect`, kein Dienst des Systems; kein laufender Dienst braucht sie; eine zur Zeit |

`app:<id>` verweist auf einen Eintrag der App-Liste, die der Agent selbst aus seiner Konfiguration meldet. Paketnamen
kommen nie vom Hub. `dotnet:<paket>` nennt ein Paket, das der Agent selbst als ungebraucht gemeldet hat, und er schlägt
es noch einmal nach, bevor er handelt ([ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md));
dasselbe gilt für eine Kopie, die `older:…` nennt
([ADR-0236](../docs/adr/0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md)), und für die
Version eines Runners, die `runner:…` nennt; ihr Schlüssel ist ein Hash und kein Pfad
([ADR-0238](../docs/adr/0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md)).

Bewusst nicht vorhanden: Befehle ausführen, Dateien übertragen, Konfiguration ändern, Pakete neu installieren, andere
Pakete entfernen, Dienste neu starten, die die `agent.yaml` des Hosts nicht nennt.

### 6.2 Meldungen vom Agenten an den Hub

| Nachricht | Inhalt |
|---|---|
| `hello` | Name, öffentlicher Schlüssel, Signatur über die Challenge (mit Kontext `vordr/hello/v1`, Nonce, Name und Schlüssel), Fakten (OS und Version, Architektur, Virtualisierung; an eine Leitstelle, deren Challenge `hardware` nennt, auch Hersteller, Modell, Prozessor und Arbeitsspeicher der Maschine, [ADR-0289](../docs/adr/0289-hosts-report-their-hardware-without-anything-that-identifies-the-device.md)), Agent-Version, Verben, die diese Version kann, Kurzfassung der lokalen Richtlinie (daraus entstehen die passenden HA-Knöpfe) |
| `report` | Zustand je Quelle und App (7.2) mit Fakten wie `apt_version`, `install_mode`, `unattended_upgrades`, Neustartbedarf mit Grund (7.4) |
| `job_status` | angenommen oder abgelehnt mit Code, Phase, Fortschritt, Ergebnis (7.3) |
| `heartbeat` | lebt, alle 30 s. Der Hub antwortet mit einem Heartbeat; 90 s Stille heisst auf beiden Seiten: Verbindung tot |
| `inventory` | Pakete von pip, pipx und npm je Ort (11.2), nach jeder Prüfung; nur an einen Hub, dessen `status` das Merkmal `inventory` nennt |
| `system_inventory` | das Sicherheitsinventar eines Windows-Hosts – .NET-Runtimes und ihre Nutzung, OpenSSL-Bibliotheken, die Deinstallationsliste, die Pakete von winget ([security-findings.de.md](security-findings.de.md) 6) – nach jeder Prüfung, die den Hub erreicht hat, im Hintergrund gelesen; nur an einen Hub, dessen `status` das Merkmal `system_inventory` nennt |
| `readings` | freier Platz der Volumes und Grösse der Ordner, die `agent.yaml` nennt, je mit Code (7.7), nach jeder Prüfung, die den Hub erreicht hat, im Hintergrund gelesen; nur an einen Hub, dessen `status` das Merkmal `readings` nennt |
| `software` | welche Container und welche der Dienste, die `software` in der `agent.yaml` nennt, laufen (7.8), sobald sich das ändert und nach jeder Prüfung, die den Hub erreicht hat; nur an einen Hub, dessen `status` das Merkmal `software` nennt |
| `events` | Windows-Ereignisse des Erkennungskatalogs, die Zahl der über dem Budget verworfenen und der Zustand jedes Kanals ([security-monitoring.de.md](security-monitoring.de.md) 2), alle 30 s; nur an eine Leitstelle, deren `status` das Merkmal `detection` nennt |
| `live` | Auslastung, Arbeitsspeicher, Laufwerke und die Dienste, App Pools und Websites, die `live` in der `agent.yaml` nennt, alle 5 oder 15 s, nur solange das `watch` der Leitstelle (je 30 s) sagt, dass jemand zuschaut ([ADR-0256](../docs/adr/0256-a-host-shows-its-load-and-its-services-while-someone-watches.md)) |

Der Hub antwortet auf `hello` mit `status` (`pending_approval`, `approved` oder `rejected` mit Grund `bad_hello`,
`key_mismatch`, `key_downgrade`, `too_many_pending`, `rejected`) und schickt `status` erneut, sobald sich der Zustand ändert. Aufträge
schickt er nur an freigegebene Hosts und nur mit Verben, die der Agent im `hello` genannt hat.

**Merkmale der Leitstelle** (seit Leitstelle 0.18.0): Jeder `status` trägt `features`, die Nachrichtenarten, die diese
Leitstelle über das Grundprotokoll hinaus annimmt (`inventory`, `vet`, `containers`, `image_contents`,
`system_inventory`, `readings`, `software`). Was das `hello`
darüber hinaus tragen darf, kündigt sie schon in der Challenge an, weil das Hello vor dem Status kommt: `ack` (10.2),
`reboot_window` (10.2,
[ADR-0187](../docs/adr/0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md)),
`install_burst` (10.2, [ADR-0230](../docs/adr/0230-several-installs-in-a-row-one-comes-back-per-interval.md)) und
`hardware` (die Maschine unter den Fakten,
[ADR-0289](../docs/adr/0289-hosts-report-their-hardware-without-anything-that-identifies-the-device.md)). Eine
ältere Leitstelle trennt die Verbindung bei einer Nachricht, die sie nicht kennt, und lehnt ein Hello mit einem Feld
ab, das sie nicht kennt. Der Agent schickt eine neuere Art oder ein neueres Feld deshalb nur, wenn die Leitstelle es
genannt hat; er probiert nicht aus und liest es nicht aus einem Abbruch. So ist die Reihenfolge der Updates egal, die
Betriebsregel „Leitstelle vor Agent“ bleibt trotzdem.

**Grenzen des Hello**
([ADR-0191](../docs/adr/0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md)):
- Die Leitstelle begrenzt jedes Feld eines `hello`, bevor sie etwas davon speichert, protokolliert, damit rechnet oder
  anzeigt, auch bei einem Host, der noch nicht freigegeben ist. Die Prüfungen stehen an einer Stelle
  (`internal/hub/hello.go`).
- Typ, Name, Schlüssel und Signatur sind die Identität. Ausserhalb ihrer Grenzen wird das Hello wie bisher mit
  `bad_hello` abgelehnt.
- Jedes andere Feld nimmt sie ganz oder gar nicht. Eines ausserhalb seiner Grenze fällt weg, als hätte der Agent es
  nicht gemeldet; ein Fakt wird zu `unknown`, wie von einem Agenten, der ihn nicht herausfinden konnte, einer
  zur Hardware wird leer. Der Host verbindet sich trotzdem. Beispiele: ein Fakt über 255 Bytes oder mit Steuerzeichen,
  ein Arbeitsspeicher über 1 PiB, mehr als 16 Verben, mehr als 64
  Apps, mehr als 128 erlaubte Umfänge, ein App-Name mit einem Tabulator, ein Fenster `install.window`, das
  `check-config` ablehnen würde oder dessen Tage mehr als 64 Einträge haben (ein wiederholter Tag gilt, wie
  `check-config` ihn annimmt), ein Mindestabstand ausserhalb von 0 bis 168 Stunden, ein `burst` über 10, ein
  Zonenname über 64 Zeichen.
- Sobald das Register den Host aufgenommen hat (wartend oder freigegeben), nennt das Ereignis `hello_fields_dropped`
  jedes weggefallene Feld mit seinem Code (`too_long`, `too_many`, `characters`, `value`, beim Fenster `install.window`
  `days` oder `window`) und dem `fingerprint` des Schlüssels. Ein Hello, das das Register ablehnt (ein anderer Schlüssel
  unter einem bekannten Namen, ein abgelehnter Host, kein Platz für einen weiteren wartenden), protokolliert nichts
  Weggefallenes: es nennt einen Knoten, der nicht seiner ist.
- Verben und Umfänge sind durch ihre Zeichen begrenzt, nicht durch die Werte, die diese Leitstelle kennt: das Verb
  eines neueren Agenten bleibt und bietet nichts an.
- Das Neustart-Fenster hat seine eigene Prüfung und sein eigenes Ereignis (10.2), die erste dieser Grenzen; es wird
  zuerst geprüft.
- Die Grenzen liegen weit über dem, was Agenten schicken. Ein Test prüft das Hello des Agenten selbst über einen echten
  Tunnel dagegen; ein anderer findet jedes Feld des Hello selbst und schlägt bei einem neuen ohne Grenze fehl.
- `check-config` lehnt eine `agent.yaml` ab, die die Leitstelle nicht ganz nähme: mehr als 64 Apps, einen App-Namen über
  255 Bytes oder mit einem Steuerzeichen, mehr als 128 erlaubte Umfänge, mehr als 64 Einträge in den Tagen eines
  Fensters (9). Beide lesen diese Grenzen aus `internal/protocol`
  ([ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)).

**Grenzen dessen, was auf das Hello folgt**
([ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)):
- Die Leitstelle begrenzt jedes Feld eines `report`, eines `inventory` und eines `job_status`, bevor sie etwas davon
  speichert, protokolliert, damit rechnet oder anzeigt, an einer Stelle je Nachrichtentyp (`internal/hub/bounds.go`).
  Was eine frühere Leitstelle gespeichert hat - der letzte Bericht im Register, die Inventare auf der Platte -, begrenzt
  sie beim Laden ebenso; einen gespeicherten Bericht, den sie ablehnt, zeigt sie nicht, bis der Host wieder berichtet,
  und das Dienstprotokoll hat eine Zeile je solchem Host.
- Ein Wert ausserhalb seiner Grenze kostet den kleinsten Teil, mit dem der Rest noch etwas taugt, gesetzt auf das, was
  ein Agent schickt, der ihn nicht meldet: das Feld (ein Pfad, eine neuere Version), die Liste oder Map, zu der es
  gehört (die Pakete oder Fakten einer Quelle, die Halter eines Pakets, die Pakete in einem Image), oder den
  Listeneintrag (ein Paket, dessen Name oder Version ausserhalb liegt; ein Ort, dessen ID, Art, Ökosystem, Code oder
  Zahl der Pakete ausserhalb liegt). Wo der Rest in die Irre führte, lehnt die Leitstelle die ganze Nachricht ab und
  behält, was sie hatte: einen Bericht, dessen Quellen ausserhalb liegende Namen, Zustände, Codes oder Zahlen haben,
  einen Auftragsstatus, dessen Auftrags-ID oder Ergebniscode ausserhalb liegt.
- Ein Auszug aus der Ausgabe eines Werkzeugs (das `detail` einer Quelle oder eines Laufs) wird bereinigt, nie
  weggelassen: jedes Steuerzeichen ausser CR, LF und Tabulator wird zu U+FFFD, von einem längeren bleibt das Ende. Ein
  leeres Detail eines Laufs behält seine Bedeutung (die Annahme der Leitstelle, ein Lauf sei verloren, 10.2).
- Von einem Inventar mit mehr als 1024 Orten behält die Leitstelle die ersten; der Agent meldet nicht mehr und
  protokolliert, dass er mehr gefunden hat. Die ID eines Ortes darf bis 64 Zeichen haben; eine, die länger ist, als ein
  Umfang sie nimmt (32), wird gezeigt, bietet aber kein Update per Knopf.
- Ein `system_inventory` wird ganz genommen oder ganz verworfen
  ([ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)): höchstens
  1 MiB, Format 1, jeder Text höchstens 4096 Bytes ohne Steuerzeichen, jede Liste höchstens 10 000 Einträge, jede Map
  1024, jede Zahl ab 0. Jedes Feld ist nach seiner Art begrenzt, also auch eines, das ein neuerer Agent hinzufügt.
  Verworfen behält der Host sein letztes Inventar und seine Verbindung; `system_inventory_refused` nennt das Feld.
- Auch `readings` werden ganz genommen oder ganz verworfen
  ([ADR-0237](../docs/adr/0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md)): höchstens 64 KiB, 64
  Volumes und 32 Ordner, jede ID einmal, Pfade bis 1024 Bytes und Namen und Muster bis 255, ohne Steuerzeichen, jede Zahl
  ab 0. `check-config` lehnt einen Abschnitt `storage` ab, der darüber hinausführen könnte. Verworfen behält der Host
  seine letzten Messwerte und seine Verbindung; `readings_refused` nennt das Feld. Einen Abschnitt, den die Leitstelle
  nicht kennt, übergeht sie, damit ein neuerer Agent eine weitere Art von Wert ohne neue Nachricht und ohne neues
  Merkmal schicken kann.
- Auch `software` wird ganz genommen oder ganz verworfen
  ([ADR-0288](../docs/adr/0288-hosts-report-which-containers-and-named-services-run.md)): höchstens 128 KiB und 500
  Einträge, Texte bis 1024 Bytes ohne Steuerzeichen. Was darüber hinausgeht, lässt der Agent weg, zuerst das, was läuft,
  und sagt es (`cut`). `software_refused` nennt das Feld.
- Schlüssel - Zustände, Codes, Phasen, Gründe, Namen von Fakten - sind durch ihre Zeichen begrenzt, nicht durch die
  Werte, die diese Leitstelle kennt. Text hat keine Steuerzeichen. Wo der Agent eine Liste selbst kappt (Orte, Pakete je
  Ort und je Image, die Pakete der Zusammenfassung eines Laufs), nimmt die Leitstelle genau diese Grenze. Das ADR nennt
  jede Grenze und wie sie gewählt ist.
- Bei einem freigegebenen Host nennen die Ereignisse `report_fields_dropped`, `inventory_fields_dropped`,
  `job_status_fields_dropped` jedes weggefallene Feld (`fields`) und jeden bereinigten Auszug (`cleaned`) mit seinem
  Code und dem `fingerprint` des Schlüssels; `report_refused` und `job_status_refused` das Feld, das die Nachricht
  ablehnen liess. Höchstens eines je Ereignis und Host in einer Stunde, so verdeckt ein Weglassen keine Ablehnung; das
  nächste zählt die Nachrichten, die nicht ins Protokoll kamen (`unlogged`). Ein Host, den der Betreiber vergisst,
  beginnt von vorn. Ein Host, der nicht freigegeben ist, protokolliert nichts: Keine seiner Nachrichten wird gelesen
  (unten).
- Die Verschachtelung begrenzen die Typen des Protokolls: die Leitstelle behält nur, was sie fassen. Tests finden jedes
  Feld der Nachrichten selbst und schlagen bei einem neuen ohne Grenze fehl; was die Quellen in ihren eigenen Tests
  melden, und Inventar und Auftragsstatus des echten Agenten über einen echten Tunnel kommen ohne Weggefallenes an.
- Eine `vet`-Anfrage (11.4) nimmt die Leitstelle ganz oder lehnt sie ganz ab, nie gekürzt
  ([ADR-0196](../docs/adr/0196-the-hub-refuses-a-vet-request-out-of-bounds-whole.md)): eine Auftrags-ID, ein
  Ökosystem, das sie prüfen kann (PyPI, npm), höchstens 5000 Einträge, jeder Name und jede Version Text von höchstens
  1024 Bytes, und weder `flagged` noch `malicious` gesetzt - die füllt sie selbst aus. Ausserhalb der Grenzen antwortet
  sie mit einer signierten Aussage, die für nichts bürgt (`unavailable`: `vet_out_of_bounds`), und der Agent bricht das
  Update ab (`precheck_vetting_unavailable`); die Verbindung bleibt. Mehr als 5000 Einträge bleiben ein
  Protokollverstoss. Das Ereignis `vet_refused` nennt bei einem freigegebenen Host das Feld, begrenzt wie die anderen;
  das Ereignis `vet` protokolliert nur eine Anfrage innerhalb der Grenzen eines freigegebenen Hosts. Ein Host, der nicht
  freigegeben ist, erhält keine Antwort: Seine Anfrage wird nicht gelesen (unten).
- Der Agent fragt nie mit dem, was die Leitstelle ablehnt: eine Version mit einem Steuerzeichen bleibt als
  übersprungener Eintrag des Inventars auf dem Host (so bietet ein Auffrischen der Abhängigkeiten sie nie an), und ein
  geplanter Eintrag mit Leerraum um seine Version, einem Steuerzeichen darin oder mehr als 1024 Bytes bricht das Update
  mit dem eigenen `failed_package_manager` des Agenten ab, bevor die Leitstelle gefragt wird.

**Vor der Freigabe, und wessen Nachricht es ist**
([ADR-0277](../docs/adr/0277-a-host-speaks-only-for-itself-and-a-waiting-host-for-nothing.md)):
- Ein Host, der nicht freigegeben ist, wird gehört und sonst nichts. Von seiner Verbindung nimmt die Leitstelle den
  Heartbeat; jede andere Nachricht fällt weg, bevor sie gelesen wird - nicht gespeichert, nicht protokolliert, nicht
  beantwortet, nichts dafür signiert -, gleich welcher Art. Das Register wird bei jeder Nachricht gefragt, eine
  Freigabe gilt also ab der nächsten Nachricht auf derselben Verbindung.
- Das Register schreibt den Beginn einer Installation nur für einen freigegebenen Host.
- Das Ergebnis eines Auftrags zählt nur von dem Host, an den der Auftrag ging: Ein Selbst-Update, das auf den
  nächsten Agenten des Hosts wartet (10.4), wird über Host und Auftrags-ID zusammen gefunden.
- `time`, `event` und `node` eines Ereignisses setzt die Leitstelle: Ein Feld dieses Namens in dem, was ein Host
  meldet, wird nicht geschrieben.

**Signierte Challenge** ([ADR-0170](../docs/adr/0170-the-hub-signs-its-challenge-and-the-agent-checks-its-key.md)):
- Der Agent schickt eine eigene Nonce, 32 Zufallsbytes in Base64, im Header `Vordr-Challenge-Nonce` der
  WebSocket-Anfrage; für jede Verbindung eine neue.
- Die Challenge der Leitstelle trägt dann `hub_sig`: die Signatur des Hub-Schlüssels über `vordr/challenge/v1\0`, ihre
  Nonce und die Nonce des Agenten. Eine Signatur, die auf einer anderen Verbindung mitgeschnitten wurde, passt nicht.
- Vor seinem `hello` prüft der Agent die Signatur gegen `hub.public_key` und hält das Ergebnis als festen Code
  `hub_key`: `matches`, `mismatch` (anderer Schlüssel, beschädigte Signatur oder eine von einer anderen Verbindung),
  `unsigned` (eine Leitstelle vor ADR-0170) oder `downgrade` (unsigniert, von einer Leitstelle, die schon signiert hat).
- Schutz vor dem Downgrade: Das erste `matches` kommt mit `hub.url` und `hub.public_key` nach
  `state_dir/hub-signed.json`. Solange `agent.yaml` dieses Paar nennt, ist eine unsignierte Challenge `downgrade`. Eine
  andere `hub.url` oder ein anderer `hub.public_key` beginnt neu; der allererste Kontakt ist nicht geschützt. Eine
  Leitstelle, die bewusst auf eine Version vor ADR-0170 zurückgesetzt wurde, lässt man durch Löschen der Datei wieder
  herein.
- Bei `mismatch` oder `downgrade` schickt der Agent nichts über seinen Host: Er beendet die Verbindung mit dem
  WebSocket-Close-Code `4001` (`mismatch`) oder `4002` (`downgrade`), schreibt `hub_key mismatch` oder
  `hub_key downgrade` ins Log und fragt nach 10 min wieder, wie nach einer Ablehnung durch die Leitstelle. Die
  Leitstelle schreibt das Ereignis `agent_refused_hub_key` mit `hub_key` und der Adresse der Gegenstelle. Bei
  `unsigned` meldet sich der Agent an wie bisher; die Logzeile der Sitzung nennt den Fakt.
- Ein älterer Agent schickt keinen Header und bekommt die Challenge wie bisher. Die Challenge für Home Assistant
  (`/v1/ha`) ist nicht signiert: Die Integration kennt den Hub-Schlüssel nicht.

**Hybride Schlüssel** ([ADR-0223](../docs/adr/0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md), [ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)):
- Ein Agent ab ADR-0223 schickt zusätzlich den Header `Vordr-Signature-Scheme: ed25519+ml-dsa-65`. Die Leitstelle
  nennt dann `hybrid_signatures` in den `features` der Challenge, setzt ihren hybriden Schlüssel in `hub_key` und
  signiert in der hybriden Form; in dieser Sitzung sind auch Aufträge, Vet-Antworten und die Manifest-Signatur von
  `agent_update` hybrid. Ein Agent ohne den Header bekommt Ed25519 wie bisher.
- Der Agent nimmt einen hybriden `hub_key` nur, wenn er `hub.public_key` erweitert (seine ersten 32 Bytes sind
  dieser Schlüssel) und die Signatur gilt. Er hält den Schlüssel in `state_dir/hub-signed.json` fest
  (`hub_hybrid_key`, `hybrid_since`). Danach ist eine Ed25519-Signatur allein von dieser `hub.url` der Code
  `not_hybrid`: Close-Code `4003`, die Logzeile `hub_key not_hybrid`, und `hub-check` nennt die Datei. Eine
  Leitstelle, die bewusst auf eine Version vor ADR-0223 zurückgesetzt wurde, lässt man durch Löschen der Datei
  wieder herein. Steht der hybride Schlüssel in `hub.public_key`, braucht es die hybride Signatur vom ersten
  Kontakt an.
- Das `hello` trägt den hybriden Schlüssel des Agenten zu einer solchen Leitstelle. Das Register ersetzt einen
  registrierten Ed25519-Schlüssel durch den hybriden, der ihn erweitert, und behält die Freigabe (Ereignis
  `key_upgraded`), ausser bei einem abgelehnten Host. Ein Ed25519-`hello` für einen Host, der mit seinem hybriden
  Schlüssel registriert ist, bekommt `key_downgrade`.
- `hub-check` zeigt, ob der Hub-Schlüssel hybrid ist, und den TLS-Schlüsselaustausch (`key exchange:`). Die
  Ereignisse `hello` und `agent_refused_hub_key` tragen `hybrid`, `hello` auch `key_exchange`
  ([ADR-0226](../docs/adr/0226-the-tls-key-exchange-is-post-quantum-and-reported.md)).

### 6.3 Befehle am Host selbst

Für den Betrieb vor Ort. Ausser dem Einrichten des Agenten selbst lesen und prüfen sie nur; keiner installiert ein
Update:

```
vordr-agent check [--no-refresh] | identity | check-config | hub-check | version
vordr-agent packages [--plan <ort>[/<name>] | --plan-deps <ort>:<name>[,<name>…]]   # 11.2, 11.4
vordr-agent inventory [--findings <datei>] [--root <ordner>]...   # nur Windows, security-findings.de.md
vordr-agent storage                                             # 7.7
vordr-agent software                                            # 7.8
vordr-agent run                                                 # der Dienst selbst
vordr-agent install --hub <wss-url> --hub-key <base64> [--node <name>] [--ca-file <pfad>]
    [--operator-key <base64> [--backup-operator-key <base64>]] [--replace-config "<grund>"]   # nur Linux (10.1)
vordr-agent install-service [--replace-config "<grund>"] | uninstall-service   # nur Windows (11.1)
```

`hub-check` prüft, ohne sich anzumelden, die Stufen `dns`, `connect`, `tls`, `websocket`, `challenge` und `hub_key` und
nennt die erste, die scheitert. `hub_key` besteht, wenn die Challenge mit `hub.public_key` signiert ist, und auch, wenn
die Leitstelle nicht signiert (eine ältere; die Ausgabe sagt „not checked“), ausser `state_dir` weiss, dass sie es schon
getan hat (6.2). `hub-check` liest diesen Eintrag, schreibt ihn aber nie. Der Exit-Code ist der Befund, für die
Installer: 0 in Ordnung, 1 eine Stufe vor `hub_key` gescheitert, 2 `agent.yaml` nicht brauchbar, 3 die Leitstelle
signiert nicht mit `hub.public_key` oder nicht mehr. `install-agent.sh` und `install-service` lehnen bei 1 und bei 3 ab,
je mit eigenem Grund, bevor sie etwas ändern.

Installieren und Neustart kommen nur als signierter Auftrag der Leitstelle: aus HA, aus der Warteschlange oder von der
Automatik (10.3), ausserhalb des Fensters mit Grund (6.4). Einen Befehl am Host dafür gibt es nicht.

`inventory` gibt die Shared-.NET-Runtimes mit den Applikationen aus, die sie brauchen, OpenSSL-Bibliotheken mit
Besitzer und Nutzern, und mit einer Fundliste den Status jedes Funds und den Install-Scope, der ihn behebt
([security-findings.de.md](security-findings.de.md),
[ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md)). Sein Exit-Code:
0 ausgegeben, 2 abgelehnt, bevor etwas gelesen wurde.
`storage` gibt die Messwerte aus 7.7 sofort als JSON aus und nennt zu jedem Ordner die grössten Unterordner, die den Host
sonst nie verlassen. So lässt sich ein Eintrag unter `storage` ausprobieren. Sein Exit-Code: 0 ausgegeben, 2 abgelehnt,
bevor etwas gelesen wurde (eine `agent.yaml`, die nicht brauchbar ist oder zu einem Stellvertreter gehört).

### 6.4 Läufe ausserhalb des Fensters

[ADR-0087](../docs/adr/0087-runs-outside-the-window-with-a-reason.md): Das Fenster bindet automatische Läufe und den
Neustart-Knopf. Will ein Mensch einen Lauf jetzt, nennt er einen Grund. Beim Installieren tut das die Leitstelle für
ihn ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)):

- **Installieren-Knopf:** Ein HA-`command` mit Verb `install` (Systempakete, Sicherheitsupdates, App, pip/npm-Ort
  oder -Paket, Abhängigkeiten auffrischen) ohne Grund bekommt von der Leitstelle `hub.ButtonReason` („install started
  in Home Assistant outside the window“), wenn das angekündigte Fenster (`policy.window`, `policy.tz`) gerade zu ist
  und der Agent Gründe annimmt. Entschieden wird beim Absenden; ein Befehl aus der Warteschlange also erst, wenn er an
  der Reihe ist. Ein eigener Grund bleibt, wie er ist. Kann die Leitstelle das Fenster nicht lesen (keines angekündigt,
  unbekannte Zeitzone), gibt sie nichts mit; dann entscheidet der Agent.
- **Vor dem Backup:** Einen Install-Auftrag ohne Grund, dessen Fenster gerade zu ist, lehnt die Leitstelle mit
  `outside_window` ab, bevor sie ihn schickt und bevor sie den Gast sichern lässt (10.2). Das gilt für jeden Weg
  (HA, Warteschlange) und trifft nur Agenten, die keine Gründe annehmen.
- **Auftrag:** `install` und `reboot` tragen dann `outside_window`, den Grund: nicht leer, höchstens 200 Byte UTF-8,
  keine Steuerzeichen (`protocol.ValidReason`). Jedes andere Verb damit ist ein ungültiger Auftrag. Die Leitstelle
  signiert den Grund mit.
- **Agent:** Ein Auftrag mit Grund kommt an `install.window` (auch bei `pkg:`) und `reboot.window` vorbei; der Agent
  schreibt den Grund ins Log. Alles andere gilt weiter: erlaubter Umfang, `packages.update`, `reboot.allowed`, Neustart
  nur wenn nötig, `install.min_interval_h`, ein Lauf zur Zeit, die Backup-Prüfung der Leitstelle. Ein Host mit
  `reboot.window_only: true` hält `reboot.window` auch für einen Grund geschlossen
  ([ADR-0154](../docs/adr/0154-a-host-can-keep-reboots-inside-its-window-even-with-a-reason.md)).
- **Neustart-Knopf:** Er trägt keinen Grund, also hält ihn ein geschlossenes `reboot.window` auf jedem Host zurück.
  Home Assistant kennt das Fenster und sagt, ab wann der Neustart läuft (10.2,
  [ADR-0187](../docs/adr/0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md)).
- **Ältere Agenten** lesen Aufträge streng und würden das unbekannte Feld als `rejected_invalid_job` ablehnen. Der
  Agent kündigt es darum im Hello an (`policy.outside_window`); einem anderen schickt die Leitstelle keinen Grund und
  antwortet HA mit `outside_window_unsupported`.
- **Leitstelle:** Ein HA-`command` darf `reason` tragen. Sie prüft ihn (`bad_reason`; `bad_request` bei `check` und
  `agent_update`), legt ihn in den Lauf (`last_run.outside_window`) und ins Ereignisprotokoll (`command`, `job_sent`,
  `queued_job_started`). Ein Befehl, der hinter einem laufenden Lauf wartet, übernimmt den Grund, wenn er mit Grund
  erneut kommt. Die Rollen bleiben: Neu starten braucht `admin`.
- **HA:** Aktionen `vordr.install_outside_window` (Update-Entitäten: Systempakete oder ein pip/npm-Ort),
  `vordr.press_outside_window` (Knöpfe: Sicherheitsupdates, Apps, Neu starten), `vordr.update_package` und
  `vordr.refresh_dependencies` (11.4) mit dem Feld `reason`. Es gibt sie nur, wo die Leitstelle
  `capabilities.outside_window` meldet.

## 7. Zustände

### 7.1 Host (aus Sicht des Hubs)

`pending_approval`, `online`, `offline` (kein Heartbeat seit 2 min), `rejected`.

### 7.2 Quelle oder App

| Zustand | Bedeutung |
|---|---|
| `up_to_date` | nichts ausstehend |
| `updates_available` | Updates ausstehend; Anzahl, davon Sicherheitsupdates |
| `check_failed` | Abfrage gescheitert, mit Code aus 7.3 (z. B. `precheck_repo_unreachable`) |
| `unknown` | noch nicht abgefragt oder keine sichere Auskunft; HA-Entitäten bleiben unverändert |

### 7.3 Lauf

Phasen während eines Laufs: `queued`, `prechecking`, `downloading`, `installing`, `verifying`, `rebooting`, dazu
`backing_up`: ein Install wartet auf das Backup seines Gastes (10.2). Diese Phase setzt die Leitstelle; der Agent des
Gastes hat den Auftrag dann noch nicht.

Ergebnisse (`problem` = setzt `binary_sensor.<node>_problem`):

| Code | Bedeutung | Nächster Schritt (Text in HA) | `problem` |
|---|---|---|---|
| `ok` | alles im gewählten Umfang eingespielt | – | nein |
| `ok_reboot_required` | eingespielt, Neustart nötig | Neustart im Fenster oder per Knopf | nein |
| `rejected_invalid_job` | Signatur, Host, Ablauf oder Wiederholung stimmt nicht | Hub und Uhrzeit prüfen; kann auf einen Angriff hinweisen | ja |
| `rejected_scope_not_allowed` | Umfang lokal nicht erlaubt | Richtlinie des Hosts | nein |
| `rejected_outside_window` | ausserhalb des Fensters | warten oder mit Grund ausserhalb des Fensters (6.4) | nein |
| `rejected_rate_limited` | Mindestabstand nicht erreicht | warten | nein |
| `rejected_busy` | ein anderer Lauf oder ein fremder Paketmanager hält die Sperre (z. B. unattended-upgrades) | später erneut; Doppelbetrieb beenden | nein |
| `rejected_not_allowed` | die lokale Richtlinie verbietet das Verb (z. B. `reboot` bei `reboot.allowed: false`) | Richtlinie des Hosts | nein |
| `rejected_unsupported` | diese Agent-Version oder Plattform kann das Verb nicht; der Hub hätte es nicht schicken dürfen | Agent aktualisieren | ja |
| `rejected_not_idle` | die eigene Leerlauf-Prüfung des Hosts (`reboot.idle_check`) sagt „beschäftigt“ oder konnte nicht sagen, dass er frei ist; nichts wurde neu gestartet ([ADR-0155](../docs/adr/0155-an-idle-check-of-the-host-can-hold-a-reboot.md)) | warten, bis die eigenen Aufgaben des Hosts fertig sind, dann erneut neu starten | nein |
| `rejected_in_use` | Entfernen eines .NET-Pakets, einer älteren Kopie oder der Version eines Runners: Eine Site, ein Dienst, eine Aufgabe, eine Applikation auf der Platte oder ein laufender Prozess braucht es; das Detail nennt sie, und nichts wurde entfernt ([ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md), [ADR-0236](../docs/adr/0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md)) | es lassen, oder zuerst beenden oder umstellen, was es braucht | nein |
| `rejected_changed` | Entfernen eines .NET-Pakets, einer älteren Kopie oder der Version eines Runners: Es ist weg, oder der Host kann nicht mehr sagen, dass niemand es braucht und nichts anderes mitgeht; nichts wurde entfernt | das nächste Inventar des Hosts ansehen | nein |
| `rejected_last_reboot_failed` | der letzte Neustart über Vördr hat nicht gewirkt (`failed_verification`), und der Host ist seither nicht anders neu gestartet ([ADR-0153](../docs/adr/0153-a-reboot-that-did-not-take-holds-further-reboots-until-the-host-boots-another-way.md)) | den Host einmal anders neu starten; nachsehen, warum der letzte Neustart nicht half | ja |
| `precheck_disk_space` | zu wenig Platz (Paket-Cache, `/boot`) | aufräumen | ja |
| `precheck_package_db_broken` | Paketdatenbank unterbrochen (`dpkg --audit` nicht leer) | `dpkg --configure -a` von Hand | ja |
| `precheck_repo_unreachable` | Paketquelle nicht erreichbar oder ihre Signatur ungültig | Quelle und Netz prüfen | ja |
| `precheck_hash_mismatch` | der heruntergeladene Installer passt nicht zum Hash, den seine Quelle angibt (winget `0x8A150011`); nichts davon wurde installiert; oder das Werkzeug einer Untersuchung ist nicht das festgelegte, oder andere können UACs Ordner ändern ([ADR-0252](../docs/adr/0252-the-investigate-verb-runs-pinned-tools-on-request.md)) ([ADR-0151](../docs/adr/0151-an-installer-that-does-not-match-its-hash-gets-its-own-result-code.md)) | auf ein korrigiertes Manifest warten; hat der Herausgeber die Datei nicht ersetzt, prüfen, woher sie stammt | ja |
| `precheck_would_remove_packages` | der Probelauf würde Pakete entfernen, die kein Paket des Laufs ersetzt | von Hand entscheiden | ja |
| `precheck_version_flagged` | pip/npm-Update (11.4): eine Version des Plans, auch eine Abhängigkeit, steht in den OSV-Daten (Schadsoftware oder Schwachstelle) | Eintrag ansehen; auf eine behobene Version warten | ja |
| `precheck_version_too_new` | pip/npm-Update: eine Version des Plans ist jünger als `packages.min_age_days` | warten, bis sie alt genug ist | nein |
| `precheck_decision_needed` | pip/npm-Update eines Orts in `packages.weigh_findings` (11.4): Der Plan bringt bekannte Schwachstellen, die der Ort nicht hat, keine schlimmer als die installierten; nichts wurde installiert | im Reparaturhinweis in Home Assistant vergleichen und entscheiden | ja |
| `precheck_vetting_unavailable` | pip/npm-Update: die Leitstelle konnte den Plan nicht prüfen; das Detail nennt den Code der Leitstelle - `missing` oder `stale` (keine oder veraltete OSV-Daten), `no_running_update` oder `vet_out_of_bounds`: der Agent fragte mit einem Plan, den die Leitstelle nicht nimmt, was der Agent dieses Repositorys nie tut (6.2) - oder sagt, dass keine Antwort kam | `missing`, `stale`, keine Antwort: Schwachstellendaten der Leitstelle prüfen; `vet_out_of_bounds`: den Agenten des Hosts ansehen, seine Version und woher er stammt | ja |
| `precheck_not_from_registry` | npm-Update: ein Eintrag des Plans kommt nicht aus der Registry (anderer Host, git, Datei; [ADR-0128](../docs/adr/0128-check-npm-tarball-origins-and-let-npm-12-fetch-them.md)); installiert wurde nichts | ansehen, wohin die Abhängigkeit zeigt; einen solchen Ort von Hand aktualisieren | ja |
| `precheck_writable_by_others` | pip/npm-Update: ein anderes Konto als das, unter dem das Update läuft, und als die Administratoren des Hosts kann den Ort, ein Programm, das das Update startet, oder einen Ordner darüber ändern, oder der Agent konnte es nicht feststellen ([ADR-0282](../docs/adr/0282-a-package-update-starts-nothing-that-another-account-can-change.md)); gestartet wurde nichts | dieses Recht auf dem Host nehmen oder den Ort verlegen; oder ihn mit dem Grund in `packages.update_writable_by_others` nennen | ja |
| `failed_package_manager` | Paketmanager mit Fehler beendet; Exit-Code und Ergebnis der Nachprüfung als Attribute | Auszug lesen | ja |
| `failed_verification` | der Lauf meldet Erfolg, die Nachprüfung findet aber noch ausstehende Updates oder eine unterbrochene Paketdatenbank | Auszug lesen | ja |
| `failed_health` | der Lauf ging durch, aber eine Prüfung aus `health:` der `agent.yaml` (Dienst, Container, HTTP) schlägt nach 3 Minuten noch fehl | genannten Dienst ansehen | ja |
| `failed_windows_update` | Windows Update meldet einen Fehler; `hresult` als Zahl | HRESULT nachschlagen | ja |
| `failed_target_auth` | Stellvertreter: das Gerät lehnt das Dienstkonto ab ([proxy-agent.de.md](proxy-agent.de.md)) | Dienstkonto am Gerät und Zugangsdatei der Instanz prüfen | ja |
| `failed_target_tls` | Stellvertreter: das Zertifikat des Geräts passt nicht zum festgenagelten Fingerabdruck bzw. Namen | Zertifikat prüfen; gewollt neu → Fingerabdruck anpassen, sonst sitzt vielleicht jemand dazwischen | ja |
| `failed_target_hostkey` | Stellvertreter über SSH: das Gerät bietet nicht den festgenagelten Host-Schlüssel ([ADR-0094](../docs/adr/0094-ssh-drivers-use-the-system-openssh-client.md)) | Host-Schlüssel prüfen (`ssh-keyscan`); gewollt neu → `target.host_key` anpassen, sonst sitzt vielleicht jemand dazwischen | ja |
| `failed_config_backup` | Stellvertreter: Konfigurationssicherung gescheitert oder unbrauchbar ([ADR-0090](../docs/adr/0090-appliance-installs-need-a-fresh-config-backup.md)) | Log der Instanz ansehen; ohne frische Sicherung kein Firmware-Update | ja |
| `device_format_unknown` | Stellvertreter auf seinem Gerät: eine Datei des Geräts fehlt oder hat eine Form, die der Treiber nicht kennt ([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)) | das Log der Instanz nennt die Datei; nach einem Firmware-Update liest ein neueres Vördr-Release die neue Form | ja |
| `device_check_stale` | Stellvertreter auf seinem Gerät: die eigene Update-Prüfung des Geräts lief nicht innert `stale_hours` oder erreichte den Update-Server nicht ([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)) | im Gerät prüfen, ob seine Update-Prüfung läuft (Netzwerk, DNS, Uhrzeit) | ja |
| `raid_degraded` | Stellvertreter auf seinem Gerät: einem Datenverbund fehlt ein Mitglied ([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)) | Sicherung prüfen, Festplatte ersetzen, Verbund neu aufbauen lassen | ja |
| `disk_warning` | Stellvertreter auf seinem Gerät: das Gerät beurteilt eine Festplatte nicht als normal ([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)) | Festplatte im Speicher-Manager des Geräts ansehen, Ersatz planen | ja |
| `failed_backup` | das Backup direkt vor dem Install kam nicht zustande (vzdump scheiterte, PBS hat es nicht, der Hypervisor ist weg); installiert wurde nichts ([ADR-0096](../docs/adr/0096-fresh-backup-right-before-the-install.md)). Auch der Agent des Hypervisors beendet einen gescheiterten `backup`-Auftrag damit | Detail des Laufs und Backup-Log des Hypervisors ansehen | ja |
| `failed_tool` | Untersuchung: das Werkzeug endete mit einem Fehler oder schrieb nichts Lesbares ([ADR-0252](../docs/adr/0252-the-investigate-verb-runs-pinned-tools-on-request.md)) | `tool.log` im Ordner des Laufs auf dem Host ansehen | ja |
| `timeout` | Lauf dauerte länger als `install.timeout_min` | Host prüfen | ja |
| `aborted` | per `cancel` abgebrochen, vor der Installation; nicht gebaut, wie `cancel` ([ADR-0193](../docs/adr/0193-the-cancel-verb-is-not-built-until-a-run-needs-stopping.md)) | – | nein |
| `interrupted` | Agent oder Host während des Laufs beendet; beim nächsten Start aus dem Laufjournal erkannt. Bei der Leitstelle auch vorläufig nach einem Tunnelabbruch, bis das nächste Hello sagt, ob der Lauf weitergeht (10.2, ADR-0114) | Paketdatenbank prüfen | ja |

Abgelehnte Aufträge ohne `problem` sind erwartbare Antworten und stehen nur im Sensor „Letzter Lauf“. Wiederholen sie
sich, bis Updates liegen bleiben, greift `stale` (7.5).

**Gescheiterter Install bleibt** ([ADR-0124](../docs/adr/0124-a-failed-system-install-stays-until-one-goes-through.md)):
Endet ein Install der Systempakete (Umfang `security`, `all` oder `programs`) mit einem Code mit `problem`, merkt sich
die Leitstelle ihn neben dem letzten Lauf. Er bleibt Grund des Problems, auch wenn danach ein `check`, ein Image-,
pip/npm- oder Agent-Update läuft, eine Ablehnung kommt oder ein Lauf noch unterwegs ist. Erst ein Install der
Systempakete, der durchgeht (`ok`, `ok_reboot_required`), mit mindestens seinem Umfang (`all` deckt `security` und
`programs`), hebt ihn auf. Bei einem Kanarienvogel hält er damit auch die späteren Ringe und die Verteilung neuer
Agenten an (10.3, 10.4). Die Ansicht trägt den gemerkten Lauf neben dem letzten (`failed_install`, mit Auszug und
Laufprotokoll), und HA zeigt ihn am Problem-Sensor.

**Einordnung ohne Fehlertexte:** Der Agent wertet nur Exit-Codes und strukturierte Ausgaben aus (Zeilen des
Probelaufs, `APT::Status-Fd`, Ergebniscodes von Windows Update). Nach einem Fehlschlag fragt er den Zustand gezielt
nach (Sperre, `dpkg --audit`, freier Platz, Quellen). Der Code entsteht aus diesen Prüfungen; der Fehlertext geht nur
als `log_excerpt` mit ([ADR-0007](../docs/adr/0007-fixed-codes-instead-of-error-texts.md)).

### 7.4 Neustart

`reboot_required` (ja/nein) mit `reboot_reason` = `kernel`, `libraries`, `windows_update` oder `other`, dazu die
auslösenden Pakete als Liste. Erkennung:

- laufender Kernel gegen den neuesten installierten Kernel derselben Variante (`kernel`). Die Variante ist der letzte
  Teil nach der Version (`pve`, `amd64`, `generic`, `2712`). Raspberry Pi OS installiert die Kernel für Pi 5 (`2712`)
  und Pi 4 (`v8`) nebeneinander, und dpkg hält `v8` für neuer. Ohne den Vergleich je Variante verlangte ein Pi 5
  dauernd einen Neustart, und jeder Neustart endete mit `failed_verification`,
- `/var/run/reboot-required` und `.pkgs`, wo vorhanden (Ubuntu),
- Prozesse, die noch eine ersetzte Bibliothek oder ein ersetztes Programm ausführen (`libraries`,
  [ADR-0200](../docs/adr/0200-the-agent-itself-finds-processes-running-replaced-libraries.md)): eine Zeile in
  `/proc/<pid>/maps`, die der Kernel als `(deleted)` markiert, für eine Datei unter `/usr/lib`, `/usr/libexec`,
  `/usr/bin`, `/usr/sbin`, `/lib*`, `/bin` oder `/sbin` (nicht `/usr/local`, nicht das Locale-Archiv). Es zählen nur
  Prozesse im eigenen PID-Namensraum des Agenten mit derselben Wurzel; ein Host steht also nicht für seine Container
  ein. Das Signal antwortet auch in Containern, als root und nur, wenn jeder laufende Prozess lesbar war; beendete
  Prozesse und Zombies übergeht es. Jeden solchen Prozess nennt `services` mit seinem systemd-Dienst (dem innersten
  `.service` seiner cgroup) oder, wo er zu keinem gehört, mit seinem Namen; sortiert, jeden einmal, höchstens 32, auch
  wenn ein anderer Grund gewinnt
  ([ADR-0201](../docs/adr/0201-the-reboot-repair-names-its-reason-and-the-services-to-restart.md)),
- unter Windows die Registry-Schlüssel von Windows Update und Component Based Servicing (`windows_update`, 11.1).

Der Grund ist der gewichtigste, der zutrifft: `kernel` vor `libraries` vor `other`.

### 7.5 Hängt

Der Hub setzt `stale` (mit `problem`), wenn Updates länger als `stale_after_days` (Standard 7) ausstehen, ohne dass ein
Lauf sie einspielt, gleich aus welchem Grund. Das fängt auch Fälle, für die es keinen eigenen Code gibt
([ADR-0014](../docs/adr/0014-stale-after-seven-days.md)). Ein Release, das das Gerät nur in einem anderen Zweig
anbietet und das der Betreiber aus Home Assistant zurückstellt, zählt nicht, solange es das Einzige ist, was aussteht;
die Leitstelle beendet die Zurückstellung, sobald der Host nicht mehr genau dieses Release anbietet, und
`vordr-hub unhold <node>` beendet sie von Hand
([ADR-0208](../docs/adr/0208-a-release-in-another-branch-can-be-held-from-home-assistant.md)). Pakete, die die
`agent.yaml` des Hosts hält (`install.hold`, 11.1), zählen nie ([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)).

### 7.6 Selbst-Update des Agenten

Phasen `downloading`, `verifying`, `rebooting`, dann ein Ergebnis aus 7.3
([ADR-0032](../docs/adr/0032-self-update-signed-by-operator.md)):

| Code | wann |
|---|---|
| `ok` | die neue Version meldet sich auf ihrer ersten freigegebenen Verbindung; oder sie läuft schon |
| `rejected_invalid_job` | Manifest oder Signatur ungültig, oder die Release ist nicht neuer (`older_release`) |
| `rejected_unsupported` | Selbst-Update ist auf dem Host aus (z. B. ohne `agent_update.enabled`), oder die Release hat keine Binary für OS und Architektur des Hosts |
| `rejected_busy` | ein anderer Lauf ist offen |
| `precheck_repo_unreachable` | der Download scheitert |
| `failed_verification` | Hash oder Grösse falsch; der Probelauf der neuen Binary scheitert; oder die neue Version erreicht binnen 10 min keine freigegebene Verbindung (hängt sie, greift nach 15 min der Update-Wächter, [ADR-0098](../docs/adr/0098-update-guard-rolls-back-a-hung-new-agent.md)), und der Agent ist auf die alte zurückgesprungen |
| `failed_package_manager` | Schreiben, Markierung, Start des Update-Wächters oder Tausch der Binary scheitert |
| `timeout` | nach der Phase `rebooting` meldet sich binnen 30 min kein Agent |

Ausser `ok` und `rejected_busy` setzen alle `problem`. Fristen: Einmal-Token für den Download 15 min, Bestätigung
durch die neue Version 10 min, Warten der Leitstelle 30 min (10.4). Unter Windows gilt dasselbe (10.4,
[ADR-0084](../docs/adr/0084-windows-self-update-without-code-signing.md)).

### 7.7 Freier Platz und beobachtete Ordner

Nach jeder Prüfung misst der Agent den freien Platz der Volumes des Hosts und die Grösse der Ordner, die `agent.yaml`
unter `storage` nennt (9)
([ADR-0237](../docs/adr/0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md)). Er liest im Hintergrund,
immer nur eine Messung auf einmal und höchstens fünf Minuten lang; keine Prüfung und kein Install wartet darauf. Die
Messung löscht nichts; alte Dateien gehen nur per Knopf, wo der Eintrag des Ordners es erlaubt (unten).

- **Volumes:** ohne Eintrag `system` (`/` oder das Systemlaufwerk), `boot`, wo `/boot` ein eigenes Volume ist, und unter
  Windows `drive-<buchstabe>` für jedes weitere lokale feste Laufwerk. Andere brauchen einen Eintrag.
- **Schwelle:** `low_mb`; ohne sie 10 % des Volumes, aber nicht mehr als 5 GiB und nicht weniger, als der Agent vor einem
  Install verlangt (2 GiB auf dem Systemlaufwerk von Windows, 100 MiB auf `/boot`).
- **Ordner** werden mit ihren Unterordnern gelesen. In Links, Junctions und andere Volumes, die darin eingehängt sind,
  geht der Agent nicht. `files` grenzt auf Namen ein, die zu einem Muster passen; `older_than_days` sagt, was als alt
  zählt, nach der letzten Änderung.
- **Alte Dateien löschen** (Windows): Mit `remove_old: true` erlaubt der Eintrag eines Ordners einem Auftrag mit Verb
  `remove` und Umfang `old_files:<id>`, seine alten Dateien zu löschen, die zu `files` passen, auf demselben Weg durch den
  Ordner; Ordner bleiben
  ([ADR-0248](../docs/adr/0248-old-files-of-a-watched-folder-are-deleted-by-button-where-agent-yaml-allows-it.md)). Die
  Messung markiert den Ordner `removable`, wo der Agent mit Administratorrechten läuft, und die Leitstelle bietet den
  Befehl `remove_old_files:<id>` an, solange die Messung alte Dateien zählt. Das Installationsfenster gilt, ausserhalb mit
  einem Grund; Mindestabstand, Burst und ein Backup davor gelten nicht. Das Ergebnis zählt, was gelöscht wurde und was
  blieb (offen oder nicht löschbar); das Protokoll des Laufs auf dem Host nennt die Dateien. Mit zusätzlich
  `auto_remove: true` markiert die Messung den Ordner `auto`, und die Leitstelle startet diesen Lauf selbst, `by: auto`,
  einmal am Tag im Installationsfenster, das der Agent meldet, solange die Messung alte Dateien zählt
  ([ADR-0250](../docs/adr/0250-the-hub-deletes-old-files-of-a-watched-folder-once-a-day-where-agent-yaml-asks-for-it.md)).
- Ein Netzwerk-Dateisystem wird nie berührt: Die Mount-Tabelle (Linux) oder die Art des Laufwerks (Windows) sagt es
  vorher.

| Code | Für | Bedeutung |
|---|---|---|
| `ok` | beide | genug freier Platz; höchstens `max_mb` |
| `low` | Volume | weniger freier Platz als die Schwelle |
| `over_limit` | Ordner | über `max_mb`; ohne seine alten Dateien wäre er es nicht, oder es ist kein Alter gesetzt |
| `over_limit_recent` | Ordner | über `max_mb` auch ohne seine alten Dateien: sie zu löschen hilft nicht |
| `unknown` | beide | nicht gemessen, mit Grund |

Gründe: `missing` (kein solcher Ordner), `link` (der Pfad führt über einen Link oder eine Junction; das Ziel nennen),
`not_local`, `not_mounted` (Volumes), `unreadable` und `timeout`. Ein nur zum Teil gelesener Ordner zählt mindestens, was
gefunden wurde: Über der Grenze gilt er als darüber und trägt den Grund, darunter ist er `unknown`.

Namen von Dateien und Unterordnern bleiben auf dem Host; die Leitstelle bekommt IDs, die Pfade und Namen aus
`agent.yaml`, Codes und Zahlen und behält die letzte Messung je Host (`<state_dir>/readings/<node>.json`), bis der Host
vergessen wird.

Nichts davon ist ein `problem` des Hosts: Ein Problem eines Kanarienvogels hält die Installs der späteren Ringe (10.3) und
das Agent-Release (10.4) auf, und ein grosser Log-Ordner ist dafür kein Grund. Wo der Platz einen Install wirklich
verhindert, endet der Lauf mit `precheck_disk_space` (7.3).
### 7.8 Container und genannte Dienste

Wo `agent.yaml` es unter `software` verlangt (9), meldet der Agent, welche Container und Dienste des Hosts laufen
([ADR-0288](../docs/adr/0288-hosts-report-which-containers-and-named-services-run.md)): den jetzigen Zustand, keinen
Verlauf.

- **Container** (`containers: true`, Linux): alle, die die Engine hat, auch gestoppte, ausser denen eines einzelnen
  `docker compose run`. Je Container der Name, Projekt und Dienst von Compose, die Image-Referenz, Zustand,
  Zustandsprüfung, seit wann, und ob seine Restart-Regel ihn startet.
- **Dienste** (`services`): Dienste von systemd, unter Windows Dienste nach Name oder Anzeigename. Je Dienst Name und
  Beschreibung, Zustand, seit wann (Linux) und ob er mit dem Host startet. Unter Linux findet ein Muster mit `*` die
  Units, die systemd geladen hat: die, die laufen, gescheitert sind oder mit dem Host starten. Ein ohne `*` genannter
  Dienst, den der Host nicht hat, ist `missing`.
- **Dienste eines Geräts** (`services` mit dem Treiber `pfsense`): die eigene Liste der Firewall, die sie dem
  Stellvertreter gibt ([ADR-0290](../docs/adr/0290-a-firewall-lists-its-own-services-through-the-proxy-agent.md)):
  Name, Beschreibung, ob der Dienst läuft und, wo die Firewall es sagt, ob er eingeschaltet ist. Der Agent schaut alle 5
  Minuten nach. Eine Liste, die fehlt oder über 15 Minuten alt ist, ist `services_unreadable`.
- **Nie gelesen:** Umgebung, Befehlszeile, Mounts, Ports, Netze und andere Labels.
- **Wann:** Der Agent schaut alle 60 s nach, solange er mit einer Leitstelle verbunden ist, die die Meldungen nimmt. Eine
  Änderung zählt, sobald zwei Blicke hintereinander übereinstimmen, jeder Eintrag für sich; ein Eintrag, bei dem das fünf
  Blicke lang nicht vorkommt, wird gemeldet, wie er ist. Er schickt, wenn sich etwas geändert hat, und nach jeder Prüfung
  die ganze Liste.
- **Hinter dem Allowlist-Proxy**
  ([ADR-0272](../docs/adr/0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md))
  sind nur laufende Container zu sehen, ohne Zustandsprüfung und Restart-Regel; die Meldung sagt es (`running_only`).

| Zustand | Bedeutung |
|---|---|
| `running`, `starting`, `stopping`, `paused` | wie die Engine oder die Dienstverwaltung sagt |
| `restarting` | von selbst beendet und wird wieder gestartet |
| `exited`, `created`, `dead` | ein Container, der beendet ist, nie startete oder sich nicht entfernen liess |
| `stopped`, `failed` | ein Dienst, der nicht läuft oder mit einem Fehler endete |
| `completed` | hat seine Arbeit getan und endete ohne Fehler: ein `oneshot`-Dienst, ein Container mit Restart-Regel `on-failure` |
| `skipped` | eine Bedingung der Unit ist auf diesem Host nicht erfüllt, darum hat systemd den Dienst nicht gestartet |
| `missing` | `agent.yaml` nennt den Dienst, und der Host hat ihn nicht |
| `unknown` | nichts davon |

Ein Eintrag ist **ausgefallen** (`down`), wenn er von selbst startet und nicht läuft, wenn er `missing` ist oder wenn die
Zustandsprüfung eines Containers `unhealthy` sagt. Eine Art, die sich nicht lesen liess, hat keine Einträge, sondern einen
Grund in `unread`: `no_engine`, `engine_unreachable`, `services_unreadable`.

Von sich aus ist nichts davon ein Problem des Hosts. Mit `software.problem: true` ist ein ausgefallener Eintrag eines, Code
`software_not_running`, solange der Host verbunden ist. Wie jedes Problem eines Hosts im ersten Ring hält es dann die
automatischen Installationen und Agent-Releases der späteren Ringe zurück (10.2, 10.4).

## 8. Home-Assistant-Entitäten

Die Entitäten legt die Integration `custom_components/vordr` an, die sich als freigegebener Client über `/v1/ha` mit
der Leitstelle verbindet ([ha-integration.de.md](ha-integration.de.md), Abschnitte 6 und 6a). Begründungen:
[ADR-0023](../docs/adr/0023-own-ha-integration.md) (Integration statt MQTT),
[ADR-0017](../docs/adr/0017-entity-ids-with-prefix.md) (Entitäts-IDs),
[ADR-0021](../docs/adr/0021-device-name-vordr-node.md) (Gerätename).

Entitäts-IDs setzt die Integration ausdrücklich (englisch, mit Präfix `vordr_`, damit sie nicht mit Entitäten anderer
Integrationen gleichen Hostnamens kollidieren); Anzeigenamen kommen aus den Übersetzungen und folgen der Systemsprache
von HA. `<id>` ist der Hostname mit `_` statt `-` und `.`. Den Zustand schiebt die Leitstelle als `HostView`. Was sie
nicht weiss, steht dort als `null`, und HA zeigt „unbekannt“ – nie eine Vermutung. Ohne Verbindung zur Leitstelle
sind alle Entitäten nicht verfügbar.

### 8.1 Gerät je Host

Name „Vördr <node>“, Kennung `("vordr", "host:<node>")`, Hersteller „Vördr“, Modell aus den Fakten (z. B.
„Debian 13 · lxc“), `sw_version` = Agent-Version, unter dem Hub-Gerät.

| Entität | Typ | Anzeigename | Inhalt | Gibt es nur, wenn |
|---|---|---|---|---|
| `update.vordr_<id>_system` | update | Systempakete | siehe 8.3 | der letzte Bericht eine Paketquelle nennt |
| `update.vordr_<id>_<app>` | update | Name der App | echte Versionen (installiert, verfügbar) | noch nicht gebaut; bis dahin ein Knopf je App (unten) |
| `update.vordr_<id>_agent` | update | Agent | Agent-Version gegen freigegebene Version; Installieren = `agent_update` (10.4) | die Leitstelle verteilt Agent-Releases |
| `update.vordr_<id>_containers` | update | Container-Images | veraltete und verwundbare Images, Neubauten per Knopf; an nur, solange der Knopf etwas nähme (11.5) | `packages.containers` am Host |
| `update.vordr_<id>_packages_<ort>` | update | Pakete <ort> | pip/npm-Pakete eines Orts; Installieren = alle Kandidaten, Dienst `vordr.update_package` = eines, `vordr.refresh_dependencies` = Abhängigkeiten mit Fund (11.4) | der Ort steht in `packages.update` und die Leitstelle hat OSV-Daten |
| `sensor.vordr_<id>_last_run` | sensor (enum) | Letzter Lauf | Phase oder Ergebniscode (7.3) des letzten Auftrags; Attribute `job_id`, `verb`, `scope`, `started`, `finished`, `reason`, `log_excerpt` | immer |
| `sensor.vordr_<id>_pending_updates` | sensor | Ausstehende Updates | Anzahl; unbekannt, wenn die Prüfung scheiterte; die Attribute `packages` (Name, Versionen, `security`, `major`, `held`; höchstens 30, nicht im Recorder), `held_release` (7.5) und `held_packages` (11.1) nennen, was gehalten wird, `older_beside` (11.1), was kein Update mehr ändert | der letzte Bericht eine Paketquelle nennt |
| `sensor.vordr_<id>_security_updates` | sensor | Sicherheitsupdates | Anzahl | wie oben |
| `sensor.vordr_<id>_last_report` | sensor (timestamp) | Letzte Meldung | Zeitpunkt des letzten `report` | immer |
| `sensor.vordr_<id>_hardware` | sensor | Hardware | Hersteller und Modell der Maschine, sonst ihr Prozessor; Attribute `vendor`, `model`, `cpu`, `memory` (Bytes), jedes nur, wenn bekannt ([ADR-0291](../docs/adr/0291-the-hardware-of-a-host-is-one-sensor-in-home-assistant.md)) | der Host meldet Hardware |
| `binary_sensor.vordr_<id>_reboot_required` | binary_sensor | Neustart nötig | an/aus; **unbekannt**, wenn kein Signal antwortete (`checked` leer, z. B. ein Agent, der nicht jeden Prozess lesen kann, 7.4); Attribute `reason`, `packages`, `checked`, `services` | immer |
| `binary_sensor.vordr_<id>_problem` | binary_sensor (problem) | Update-Problem | an bei `offline` (nach `offline_after_min`, Standard 10; nicht, solange der Host angekündigt hat, dass er schläft oder herunterfährt, siehe 11.1), Codes mit `problem` (7.3), `check_failed`, `stale`, `view_too_large` (12), `software_not_running` (7.8); Attribute `reason`, `reasons`, `next_step`, `check_failed_code` – Codes, die HA übersetzt (design/ha-integration.de.md, 6b) –, dazu `failed_install` (Auftrag, Umfang, Code, Zeiten, Auszug, Laufprotokoll), solange ein gescheiterter Install der Systempakete gemerkt ist (ADR-0124), nicht im Recorder | immer |
| `binary_sensor.vordr_<id>_online` | binary_sensor (connectivity) | Verbunden | Tunnel steht (sofort, ohne Karenz) | immer |
| `sensor.vordr_<id>_malicious_packages` | sensor | Schädliche Pakete | installierte pip/npm-Pakete, die OSV als Schadsoftware führt; Attribut `findings` (11.2) | der Agent schickt einen Paketbestand |
| `sensor.vordr_<id>_vulnerable_packages` | sensor | Verwundbare Pakete | Pakete mit bekannter Schwachstelle; Attribute `findings` (je Fund auch `reach` und `held_by`, ADR-0129), `waiting`, `locations`, `packages_total`. Die Listen (`findings`, `locations`, `undecided`, bei den veralteten Paketen `updates`) stehen nur im Zustand, nicht in der Historie (ADR-0101) | wie oben |
| `sensor.vordr_<id>_outdated_packages` | sensor | Veraltete Pakete | direkte pip/npm-Pakete mit neuerem Release; Attribut `updates` mit `latest` und `candidate` (11.3) | wie oben |
| `sensor.vordr_<id>_outdated_images` | sensor | Veraltete Images | Images, unter ihrem Tag neu gebaut oder mit neuerem Tag, auch die, die Handarbeit bleiben; Attribute `ready`, `installable`, `updates` (nicht in der Historie), `compared_at`, `min_age_days` (11.5) | `packages.containers` am Host |
| `sensor.vordr_<id>_software_not_running` | sensor | Software läuft nicht | wie viele Container und genannte Dienste ausgefallen sind (7.8); unbekannt, wenn keiner bekannt ist, sich aber etwas nicht lesen liess; Attribute `not_running` (Namen) und `software` (alle Einträge), beide nicht in der Historie, `read_at`, `unread`, `cut`, `running_only` | der Host schickt `software` |
| `sensor.vordr_<id>_free_<volume>` | sensor (data_size) | Freier Platz <pfad> | freier Platz eines Volumes (7.7); unbekannt, wenn nicht gemessen; Attribute `path`, `size_gib`, `low_gib`, `state`, `reason` | die letzten Messwerte nennen das Volume |
| `sensor.vordr_<id>_folder_<ordner>` | sensor (data_size) | Ordner <name> | Grösse eines beobachteten Ordners (7.7); unbekannt, wenn nicht gemessen; Attribute `path`, `pattern`, `max_mib`, `files`, `older_than_days`, `old_files`, `old_size_mib`, `oldest`, `state`, `reason` | die letzten Messwerte nennen den Ordner |
| `binary_sensor.vordr_<id>_storage` | binary_sensor (problem) | Speicherplatz | an, wenn ein Volume knapp oder ein Ordner über seiner Grenze ist; unbekannt, wenn das für keines gilt, aber etwas nicht gemessen wurde; Attribute `problems` und `unknown` mit ID, Code und Grund, `checked_at` | der Host schickt Messwerte |
| `button.vordr_<id>_check` | button | Jetzt prüfen | Befehl `check` | der Agent kann `check` |
| `button.vordr_<id>_install_security` | button | Sicherheitsupdates installieren | Befehl `install_security` | der Agent kann `install`, `security` ist erlaubt und nicht schon Standardumfang |
| `button.vordr_<id>_reboot` | button (restart) | Neu starten | Befehl `reboot`; Attribute `reboot_window`, `window_only`, `next_reboot` (10.2) | der Agent kann `reboot` und `reboot.allowed` |
| `button.vordr_<id>_install_app_<app>` | button | Name der App | Befehl `install_app:<app>` | die App steht in `apps` und `app:<app>` ist erlaubt |

Knöpfe entstehen nur für Verben, die der Agent im Hello angekündigt hat **und** die seine Richtlinie erlaubt. Eine
Richtlinie allein bietet nichts an, was die Agent-Version nicht kann. Hat ein Host noch keinen Bericht, werden die
Paket-Entitäten weder angelegt noch gelöscht (unentschieden); erst ein Bericht entscheidet.

### 8.2 Hub-Gerät

| Entität | Typ | Anzeigename | Inhalt |
|---|---|---|---|
| `binary_sensor.vordr_hub_online` | binary_sensor (connectivity) | Leitstelle | Last Will des Hubs |
| `sensor.vordr_hub_hosts_online` | sensor | Hosts verbunden | Anzahl |
| `sensor.vordr_hub_hosts_with_problem` | sensor | Hosts mit Problem | Anzahl; Attribut mit der Liste |
| `sensor.vordr_hub_hosts_with_updates` | sensor | Hosts mit Updates | Anzahl der Hosts mit System-Updates, veralteten Images oder pip/npm-Paketen; Attribute `hosts` (je Host die Arten über null) und `unknown` ([ADR-0188](../docs/adr/0188-the-hub-device-counts-the-hosts-with-updates-and-a-reboot-due.md)) |
| `sensor.vordr_hub_hosts_with_security_updates` | sensor | Hosts mit Sicherheitsupdates | Anzahl; Attribute `hosts`, `unknown` |
| `sensor.vordr_hub_hosts_needing_reboot` | sensor | Hosts mit fälligem Neustart | Anzahl; Attribut `hosts` (mit `since`) |
| `sensor.vordr_hub_pending_approvals` | sensor | Wartende Freigaben | Anzahl; Attribut mit Namen und Fingerprints |
| `sensor.vordr_hub_vulnerability_data` | sensor (timestamp) | Schwachstellendaten | wann die Leitstelle ihre OSV-Daten zuletzt geholt hat (das älteste Ökosystem); je Ökosystem Zustand `ok`, `stale`, `missing` und Fehlercode (11.2) |

### 8.3 Die Entität „Systempakete“

Eine `update`-Entität erwartet zwei Versionen; für eine Paketmenge gibt es keine einzelne. Darum:

- `installed_version`: das Betriebssystem, z. B. `Debian GNU/Linux 13 (trixie)`: so, wie das Hello es nennt, oder wie
  die letzte Prüfung es nennt, wo eine Quelle das tut, etwa eine Proxy-Instanz für ihr Gerät
  ([ADR-0210](../docs/adr/0210-the-hub-takes-the-system-from-each-check.md)).
- `latest_version`: gleich `installed_version`, wenn nichts aussteht oder der Install-Knopf nichts davon nähme, sonst
  z. B. `12 ausstehend (3 Sicherheit) · 3f9a2c1b`; `null` (unbekannt), wenn die Prüfung scheiterte. Geprüft: HA
  vergleicht zuerst auf Gleichheit; zwei verschiedene Freitexte kann AwesomeVersion nicht vergleichen, dann gilt
  die Entität als `on`.
- **„Überspringen“ in HA gilt nur, bis sich die Menge ändert**
  ([ADR-0274](../docs/adr/0274-the-version-of-an-update-entity-names-what-its-button-would-take.md),
  seit Integration 0.68.0). HA merkt sich das Überspringen als Text von `latest_version`, und die Anzahlen allein
  sind für eine andere, gleich grosse Menge dieselben. Darum benennt die Leitstelle in `installable_id` die Menge,
  die der Install-Knopf nähme: 8 Hexziffern eines Hashs über jeden Namen und jede Zielversion, aus dem ganzen
  Bericht, nicht aus der für die Sicht gekürzten Liste. Die Integration hängt sie an. Dasselbe gilt für
  pip/npm-Orte (11.4) und Container-Images (11.5), dort über den Digest des Neubaus, denn ein Neubau behält sein
  Tag. Eine ältere Leitstelle schickt sie nicht; dann stehen die Anzahlen allein.
- **`on` nur, wenn Vördr etwas installieren würde** ([ADR-0106](../docs/adr/0106-update-entity-on-only-when-vordr-would-install.md),
  seit Leitstelle 0.22.0 und Integration 0.20.0):
  - Die Leitstelle meldet je Host `installable`: so viele ausstehende Updates nähme der Install-Knopf nach der
    Richtlinie des Hosts. Mit Standardumfang `all` alle, mit `programs` die von winget, mit `security` oder nur dem
    Knopf für Sicherheitsupdates die Sicherheitsupdates, ohne beides keine.
  - Ist es 0, ist die Entität `off`. Ein Host, dessen Richtlinie nur `security` erlaubt, zeigt seine übrigen Updates
    dann nur noch in den Sensoren und der Zusammenfassung.
  - Häufen sie sich, meldet `stale` (aus `pending_since`, alle ausstehenden Updates) das Problem nach
    `stale_after_days` weiterhin.
  - Eine ältere Leitstelle schickt das Feld nicht; dann gilt die alte Regel.
- `release_summary`: die ersten Pakete mit alter → neuer Version (HA erlaubt höchstens 255 Zeichen).
- `in_progress` und `update_percentage` während eines Laufs, Fortschritt aus `APT::Status-Fd`.
- Install-Knopf: Auftrag `install` mit `install.default_scope` des Hosts.

### 8.4 Befehle und Schwellen

Befehle kommen als `command` über `/v1/ha` ([ha-integration.de.md](ha-integration.de.md), Abschnitt 5): `check`, `install`
(Standardumfang), `install_security`, `install_app:<id>`, `remove_dotnet:<paket>`,
`remove_older:<winget-paket>/<version>`, `remove_runner:<schlüssel>`, `remove_old_files:<ordner>`, `reboot`, `agent_update`, dazu die Befehle für pip/npm-Orte und
Container-Images (11.4, 11.5). Die Leitstelle prüft jeden gegen die Verben und die gemeldete Richtlinie des Hosts und
gegen die Rolle des Clients (12), bevor sie einen Auftrag signiert; der Agent prüft trotzdem selbst.

In Home Assistant geht ein Befehl, den ein angemeldeter Benutzer anstösst, nur hinaus, wenn dieser Benutzer
Administrator ist; `check` steht allen offen, und eine Automation, die ohne Benutzer läuft, wird angenommen
(ha-integration.de.md 4, [ADR-0279](../docs/adr/0279-what-changes-a-host-needs-an-administrator-of-home-assistant.md)).

Übernommen aus dem Vorbild-Projekt: Entitäten entstehen und verschwinden nur auf eine vollständige Sicht hin, und
„noch nicht entschieden“ ist etwas anderes als „soll nicht existieren“ (Tri-State, ha-integration.de.md 6a).

`hub.yaml` dazu: `stale_after_days` (Standard 7), `offline_after_min` (Standard 10), `reboot_pending_after_days`
(Standard 7), `no_report_after_hours` (Standard 26). Einen `mqtt`-Abschnitt lehnt `check-config` ab: MQTT gibt es seit
Leitstelle 0.6 nicht mehr ([ADR-0026](../docs/adr/0026-remove-mqtt.md)).

### 8.5 Auf der HA-Seite

- Alle `update`-Entitäten erscheinen ohne weiteres Zutun unter *Einstellungen → Updates*.
- Je Host-Problem ein Reparaturhinweis und das Ereignis `vordr_problem` für Automationen (ha-integration.de.md 6a).
- Die übrigen `update`-Entitäten (Home Assistant selbst, Apps, HACS, Firmware) unter den Regeln von Vördr: Die
  Integration plant sie mit erlaubten Arten, Fenster, Mindestalter und Hauptversionen von Hand und installiert, sobald
  eingeschaltet, was bereit ist: eines nach dem anderen mit Core, OS und Supervisor zuletzt, jedes mit Backup, an
  seiner Version geprüft, ein Fehlschlag als Reparaturhinweis festgehalten (ha-integration.de.md 6c).
- Blueprints für Benachrichtigungen liegen in `blueprints/automation/vordr/`: ein Host-Problem, ein gescheiterter
  Lauf, ein Neustart-Angebot mit Knopf in der Benachrichtigung und eine Leitstelle, die nicht erreichbar ist
  ([ADR-0173](../docs/adr/0173-notifications-are-shipped-as-blueprints-the-user-imports.md), ha-integration.de.md 6f).
- Noch nicht gebaut: ein Blueprint, der alle übrigen `update`-Entitäten (aus Integrationen) auf „hängt seit N Tagen“
  prüft. Damit gälte 7.5 auch für Geräte ohne Agent.

## 9. Lokale Richtlinie

Beispiel `/etc/vordr/agent.yaml` (Windows: `%ProgramData%\vordr\agent.yaml`):

```yaml
node: example-host                  # Standard: Hostname
hub:
  url: wss://vordr-hub.example/v1/tunnel
  public_key: "<base64>"            # Hub-Schlüssel; Aufträge ohne gültige Signatur werden abgelehnt
  ca_file: /etc/vordr/hub-ca.pem    # optional: nur diesen CAs trauen statt den System-Wurzeln (interne PKI)
install:
  allowed_scopes: [security, all]   # app:<id> ist erlaubt, wenn die App unter apps steht; programs unter Windows (11.1);
                                    # image:<projekt>/<dienst> ("*" erlaubt) für Compose-Dienste (11.5, ADR-0119)
  default_scope: security           # Install-Knopf der Entität "Systempakete"
  auto: hub                         # off | hub (siehe 10.3; local noch nicht gebaut)
  window: {days: [mon, tue, wed, thu, fri, sat, sun], start: "02:00", end: "05:00"}
  min_interval_h: 6
  burst: 1                          # Läufe hintereinander, bevor der Abstand gilt, 1 bis 10 (10.2, ADR-0230)
  timeout_min: 60
  hold:                             # Windows: winget-Pakete, die kein Install nimmt (11.1, ADR-0229)
    - {source: winget-package, package: Example.BackupClient, reason: "ihr Server bleibt auf 2.x"}
  msix_in_user_session: false       # Windows: MSIX-Pakete als angemeldeter Benutzer aktualisieren (11.1, ADR-0276)
reboot:
  allowed: false
  window: {days: [sun], start: "03:00", end: "04:00"}
  window_only: false                # true: ein Grund öffnet das Neustart-Fenster nicht (ADR-0154)
  idle_check: [/usr/local/sbin/vordr-idle-check]   # freiwillig: Exit 0 = frei, sonst kein Neustart (ADR-0155)
agent_update:
  enabled: true
  public_key: "<base64>"            # Betreiber-Schlüssel
apps:
  - id: gitlab
    name: GitLab
    source: apt-package
    package: gitlab-ce
guest_backup:                       # nur auf dem Hypervisor (10.2, ADR-0096)
  storage: pbs                      # ein Proxmox-Backup-Server-Speicher dieses Hosts (/etc/pve/storage.cfg)
  timeout_min: 60                   # je Backup; 5 bis 240
storage:                            # was ausser / und /boot bzw. den festen Laufwerken gemessen wird (7.7, ADR-0237)
  volumes:
    - {id: data, path: /srv, low_mb: 20480}
  folders:
    - {id: web-logs, name: Webserver-Logs, path: /var/log/nginx, files: "*.log*", max_mb: 1024, older_than_days: 7}
software:                           # welche Container und Dienste laufen (7.8, ADR-0288); ohne Angabe nichts
  containers: true
  services: [shop, "worker@*"]
  problem: false                    # true: was ausfällt, ist ein Problem des Hosts
```

Fenster gelten in der Ortszeit des Hosts. Fehlt ein Schlüssel, gilt der strengere Wert: kein Neustart, kein
automatisches Installieren, nur `check`. `vordr-agent check-config` prüft die Datei, bevor der Dienst sie übernimmt
([ADR-0006](../docs/adr/0006-local-policy-decides.md)). Es lehnt auch ab, was die Leitstelle aus dem Hello weglassen
würde: mehr als 64 Apps, einen App-Namen über 255 Bytes oder mit einem Steuerzeichen, mehr als 128 Einträge in
`install.allowed_scopes`, mehr als 64 Einträge in den Tagen eines Fensters (6.2,
[ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)).

Bei `storage` lehnt es ab, was sich nicht messen liesse oder in die Irre führte
([ADR-0237](../docs/adr/0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md)): mehr als 32 Volumes oder
Ordner, eine doppelte ID, einen Pfad, der nicht absolut ist, `/` oder ein Laufwerk selbst ist, über einen Link oder eine
Junction führt oder nicht auf einer lokalen Platte liegt; unter Linux `/tmp` und `/var/tmp`, weil der Dienst eigene hat
(`PrivateTmp`); und den Abschnitt zusammen mit `target`. Einen Ordner, den es noch nicht gibt, nennt es nur.
`remove_old` lehnt es ohne `older_than_days` und unter Linux ab
([ADR-0248](../docs/adr/0248-old-files-of-a-watched-folder-are-deleted-by-button-where-agent-yaml-allows-it.md)),
`auto_remove` ohne `remove_old` oder ohne `install.window`
([ADR-0250](../docs/adr/0250-the-hub-deletes-old-files-of-a-watched-folder-once-a-day-where-agent-yaml-asks-for-it.md)).

Bei `software` lehnt es `containers` ausserhalb von Linux ab, einen Eintrag, der jeden Dienst nennt, unter Linux einen,
der keine Dienst-Unit ist, und `problem` ohne etwas, wonach geschaut wird. Für ein Gerät (`target`) lehnt es `services`
ab, ausser sein Treiber ist `pfsense` (7.8), und `containers`, ausser sie werden über den Allowlist-Proxy gelesen; dort lehnt es `problem` ab, weil ein beendeter
Container nicht zu sehen ist
([ADR-0288](../docs/adr/0288-hosts-report-which-containers-and-named-services-run.md)).

## 10. Abläufe

### 10.1 Anmeldung und Freigabe

1. Beim ersten Start erzeugt der Agent seine Identität, verbindet sich, prüft die Signatur der Leitstelle auf der
   Challenge gegen `hub.public_key` (6.2), signiert die Challenge und schickt `hello`.
2. Der Hub legt den Host als `pending_approval` an; HA zeigt ihn unter „Wartende Freigaben“ mit Fingerprint.
3. Freigegeben wird am Hub: `vordr-hub approve <node> --fingerprint <fp>`, nach Abgleich mit
   `vordr-agent identity` am Host ([ADR-0010](../docs/adr/0010-administration-only-local.md)). Wo `hub.yaml`
   `ha_approves_hosts` setzt (Standard `false`), darf auch ein Home-Assistant-Client mit Rolle `admin` einen wartenden
   Host freigeben (`approve_host`, [ha-integration.de.md](ha-integration.de.md), Abschnitt 5): aus dem
   Reparaturhinweis des Hosts mit dem Fingerprint, den `vordr-agent identity` ausgegeben hat, oder in „Host
   hinzufügen“ gleich nach der Installation mit dem Fingerprint, der über die SSH-Verbindung gelesen wurde, deren
   Host-Schlüssel die Person bestätigt hat. Der Hub gibt nur einen Knoten frei, der wartet, mit dem Fingerprint, den er
   für dessen Schlüssel führt, entschieden unter der Sperre des Registers; ein abgelehnter Host bleibt abgelehnt. Das
   Ereignisprotokoll nennt den Client (`approve`, `approve_refused` mit seinem Code). Ablehnen und Vergessen bleiben am
   Hub ([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
4. Erst danach entstehen die HA-Entitäten, und der Hub nimmt Meldungen an. Bis dahin nimmt er vom Host nichts als
   den Heartbeat (6.2, [ADR-0277](../docs/adr/0277-a-host-speaks-only-for-itself-and-a-waiting-host-for-nothing.md)).

Vor Schritt 1 kommt der Agent auf den Host. Unter Linux erledigt das `vordr-agent install` allein aus der Binary
([ADR-0169](../docs/adr/0169-the-linux-agent-installs-itself-from-one-binary-and-one-command.md)); der Befehl ist dafür
gemacht, unbeaufsichtigt zu laufen, zum Beispiel über SSH:

- Er schreibt aus seinen Flags eine minimale `agent.yaml`: `node` (Vorgabe: der Hostname in Kleinbuchstaben),
  `hub.url`, `hub.public_key`, `hub.ca_file` falls angegeben, und mit `--operator-key` den Abschnitt `agent_update`
  (eingeschaltet, mit dem Schlüssel und dem Ersatzschlüssel falls angegeben). Alles andere behält die strenge Vorgabe
  (Abschnitt 9): nur prüfen, nichts installieren, kein Neustart. Die Richtlinie zu erweitern bleibt die Änderung des
  Betreibers an der `agent.yaml` auf dem Host.
- Zuerst prüft er, und bis dahin ändert er nichts: die Befehlszeile, Linux, root, systemd, `apt-get`, die erzeugte
  `agent.yaml` wie `check-config` (jedes Problem nennt sein Flag), eine `--ca-file`, die nur root ändern kann (die
  Datei und jeder Ordner darüber gehören root und sind für andere nicht beschreibbar; sonst `ca_file_unsafe`, mit
  `/etc/vordr/hub-ca.pem` als Ort), eine installierte `agent.yaml`, die abweicht (nur mit
  `--replace-config "<grund>"` ersetzt), die laufende Binary und die Leitstelle mit den Stufen von `hub-check`.
- Dann schreibt er `install-agent.sh`, beide Units und `rollback.sh`, die die Binary mitbringt, mit der erzeugten
  `agent.yaml` in einen privaten Ordner unter `/run` (nie `$TMPDIR`; `/run` muss root gehören und für andere nicht
  beschreibbar sein, sonst `temp_dir_unsafe`) und führt das Skript von dort mit der laufenden Binary aus. Das Skript
  bekommt eine feste Umgebung (`PATH` aus den Ordnern des Systems, `LANG=C`; nichts vom Aufrufer wie `BASH_ENV` oder
  `SHELLOPTS`), und seine Ausgabe läuft weiter, auch wenn der Leser weg ist. Der Ordner wird danach in jedem Fall
  entfernt.
- SIGINT, SIGTERM oder SIGHUP beenden `install` nicht ohne Ergebnis: Vor dem Skript hört es auf und lehnt ab; während
  das Skript läuft, reicht es das Signal weiter, das Skript endet, sobald sein laufender Befehl zu Ende ist, und
  `install` meldet `interrupted`, als abgelehnt (2), wenn das Skript noch nichts geändert hatte, sonst als gescheitert
  (1).
- Ergebnis: Exit 0 installiert, 2 abgelehnt ohne Änderung, 1 gescheitert nach der ersten Änderung; `install-agent.sh`
  selbst antwortet mit denselben Codes, auch wenn ein Befehl unerwartet scheitert oder ein Signal es beendet. Die
  letzte Zeile ist für Programme: `result=installed node=<node> fingerprint=<hex>`, `result=refused code=<code>`
  (bei `hub_unreachable` mit `stage=<stufe>`) oder `result=failed code=<code>`. Darüber steht der Freigabe-Befehl für
  die Leitstelle.
- Unter Windows macht das weiter `install-service` (11.1); `install` verweist darauf.

### 10.2 Installationslauf (apt)

1. Auftrag prüfen: Signatur, Host, Ablauf, Wiederholung. Sonst `rejected_invalid_job`.
2. Richtlinie prüfen: Umfang, Fenster, Mindestabstand. Sonst `rejected_*`.
3. Eigene Sperre nehmen; ist die Sperre des Paketmanagers belegt: `rejected_busy`.
4. Vorbedingungen: freier Platz, `dpkg --audit` leer, `apt-get update --error-on=any` erfolgreich.
5. Probelauf (`apt-get -s`), daraus der Plan. Würde er Pakete entfernen: `precheck_would_remove_packages`.
   Ausgenommen sind Pakete, die ein Paket desselben Laufs ausdrücklich ersetzt. Das neue Paket erklärt dafür
   `Replaces` und zusätzlich `Breaks` oder `Conflicts` auf das alte (Debian Policy 7.6.2). So benennen Distributionen
   Pakete um oder teilen sie auf. Beispiel: Raspberry Pi OS ersetzte 2026 `pcmanfm` durch `pcmanfm-pi`; ohne diese Ausnahme
   blieben auf einem Pi deshalb Hunderte Updates liegen ([ADR-0042](../docs/adr/0042-replaced-packages-are-no-removal.md)).
   Ebenfalls ausgenommen ist eine alte Bibliothek, die der Lauf zurücklässt, wenn eine Bibliothek auf einen neuen
   Soname wechselt: Sie wurde automatisch installiert, ein Paket des Laufs stammt aus demselben Quellpaket, und jedes
   installierte Paket, das von ihr abhängt, wechselt im selben Lauf auf eine Fassung ohne sie
   ([ADR-0146](../docs/adr/0146-an-old-library-the-run-supersedes-is-no-removal.md)).
   - Der Lauf nennt solche Ersetzungen in der Zusammenfassung (`replaced`).
   - Können `apt-cache`, `apt-mark` oder `dpkg-query` nichts dazu sagen, zählt jede Entfernung als echte.
   - Beim Umfang `all` `full-upgrade`, ausser `install.mode` sagt `upgrade`
     ([ADR-0076](../docs/adr/0076-full-upgrade-by-default.md)).
   - Bei `scope=security` nur Pakete, deren Kandidat aus einer Sicherheitsquelle stammt
     (`apt-get install --only-upgrade` mit den Namen aus dem eigenen Probelauf). Ihr Plan darf nur ändern, was aus
     einem Sicherheitsarchiv oder aus der Release des Hosts selbst kommt, wie unattended-upgrades
     ([ADR-0116](../docs/adr/0116-security-runs-stay-within-security-archives-and-the-release.md)).
     - Release des Hosts: Label `Debian` oder `Ubuntu`, Suite ohne Bindestrich, Version gleich `VERSION_ID` aus
       `/etc/os-release` oder eine Zwischenversion davon (`12.15` auf Debian 12). Ist die Release unbekannt, zählen
       nur die Sicherheitsarchive.
     - Nicht aus `-updates`, `-backports`, `-proposed`, einer anderen Release oder einem Hersteller-Repo, auch wenn
       dessen Suite `stable` heisst.
     - Erst alle zusammen. Reicht dieser Plan weiter, einzeln in der Reihenfolge des Probelaufs: Ein Update bleibt,
       wenn der Plan mit den bisher behaltenen und ihm innerhalb bleibt.
     - Zurückgehaltene bleiben ausstehend. Das Ergebnis ist `ok`, und `detail` nennt sie mit dem, was sie bräuchten.
       Hält der Lauf alles zurück, lädt er nichts und schreibt kein Journal. Läuft die Zeit beim Auswählen ab, endet
       er mit `timeout`.
6. Herunterladen (`apt-get -d`), dann das Laufjournal schreiben (`/var/lib/vordr/run.json`), bevor ein Paket
   angefasst wird. Der Download füllt nur den Paket-Cache. Scheitert er (Spiegel nicht erreichbar, apt belegt), hat der
   Lauf nichts geändert, schreibt kein Journal und zählt nicht für `install.min_interval_h`. Ein Aussetzer des Spiegels
   kostet so nicht das ganze Fenster. Unter Windows Update laufen Download und Installation in einem Skript, dort steht das
   Journal weiter davor.
7. Ausführen mit `DEBIAN_FRONTEND=noninteractive` und `--force-confold`, Fortschritt über `APT::Status-Fd`.
8. Nachprüfen: ausstehende Updates im Umfang, `dpkg --audit`, Neustartbedarf.
9. Ergebniscode melden, Journal schliessen.

**Backup-Prüfung vor dem Lauf (Leitstelle, optional):** Hat `hub.yaml` einen Abschnitt `backup`, fragt die
Leitstelle vor jedem `install` den Backup-Server nach dem letzten Backup der Gruppe des Hosts (erste Umsetzung:
Proxmox Backup Server, PBS; eigenes
Lese-Token, nur `DatastoreAudit`, Zertifikat per Fingerprint gepinnt). Ist es älter als `max_age_hours` (Standard 26),
fehlt es, antwortet PBS nicht (ein Abruf jünger als 30 min zählt noch) oder nennt `hub.yaml` keine Gruppe, lehnt sie
mit `backup_stale`, `backup_missing`, `backup_unreachable` bzw. `backup_unmapped` ab, bevor ein Auftrag hinausgeht.
Hosts ohne Backup stehen ausdrücklich mit Grund drin (`without`). Prüfen statt Zeitplan: ein gescheitertes oder
verspätetes Backup hält die Installation an. HA zeigt je Host den Sensor „Letztes Backup“ und die Ablehnung als
Fehler mit Alter und Grenze ([ADR-0030](../docs/adr/0030-backup-required.md)).

**Konfigurationssicherung statt PBS (Appliances):** Ein Eintrag `config_backup: true` statt `group` oder `without`
gilt für eine Appliance hinter einem Stellvertreter. Die Leitstelle nimmt dann das Alter aus dem Fakt
`config_backup_at`, den der Agent in seinem letzten Bericht unter der Quelle `config-backup` meldet. PBS fragt sie dafür
nicht. Es gelten dieselbe Grenze und dieselben Codes `backup_stale` und `backup_missing`. Der Sensor „Letztes Backup“
zeigt diese Sicherung ([ADR-0090](../docs/adr/0090-appliance-installs-need-a-fresh-config-backup.md),
[Stellvertreter 4.4](proxy-agent.de.md#44-konfigurationssicherung-adr-0090)).

**Backup direkt vor dem Install (Leitstelle und Agent des Hypervisors; erste Umsetzung: Proxmox VE mit PBS):** Mit
`backup.before_install.hypervisor: <node>` bekommt jeder Gast mit einer Gruppe `vm/<id>` oder `ct/<id>` vor jedem
Install ein frisches Backup; Gruppen `host/` und `without` bleiben bei der Altersprüfung
([ADR-0096](../docs/adr/0096-fresh-backup-right-before-the-install.md)). Ein Gast, der auf einem anderen Hypervisor
läuft, nennt ihn in seinem Eintrag (`guests[].hypervisor: <node>`); „der Hypervisor“ ist im Folgenden der des Gastes
([ADR-0293](../docs/adr/0293-each-guest-names-its-hypervisor-and-only-a-running-guest-is-backed-up.md)).

- **Vor dem Lauf:** Das Alter des letzten Backups hält einen solchen Gast nicht mehr auf. Die Leitstelle lehnt aber ab,
  wenn PBS nicht antwortet (`backup_unreachable`) oder der Agent des Hypervisors das Backup nicht machen kann, mit
  einem Code je Zustand
  ([ADR-0199](../docs/adr/0199-the-backup-gate-names-the-hypervisors-state-and-waits-for-its-restart.md)): der
  Leitstelle unbekannt (`backup_host_unknown`), nicht freigegeben (`backup_host_not_approved`), ohne das Verb `backup`
  (`backup_host_no_guest_backup`) oder nicht verbunden (`backup_host_offline`). Ein Hypervisor, der nur weg ist, weil
  ein Lauf der Leitstelle ihn neu startet (Agent-Update, Neustart: sein Agent hat die Phase `rebooting` gemeldet), gilt
  als da: Der Lauf des Installs wartet auf diesen Lauf und auf den ersten Bericht des Agents, bevor er das Backup
  anfordert.
- **Lauf:** Der Install-Lauf beginnt in der Phase `backing_up`, mit seiner endgültigen `job_id`. Die Leitstelle
  schickt dem Hypervisor den signierten Auftrag `backup` mit dem Gast und wartet auf das Ergebnis. Danach fragt sie
  PBS mit dem Lese-Token, ob die Gruppe ein Backup hat, das nicht älter ist als der Moment des Auftrags (1 min
  Uhrabweichung). Erst dann geht der Install mit derselben `job_id` hinaus.
- **Erneut entscheiden:** Das Warten auf das Backup kann dauern: andere Gäste werden vorher gesichert, das Backup
  selbst braucht Minuten. Zwei Mal prüft die Leitstelle deshalb erneut, was sie beim Start geprüft hat (Fenster nach
  [ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md), Mindestabstand nach
  [ADR-0110](../docs/adr/0110-the-hub-checks-the-minimum-interval-before-the-backup.md)): wenn das Backup an der Reihe
  ist, und bevor der Install hinausgeht.
  - Ein Install aus HA ohne Grund bekommt dann den Grund des Knopfs, wenn das Fenster inzwischen zu ist.
  - Jeder andere Install ohne Grund endet mit `rejected_outside_window`, ohne dass er gesendet wird. Ebenso einer, den
    der Mindestabstand aufhält (`rejected_rate_limited`).
  - Schliesst das Fenster vor dem Backup, wird nichts gesichert.
- **Wiederverwenden:** Ist das letzte Backup des Gastes jünger als 15 min (der geplante Job lief eben, derselbe Install
  wird wiederholt), nimmt die Leitstelle dieses.
- **Eins nach dem anderen:** Es läuft immer nur ein Backup. Der Agent führt einen Auftrag zur Zeit aus, und vzdump hat
  eine Sperre je Host. Läuft auf dem Hypervisor ein eigener Lauf, wartet das Backup. Es wartet auch, solange der
  Hypervisor verbunden ist und noch nicht berichtet hat: Sein Agent macht die Prüfung nach dem Start und hält dabei
  seine Sperre (höchstens 10 min). Ein `rejected_busy` (eine eigene Prüfung oder ihr Inventar) wird mit Pausen von 5 s
  bis 30 s erneut gefragt, bis zu 2 min lang
  ([ADR-0147](../docs/adr/0147-a-backup-waits-for-a-hypervisor-busy-with-a-check-of-its-own.md)). Befehle an den
  Hypervisor warten, solange er sichert (Warteschlange 10.3).
- **Kein Lauf des Hypervisors:** Sein „Letzter Lauf“ in HA bleibt sein eigener. Das Ergebnis steht im Lauf des Gastes
  und im Ereignisprotokoll (`install_awaits_backup`, `job_sent` mit `guest`, `for`, `for_job`, `pre_install_backup`).
- **Scheitert es** (vzdump, PBS hat das Backup nicht, Hypervisor weg, mehr als 5 h Wartezeit), endet der Lauf mit
  `failed_backup` und dem Grund im Detail. Installiert wurde nichts.
- **Agent des Hypervisors** (`guest_backup` in der `agent.yaml`, Kapitel 9):
  - Er bietet `backup` nur unter Linux als root an, mit `vzdump` und einem `pbs:`-Speicher in `/etc/pve/storage.cfg`.
    `check-config` prüft den Speicher.
  - Er sichert nur Gäste dieses Hosts (Konfigurationsdatei unter `/etc/pve/lxc` bzw. `/etc/pve/qemu-server`) und
    jeden höchstens einmal in 10 min (`rejected_rate_limited`).
  - Er sichert nur einen laufenden Gast (`pvesh`, `status/current`). Der Gast, der installiert, läuft; ein gestoppter
    ist also eine Kopie, die nach einem Umzug liegen blieb. Der Auftrag endet dann mit `failed_backup`, ebenso einer,
    dessen Zustand Proxmox nicht nennt
    ([ADR-0293](../docs/adr/0293-each-guest-names-its-hypervisor-and-only-a-running-guest-is-backed-up.md)).
  - Aufruf: `vzdump <id> --storage <speicher> --mode snapshot --remove 0 --lockwait <timeout_min/2>
    --notes-template "vordr: before install, job <job_id>"`. Snapshot-Modus fällt bei Speichern ohne Snapshots von
    selbst auf Suspend zurück, nie auf Stop. `--remove 0`: Vördr löscht nie ein Backup; die Aufbewahrung regeln die
    Prune-Jobs von PBS.
  - **Umask 022** wie beim Scheduler von Proxmox: Der Agent startet `vzdump` über eine feste `sh`-Zeile
    (`umask 022 && exec "$0" "$@"`; die Argumente werden nie Teil des Skripts). Die Unit des Agenten hat `UMask=0077`,
    und `vzdump` legt sein Temp-Verzeichnis und darin die `pct.conf` mit der geerbten Umask an. Bei unprivilegierten
    Containern liest `proxmox-backup-client` sie als gemappter root (uid 100000). Unter 0077 scheitert das mit
    „Permission denied“.
  - Er hält seine Sperre wie ein Install. Ein Backup bricht nicht ab, wenn der Agent stoppt; das Protokoll liegt unter
    `<state_dir>/runs/<job>.log`, und ein gescheitertes Backup nennt diesen Pfad im Detail.
- **Neustart der Leitstelle:** Ein Lauf, der beim Neustart noch in `backing_up` steht, endet mit `interrupted`. Der
  Auftrag ging nie hinaus.

`vordr-hub backup <node>` zeigt die Entscheidung mit „a fresh backup by <hypervisor> before the install“. Synology
Active Backup for Business wurde dafür geprüft und verworfen
([ADR-0097](../docs/adr/0097-synology-active-backup-for-business-for-backups-before-installs.md)).

**Festlegungen zum Lauf:**

- **Fenster:** Ist `install.window` gesetzt, gilt es auch für den Knopf in HA. Ohne Fenster darf der Knopf jederzeit;
  automatisch (`auto: hub`) geht nur mit Fenster. Ausserhalb des Fensters nur mit Grund (6.4).
- **Fortschritt:** Download erst getrennt (`apt-get -d`), dann die Installation. Prozent des ganzen Laufs:
  Vorprüfung bis 5, Download bis 35 (`dlstatus`), Installation bis 95 (`pmstatus`, mit Paket), Nachprüfung bis 100.
  Höchstens eine Meldung pro Sekunde und Phase; der Hub legt Phase, Prozent und Paket in den letzten Lauf, HA zeigt
  sie in `update.*_system` (`update_percentage`) und am Sensor „Letzter Lauf“ (`progress`, `item`).
- **Fristen:** `install.timeout_min` gilt bis zum Beginn der Installation. dpkg wird nie mittendrin gestoppt; die
  Installation selbst endet spätestens nach der doppelten Frist mit `timeout`.
- **Tunnel und Neustart:** Ein Lauf gehört nicht zur Verbindung, die ihn brachte. Fortschritt und Ergebnis gehen über
  die jeweils aktuelle Verbindung, sonst aus dem Journal bei der nächsten. Ein Ergebnis, das nach einem Tunnelabbruch
  kommt, löst beim Hub das vorläufige `interrupted` ab. Ein Stopp des Dienstes wartet auf den Lauf (`KillMode=mixed`,
  `TimeoutStopSec=30min`; [ADR-0029](../docs/adr/0029-runs-survive-disconnects.md)).
- **Handschlag zu Läufen** (Leitstelle 0.26.0, Agent 0.15.0;
  [ADR-0114](../docs/adr/0114-agent-names-its-run-and-the-hub-acknowledges-results.md)): Beim Tunnelabbruch muss die
  Leitstelle raten, was aus dem Lauf wurde. Seit dem Handschlag sagt es der Agent beim nächsten Hello.
  - Die Leitstelle kündigt `ack` schon in der Challenge an (`features`), weil das Hello vor dem Status kommt und eine
    ältere Leitstelle ein Hello mit unbekanntem Feld ablehnt. Nur dann schickt der Agent `runs`.
  - `runs.running`: die Aufträge, die der Agent gerade ausführt (vom geprüften Auftrag bis zum gesendeten Ergebnis;
    ein Neustart des Hosts, bis er wirklich herunterfährt). `runs.unacknowledged`: Ergebnisse, die er hält und auf
    dieser Verbindung schickt – das Journal, bis die Leitstelle es quittiert hat, ein Selbst-Update und ein Neustart
    nach dem Start.
  - Die Leitstelle gleicht ihren letzten Lauf damit ab, bevor ein Auftrag den Host erreichen kann: Nennt der Agent
    ihn als laufend, läuft er wieder (Ereignis `run_continues`), und Warteschlange, Verteilung und Automatik warten.
    Nennt er ihn gar nicht, ist der Lauf weg: `interrupted` mit „the agent reported no such run…“ (`run_lost`), und
    der Host ist sofort frei statt erst nach der Frist des Auftrags. Ein Install, der noch auf das Backup seines
    Gastes wartet (`backing_up`), bleibt, wie er ist: Er ging noch nicht hinaus.
  - Jeder als laufend genannte Auftrag hält den Host besetzt, bis sein Ergebnis kommt, auch einer, der kein eigener
    Lauf des Hosts ist (das Backup eines Gastes auf dem Hypervisor).
  - Ein Endstatus ohne Journal, den keine Verbindung nimmt, bleibt im Speicher des Agenten, steht im nächsten Hello
    und geht auf der nächsten freigegebenen Verbindung hinaus.
  - Endet die alte Verbindung bei der Leitstelle erst nach dem neuen Hello, wartet der Auftrag weiter
    (`job_continues`), statt `interrupted` zu verbuchen.
  - Jeden Endstatus speichert die Leitstelle und quittiert ihn dann mit `ack` (Auftrags-ID). Erst damit gilt das
    Ergebnis im Journal als gemeldet (`acknowledged`), sonst schickt der Agent es bei jeder neuen Verbindung wieder.
    Eine zweite Kopie ändert nichts (`job_status_again`) und wird wieder quittiert. Ebenso der Neustart-Marker.
  - Das Selbst-Update bleibt bei seiner Regel: Der Marker verschwindet, sobald das Ergebnis auf der ersten
    freigegebenen Verbindung gesendet ist; das Verschwinden ist die Bestätigung für den Wächter (ADR-0098).
  - Ältere Agenten schicken kein `runs` und bekommen kein `ack`; mit einer älteren Leitstelle gilt ein gesendetes
    Ergebnis wie bisher als gemeldet. Ein Journal von vorher (`reported`) gilt als nicht quittiert und geht einmal
    mehr hinaus.
- **Was der Lauf getan hat:** Das Ergebnis eines Laufs, der Pakete
  angefasst hat, trägt eine Zusammenfassung – Paketzahl und -namen (höchstens 100), Dauer, Pfad des Laufprotokolls am
  Host (`<state_dir>/runs/<job>.log`, die ganze Ausgabe von apt, die letzten 10 Läufe) und die Dienste, die laut
  `needrestart -b` noch alte Bibliotheken nutzen. HA zeigt sie am Sensor „Letzter Lauf“ und im Ereignis
  `vordr_run_finished` (`summary`). Phasen, Paketzahl und Dauer stehen auch im Journal des Agenten.
- **Umfang `all`:** `install.mode` (`upgrade` oder `full-upgrade`) übersteuert die Voreinstellung `full-upgrade`.
  Mit `upgrade` bleiben Pakete liegen, die neue Abhängigkeiten brauchen (unter Ubuntu typisch Kernel und
  `linux-firmware`); ein Lauf, der Pakete entfernen würde, wird in beiden Fällen abgelehnt
  ([ADR-0031](../docs/adr/0031-install-mode-full-upgrade.md), abgelöst durch
  [ADR-0076](../docs/adr/0076-full-upgrade-by-default.md)). Docker-Pakete werden nicht zurückgehalten
  ([ADR-0077](../docs/adr/0077-hold-docker-packages.md)).
  - Mit `upgrade` simuliert der Check zusätzlich `apt-get -s upgrade` und markiert, was nur `full-upgrade` nähme, als
    `kept_back` (je Paket und gezählt je Quelle). Es bleibt ausstehend, zählt aber nicht als installierbar für den
    Umfang `all`: Die Leitstelle zieht es von `installable` ab und meldet `kept_back`, und die Automatik mit
    `auto_scope: all` startet dafür keinen Lauf. Der Umfang `security` installiert nach Namen und ist nicht betroffen.
    Schlägt die zweite Simulation fehl, wird nichts markiert
    ([ADR-0127](../docs/adr/0127-count-only-what-the-upgrade-mode-installs.md)). Die Quelle nennt den Grund
    `kept_back_why: install_mode`, den die Leitstelle mit `kept_back` weitergibt
    ([ADR-0207](../docs/adr/0207-the-hub-says-why-updates-are-held-back.md)).
- Nach einem gelungenen Lauf leert der Agent den Paket-Cache (`apt-get clean`).
- **Prüfung nach dem Update** (`health:` in `agent.yaml`;
  [ADR-0038](../docs/adr/0038-health-checks-after-install.md),
  [ADR-0061](../docs/adr/0061-restart-containers-after-install.md)):
  - Je Eintrag eine Art: `systemd` (Unit aktiv), `docker` (Container läuft, und ist gesund, wo er einen Healthcheck
    hat) oder `http` (GET mit 2xx/3xx in 10 s; das Zertifikat wird nicht geprüft, lokale Dienste).
  - Nach einem Lauf, der Pakete geändert hat und mit `ok`/`ok_reboot_required` endet, wiederholt der Agent die
    Prüfungen bis zu 3 Minuten lang alle 15 s; ein Upgrade startet Dienste neu.
  - Schlägt danach noch eine fehl, endet der Lauf mit `failed_health`, mit der fehlgeschlagenen Prüfung im Auszug.
  - Namen sind nur Namen (Muster ohne Optionen und Shell); sie werden zu Befehlsargumenten.
  - Container: Vor einem Install der Systempakete merkt sich der Agent die laufenden Container mit Neustart-Richtlinie
    (`always`, `unless-stopped`) und startet danach die, die nicht laufen, vor den Prüfungen (ADR-0061). Die Liste
    steht auch im Laufjournal: Wird der Lauf abgebrochen (Agent oder Host gestoppt), holt der nächste Start des
    Agenten diese Container zurück, bevor er sich meldet; das Ergebnis `interrupted` nennt sie (`restarted`) und die,
    die nicht starten ([ADR-0125](../docs/adr/0125-bring-back-containers-after-an-interrupted-run.md)).
- **Neustart** (Verb `reboot`; [ADR-0041](../docs/adr/0041-reboot-with-window-and-proof.md)):
  - Nur mit `reboot.allowed` und im `reboot.window` (ausserhalb nur mit Grund, 6.4; mit `reboot.window_only: true`
    auch mit Grund nicht,
    [ADR-0154](../docs/adr/0154-a-host-can-keep-reboots-inside-its-window-even-with-a-reason.md)), nur wenn der Host
    ihn wirklich braucht (dieselben Signale wie der Bericht: `reboot-required`, laufender gegen neuesten Kernel), und
    nur, wenn sonst nichts läuft.
  - Höchstens einer pro Stunde, gegen Neustart-Schleifen.
  - Nach einem Neustart, der nicht gewirkt hat (`failed_verification`), keiner mehr über Vördr, solange der Host noch
    in dem Boot läuft, in dem das festgestellt wurde: `rejected_last_reboot_failed`. Der Agent vermerkt den Boot in
    `reboot.json` (`failed`, `failed_boot`); jeder andere Neustart hebt die Sperre auf
    ([ADR-0153](../docs/adr/0153-a-reboot-that-did-not-take-holds-further-reboots-until-the-host-boots-another-way.md)).
  - Leerlauf-Prüfung (`reboot.idle_check`): ein Befehl des Hosts, den der Agent nach der Feststellung des Bedarfs und
    unter seiner Laufsperre direkt vor dem Neustart ausführt, ohne Shell. Exit-Status 0 heisst frei; jeder andere
    Status, ein fehlender Befehl oder einer, der nicht innert 30 s fertig wird, hält den Neustart an
    (`rejected_not_idle`, die erste Zeile der Ausgabe als Detail). Für Hosts mit eigener Arbeit, die ein Neustart
    abbricht, etwa einen Backup-Server
    ([ADR-0155](../docs/adr/0155-an-idle-check-of-the-host-can-hold-a-reboot.md)).
  - Vor dem Neustart schreibt der Agent `reboot.json` mit der Boot-Kennung (`/proc/sys/kernel/random/boot_id`) und
    meldet die Phase `rebooting`. Die Leitstelle wartet deshalb auf ihn, statt `interrupted` zu melden.
  - Der Agent nach dem Start belegt den Neustart mit einer neuen Boot-Kennung und prüft, dass keiner mehr nötig ist.
    Erst dann meldet er `ok`; sonst `failed_verification`, mit dem Grund.
  - HA bietet den Knopf nur bei Hosts, die es erlauben. Die Rolle des Clients muss `admin` sein (12).
  - Neustart-Fenster in Home Assistant
    ([ADR-0187](../docs/adr/0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md)):
    - Der Agent meldet `policy.reboot_window` (Tage, Beginn, Ende) und `policy.reboot_window_only` mit `policy.tz` im
      Hello, nur mit `reboot.allowed` und einem `reboot.window` und nur an eine Leitstelle, die `reboot_window` in
      ihrer Challenge ankündigt.
    - Wo die Leitstelle den Neustart anbietet, trägt `HostView.reboot_window` das Fenster mit `tz` und `window_only`,
      und `HostView.next_reboot`, solange es zu ist: die erste Minute, in der die eigene Fensterprüfung des Agenten
      ja sagt, Minute für Minute bis 15 Tage weit in der Zone des Hosts gesucht, also auch über Mitternacht und in
      den Nächten, in denen die Sommerzeit eine Stunde überspringt oder doppelt zeigt; in UTC. Fehlt, solange das
      Fenster offen ist, ohne gemeldetes Fenster und ohne Zone. Die Leitstelle lehnt deswegen keinen Neustart ab.
    - Die Leitstelle nimmt das gemeldete Fenster nur in Grenzen: ein Fenster, das `check-config` annähme (auch mit
      einem wiederholten Tag), mit höchstens 64 Einträgen in seinen Tagen
      ([ADR-0191](../docs/adr/0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md)), ein
      Zonenname von höchstens 64 Zeichen, den sie kennt. Sonst gilt der Host als einer, der keines meldet, und sobald
      das Register den Host aufgenommen hat, nennt das Ereignis `reboot_window_refused` den Grund (`reason`: `days`,
      `window` oder `tz`) mit dem `fingerprint` des Schlüssels. Die übrigen Felder des Hello haben eigene Grenzen
      (6.2).
    - Der Neustart-Knopf und „Beheben“ des Neustart-Hinweises schicken vor `next_reboot` nichts und nennen die
      Uhrzeit; bei einem Host mit `window_only` sagt der Text, dass auch ein Grund das Fenster nicht öffnet.
      `vordr.press_outside_window` hält einen Neustart nur mit `window_only` zurück. Ältere Teile schicken oder
      lesen keines der Felder und verhalten sich wie bisher.
  - In Containern (LXC) antwortet nur das Bibliotheks-Signal (7.4). Sie teilen den Kernel des Hosts, ein Neustart
    bringt ihnen also keinen neuen Kernel; er startet die Prozesse neu, die noch ersetzte Bibliotheken ausführen.
- **Neustart-Hinweise** folgen der Fähigkeit des Hosts: Erlaubt er keinen Neustart über Vördr, heisst der nächste
  Schritt bei `ok_reboot_required` und `reboot_pending` „von Hand neu starten“. HA zeigt laufenden und neuesten Kernel
  am Sensor „Neustart nötig“.
- **Mindestabstand** `install.min_interval_h` zählt ab dem Journal, also nur Läufe, die Pakete angefasst haben. Er
  hält Läufe der Systempakete und von Apps zurück, nicht pip/npm-Läufe und das Auffrischen von Abhängigkeiten (die
  zählen aber mit). Auch die Leitstelle kennt ihn
  ([ADR-0110](../docs/adr/0110-the-hub-checks-the-minimum-interval-before-the-backup.md)):
  - Der Agent meldet `policy.min_interval_h` im Hello, dazu `last_install` (Start des Laufs im Journal) und mit dem
    Ergebnis jedes Laufs, der ins Journal schrieb, `install_started`. Die Leitstelle hält das als `last_install` im
    Register.
  - Liegt `last_install` plus Mindestabstand noch vor uns, lehnt sie einen solchen Install mit `rate_limited` ab:
    bevor sie ihn schickt und bevor sie den Gast sichern lässt, auf jedem Weg. Die Automatik zählt den Host dann
    noch nicht als fällig; ihr Versuch für das Fenster bleibt.
  - `HostView.next_install` sagt, ab wann es wieder geht. HA nennt die Uhrzeit in der Ablehnung.
  - **Mehrere Läufe hintereinander** mit `install.burst` über 1
    ([ADR-0230](../docs/adr/0230-several-installs-in-a-row-one-comes-back-per-interval.md)): Jeder Lauf
    braucht einen auf, und alle `min_interval_h` kommt einer zurück, bis höchstens `burst`. Wie viele gebraucht sind,
    steht im Journal und übersteht so einen Neustart. Die Zeit nennt der Agent selbst: `policy.install_burst` und
    `next_install` im Hello, nur an eine Leitstelle, die `install_burst` in ihrer Challenge ankündigt, und
    `next_install` mit dem Ergebnis eines Laufs. Die Leitstelle übernimmt nie eine Zeit, die später ist als
    `last_install` plus Mindestabstand.
  - Ältere Agenten melden keinen Mindestabstand; dann prüft nur der Agent. Die Leitstelle liest das Hello streng,
    darum kommt sie vor den Agenten.
- **Plattenlast:** Die Unit gibt dem Agenten die IO-Klasse `idle`, gut für Prüfungen. Paketläufe laufen mit
  `ionice -c2 -n7`, sonst käme dpkg auf einem Host mit dauernder Plattenlast kaum voran.
- Nach dem Lauf schickt der Agent sofort einen neuen Bericht, damit die Zähler in HA dem Ergebnis vorangehen.
- `install-agent.sh --replace-config "<grund>"` ersetzt eine geänderte `agent.yaml` (Sicherung, Diff, Grund ins
  Systemlog), wie bei der Leitstelle; `vordr-agent install` reicht die Option durch (10.1). Unter Windows gilt dasselbe
  für `install-service` (11.1).

### 10.3 Automatisch einspielen

`install.auto` legt fest, wer einen Lauf auslöst ([ADR-0036](../docs/adr/0036-automatic-install-in-rings.md)):

- `hub`: Der Hub plant Läufe in Ringen. Ring `canary` kommt zuerst, die übrigen Ringe erst, wenn der Kanarienvogel
  `canary_clean_h` Stunden ohne Problem läuft. Ist der Hub weg, wird nicht installiert; HA sieht dann den Hub offline.
  Unter Windows lehnt die Richtlinie `hub` ab: dort nur per Knopf
  ([ADR-0086](../docs/adr/0086-windows-update-source.md)).
- `local`: Der Agent löst selbst im Fenster aus, auch ohne Hub (für Hosts, die unabhängig patchen sollen). Ergebnisse
  meldet er nach, sobald der Hub erreichbar ist. **Noch nicht gebaut:** Bis es das gibt, lehnt die Richtlinie den Wert
  ab (`check-config`, Start des Agenten), statt ihn still anzunehmen
  ([ADR-0074](../docs/adr/0074-refuse-auto-local-until-built.md)).
- `off`: nur auf Knopfdruck.

Läuft auf dem Host zusätzlich `unattended-upgrades`, meldet der Agent das als Fakt. Beide konkurrieren um die Sperre
(`rejected_busy`). Vördr empfiehlt, auf jedem Host mit `auto: hub` unattended-upgrades abzuschalten
([ADR-0080](../docs/adr/0080-security-updates-everywhere-unattended-upgrades-off.md)), schaltet aber selbst nichts um.
Den Hypervisor nur per Knopf aktualisieren und nie über Vördr neu starten
([ADR-0088](../docs/adr/0088-hypervisor-updates-by-button-only.md)). Auf Linux-Gästen, deren Richtlinie `all`
erlaubt, nimmt die Automatik alles statt nur Sicherheitsupdates
([ADR-0108](../docs/adr/0108-automatic-installs-take-every-update-on-linux-guests.md)). Als
Sicherheitsupdate gilt nur, was aus einem `-security`-Archiv kommt, Hersteller-Repos nie. Darum bleibt ein Host, der
nur `security` erlaubt, bei `security`.

**Festlegungen zu `auto: hub`:**

- **Beide Seiten müssen es wollen:** Der Agent sagt `install.auto: hub` (mit Fenster und `default_scope`), die
  Leitstelle hat einen Abschnitt `auto_install`. Fehlt eines, startet sie nichts von selbst.
- **Umfang der Automatik** ([ADR-0059](../docs/adr/0059-own-auto-scope.md)):
  `install.auto_scope` (`security` oder `all`), ohne Angabe `default_scope`.
  So installiert ein Host von selbst nur Sicherheitsupdates, während der Knopf in HA weiter alles installiert. Agenten
  vor 0.8.2 melden das Feld nicht; für sie gilt `default_scope` wie bisher.
- **Fenster und Zeitzone kommen vom Agenten:** Er meldet sein `install.window` und seine Zeitzone im Hello, als
  IANA-Name: unter Linux aus `/etc/timezone` oder dem Link `/etc/localtime`, unter Windows aus der Windows-Zonen-ID in
  der Registry über die CLDR-Tabelle ([ADR-0112](../docs/adr/0112-windows-time-zone-through-the-cldr-table.md)). Die Leitstelle plant damit, statt zu fragen und
  `rejected_outside_window` zu sammeln. Es bleibt eine einzige Quelle, und der Agent prüft das Fenster weiterhin
  selbst. Agenten vor 0.7.4 melden kein Fenster und nehmen deshalb nicht teil (Ereignis `auto_install_unavailable`,
  Grund `no_window`).
- **Wann:**
  - Alle 5 Minuten prüft die Leitstelle je Host: im Fenster (in der Zeitzone des Hosts), verbunden, kein Lauf offen,
    etwas zu tun (`security`: Sicherheitsupdates ausstehend, `all`: irgendetwas ausstehend).
  - Höchstens ein Versuch je Host in 20 Stunden, also einer je Fenster, was auch daraus wird.
  - Vorher läuft die Backup-Prüfung. Ist das Backup nicht frisch, folgt nur das Ereignis `auto_install_skipped`.
- **Ringe** (Kanarienvögel: [ADR-0058](../docs/adr/0058-site-decision.md)):
  - Hosts in `auto_install.canary` installieren, sobald ihr Fenster offen ist.
  - Die anderen nur, solange jeder Kanarienvogel ohne Problem ist. Ein gescheiterter Lauf, `offline` oder `stale` hält
    sie an.
  - Und nur, wenn jedes ausstehende Update ihres automatischen Umfangs entweder seit `delay_hours` (Standard 24)
    aussteht oder vor dem Beginn der letzten sauberen Installation eines Kanarienvogels zum ersten Mal gemeldet wurde
    ([ADR-0107](../docs/adr/0107-ring-delay-per-update-ended-by-a-clean-canary-run.md), seit Leitstelle 0.22.0).
    Sauber heisst: Verb `install`, Umfang `security` oder `all`, Ergebnis `ok` oder `ok_reboot_required`, und der Lauf
    hat Pakete geändert (seine Zusammenfassung nennt mindestens eines). Ein Lauf, der nichts zu tun fand, beendet keine
    Wartezeit. Das passiert, wenn im Umfang nichts aussteht, oder bei `install.mode: upgrade`, das einen neuen Kernel
    in jedem Fenster liegen lässt.
  - Ein sauberer Lauf trifft nur, was er nicht liegen liess
    ([ADR-0118](../docs/adr/0118-a-canary-run-meets-only-what-it-installed.md)).
    - Er zählt erst, wenn ein vollständiger Bericht des Kanarienvogels nach dem Ende des Laufs eingegangen ist.
      Das Register führt dazu das Ende der letzten sauberen Installation (`clean_install_end`) und den Empfang des
      vollständigen Berichts hinter der Liste ausstehender Updates (`pending_at`).
    - Was dieser Bericht noch als ausstehend nennt (Quelle und Paket), hat der Lauf nicht installiert:
      zurückgehalten (ADR-0116), ausserhalb seines Umfangs, von apt zurückgestellt oder erst jetzt beim
      Kanarienvogel angekommen. Für diese Updates endet keine Wartezeit.
  - Gemessen wird je Update: Das Register führt je Host die ausstehenden Updates des letzten vollständigen Berichts
    (Quelle, Paket, Zielversion, Sicherheit, erstmals gemeldet) und den Beginn der letzten sauberen Installation.
    Eine neue Zielversion ist ein neues Update.
  - „Erstmals gemeldet“ ist der spätere Zeitpunkt aus der Prüfzeit des Agenten und dem Empfang an der Leitstelle. Ein
    Host, dessen Uhr nachgeht, etwa ein Board ohne Echtzeituhr vor dem Zeitabgleich, datiert neue Updates sonst Tage
    zurück und überspringt die Wartezeit. Eine vorgehende Uhr verlängert sie nur.
  - So folgen die übrigen Hosts dem Kanarienvogel im selben Fenster, Minuten nach seinem Lauf. Ein Host mit
    altem Rückstand nimmt ein neues Update nicht mehr vor dem Kanarienvogel. Hatte kein Kanarienvogel etwas zu tun,
    gilt die Wartezeit.
  - Bis Leitstelle 0.21 galt `pending_since` (seit wann irgendetwas aussteht) für den ganzen Host.
- Der Lauf trägt `by: auto` und erscheint in HA wie jeder andere.

### 10.4 Selbst-Update

Wie im Vorbild-Projekt: Das Manifest (Version, Datei je OS/Arch, SHA-256) signiert der Betreiber ausserhalb der
Leitstelle, der Hub verteilt es. Der Agent prüft **zuerst die Signatur**, dann den Eintrag für sein OS und seine
Architektur, lädt die Binary neben sich, prüft den Hash, lässt die neue Datei `version` sagen, tauscht sie ein und
startet neu (systemd `Restart=always` bzw. Windows-Dienst). Rollout in denselben Ringen wie 10.3 ([ADR-0032](../docs/adr/0032-self-update-signed-by-operator.md)).

**Festlegungen:**

- **Veröffentlichen:** Ein Release besteht aus `manifest.json`, seinen Signaturen (Kontext
  `vordr/agent-manifest/v1`, Betreiber-Schlüssel): `manifest.sig` mit dem Ed25519-Schlüssel für Agenten vor
  ADR-0223, `manifest.hybrid.sig` mit dem hybriden Schlüssel und dieser Schlüssel in `manifest.hybrid.key`
  ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)), und den Binaries aus `./build.sh`; alles liegt in `<state_dir>/agent`
  der Leitstelle. Signiert wird ausserhalb der Leitstelle, mit `vordr-release sign`
  ([ADR-0139](../docs/adr/0139-the-release-signer-is-part-of-the-repository.md)). Der Betreiber-Schlüssel liegt nie auf der Leitstelle. Die Leitstelle prüft die Signaturen ebenfalls
  (`agent_update.public_key` in `hub.yaml`, in beiden Formen), nur um die gültige Version zu kennen; mit
  einem hybriden Schlüssel dort lehnt sie ein Release ohne die hybriden Dateien ab.
- **Auftrag** `agent_update` trägt das Manifest samt Signatur und ein Einmal-Token. Mit dem Token lädt der Agent seine
  Binary über `https://<leitstelle>/v1/agent/<datei>`; das Token gilt 15 Minuten.
- **Für einen neuen Host** ([ADR-0167](../docs/adr/0167-home-assistant-gets-one-time-downloads-of-the-signed-agent-release.md)):
  - Ein Home-Assistant-Client mit Rolle `admin` fragt über `/v1/ha` (`agent_download`, wahlweise für eine Plattform).
    Die Leitstelle antwortet mit dem Manifest und seiner Signatur genau wie signiert, ihrem eigenen öffentlichen
    Schlüssel (für `hub.public_key`) und je Binary einem Pfad mit eigenem Token
    ([ha-integration.de.md](ha-integration.de.md#5b-die-agent-release-für-einen-neuen-host)).
  - Die Leitstelle sendet keinen Betreiber-Schlüssel. Home Assistant prüft das Manifest mit dem Schlüssel, den es von
    der Person hat, und das Binary gegen den Hash im Manifest; so kann die Leitstelle auch auf einen neuen Host keinen
    Code bringen.
  - `GET https://<leitstelle>/v1/agent-download/<datei>?token=<t>`: ein eigener Pfad neben dem des Selbst-Updates;
    keiner nimmt die Tokens des anderen. Ein Token öffnet eine Datei einmal, mit dem Hash, für den es ausgestellt
    wurde, 15 Minuten lang, solange sein Client mit demselben Schlüssel und Rolle `admin` freigegeben ist. Die Tokens
    liegen im Speicher; ein Neustart der Leitstelle beendet sie.
  - Bevor ein Token verbraucht wird, prüft die Leitstelle Grösse und SHA-256 des Binarys gegen das Manifest; jeden
    Hash liest sie einmal je Grösse und Änderungszeit. Ein Download darf so lange dauern, wie das Binary bei 64 KiB/s
    braucht, plus eine Minute; ein langsamerer Leser wird abgeschnitten. Der Pfad des Selbst-Updates hat dieselbe
    Schreibfrist.
  - Höchstens 8 Tokens bestehen zugleich, höchstens 4 für einen Client, benutzt oder nicht, bis sie ablaufen. Ohne
    Release `no_release`, mit einem Binary, das auf der Leitstelle fehlt oder nicht das signierte ist,
    `release_incomplete`, an einer Grenze `too_many_downloads`. Ein Client, der nicht freigegeben ist, bekommt einmal
    `client_not_approved`, und seine Verbindung endet.
  - Ablehnungen des Downloads haben feste Status (403 unbekanntes Token oder Client entzogen, 410 abgelaufen oder
    Release geändert, 409 benutzt, 404 andere Datei, 405 kein GET, 500 Binary nicht lesbar oder nicht das signierte)
    und ihren Code als Inhalt.
  - Ereignisprotokoll: `agent_download_issued`, `agent_downloaded`, `agent_download_refused`, mit `download_id` (der
    Anfang des SHA-256 des Tokens), nie mit dem Token. Ablehnungen eines Tokens, das die Leitstelle ausgestellt hat,
    kommen bis zu 20 Mal je Token ins Protokoll (die letzte sagt `more_not_logged`); andere Ablehnungen des
    Download-Pfads höchstens 10 Mal je Minute, und die nächste sagt, wie viele ausgelassen wurden (`suppressed`).
- **Agent:** Er prüft das Manifest gegen den Schlüssel in **seiner** `agent.yaml`, dann Hash und Grösse. Probelauf
  der neuen Binary: `version` muss die Manifest-Version sagen, `check-config` die eigene `agent.yaml` annehmen. Dann
  setzt er die Markierung `update.json`, tauscht die Binary (die alte bleibt als `.old`) und beendet sich; systemd
  startet die neue. Das gibt es unter Linux als root und unter Windows als Dienst, jeweils mit `agent_update.enabled`.
- **Unter Windows** ([ADR-0084](../docs/adr/0084-windows-self-update-without-code-signing.md)):
  - Eine laufende `.exe` lässt sich umbenennen, aber nicht überschreiben. Der Tausch benennt sie in `.old` um und legt
    die neue an ihren Platz; die neue heisst bis dahin `vordr-agent.new.exe`, damit der Probelauf sie starten kann.
  - Neustart ([ADR-0103](../docs/adr/0103-windows-service-restarts-cleanly-after-a-self-update.md)):
    - Danach hält der Agent den Dienst sauber an (Exit-Code 0), und der Update-Wächter startet ihn mit der neuen
      Binary wieder. Ein sauberer Stopp zählt beim Dienstmanager nicht als Fehlschlag.
    - Der Wächter lauscht dafür auf ein benanntes Ereignis des Auftrags (`Global\vordr-update-guard-<job>`), das nur
      besteht, solange er läuft. Der Tausch wartet, bis es da ist; sonst gibt es keinen Tausch.
    - Erreicht der Agent keinen Wächter, beendet er sich mit Code 3, und die Wiederherstellung des Dienstes (von
      `install-service` gesetzt) startet ihn nach 10 s.
    - Warum nicht immer so: Der Dienstmanager zählt Fehlschläge einen Tag lang, und der dritte führt `rollback.cmd`
      aus. Endete jeder Neustart mit Code 3, spränge das dritte Selbst-Update binnen eines Tages zurück. Agenten bis
      0.11.0 starten so neu. Weil immer der laufende Agent tauscht, wirkt der saubere Stopp erst bei einem Update, das
      ein Agent ab 0.11.1 ausführt.
  - Rücksprung nach 10 Minuten ohne Verbindung: Die laufende `.exe` wird zu `.failed`, die alte zurückgelegt, dann
    Neustart wie oben. `.failed` löscht der nächste Start.
  - Startet die neue gar nicht, führt der Dienstmanager beim dritten Fehlschlag statt eines Neustarts `rollback.cmd`
    aus. Das legt die alte Binary nur zurück, solange ein Selbst-Update offen ist, und startet den Dienst in jedem
    Fall. Seit ADR-0103 braucht das drei Abstürze der neuen Binary, nicht mehr den geplanten Neustart und zwei.
    Die Wiederherstellung nennt `cmd.exe` und `sc.exe` mit vollem Pfad
    ([ADR-0284](../docs/adr/0284-the-windows-service-install-starts-programs-by-their-full-path.md)).
  - Die Binary ist nicht mit Authenticode signiert; ihre Echtheit sichert wie unter Linux das Betreiber-Manifest.
- **Bestätigen oder zurück:**
  - Die neue Version meldet das Ergebnis `ok` auf ihrer ersten freigegebenen Verbindung.
  - Gelingt die nicht innerhalb von 10 Minuten, legt sie die alte Binary zurück und beendet sich.
  - Startet die neue gar nicht, macht nach vier gescheiterten Starts `OnFailure` → `vordr-agent-rollback.service`
    (`/usr/local/lib/vordr/rollback.sh`) dasselbe.
  - Hängt die neue, macht der Update-Wächter dasselbe
    ([ADR-0098](../docs/adr/0098-update-guard-rolls-back-a-hung-new-agent.md)):
    - Der alte Agent startet ihn vor dem Tausch aus der eigenen Binary. Unter Linux läuft er als transiente Unit
      `vordr-agent-update-guard.service` (`systemd-run`, `Type=exec`), unter Windows als vom Dienst gelöster Prozess.
      Lässt er sich nicht starten, gibt es keinen Tausch.
    - Er endet, sobald die Markierung weg ist.
    - Ist das Update nach 15 Minuten noch offen und `.old` noch da, legt er `.old` zurück und vermerkt den Grund in der
      Markierung (`rolled_back`). Dann beendet er den hängenden Agenten hart und lässt den Dienst neu starten.
    - Unter Windows setzt das voraus, dass der Dienst in keinem Job-Objekt läuft, das seine Kindprozesse mitbeenden
      würde (prüfbar mit `IsProcessInJob` auf dem Dienstprozess). Dann überlebt der gelöste Wächter das Ende des
      Dienstes, wie ADR-0098 annimmt.
  - Die alte Version meldet danach `failed_verification`, mit dem Grund aus der Markierung, sofern einer drinsteht.
  - Die Leitstelle wertet das Ende der Verbindung nach der Phase `rebooting` nicht als Abbruch: Der Agent hat seinen
    Neustart angekündigt. Der Lauf bleibt offen, bis der nächste Agent das Ergebnis meldet. Kommt bis zum Ende der
    Wartezeit (30 Minuten) keiner, gilt er als `timeout`.
- **Ringe** (Kanarienvögel: [ADR-0058](../docs/adr/0058-site-decision.md)):
  - Zuerst `agent_update.canary`.
  - Die anderen erst, wenn jeder Kanarienvogel die Version seit `canary_clean_hours` (Standard 24) ohne Problem
    fährt. Das Register merkt sich dafür `agent_since`.
  - Ein Fehlversuch wird nach `retry_after_hours` (Standard 6) wiederholt.
  - Der Knopf „Installieren“ an der Update-Entität „Agent“ des Hosts in HA erzwingt das Update je Host sofort.
- **Nur wo eine Binary passt** ([ADR-0102](../docs/adr/0102-offer-an-agent-release-only-where-it-has-a-binary.md)):
  - Der Agent meldet im Hello neben `arch` auch `goos`, also den Bau, unter dem das Manifest seine Binary führt.
  - Hat die Release keine Binary für diese Plattform, bietet die Leitstelle sie dem Host weder im Rollout noch über
    „Installieren“ an. Der Knopf endet mit `no_binary_for_platform`.
  - Die Host-Ansicht trägt dann `agent_release_no_binary`, und HA zeigt dort kein Update an.
  - Ein solcher Kanarienvogel hält die anderen nicht auf. Mindestens ein Kanarienvogel muss die Release aber
    gefahren haben, sonst bleibt der zweite Ring zu.
  - Agenten vor 0.11.0 melden `goos` nicht. Ihnen bietet die Leitstelle die Release wie bisher an, und der Agent lehnt
    selbst mit `rejected_unsupported` ab, wenn seine Binary fehlt.
- `install-agent.sh` richtet Rücksprung-Skript und -Unit ein und räumt eine hängende Markierung weg: Eine
  Handinstallation ist ein Neuanfang. Es startet auch die laufenden Stellvertreter-Instanzen mit der neuen Binary neu
  ([Stellvertreter 4.3](proxy-agent.de.md#43-selbst-update-der-instanzen)).
- Den Tausch macht immer der Agent, der schon läuft. Eine Änderung am Selbst-Update-Pfad wirkt deshalb erst beim Update
  danach. Beispiel: Die Korrektur der Dateirechte kam mit 0.7.2, installiert hat 0.7.2 aber noch 0.7.1 mit `0700`.
  Muss eine Korrektur sofort greifen, geht das nur von Hand (`install-agent.sh`) oder über ein Zwischen-Release.
- Während des Tauschs ist der Host unter Linux etwa 30 s ohne Agenten (`RestartSec` der Unit).

**Nachgeschärft nach einer Sicherheitsdurchsicht:**

- **Nur aufwärts** ([ADR-0034](../docs/adr/0034-only-newer-releases.md)):
  Jedes Manifest, das der Betreiber je signiert hat, bleibt gültig. Ein Agent auf einer Release
  (`X.Y.Z`) nimmt deshalb nur eine neuere. Sonst lehnt er mit `rejected_invalid_job`, Grund `older_release` ab. Sonst
  könnte, wer die Leitstelle übernimmt, ein altes Manifest erneut schicken und damit einen alten Agenten mit bekanntem
  Fehler zurückbringen. Die Verteilung bietet einem neueren Agenten keine ältere Release an. Ein von Hand gebauter
  Agent (Datum oder Zusatz in der Version) nimmt jede Release. Alten Code zurückbringen heisst: ihn unter einer neuen
  Version veröffentlichen.
- **Ersatzschlüssel** ([ADR-0035](../docs/adr/0035-backup-operator-key.md)):
  `agent_update.backup_public_key` in `agent.yaml` und `hub.yaml`. Sein geheimer Teil liegt nur beim Betreiber, nie
  auf der Leitstelle und getrennt vom Betreiber-Schlüssel, so dass beide nicht mit demselben Gerät oder Zugang verloren
  gehen. Ist der Betreiber-Schlüssel verloren oder kompromittiert, erreichen mit dem Ersatz signierte Releases trotzdem
  jeden Host, ohne Besuch am Gerät. Den Eintrag verstehen Agenten
  erst ab 0.7.3: Ältere lehnen die unbekannte Zeile in `agent.yaml` ab.
- **Auslöser:** Jeder Lauf trägt `by` (`ha:<client>`, `admin`, `rollout`), in `job_sent` und in HA.

## 11. Quellen

| Quelle | Plattform | Stand | Sicherheitsupdates erkannt an | Neustart |
|---|---|---|---|---|
| `apt` | Debian, Ubuntu, Raspberry Pi OS, Proxmox VE und Backup Server | gebaut | Ursprung `*-security` | 7.4 |
| `winget` | Windows 10/11 (Programme) | gebaut (11.1) | – (winget kennt keine Einstufung) | Registry, siehe unten |
| `winupdate` | Windows (System) | gebaut (11.1) | Klassifizierung „Security Updates“ | Registry wie `winget` |
| `dnf`, `apk` | RHEL-Familie, Alpine | noch nicht gebaut | Advisory-Typ bzw. – | – |
| Apps `apt-package`, `winget-package` | wie `apt` bzw. `winget` | gebaut: Knopf je App (8.1); eigene Update-Entität noch nicht | – | – |
| Container-Images | Linux-Hosts mit Docker-Engine | gebaut (11.5) | – | – |

Jede Quelle liefert einen Bericht (`source.Report`) mit Zustand, Paketen und Fakten. `source.Presence` sagt `present`,
`absent` oder `unknown`; nur `present` und `absent` lösen Anlegen oder Löschen von Entitäten aus. Im Agenten
(`internal/agent`) stehen dafür zwei schmale Schnittstellen:

```go
type Checker interface {
	Check(ctx context.Context) wire.Report
}

type Installer interface {
	Install(ctx context.Context, req source.InstallRequest, installTimeout time.Duration,
		progress func(source.Progress)) source.InstallResult
	RebootRequired(ctx context.Context) bool
}
```

Plan, Ausführung und Nachprüfung (10.2) liegen in der Quelle hinter `Install`; das Ergebnis trägt immer einen Code
aus 7.3. Windows Update läuft über die COM-Schnittstelle des Windows Update Agent
(`Microsoft.Update.Session`, Suche `IsInstalled=0 and IsHidden=0 and Type='Software'`, `ResultCode` und `HResult` je
Update; Einzelheiten in 11.1 unter „Windows Update“); dafür läuft der Agent unter Windows als LocalSystem.

### 11.1 winget

Programme unter Windows aktualisiert der Agent mit winget (winget vor Windows Update;
[ADR-0048](../docs/adr/0048-winget-before-windows-update.md)). Die Tabelle von
`winget upgrade` ist übersetzt und auf Konsolenbreite gekürzt. Der Agent liest sie deshalb nicht, sondern fragt
Microsofts PowerShell-Modul `Microsoft.WinGet.Client` (dieselbe COM-Schnittstelle wie winget selbst;
[ADR-0050](../docs/adr/0050-winget-via-powershell-module.md)). Seine Skripte stehen im Klartext auf der Befehlszeile von
PowerShell. So kann sie lesen, wer den Host überwacht, und keine Regel für versteckte Befehle schlägt an
([ADR-0258](../docs/adr/0258-the-agents-powershell-scripts-stand-in-plain-text-on-the-command-line.md)):

- **Check:** `Get-WinGetPackage`, davon die mit `IsUpdateAvailable` (Id, installierte und neueste Version, Quelle).
  Pakete mit einem blockierenden Pin in dem Konto, unter dem der Agent läuft, zählen nicht: Das Modul folgt dort
  winget. Der Dienst läuft als LocalSystem, und winget führt seine Pins je Konto; ein Pin aus der Shell des Betreibers
  erreicht ihn deshalb nicht.
- **Hauptversionssprünge** ([ADR-0052](../docs/adr/0052-major-version-jumps.md)):
  - **Was markiert wird:** Ein Paket, dessen Version mit einer anderen Zahl beginnt, trägt `major` (z. B.
    3.9 → 4.0).
  - **Was nicht:** Kalenderversionen (erste Zahl ab 1000) und Versionen ohne Zahl vorn.
  - **Wo es erscheint:** Die Leitstelle reicht es durch, HA schreibt „neue Hauptversion“ in die Zusammenfassung des
    Update-Eintrags (Integration 0.10.7).
  - **Nur winget markiert:** Die stabilen Updates einer Distribution bleiben in ihrer Hauptversion.
  - **Wer einen Sprung nicht will,** hält das Paket (`install.hold`, nächster Punkt); „alle“ lässt es dann aus.
- **Ein Paket halten** ([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)):
  `install.hold` in der `agent.yaml` nennt Pakete, die kein Install nimmt, egal wer fragt, je mit
  `source: winget-package`, der winget-Id als `package` und einem Pflichtgrund `reason`.
  - **Was aus ihnen wird:** Sie bleiben ausstehend und tragen `kept_back` mit `kept_back_why: held`. So zählen sie
    nicht als installierbar, und der Update-Eintrag geht ihretwegen nicht an. Sie machen den Host nie `stale` (7.5).
  - **Wo sie erscheinen:** Die Leitstelle reicht sie als `held_packages` mit beiden Versionen und dem Grund durch: in
    HA als Attribut der ausstehenden Updates, markiert in der Zusammenfassung des Update-Eintrags (Integration
    0.60.0), und in `vordr-hub show`.
  - **Einen Eintrag, der nichts hielte,** lehnt `check-config` ab: eine unbekannte Quelle, eine ungültige oder doppelte
    Id, einen fehlenden Grund, ein System ohne winget, eine App aus `apps` mit demselben Paket. Ob eine Id kein
    installiertes Paket trifft, weiss nur der Host: Jeder Check nennt sie im Fakt `winget_hold_not_installed`.
  - **Pakete von apt** hält man auf dem Host mit `apt-mark hold`; `check-config` sagt das.
- **Eine ältere Kopie neben der neusten Version** ([ADR-0235](../docs/adr/0235-an-older-copy-beside-the-newest-version-is-no-pending-update.md)):
  Manche Installer legen eine neue Version neben die alte. Die Liste von winget nennt die alte Kopie dann
  aktualisierbar, während ein Update die neuste Version installiert findet und nichts ändert.
  - **Woran es erkannt wird:** Für jedes aktualisierbare Paket fragt das Skript winget noch einmal mit der genauen Id,
    wie ein Update es tut. Ist die neuste Version installiert, ist der Eintrag eine ältere Kopie. Ohne eine einzige,
    klare Antwort bleibt es ein ausstehendes Update.
  - **Was aus ihr wird:** Sie ist nicht ausstehend, kein Install nimmt sie, und sie löst kein Problem aus. Nur eine
    Deinstallation entfernt sie: durch den Agenten, wo `remove.older_copies` es erlaubt und nur diese Kopie geht
    ([security-findings.de.md](security-findings.de.md) 7.2), sonst durch einen Menschen auf dem Host.
  - **Wo sie erscheint:** Als `older_beside` mit beiden Versionen: im Bericht, in der Ansicht der Leitstelle, in HA als
    Attribut der ausstehenden Updates (Integration 0.61.0) und in `vordr-hub show`. Die Ansicht sagt auch, ob der Host
    sie selbst deinstallieren kann, und warum nicht.
- **MSIX-Pakete** ([ADR-0275](../docs/adr/0275-the-windows-service-leaves-msix-packages-to-the-user.md)):
  Windows registriert für LocalSystem kein MSIX-Paket. Ein Update, das als solches kommt, kann der Dienst deshalb nicht
  installieren.
  - **Woran es erkannt wird:** Für jedes aktualisierbare Paket fragt das Skript winget, welchen Installer das Update
    nähme. Ein Programm, das ein MSIX-Paket ist, aber von einem gewöhnlichen Installer aktualisiert wird, bleibt ein
    Update wie jedes andere.
  - **Was daraus wird:** Beim Dienst ist es nicht ausstehend, kein Install nimmt es, und es löst kein Problem aus. Der
    Store oder winget aktualisiert es in der Sitzung des Benutzers, der es hat. Ein Agent im Vordergrund installiert es
    wie bisher.
  - **Wo es erscheint:** Jeder Check nennt diese Pakete im Fakt `winget_msix_not_by_service`.
  - **In der Sitzung des Benutzers** ([ADR-0276](../docs/adr/0276-the-service-updates-msix-packages-in-the-users-session-where-agent-yaml-allows-it.md)):
    Mit `install.msix_in_user_session: true` lässt der Dienst sie von winget in der Sitzung der angemeldeten Person
    auflisten und aktualisieren, mit deren Rechten. Dann sind sie ausstehend wie jedes andere Update. Ein Install nimmt
    sie zuletzt, jedes in der Sitzung, in der es gefunden wurde.
    - Der Benutzer beherrscht diesen Prozess. Seine Antwort ist in Zeit, Grösse und Form begrenzt, und kein Paketname
      daraus erreicht, was LocalSystem ausführt.
    - Der Fakt `winget_user_session` sagt `none` (niemand angemeldet), `answered` oder `no_answer`. Solange niemand
      angemeldet ist, sind die Pakete nicht ausstehend.
- **Install:** `Update-WinGetPackage -Mode Silent` je Paket, nacheinander, in einem PowerShell-Prozess. Er meldet je
  Paket eine JSON-Zeile mit winget's eigenem Status (`PSInstallResultStatus`), dem Exit-Code des Installers und
  `RebootRequired`. Daraus:

  | winget | Code |
  |---|---|
  | `Ok`, `NoApplicableUpgrade` | `ok` (mit `RebootRequired` → `ok_reboot_required`) |
  | jeder Fehlschlag mit dem erweiterten Fehlercode `0x8A150011` (der Installer passt nicht zum Hash im Manifest) | `precheck_hash_mismatch` ([ADR-0151](../docs/adr/0151-an-installer-that-does-not-match-its-hash-gets-its-own-result-code.md)) |
  | `DownloadError`, `CatalogError` | `precheck_repo_unreachable` |
  | `InstallError` mit Installer-Code 1618 (anderes MSI läuft) | `rejected_busy` |
  | alles andere | `failed_package_manager`, Status und Codes im Auszug |

  Danach fragt der Agent die Liste neu ab. Steht ein Paket des Laufs noch darin, heisst das `failed_verification`. Eine
  ältere Kopie, die der Installer neben der neusten Version stehen liess, zählt nicht.
- **Vorprüfungen:** Windows Installer beschäftigt (Mutex `Global\_MSIExecute`) → `rejected_busy`. Weniger als
  2 GiB frei auf dem Systemlaufwerk → `precheck_disk_space`, denn winget nennt vorher keine Downloadgrösse.
- **Umfang:** `all` und `programs` = alles, was winget aktualisieren würde. `app:<id>` = ein Paket aus `apps` mit
  `source: winget-package` und der winget-Id als `package`. `security` findet nichts, weil winget nicht einstuft.
- **Ohne Adminrechte** (Agent im Vordergrund statt als Dienst) nur `app:<id>`. Jeder maschinenweite Installer würde
  sonst per UAC fragen, und niemand antwortet. `all` und `programs` enden dann mit `rejected_unsupported`. Fakt
  `install_context`: `elevated` oder `user`.
- **Fehlt das Modul,** ist der Check `check_failed` mit Fakt `winget_client: missing` und dem nächsten Schritt im
  Auszug. Die Quelle verschwindet dann nicht stillschweigend.
- **Neustart:** Es gelten die Registry-Schlüssel von Windows Update und Component Based Servicing (`RebootPending`,
  `RebootRequired`), Grund `windows_update`. `PendingFileRenameOperations` zählt nicht: Edge, Office und Treiber
  hinterlassen dort wochenlang Einträge, auf einem gewöhnlichen PC oft über tausend.
- **Dienst** ([ADR-0015](../docs/adr/0015-windows-service-localsystem.md)):
  `vordr-agent install-service` (als Administrator) macht alles in einem Schritt:
  - prüft zuerst alles, was ablehnen kann, und ändert bis dahin nichts (Exit 2): Adminrechte, `agent.yaml`, die
    Ordner, die der Dienst liest, mit `hub-check` die Leitstelle und ihren Schlüssel (6.3), eine schon installierte
    `agent.yaml`, Dienstverwaltung und vorhandenen Dienst;
  - übernimmt keinen Ordner, über den ein anderes Konto verfügt
    ([ADR-0283](../docs/adr/0283-the-windows-service-install-takes-over-no-folder-another-account-controls.md)):
    `%ProgramData%\vordr`, `state_dir` und `%ProgramFiles%\Vordr` fehlen entweder oder sind Ordner (keine Verweise),
    die SYSTEM, den Administratoren oder TrustedInstaller gehören und keinem anderen Konto ein Recht geben, sie zu
    ändern, samt allem darin und jedem Ordner darüber. Sonst lehnt es mit dem Code `folder_not_safe` ab und nennt die
    Befunde und den nächsten Schritt;
  - ersetzt eine abweichende `agent.yaml` in `%ProgramData%\vordr` nur mit `--replace-config "<grund>"`, wie
    `install-agent.sh` unter Linux: alte Datei als `agent.yaml.bak-<zeit>`, Abweichung angezeigt, Grund ins
    `agent.log` (unter Windows das Log des Agenten, wie unter Linux das Systemlog). Ohne Grund lehnt es ab und nennt
    beide Dateien und den nächsten Schritt;
  - installiert PowerShell 7 (als MSI) und das Modul für alle Benutzer, legt einen fehlenden Ordner in einem Aufruf
    mit seinen Rechten an, gibt `%ProgramData%\vordr` und `state_dir` samt allem darin ihre Rechte neu (nur SYSTEM und
    Administratoren), lädt das Schlüsselpaar des Agenten aus `state_dir` oder erzeugt es dort (nach den
    Rechten des Ordners, vor dem Start des Dienstes) und sichert die alte `agent.yaml`, solange ein vorhandener Dienst
    noch läuft;
  - hält erst dann den Dienst an, legt die Binary nach `%ProgramFiles%\Vordr` (die vorige bis zum Erfolg als
    `vordr-agent.exe.old`) und `agent.yaml` nach `%ProgramData%\vordr`;
  - richtet den Dienst unter LocalSystem ein (automatischer Start, Neustart nach Absturz) und startet ihn;
  - endet mit Knoten, Fingerabdruck und dem Befehl für die Leitstelle, `vordr-hub approve <node> --fingerprint <fp>` mit
    dem echten Wert, wie `install-agent.sh` unter Linux. Der Dienst lädt denselben Schlüssel, der Fingerabdruck ist also
    der, den die Leitstelle zeigt.
  - **Rückweg:** Scheitert ein Schritt nach dem Anhalten, macht es die Schritte rückwärts rückgängig (Dienst,
    Dienstkonfiguration, `agent.yaml`, Binary) und startet den Dienst wieder, wenn er vorher lief. Den Zustand danach
    erfragt es bei der Dienstverwaltung und meldet ihn als Fakt: Exit 3, wenn der Dienst wie vorher ist; Exit 1 nur,
    wenn etwas nicht zurückging (Zeilen `STUCK`).

  **PowerShell 7 ist Pflicht für den Dienst**
  ([ADR-0053](../docs/adr/0053-powershell-7-for-the-service.md)):
  - Als LocalSystem lehnt `Microsoft.WinGet.Client` Windows PowerShell 5.1 ab („This cmdlet is not supported in
    Windows PowerShell“); mit `pwsh` aus `%ProgramFiles%\PowerShell\7` läuft der Check.
  - Der Agent nimmt PowerShell 7 für alle Benutzer, wenn es da ist, sonst 5.1.
  - Läuft er als LocalSystem ohne PowerShell 7, meldet er das vor jedem Aufruf als Fakt
    `winget_client: needs_powershell_7` mit dem nächsten Schritt, und `install` lehnt mit `rejected_unsupported` ab.
  - **Falle:** `winget install Microsoft.PowerShell --scope machine` nimmt sonst das msix-Paket. Das scheitert mit
    0x80070005 und entfernt dabei die Store-Fassung des Benutzers. Darum `--installer-type wix`.
  - `install-service` startet `winget.exe` aus dem Ordner, in dem der App-Installer installiert ist, nie über den
    Suchpfad ([ADR-0284](../docs/adr/0284-the-windows-service-install-starts-programs-by-their-full-path.md)).

  Log: `<state_dir>\agent.log`.
- **Schlafen ist kein Ausfall** (Leitstelle ab 0.15.0; [ADR-0051](../docs/adr/0051-sleep-is-no-outage.md)):
  Ein PC schläft oder ist aus, ohne dass etwas kaputt ist.
  - **Ankündigung:** Der Dienst bekommt die Ankündigung von Windows (`PBT_APMSUSPEND`, Herunterfahren) und meldet
    sie der Leitstelle als Nachricht `power` (`sleeping`, `shutdown`), bevor die Verbindung abreisst.
  - **Unter Linux** erfährt es der Agent von systemd-logind
    ([ADR-0286](../docs/adr/0286-a-linux-host-announces-its-sleep-through-logind.md)): das Schlafen jedes Hosts und das
    Ausschalten eines Geräts, dessen `hostnamectl chassis` `desktop`, `laptop`, `convertible`, `tablet` oder `handset`
    ist (braucht systemd 255). Er hält eine Verzögerungssperre, darum geht der Host erst, wenn die Meldung draussen
    ist. Das Ausschalten eines Servers oder einer virtuellen Maschine und jeder Neustart werden nicht angekündigt: Wer
    nicht zurückkommt, ist `offline`.
  - **Nach der Meldung** sendet der Agent 30 s lang keinen Heartbeat, weil jede spätere Nachricht „wieder wach“
    bedeutet.
  - **Bis der PC sich wieder meldet,** zählt die fehlende Verbindung nicht als `offline`; das gilt für jede neue
    Anmeldung und jede Nachricht. Die Host-Sicht trägt `power`, HA bleibt ohne Problem.
  - **Ohne Ankündigung** (Absturz, Netz weg) gilt die Regel wie bisher.
  - **Rückmeldung statt Raten:** Der Zustand kommt als Meldung vom PC und wird nicht aus der abgerissenen
    Verbindung erraten.
  - **Alte Leitstellen** (vor 0.15.0) kennen `power` nicht und trennen die Verbindung. Darum zuerst die Leitstelle
    erneuern, dann Windows-Agenten anmelden und die unter Linux aktualisieren.
- **Zeitzone für `install.window`** (seit Agent 0.15.0,
  [ADR-0112](../docs/adr/0112-windows-time-zone-through-the-cldr-table.md)):
  - Der Agent liest die Windows-Zonen-ID (`TimeZoneKeyName` unter
    `HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation`).
  - Daraus wird über die Tabelle `internal/agent/zone_table.go` (CLDR windowsZones, Gebiet 001) der IANA-Name.
  - Die Tabelle erzeugt `tools/windows_zones.ps1` aus der ICU von .NET.
  - Gemeldet wird die Hauptzone des Gebiets, etwa `America/New_York` für „Eastern Standard Time“, auch für andere Orte
    derselben Windows-Zone. Die Regeln sind dieselben.
  - Ohne Zeitzone bleiben unbekannte IDs und Hosts, auf denen die Sommerzeit abgeschaltet ist. Ältere Agenten melden
    unter Windows keine Zeitzone: Die Leitstelle kann das Fenster dann nicht planen (`autoNoZone`), und der Knopf
    ausserhalb des Fensters bekommt keinen Grund ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)).
- **Noch nicht unter Windows:** das Neustart-Verb.

#### Windows Update (`winupdate`)

Windows selbst aktualisiert der Agent über die COM-Schnittstelle des Windows Update Agent (`Microsoft.Update.Session`),
in PowerShell wie winget (melden und per Knopf einspielen;
[ADR-0086](../docs/adr/0086-windows-update-source.md)):

- **Check:** Suche `IsInstalled=0 and IsHidden=0 and Type='Software'`, also ohne Treiber. Jedes Update ist ein Paket.
  Der Name ist die KB-Nummer (`KB<nummer>`), ohne KB die Update-ID. `to` trägt den Titel, denn Windows-Updates haben
  keine Version. `security` heisst: Klassifizierung „Security Updates“.
- **Nicht gezählt,** je als Anzahl in einem Fakt:
  - Funktionsupdates (Klassifizierung „Upgrades“, `windows_update_feature_upgrade`). Eine neue Windows-Version ist
    kein Update.
  - Definitionsupdates (Klassifizierung „Definition Updates“, `windows_update_definitions`). Defender holt seine
    Signaturen mehrmals am Tag selbst; gezählt stünde fast immer eines an, und der Host wäre nie aktuell.
  - optionale Updates (`BrowseOnly`, z. B. Vorschau-Updates, `windows_update_optional`). Windows installiert sie
    nicht selbst; sie stünden sonst wochenlang an und lösten `stale` aus.
  - installierte Updates, die auf den Neustart warten (`RebootRequired`, `windows_update_awaiting_reboot`).

  Klassifizierungen erkennt der Agent an ihren festen IDs, nicht an den Namen, die Windows übersetzen kann.
- **Fakten:** `install_context` wie bei winget, `windows_update_search` (`ok`, `failed`, `no_answer`), bei `failed`
  das HRESULT als `windows_update_hresult`, dazu `windows_update_agent` (Version). Eine gescheiterte Suche ist
  `check_failed` mit `failed_windows_update`; antwortet PowerShell gar nicht, `failed_package_manager`.
- **Einspielen nur per Knopf:** `install.auto: hub` lehnt der Agent unter Windows ab (`check-config` wie beim Start).
  Der Agent verbindet beide Quellen zu einem Lauf:
  - `security`: nur Windows Update, nur Klassifizierung „Security Updates“ (winget stuft nicht ein);
  - `all`: erst alle gezählten Windows-Updates, dann winget;
  - `programs`: nur winget, alles, was es aktualisieren würde. Für einen Host, dessen Windows-Updates von anderswo
    kommen, etwa aus einer zentralen Patch-Verwaltung: Die ausstehenden Windows-Updates meldet er weiter, aber kein
    Auftrag spielt sie ein ([ADR-0227](../docs/adr/0227-the-scope-programs-installs-what-winget-manages.md));
  - `app:<id>`: nur winget.

  Bei `all` laufen beide Teile, gleich wie der erste endet, mit einem Laufjournal. Ergebnis ist der erste Code, der
  nicht `ok` ist, mit Paketen und Auszügen beider Teile; `ok_reboot_required`, wenn einer einen Neustart braucht.
- **Lauf von Windows Update:**
  1. Vorprüfungen: ohne Adminrechte und nicht als LocalSystem `rejected_unsupported`. Windows Installer beschäftigt
     (Mutex wie bei winget) oder `IUpdateInstaller.IsBusy` → `rejected_busy`. Unter 2 GiB frei →
     `precheck_disk_space`.
  2. Neue Suche, daraus der Plan im Umfang. Steht nichts an: `ok` ohne Plan.
  3. Laufjournal. Dann je Update Download (`IUpdateDownloader`) und Installation (`IUpdateInstaller`), eines nach dem
     anderen. Je Update eine JSON-Zeile mit `OperationResultCode`, `HResult` und `RebootRequired`.
  4. Nachprüfung mit einer neuen Suche. Steht ein Update des Plans noch an und wartet nicht auf den Neustart:
     `failed_verification`.

  Fortschritt wie bei apt (10.2): Vorprüfung bis 5, Download bis 35, Installation bis 95, Nachprüfung bis 100.

  | Windows Update | Code |
  |---|---|
  | 2 (erfolgreich), 3 (erfolgreich mit Fehlern) | `ok` (mit `RebootRequired` → `ok_reboot_required`) |
  | 4 (fehlgeschlagen), 5 (abgebrochen), jeder andere Code | `failed_windows_update`, HRESULT im Auszug |
  | Ausnahme eines COM-Aufrufs | `failed_windows_update`, HRESULT im Auszug |
  | nicht mehr angeboten (inzwischen installiert) | `ok` |
- **Lizenzbedingungen:** Der Agent nimmt sie für die Updates seines Plans an (`AcceptEula`), wie ein Klick auf
  „Installieren“ in den Einstellungen. Der Knopf in HA ist die Zustimmung. Jede Annahme steht im Laufprotokoll.
- **Neustart** bleibt von Hand. `reboot_required` kommt weiter aus der Registry (oben).
- **Die automatischen Updates von Windows** laufen weiter. Installieren sie ein Update vor dem Lauf, zählt es als
  erledigt. Hält Windows gerade den Installer, endet der Lauf mit `rejected_busy`.

### 11.2 Pakete von pip, pipx und npm: Bestand und Funde

**Anlass:** apt und winget sehen nicht, was Python- und Node.js-Paketmanager installiert haben. Gerade
dort kommen Lieferkettenangriffe an, meist als bösartige neue Version eines beliebten Pakets: `chalk` 5.6.1 und `debug`
4.4.2 im September 2025, `axios` 0.30.4 und 1.14.1 im April 2026. Vördr meldet deshalb jedes installierte Paket mit bekannter
Schwachstelle und jedes, das als Schadsoftware bekannt ist, als Problem in HA.

Begründungen der Entscheidungen: [ADR-0064](../docs/adr/0064-osv-data-local-at-the-hub.md) (OSV-Daten lokal),
[ADR-0065](../docs/adr/0065-scope-of-package-locations.md) (Umfang),
[ADR-0066](../docs/adr/0066-inventory-from-metadata.md) (Bestand aus Metadaten),
[ADR-0067](../docs/adr/0067-hub-announces-features.md) (Merkmale der Leitstelle),
[ADR-0079](../docs/adr/0079-detect-packages-in-msix-app-containers.md) (Container von MSIX-Apps),
[ADR-0168](../docs/adr/0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md) (bekannte
Ausnutzung aus dem KEV-Katalog),
[ADR-0241](../docs/adr/0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md) (Vorhersage
der Ausnutzung aus den EPSS-Werten),
[ADR-0243](../docs/adr/0243-nuget-packages-of-dotnet-applications-are-read-from-their-deps-json.md) (NuGet-Pakete von
.NET-Anwendungen),
[ADR-0244](../docs/adr/0244-go-modules-of-go-programs-are-read-from-their-build-information.md) (Go-Module von
Go-Programmen),
[ADR-0245](../docs/adr/0245-crates-of-rust-programs-are-read-from-their-cargo-auditable-section.md) (Crates von
Rust-Programmen),
[ADR-0246](../docs/adr/0246-installed-gems-are-read-from-their-specifications.md) (installierte Gems),
[ADR-0247](../docs/adr/0247-maven-artifacts-are-read-from-the-pom-properties-in-java-archives.md) (Maven-Artefakte
in Java-Archiven).

Die Teile:

| Teil | Inhalt |
|---|---|
| 11.2 | Bestand, OSV-Daten an der Leitstelle, Abgleich, Problem in HA |
| 11.3 | veraltete Pakete („neuere Version verfügbar“) |
| 11.4 | Aktualisieren per Knopf, mit Schutz gegen bösartige neue Versionen |
| 11.5 | Container-Images melden (neu gebaut, neuerer Tag), Neubauten per Knopf (ADR-0113, ADR-0119) |

**Bestand (Agent).** Ein *Ort* (`location`) ist ein Platz, an dem ein Paketmanager installiert hat. Er hat eine Art,
ein Ökosystem (`PyPI`, `npm`, `NuGet`, `Go`, `crates.io`, `RubyGems` oder `Maven`, wie OSV sie schreibt) und eine
Kennung nach den Regeln der App-Kennungen:

| Art | Was | Gelesen aus |
|---|---|---|
| `npm-global` | `npm install -g` | `package.json` jedes Pakets unter `node_modules`, auch verschachtelt |
| `npm-dir` | ein Ordner mit `package.json` und `node_modules`: Node-REDs Benutzerordner, ein Projekt | wie oben; direkt ist, was `package.json` verlangt |
| `pip-site` | `site-packages` eines Interpreters (pip systemweit oder `--user`) | `*.dist-info/METADATA`, `*.egg-info` |
| `venv` | eine virtuelle Umgebung (`pyvenv.cfg`), auch die Apps von pipx | wie oben |
| `dotnet-app` | ein Ordner einer .NET-Anwendung (ADR-0243); nur für eine Leitstelle, die `ecosystem:NuGet` ankündigt, nie aktualisiert | `*.deps.json`: die Bibliotheken vom Typ `package`; direkt ist, wovon die eigenen Projekte der Anwendung abhängen |
| `go-binaries` | ein Ordner mit Go-Programmen (ADR-0244); nur für eine Leitstelle, die `ecosystem:Go` ankündigt, nie aktualisiert | die Build-Information jedes Programms: sein Hauptmodul (direkt), seine Module und `stdlib` im Release der Toolchain |
| `rust-binaries` | ein Ordner mit Rust-Programmen, gebaut mit cargo-auditable (ADR-0245); nur für eine Leitstelle, die `ecosystem:crates.io` ankündigt, nie aktualisiert | der Abschnitt `.dep-v0` jedes Programms: das Wurzel-Crate (direkt) und die Crates von crates.io, mit denen es läuft |
| `gem-home` | ein Gem-Verzeichnis (`GEM_HOME`, ein Bundler-Pfad) (ADR-0246); nur für eine Leitstelle, die `ecosystem:RubyGems` ankündigt, nie aktualisiert | `specifications/*.gemspec` und `specifications/default`, als Text gelesen; direkt ist, was kein anderes Gem braucht |
| `java-archives` | ein Ordner mit jar- und war-Dateien (ADR-0247); nur für eine Leitstelle, die `ecosystem:Maven` ankündigt, nie aktualisiert | `META-INF/maven/*/*/pom.properties` jedes Archivs und der jars in seinem `BOOT-INF/lib`, `WEB-INF/lib`, `lib`; direkt ist das eigene Artefakt des Archivs |

- **Kein Paketmanager läuft, niemand draussen wird gefragt.** Der Agent liest nur die Metadaten, die pip und npm
  hinterlassen. Das geht als root und als LocalSystem gleich, auch in fremden Benutzerprofilen, und kostet wenig
  (knapp 3000 Pakete unter Windows: etwa 3 s).
- **Nur reguläre Dateien, und kein Warten.** Jeder Leser des Inventars öffnet eine Datei, ohne auf einen Schreiber
  zu warten, und fragt die geöffnete Datei, was sie ist: Eine Pipe, ein Gerät, ein Socket oder ein Ordner, wo
  Metadaten hingehören, wird nicht gelesen und zählt als übersprungener Eintrag, der Rest des Orts wird gelesen.
  Einem Link wird gefolgt. Eine Datei, die ganz gelesen wird, wird nur bis zu ihrer Grenze gelesen; darüber zählt
  sie als nicht vorhanden
  ([ADR-0280](../docs/adr/0280-the-agent-reads-only-regular-files-and-waits-for-none.md)).
- **Bekannte Orte** (`packages.detect`, Standard an):
  - Linux: `/usr/lib/node_modules`, `/usr/local/lib/node_modules`, `/usr/local/lib/python3*/{dist,site}-packages`,
    `~/.local/lib/python3*/site-packages` von root und `/home/*`, pipx (`~/.local/share/pipx/venvs/*`,
    `/opt/pipx/venvs/*`), Node-RED (`~/.node-red`).
  - Windows: je Benutzer npm (`AppData\Roaming\npm\node_modules`), Python (`AppData\Local\Programs\Python\*`),
    `pip --user`, pipx und `.node-red`; dazu `%ProgramFiles%\Python*`. Die Kennung trägt den Benutzer
    (`npm-global-bob`).
  - Windows, **Container von MSIX-Apps** ([ADR-0079](../docs/adr/0079-detect-packages-in-msix-app-containers.md)):
    Was ein Prozess einer MSIX-App (z. B. der PowerShell aus dem Store) nach `AppData` schreibt, liegt unter
    `AppData\Local\Packages\<Paket>\LocalCache`. Der Dienst sieht es am üblichen Pfad nicht. Deshalb liest er dort
    `Roaming\npm\node_modules` und `Roaming\Python\*\site-packages` jeder App sowie das `pip --user` der Python aus dem
    Store (`local-packages\Python*\site-packages`). Die Kennung trägt App und Benutzer
    (`powershell-pip-user-python312-bob`, `store-pip-user-python312-bob`). Ein Lauf des Agenten *in* einer solchen App
    (`vordr-agent packages` aus der Shell einer MSIX-App) sähe diese Pakete doppelt; Prüfläufe deshalb aus einer
    gewöhnlichen PowerShell starten.
  - .NET-Anwendungen ([ADR-0243](../docs/adr/0243-nuget-packages-of-dotnet-applications-are-read-from-their-deps-json.md)),
    ein Ordner mit einer `*.deps.json`: unter Linux `/opt/*`, `/srv/*`, `/var/www/*`; unter Windows `%ProgramFiles%\*`,
    `%ProgramFiles%\*\*`, `C:\inetpub\wwwroot` und seine Unterordner. Die Kennung ist `dotnet-<was die Sterne
    trafen>`. Nur für eine Leitstelle, deren `status` `ecosystem:NuGet` nennt, was sie mit `NuGet` in `osv.ecosystems`
    tut: eine andere zeigte die Zahlen als unbekannt. Vördr aktualisiert sie nicht und fragt keine Registry; eine
    Korrektur ist `by_hand`.
  - Go-Programme ([ADR-0244](../docs/adr/0244-go-modules-of-go-programs-are-read-from-their-build-information.md)),
    ein Ordner mit einem Go-Programm: unter Linux `/usr/local/bin`, `/opt/*`, `/opt/*/bin`, `go/bin` von root und
    `/home/*`; unter Windows `%ProgramFiles%\*`, `%ProgramFiles%\*\bin`, `go\bin` jedes Benutzers. Nur für eine
    Leitstelle, die `ecosystem:Go` nennt; Orte eines Ökosystems, das sie nicht nimmt, werden gar nicht geöffnet. Nicht
    `/usr/bin`: den hält apt.
  - Rust-Programme, gebaut mit cargo-auditable
    ([ADR-0245](../docs/adr/0245-crates-of-rust-programs-are-read-from-their-cargo-auditable-section.md)): die Orte
    der Go-Programme und `.cargo/bin` von root, `/home/*` und jedem Windows-Benutzer. Nur für eine Leitstelle, die
    `ecosystem:crates.io` nennt.
  - Gem-Verzeichnisse ([ADR-0246](../docs/adr/0246-installed-gems-are-read-from-their-specifications.md)):
    `/var/lib/gems/*`, `/usr/local/lib/ruby/gems/*`, `/usr/local/bundle`, `.gem/ruby/*` von root und `/home/*`,
    `/home/*/.local/share/gem/ruby/*`, `/opt/*/vendor/bundle/ruby/*`; unter Windows `C:\Ruby*\lib\ruby\gems\*` und
    `.gem\ruby\*` jedes Benutzers. Nur für eine Leitstelle, die `ecosystem:RubyGems` nennt. Nicht `/usr/lib/ruby` und
    `/usr/share/rubygems-integration`: die hält apt.
  - Java-Archive
    ([ADR-0247](../docs/adr/0247-maven-artifacts-are-read-from-the-pom-properties-in-java-archives.md)): `/opt/*`,
    `/opt/*/lib`, `/srv/*`, `webapps` und `webapps/*/WEB-INF/lib` von `/opt/*` und `/var/lib/tomcat*`; unter Windows
    `%ProgramFiles%\*`, `%ProgramFiles%\*\lib` und deren `webapps`. Nur für eine Leitstelle, die `ecosystem:Maven`
    nennt. Nicht `/usr/share/java`: den hält apt.
  - Leere Ordner sind kein Ort; das leere `/usr/local/lib/python3.11/dist-packages` hat jeder Debian-Host.
  - **Bewusst nicht:** `/usr/lib/python3/dist-packages`. Den Ordner verwaltet apt. Debian portiert Korrekturen zurück,
    ohne die Upstream-Version zu ändern, und OSVs PyPI-Bereiche kennen das nicht: Es gäbe falsche Funde. apt meldet
    diese Pakete schon (Quelle `apt`). Ebenso der npm, den das Node.js-Paket unter `%ProgramFiles%\nodejs` mitbringt
    (Quelle `winget`).
- **Weitere Orte** stehen in `agent.yaml`, `packages.locations`, je mit `id` und absolutem `path`. Der Pfad darf `*`
  enthalten, dann ist jeder Treffer ein Ort mit der Kennung `<id>-<was der Stern traf>`: `/opt/*/venv` mit der `id`
  `services` ergibt für `/opt/router/venv` den Ort `services-router`, `D:\projekte\*` mit `projekte` für ein Projekt
  `D:\projekte\webapp` den Ort `projekte-webapp`. Ein Treffer darf die Umgebung selbst sein oder ein Projekt, das sie
  in `.venv` oder `venv` hat; hat ein Projekt Python und npm, entstehen zwei Orte (`-py`, `-npm`). Eine .NET-Anwendung
  oder Go- oder Rust-Programme daneben werden ein eigener Ort, `-nuget`, `-go`, `-rust`, `-java` oder `-gems` (ein
  Bundler-Projekt: sein `vendor/bundle/ruby/*`); die anderen behalten ihre Kennung.
- **Je Paket:** Name, Version, `direct` (für sich installiert: oberste Ebene von `npm -g`, in `package.json` verlangt,
  bei Python keine andere Verteilung der Umgebung verlangt es, Extras nicht gezählt) und `via` (bei verschachtelten
  npm-Paketen das oberste Paket, mit dem es kam; das zu aktualisieren hilft).
- **Was ein Paket festhält** (`holds`, [ADR-0129](../docs/adr/0129-findings-say-where-their-fix-is.md)), höchstens
  zwei je Paket:
  - der engste Bereich unter allem, was am Ort davon abhängt: bei npm `dependencies` und `optionalDependencies` der
    installierten Pakete, je für die Kopie, auf die Node.js die Abhängigkeit auflöst (das nächste `node_modules/<name>`
    vom Abhängigen aufwärts); bei Python `Requires-Dist` ohne Umgebungsmarker und ohne Extra. Bei einer Umgebung in
    einem Projektordner (`.venv`, `venv`) auch die Dateien des Projekts: die Version in `uv.lock`, `poetry.lock`,
    `pdm.lock` oder `Pipfile.lock`, die Angabe in `requirements*.txt` (ohne Optionen, Verweise und Marker). Form
    `{by: "<name>@<version>" oder "<datei>", range}`;
  - bei npm das äusserste Paket mit `bundleDependencies` über ihm: Es kam in dessen Tarball, `{by, bundled: true}`.
  - Ein Bereich ohne Obergrenze hält nichts fest und fällt weg, ebenso einer, den der Agent nicht lesen kann (Tag,
    URL, git, Alias). Das `package.json` eines npm-Ordners selbst zählt nicht: Ein Update schreibt es neu.
- **Was nicht passt, bleibt am Host.** Namen und Versionen werden später Argumente von pip und npm (11.4). Nur, was ein
  Register annehmen würde, geht hinaus. Der Rest zählt als `skipped`, etwa ein `package.json` mit
  `"name": "evil; rm -rf /"`.
- **Grenzen:** höchstens 20 000 Pakete je Ort und 3 MiB je Nachricht. Wird es mehr, halbiert der Agent den grössten
  Ort, bis es passt, und der Ort trägt den Code `too_many_packages`. Sonst trennte die Leitstelle die Verbindung (4 MiB
  je Nachricht). Gelinkte Pakete (`npm link`, unter Windows Junctions) liest er, steigt aber nicht hinein: Sie sind
  jemandes Arbeitskopie.
- **Wann:** nach jeder Prüfung (alle 6 h und auf „Jetzt prüfen“), als Nachricht `inventory`, nur an eine Leitstelle mit
  Merkmal `inventory` (6.2). `vordr-agent packages` zeigt am Host genau, was gesendet würde.
- **Standard an:** Der Bestand ändert nichts und fragt niemanden ausserhalb, wie `check`. `packages.inventory: false`
  schaltet ihn ab.

**OSV-Daten (Leitstelle).** Mit dem Abschnitt `osv:` in `hub.yaml` lädt die Leitstelle die ganzen Dumps von osv.dev
(`<url>/<ökosystem>/all.zip`, öffentlicher Bucket, täglich neu) und gleicht selbst ab. **Keine Paketliste eines Hosts
verlässt das Netz**; `api.osv.dev` bekommt keine Anfrage.

- Alle 24 h (`refresh_hours`) fragt sie mit dem ETag der letzten Antwort. Unverändert heisst `304`, eine Anfrage.
- Neu: Die Datei landet in `<state_dir>/osv`. Daraus baut die Leitstelle einen kleinen Index (`<ökosystem>.idx`, gob,
  gzip) und löscht die Datei wieder.
- Scheitert es, bleiben die alten Daten. Die Sicht nennt den Code (`download_failed`, `bad_archive`, `store_failed`,
  `implausible_dump`), neu versucht wird nach einer Stunde. Daten älter als `stale_hours` (Standard 72) heissen
  `stale`, noch keine heisst `missing`. HA zeigt das am Sensor „Schwachstellendaten“.
- **Unglaubwürdige Dumps** ([ADR-0085](../docs/adr/0085-keep-osv-data-when-a-dump-is-implausible.md)) ersetzen die
  Daten nicht: ein leerer Dump oder einer mit weniger als 90 % der Einträge oder der Schadsoftware-Einträge der Daten in
  Gebrauch (`implausible_dump`, beide Zahlen im Log). Sonst würde ein kaputter Dump die Leitstelle für jeden Plan
  bürgen lassen. Die alten Daten melden weiter und werden nach 72 h `stale`; dann bürgt die Leitstelle für nichts mehr.
  Eine gewollte grosse Bereinigung bei OSV übernimmt man, indem man `<ökosystem>.idx` löscht und die Leitstelle neu
  startet.
- Ohne `osv:` bewahrt die Leitstelle Bestände auf, gleicht aber nichts ab. Die Zahlen sind dann unbekannt, nicht null.
- Die Echtheit der Dumps sichert nur TLS zum Bucket; OSV signiert sie nicht.

Grössenordnung (Dumps von Ende Oktober 2026):

| | PyPI | npm |
|---|---|---|
| `all.zip` | 37,5 MB | 219,6 MB |
| entpackt | 81 MB | 389 MB |
| Einträge (ohne zurückgezogene) | 26 124 | 230 207 |
| davon Schadsoftware (`MAL-`) | 11 984 | 222 580 |
| Paketnamen | 13 580 | 225 895 |
| Index auf der Platte | 1,0 MB | 4,6 MB |
| Laden + Index bauen | rund 1 s | rund 5 s |

Heap mit beiden Indizes +112 MB (die Leitstelle allein braucht rund 14 MB). Auf der Platte sind die Spitze 220 MB
während des npm-Downloads, danach bleiben 6 MB. **Ein Container mit 512 MB RAM und wenigen GB freier Platte reicht
dafür.**

**Speicher der Leitstelle:** Ohne Grenze erreicht die Leitstelle beim Bau des npm-Index rund 370 MB RSS, danach
bleiben rund 175 MB. Die Spitze ist Abfall des Baus, nicht der Index. Die Unit setzt deshalb
`GOMEMLIMIT=200MiB`: Der Garbage Collector läuft früher, die Spitze bleibt nahe 200 MiB, ohne Zeitverlust. Es ist
keine harte Grenze; die Leitstelle wird dafür nie beendet. Begründung: [ADR-0073](../docs/adr/0073-soft-memory-limit-for-the-hub.md).

Die weiche Grenze begrenzt nur Abfall. Damit auch der belegte Speicher klein bleibt, schreibt und liest die Leitstelle
einen Index Paket für Paket und lässt aufgezählte Versionen weg, die ein Bereich desselben Eintrags abdeckt. Sind beide
Indizes geladen, liegt die Spitze beim Bau eines Debian-Releases dann bei rund 200 MB. Begründung:
[ADR-0287](../docs/adr/0287-the-package-index-is-written-package-by-package-without-versions-its-ranges-cover.md).

**Abgleich.**
- **Name:** PyPI nach PEP 503 (`Requests` ist `requests`, `zope.interface` ist `zope-interface`), npm genau.
- **Liste:** Steht die Version in der Liste `versions` des Eintrags, ist sie betroffen. Der Index behält nur die
  aufgezählten Versionen, die kein Bereich abdeckt (bei Alpine alle). Bei PyPI gilt dabei auch
  Gleichwertigkeit (`1.0` ist `1.0.0`).
- **Bereiche** vom Typ `ECOSYSTEM` und `SEMVER` werten wie im OSV-Schema aus:
  - die Ereignisse nach Version sortieren; `introduced: "0"` steht vor allem, bei gleicher Version `introduced` vor
    `fixed`;
  - dann aufwärts: `introduced` ≤ v macht betroffen, `fixed` ≤ v macht unbetroffen, `last_affected` < v ebenso;
  - `limit` begrenzt nach oben.
  - `GIT`-Bereiche nennen Commits und zählen nicht.
  - Daten werden genommen, wie sie dastehen: `dydx-v4-client` hat `introduced 1.1.5.post1`, `fixed 1.1.5`; nach der
    Regel ist damit jede Version ab 1.1.5.post1 betroffen.
- **Reihenfolge der Versionen je Ökosystem:**
  - PyPI nach PEP 440: Epoche zuerst, Release ohne Endnullen (`1.0` = `1.0.0`),
    `.dev` < `a` < `b` < `rc` (= `c`, `pre`) < Release < `.post` (= `-1`, `rev`, `r`), lokale Kennung zuletzt.
  - npm nach SemVer 2.0: Vorabversion vor ihrem Release; numerische Teile als Zahl (jeder Länge) und vor
    alphanumerischen; Build-Metadaten zählen nicht.
- **Was nicht parst, entscheidet nichts.** Ist eine Version (installiert oder im Eintrag) in der Ordnung ihres
  Ökosystems nicht lesbar, ist der Eintrag weder Treffer noch Entwarnung: Er zählt als `undecided` und erscheint in
  HA. Die Liste `versions` bleibt dabei gültig.
- **Schadsoftware** ist ein Eintrag mit `MAL-` als Kennung oder Alias. Zurückgezogene Einträge (`withdrawn`, z. B. ein
  falscher Schadsoftware-Verdacht) zählen nicht.
- **Ergebnis je Host** (`packages` in der Host-Sicht):
  - Orte mit Paketzahl und Code;
  - `malicious` (Pakete mit Schadsoftware-Eintrag) und `vulnerable` (mit anderen Einträgen; Schadsoftware nicht
    doppelt gezählt). Beide `null`, wenn für ein Ökosystem des Hosts Daten fehlen;
  - höchstens 50 Funde, Schadsoftware zuerst, dann die bekannt ausgenutzten (KEV, unten), dann nach Bewertung der
    Quelle (GHSA: CRITICAL … LOW), innerhalb einer Bewertung nach EPSS-Wert (unten), mit Kennungen, Aliasen (CVE, GHSA), `via` und `fixed_in`;
  - `fixed_in` ist die kleinste Version, die alle Einträge des Pakets behebt; leer, wenn einer keine Behebung nennt.
    Bei Schadsoftware bleibt es immer leer: Das Paket gehört entfernt, nicht aktualisiert.
  - **Wo die Behebung liegt** (`reach`, ADR-0129), je verwundbarem Fund. Ein Halt (`holds`) hält das Paket unter
    `fixed_in`, wenn er ein Bündel ist oder sein Bereich keine Version ab `fixed_in` zulässt; `held_by` nennt ihn.
    | `reach` | Bedeutung | Problem |
    |---|---|---|
    | `update` | ein direktes Paket, dessen Kandidat oder Korrektur (ADR-0111) `fixed_in` erreicht, an einem Ort, den HA aktualisieren darf | ja |
    | `update_via` | gehalten, aber ein direktes Paket, das es hält oder mit dem es kam, hat ein Update bereit (es bringt die Behebung vielleicht mit) | ja |
    | `refresh` | nichts hält es; die Abhängigkeiten des Orts lassen sich auffrischen (ADR-0104) | ja |
    | `by_hand` | nichts am Host hält es, aber Vördr aktualisiert dort nicht oder darf nicht | ja |
    | `held` | ein Halt hält es unter `fixed_in`, und nichts darüber hat ein Update bereit | nein |
    | `no_fix` | kein Release behebt alle Einträge | nein |
    | `too_new` | die Behebung ist erschienen, aber jünger als das Mindestalter | nein |
  - `waiting`: wie viele verwundbare Pakete warten (`held`, `no_fix`, `too_new`); gesetzt mit `vulnerable`.
- **Problem:** `malicious_package` steht vor allen anderen Gründen, es ist das Dringendste. `vulnerable_package` steht
  hinten und zählt nur Funde, bei denen jetzt jemand etwas tun kann (`vulnerable` > `waiting`, ADR-0129). Reparaturtext
  und Ereignis `vordr_problem` nennen diese Pakete (bis fünf, `{packages}`). Kommt hinter demselben Grund ein weiteres
  Paket dazu, meldet HA erneut. Wartende Funde stehen am Sensor, mit `reach` und `held_by`.
- Das Ereignisprotokoll der Leitstelle hält vom Bestand nur Zahlen fest, keine Paketlisten.

**Bekannte Ausnutzung (KEV, Leitstelle).** Mit dem Abschnitt `kev:` in `hub.yaml` markiert die Leitstelle jeden Fund
mit einer CVE, die der CISA-Katalog der Known Exploited Vulnerabilities führt
([ADR-0168](../docs/adr/0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md)): die
Paket-Funde unten und die Sicherheitsfunde, die ein Client der Leitstelle gibt (security-findings.de.md 6,
[ADR-0242](../docs/adr/0242-security-findings-carry-kev-and-epss-and-neither-needs-osv.md)); er braucht `osv:` nicht.
Ohne den Abschnitt holt sie nichts und markiert nichts; das ist der Standard.

- **Quelle:** der JSON-Feed des Katalogs (`url`, Standard
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, ein Spiegel im selben Format
  geht auch), CC0 1.0, rund 2 MB. Gelesen werden `catalogVersion`, `dateReleased`, `count` und je Eintrag `cveID`,
  `dateAdded`, `knownRansomwareCampaignUse`.
- **Holen** wie die OSV-Dumps: ganz, alle 24 h (`refresh_hours`), mit ETag und `Last-Modified` der letzten Antwort
  (Server beachten das eine oder das andere); unverändert heisst `304`. Aufbewahrt wie geholt in
  `<state_dir>/kev/catalog.json`, daneben `meta.json`; ein Neustart liest beide. Eine fehlende oder unlesbare Datei
  wird sofort geholt, ohne Validatoren.
- **Prüfungen:** Was nicht der Katalog ist (kein JSON, ein Feld fehlt, `count` weicht von den Einträgen ab), ist
  `bad_feed`; ein Katalog ohne lesbare Einträge oder mit weniger als 90 % der Einträge in Gebrauch ist
  `implausible_feed` (Regel von ADR-0085); dazu `download_failed`, `store_failed`. Der Katalog in Gebrauch bleibt, neu
  versucht wird nach einer Stunde. Ein Eintrag mit unlesbarer Kennung oder unlesbarem Datum fällt weg und wird im Log
  gezählt.
- **Zustand** in der Leitstellen-Sicht (`kev`): `ok`, `stale` (länger als `stale_hours`, Standard 72, nicht bestätigt),
  `missing`, mit Code, letzter Prüfung, `dateReleased`, `catalogVersion` und der Zahl der CVEs. Ein veralteter Katalog
  markiert weiter: Seine Einträge bleiben Tatsachen, nur neuere fehlen vielleicht.
- **Abgleich:** die CVE-Kennungen jedes Eintrags eines Funds (Kennung, Aliase, `upstream`), genau. Eine geführte gibt
  dem Fund `known_exploited: true`, `kev_cves`, `kev_added` (das früheste `dateAdded`: wann CISA sie aufnahm, nicht
  wann die Ausnutzung begann) und `kev_ransomware` (eine davon `Known`). `packages.known_exploited` zählt die
  markierten Funde des Hosts, Schadsoftware eingeschlossen; `null`, solange es keinen Katalog gibt oder `vulnerable`
  `null` ist.
- **Was es nicht ändert:** das Problem (`malicious_package`, `vulnerable_package` wie oben), Mindestalter,
  Ringverzögerungen und Fenster. Ob ein bekannt ausgenutzter Fund daran etwas ändern soll, wird eigens entschieden.
  Noch nicht markiert: Funde in Images (11.5) und Systemupdates.

**Vorhersage der Ausnutzung (EPSS, Leitstelle).** Mit dem Abschnitt `epss:` in `hub.yaml` (er braucht weder `osv:`
noch `kev:`) gibt die Leitstelle jedem Fund den EPSS-Wert seiner CVEs, Paket-Funden wie Sicherheitsfunden (ADR-0242):
die Wahrscheinlichkeit, die FIRST täglich veröffentlicht, dass eine CVE in den nächsten 30 Tagen ausgenutzt wird
([ADR-0241](../docs/adr/0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md)). Ohne den
Abschnitt holt sie nichts und bewertet nichts; das ist der Standard.

- **Quelle:** die Tagesdatei (`url`, Standard `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, die auf
  die Datei des Tages umleitet; ein Spiegel im selben Format geht auch), frei, Namensnennung erbeten; gzip-CSV von rund
  3 MB. Gelesen werden die Kommentarzeile (`model_version`, `score_date`) und je Zeile `cve`, `epss`, `percentile`.
- **Holen** wie der KEV-Katalog: ganz, alle 24 h, mit ETag und `Last-Modified`, die die datierte Datei hinter der
  Umleitung erreichen; eine Umleitung weg von https wird abgelehnt. Aufbewahrt wie geholt in
  `<state_dir>/epss/scores.csv.gz`, daneben `meta.json`.
- **Prüfungen:** keine Kommentarzeile mit `model_version` und `score_date`, eine andere Kopfzeile oder ein
  abgeschnittenes gzip ist `bad_feed`; keine lesbaren Zeilen, weniger als 90 % der CVEs in Gebrauch oder ein älteres
  `score_date` als das in Gebrauch ist `implausible_feed`; dazu `download_failed`, `store_failed`. Die Werte in Gebrauch
  bleiben, neu versucht wird nach einer Stunde. Eine Zeile mit unlesbarer Kennung oder einem Wert ausserhalb 0 … 1 fällt
  weg und wird im Log gezählt.
- **Zustand** in der Leitstellen-Sicht (`epss`): `ok`, `stale`, `missing` wie bei KEV, mit Code, letzter Prüfung,
  `score_date`, `model_version` und der Zahl der CVEs.
- **Abgleich:** die CVE-Kennungen jedes Eintrags eines Funds, genau. Der höchste Wert unter ihnen gibt dem Fund `epss`,
  `epss_percentile` und `epss_cve`; ist keine bewertet, fehlen die Felder.
- **Reihenfolge und was es nicht ändert:** Innerhalb einer Bewertung kommt der höhere Wert zuerst, Funde ohne Wert
  zuletzt; ein Wert hebt einen Fund nie über eine schlechtere Bewertung, und er ändert kein Problem, kein Mindestalter,
  keine Ringverzögerung und kein Fenster.

**Gegenprobe des Abgleichs:**

- Ein Bestand mit knapp 3000 Paketen ergibt eine Nachricht von rund 270 kB, weit unter der Grenze.
- Der Abgleich ist gegen unabhängige Versionsvergleiche geprüft: `packaging` (PyPA) für PyPI, npm's eigenes `semver`
  für npm, dazu eine getrennt geschriebene Bereichsauswertung. Über 1000 Paare aus Paket und Eintrag ergaben
  **keine Abweichung**.
- Die Gegenprobe ist selbst geprüft: Ein absichtlich verfälschtes Ergebnis meldet sie als Abweichung.

**In HA:** Sensoren „Schädliche Pakete“ und „Verwundbare Pakete“ je Host, sobald der Agent einen Bestand schickt. Ältere
Agenten bekommen sie nicht, vorhandene bleiben. Dazu der Diagnosesensor „Schwachstellendaten“ an der Leitstelle. Mit
`kev:` tragen die Funde im Attribut `findings` die KEV-Felder, „Verwundbare Pakete“ hat das Attribut `known_exploited`
(die Zahl), „Schwachstellendaten“ das Attribut `kev` (den Zustand des Katalogs). Mit `epss:` tragen die Funde `epss`,
`epss_percentile` und `epss_cve`, und „Schwachstellendaten“ hat das Attribut `epss` (den Zustand der Werte).

### 11.3 Veraltete Pakete

Begründung des Mindestalters: [ADR-0068](../docs/adr/0068-minimum-age-for-target-versions.md).

Für jedes direkte Paket (11.2) fragt der Agent das Register, welche Releases es gibt und wann sie erschienen sind. Das
tut er selbst; `packages.outdated: false` schaltet es ab (unten). Hinaus gehen nur Name und Version, wie bei pip und
npm. Die Paketliste geht sonst nirgends hin.

- **Register:** PyPI über `https://pypi.org/pypi/<name>/json`, npm über das volle Dokument
  `https://registry.npmjs.org/<name>` (nur dort steht `time`, die Veröffentlichungszeit je Version). Spiegel gehen über
  `packages.registries`.
- **Gelesen Schlüssel für Schlüssel:** Das npm-Dokument enthält das `package.json` jeder Version, bei `npm` selbst
  Dutzende MB. Als Ganzes eingelesen braucht der Agent dafür rund 90 MB, gestreamt (es liegt immer nur ein Wert im
  Speicher) rund 14 MB. Das zählt auf Hosts mit wenig RAM.
- **Zwei Versionen je Paket:**
  - `latest`: das neueste Release, das ein Update erreichen kann. Stabil, nicht zurückgezogen (PyPI: alle Dateien
    `yanked`; npm: `deprecated`, ausser leer gesetzt). Bei npm nicht über dem Tag `latest`, denn eine höhere Version
    ohne den Tag gehört zu einer anderen Linie. Neuer als das installierte.
  - `candidate`: das neueste solche Release, das seit mindestens `packages.min_age_days` (Standard 7, 1–90,
    abschalten geht nicht) öffentlich ist. **Nur ein Kandidat wird je installiert (11.4).** Ist `latest` jünger,
    nennt `latest_at` den Zeitpunkt; HA kann sagen, ab wann es Kandidat wird.
  - Das Alter eines PyPI-Release zählt ab seiner **neuesten** Datei: Zu einem alten Release kann später ein Wheel
    hochgeladen werden, und genau das wäre ein Angriffsweg.
  - `major`: der Sprung zu `latest` ändert die Hauptversion (wie bei winget, 11.1).
  - `security_candidate` (seit Agent 0.14.0,
    [ADR-0111](../docs/adr/0111-shorter-minimum-age-for-security-fixes.md)): das neueste solche Release, das seit
    `packages.min_age_days_security` (Standard 2, 1 bis `min_age_days`) öffentlich ist, nur wenn es neuer ist als
    `candidate`. Ob es ein Fund behebt, weiss nur die Leitstelle.
- **Wie oft:** höchstens alle `packages.outdated_hours` (Standard 24), höchstens 500 Namen je Lauf, je Name eine
  Anfrage, auch wenn er an mehreren Orten liegt (PyPI-Namen normalisiert). Dazwischen nimmt der Agent die letzten
  Antworten. Ein Paket, dessen Version sich inzwischen geändert hat, wartet auf den nächsten Lauf und behält keine alte
  Antwort.
  - Die letzten Antworten liegen auch im Zustandsordner (`outdated-packages.json`, für die Images
    `outdated-images.json`). Ein Neustart (Selbst-Update, Reboot) fragt deshalb nicht vorzeitig wieder.
  - Es ist nur ein Cache: Fehlt die Datei, ist sie unlesbar, stammt sie von anderen Einstellungen (Mindestalter,
    Registries) oder trägt sie eine Zeit nach jetzt (die Uhr lief zurück), fragt der Agent wie ohne sie.
- **Zustand statt Fehlertext:**
  - Ein Register, das nicht antwortet oder mit Fehler antwortet, zählt am Ort als `outdated_failed`.
  - Kennt das Register das Paket nicht (HTTP 404: aus einer Datei, einem Git-URL, einem privaten Index installiert),
    ist das kein Fehler, sondern `not_in_registry`.
- `packages.outdated: false` schaltet die Abfragen ab. Dann ist `outdated` unbekannt, nicht null.
- **Leitstelle:**
  - zählt `outdated` und listet bis zu 100 Pakete in `updates`; zuerst die, die ein Update jetzt nehmen kann, dann die,
    die warten;
  - prüft jeden Kandidaten gegen die OSV-Daten: `candidate_flagged` nennt die Einträge, die auf den Kandidaten selbst
    zutreffen. Ein Update dorthin lehnt der Agent ab (11.4). Beispiel: `axios` 1.14.1 war Schadsoftware, ein frisches
    Release genau der Art, die das Mindestalter fernhält;
  - setzt `fix` auf den `security_candidate`, wenn die installierte Version einen OSV-Eintrag hat und der
    Sicherheitskandidat keinen (ADR-0111). Ein solches Paket zählt als bereit; HA nennt es „Sicherheitskorrektur,
    kürzere Frist“.
- **Veraltet ist kein Problem:** Der Problemsensor bleibt aus. HA zeigt es am Sensor `sensor.vordr_<id>_outdated_packages`
  „Veraltete Pakete“ mit dem Attribut `updates`.

**Was das Mindestalter bewirkt:** Bei einem guten Teil der veralteten Pakete ist `latest` jünger als 7 Tage; dann ist
der Kandidat das Release davor (z. B. ein Release vom Vortag → Kandidat das vorige), bei manchen gibt es noch gar
keinen. Die Host-Sicht listet höchstens 100 Pakete (`MaxUpdates`), die Zahlen sind vollständig.

### 11.4 Aktualisieren per Knopf

Begründungen: [ADR-0069](../docs/adr/0069-package-updates-by-button-only.md) (nur per Knopf),
[ADR-0070](../docs/adr/0070-hub-vets-and-signs-the-update-plan.md) (signierte Prüfung des Plans),
[ADR-0071](../docs/adr/0071-no-code-during-install.md) (kein Code beim Installieren),
[ADR-0068](../docs/adr/0068-minimum-age-for-target-versions.md) (Mindestalter),
[ADR-0282](../docs/adr/0282-a-package-update-starts-nothing-that-another-account-can-change.md) (nichts, was andere ändern können).

pip- und npm-Pakete lassen sich per Knopf aktualisieren, je Paket oder je Ort, ausgelöst in HA. Lieferkettenangriffe
kommen meist als bösartige neue Version, des Pakets selbst oder einer Abhängigkeit. Darum ist jeder Schritt eine Schranke,
und die Schranken stehen im Agenten (die Leitstelle kann nur anfragen):

| Schutz | Wie |
|---|---|
| **Nur erlaubte Orte** | `packages.update` in `agent.yaml` nennt die Orte (Kennungen, `*` erlaubt). Standard: keiner. Nur `venv` (auch pipx) und npm (`npm-global`, `npm-dir`); pip ausserhalb einer Umgebung bleibt beim System oder beim Benutzer. Das Wartungsfenster (`install.window`) gilt wie für apt, samt der Ausnahme mit Grund (6.4). |
| **Kein automatisches Update** | Es gibt keinen Weg dazu: `install.auto` kennt nur `security` und `all`; die Leitstelle startet Paket-Updates nie selbst. |
| **Nichts, was andere ändern können** | Vor dem ersten Kommando - schon der Plan startet den Interpreter des Orts - sieht der Agent nach, wer ändern kann, was das Update startet: jeden Eintrag des Orts; jedes Programm, das es startet, samt dem Ordner, in dem es liegt (den Interpreter der Umgebung und unter Windows den, aus dem sie entstand; npm, unter Windows aus dem Ordner, den der Installer von Node.js eingetragen hat, nie über den Suchpfad, [ADR-0285](../docs/adr/0285-npm-on-windows-is-the-one-its-installer-registered.md)); die Konfiguration von npm neben einem globalen Ort; und die Ordner darüber. Das dürfen nur das Konto, unter dem das Update läuft, und die Administratoren des Hosts: unter Linux nach Besitzer, Rechtebits und Zugriffssteuerungsliste, unter Windows nach Besitzer und Zugriffsliste. Ein anderes Konto oder ein Eintrag, der sich nicht beurteilen lässt → `precheck_writable_by_others` mit dem Eintrag und dem Konto, und nichts wird gestartet. `packages.update_writable_by_others` nennt einen Ort, der trotzdem aktualisiert wird, mit einem Grund; der Agent protokolliert, was er gefunden hat ([ADR-0282](../docs/adr/0282-a-package-update-starts-nothing-that-another-account-can-change.md)). |
| **Mindestalter** | Jedes Ziel ist der Kandidat (11.3), am Lauf neu vom Register erfragt. Die **Abhängigkeiten** auch: npm löst mit `--before <jetzt − min_age_days>` auf, also nur Releases, die damals schon öffentlich waren. pip kennt das nicht verlässlich; der Agent prüft jede Version des Plans selbst am Register (neueste Datei, nicht zurückgezogen). Zu jung → `precheck_version_too_new`. **Ausnahme Sicherheitskorrektur** ([ADR-0111](../docs/adr/0111-shorter-minimum-age-for-security-fixes.md)): Pakete, die die Leitstelle im signierten Auftrag als `security_fix` nennt (direkte Pakete mit `fix`, beim Auffrischen die Abhängigkeiten mit Fund), nimmt der Agent mit `min_age_days_security`. Alles andere im Plan bleibt bei `min_age_days`: npm löst dann mit `--before` der kurzen Frist auf, und der Agent prüft jeden neuen Eintrag am Register. Ein Auftrag für einen ganzen Ort mit Korrekturen und anderen Paketen läuft in zwei Teilen: zuerst die Korrekturen allein mit der kurzen Frist, dann der Rest mit `min_age_days`. Beim Auffrischen gilt die kurze Frist nur für das Release, das an die Stelle einer Kopie mit Fund tritt (gleicher Pfad im Lock). |
| **Ganzer Plan vor jeder Änderung** | pip: `install --dry-run --report`; npm: `install --package-lock-only` in einem leeren Ordner (global) oder in einer Kopie von `package.json` und Lock (Projekt, Node-RED). Der Plan ist alles, was danach installiert wäre und vorher nicht war (Name und Version, nicht der Pfad: npm verschiebt Pakete im Baum). Global gibt es keine alte Lock-Datei; „vorher“ ist dort, was der Ort installiert hat ([ADR-0105](../docs/adr/0105-global-npm-plan-leaves-out-what-is-installed.md), seit Agent 0.12.1). Die Dateien, die das Update dafür liest - Lock-Dateien, `package.json`, den Bericht von pip -, liest es nur als gewöhnliche Dateien und bis zu einer Grenze; sonst `failed_package_manager` ([ADR-0280](../docs/adr/0280-the-agent-reads-only-regular-files-and-waits-for-none.md), [ADR-0282](../docs/adr/0282-a-package-update-starts-nothing-that-another-account-can-change.md)). |
| **Nur aus der Registry** | Jeder Eintrag des Plans hat in der Lock-Datei des Plans keine `resolved`-URL (im Paket seines Elternteils gebündelt) oder eine auf der Registry: gleiches Schema, gleicher Host, Pfad darunter. Ein anderer Host, git oder eine Datei → `precheck_not_from_registry`, vor der Prüfung durch die Leitstelle und vor jeder Änderung. Dafür ruft der Agent npm mit `--allow-remote=all` auf: npm 12 hält manche Registry-Tarballs für entfernte und lehnte sonst etwa ein globales Node-RED ab ([ADR-0128](../docs/adr/0128-check-npm-tarball-origins-and-let-npm-12-fetch-them.md)); npm 11 übergeht die Option. |
| **Nie eine Version, die OSV kennt** | Der Agent schickt den Plan (`vet`, nur an eine Leitstelle mit Merkmal `vet`). Die Leitstelle prüft jeden Eintrag gegen ihre OSV-Daten und antwortet mit einer **signierten Aussage** (Kontext `vordr/vet/v1`, gebunden an Auftrag und Host, höchstens 5 min alt). Der Agent nimmt nur eine Aussage an, die jeden Eintrag des Plans nennt und keinen sonst. Ein markierter Eintrag → `precheck_version_flagged`. Keine oder veraltete Daten, keine Antwort, eine Anfrage ausserhalb der Grenzen der Leitstelle (6.2, ganz, nie zum Teil) → `precheck_vetting_unavailable`. Die Leitstelle antwortet nur für einen laufenden Paket-Auftrag dieses Hosts. Eine Version, die OSVs Ordnung nicht lesen kann, gilt nicht als sauber. |
| **Oder eine, die nichts verschlimmert** | Nur für einen Ort, den `packages.weigh_findings` nennt, und nur mit einer Leitstelle, die `weigh` ankündigt ([ADR-0292](../docs/adr/0292-an-updates-vulnerabilities-are-weighed-against-the-installed-ones.md)): Die Anfrage nennt dann `weigh` und was das Update wegnimmt (`gone`), und die signierte Aussage trägt ein Urteil (`weighed`) über die Schwachstellen des Plans gegenüber denen des Orts im letzten Bestand. `no_worse` (der Ort hat jede schon) → installiert. `decide` (neue, jede nicht schwerer eingestuft und ohne höheren EPSS-Wert als die schlimmste installierte) → `precheck_decision_needed`, und die Leitstelle zeigt den Vergleich als `packages.decisions`. `worse` (Schadsoftware, im KEV-Katalog, schwerer eingestuft, höherer Wert oder nicht vergleichbar, auch weil Katalog oder Werte fehlen oder veraltet sind) → `precheck_version_flagged`. Der Befehl `accept_findings:<id>` startet das Update noch einmal mit dem Entscheid der Person; die Kennung steht für genau diese neuen Funde, und die Leitstelle wägt den Plan neu ab: dieselben → `accepted`, installiert; ein anderer → wieder `decide`. Schadsoftware stoppt das Update beim Agenten, was immer das Urteil sagt. |
| **Genau der geprüfte Plan** | pip: `install --no-deps` mit allen Versionen des Plans gepinnt; nichts wird neu aufgelöst. npm: dasselbe `--before`, also dieselbe Auflösung. |
| **Kein Code beim Installieren** | npm mit `--ignore-scripts`, pip nur Wheels (`--only-binary=:all:`), es sei denn `packages.allow_scripts` bzw. `packages.allow_sdist` nennen den Ort. Install-Skripte sind der übliche Weg bösartiger npm-Pakete. |
| **Nachprüfen** | Den Ort neu lesen: jedes Ziel in seiner Version, sonst `failed_verification`. pip zusätzlich `pip check`, vor und nach der Installation: Nur was es vorher nicht gemeldet hat, lässt den Lauf scheitern ([ADR-0231](../docs/adr/0231-pip-check-fails-an-update-only-for-what-it-did-not-report-before.md)). Danach die `health:`-Prüfungen wie bei apt. |
| **Als Besitzer** | Unter Linux laufen pip und npm als Besitzer des Orts (uid/gid, `HOME`), damit z. B. ein Node-RED-Benutzer seine Dateien behält. Unter Windows läuft der Dienst als LocalSystem; was er in ein Benutzerprofil schreibt, erbt dessen Rechte. Ein Ort in einem Benutzerprofil gehört diesem Benutzer, nicht dem Konto des Updates: „Nichts, was andere ändern können“ lehnt ihn ab, ausser `agent.yaml` nennt ihn. |
| **Namen nie als Option** | Ein Name beginnt mit Buchstabe oder Ziffer (PEP 508, npm), sonst kommt er weder in den Bestand noch in einen Auftrag. Sonst wäre `--index-url=…` ein „Paketname“. |

- **Auftrag:** `install` mit Umfang `pkg:<ort>` (alle Kandidaten des Orts) oder `pkg:<ort>/<name>`. Ort und Name stammen
  aus dem Bestand des Agenten. Die Leitstelle signiert nur, was der Host als aktualisierbar gemeldet hat (`update` am
  Ort) und, bei einem Namen, wo der Kandidat sauber ist. Die Version wählt der Agent, nie die Leitstelle.
- **Ältere Agenten** verstehen `pkg:` nicht; ihnen schickt die Leitstelle nichts, weil sie keinen Ort mit `update`
  melden.
- **Ablauf im Agenten:** Vorprüfung (5 %) mit dem Blick darauf, wer den Ort ändern kann, Plan, Prüfung durch die
  Leitstelle, dann Laufjournal und Installation (50 %), Nachprüfung, `health:` (97 %). Bis zur Installation ändert
  sich nichts.
- **HA:**
  - je aktualisierbarem Ort eine Update-Entität `update.vordr_<id>_packages_<ort>` („Pakete <ort>“): installiert
    „<n> Pakete“, neueste z. B. „3 veraltet, 1 bereit · 3f9a2c1b“ mit der `installable_id` des Orts (8.3); ohne
    bereiten Kandidaten (alle zu neu oder markiert) ist sie `off`
    ([ADR-0106](../docs/adr/0106-update-entity-on-only-when-vordr-would-install.md));
  - die Zusammenfassung zeigt zuerst, was ein Update jetzt nimmt, dann „zu neu“ und „von OSV markiert“;
  - Installieren aktualisiert den Ort, der Dienst `vordr.update_package` (Ziel: diese Entität, Feld `package`) ein
    Paket; mit dem Feld `reason` auch ausserhalb des Fensters (6.4).
- **Trockenlauf** (`vordr-agent packages --plan <ort>[/<name>]` = alles bis vor die Prüfung, ändert nichts). Was er
  typisch zeigt:
  - Ein globales npm-Paket, dessen neuere Releases alle jünger als das Mindestalter sind: `precheck_version_too_new`.
  - Eine ganze Python-Umgebung mit einer Abhängigkeit, die es nur als Quellpaket gibt: „nur Wheels“ blockiert damit den
    ganzen Ort. Dann je Paket aktualisieren oder `allow_sdist` setzen.
  - Eine Linux-venv auf einem Windows-Laufwerk: Der Windows-Agent findet keinen Interpreter und meldet das, statt zu
    raten.
  - Ein Ort in einem Benutzerprofil unter Windows oder einer, den eine Gruppe beschreiben darf:
    `precheck_writable_by_others`, mit dem Eintrag und wer ihn ändern kann.
  - Ein npm-Ort auf einem Windows-Host ohne Node.js für alle Benutzer: `rejected_unsupported`.
- **Nicht gebaut:** pip ausserhalb von Umgebungen (`pip-site`), `npm link`-Pakete, Rückbau eines Updates (`npm`/pip
  haben keinen; der vorige Stand ist im Laufprotokoll und im Backup).

**Abhängigkeiten mit Fund auffrischen** ([ADR-0104](../docs/adr/0104-refresh-indirect-dependencies-within-their-ranges.md),
Schritt 1 seit Agent 0.12.0, Integration 0.19.0):

- Die Kandidaten oben gelten für Pakete, die ein Ort um ihrer selbst willen hat. Ihre Abhängigkeiten bewegen sich nur
  mit ihnen, und gerade dort liegen die meisten Funde. Der Dienst `vordr.refresh_dependencies` (Ziel: die Update-Entität
  des Orts, Feld `reason` für ausserhalb des Fensters) hebt sie innerhalb der Bereiche, die ihre Abnehmer erlauben.
- **Wo:** bisher nur npm-Ordner mit Lock-Datei (Projekt, Node-RED-Benutzerordner). Der Agent meldet das je Ort im
  Bestand (`deps`), die Leitstelle zeigt es als `capabilities.dependency_refresh` und nimmt den Befehl
  `refresh_deps:<ort>` nur dafür an. Auftrag: `install` mit Umfang `deps:<ort>`. Globales npm und pip-Umgebungen folgen.
- **Ablauf im Agenten**, mit denselben Schranken wie ein Update:
  1. Welche: Der Agent bietet der Leitstelle alle Abhängigkeiten an, die dort installiert sind (`vet`), die signierte
     Antwort markiert die mit Fund.
  2. Plan: zuerst der Blick darauf, wer den Ort ändern kann, wie beim Update (ADR-0282). Dann
     `npm update <namen> --package-lock-only` mit demselben `--before` in einer Kopie von `package.json` und Lock.
     Der Plan ist, was die neue Lock-Datei hat und die alte nicht. Jeder Eintrag muss aus der Registry kommen, sonst
     `precheck_not_from_registry` (ADR-0128, wie beim Update).
  3. Prüfung durch die Leitstelle: Ist die geplante Version einer genannten Abhängigkeit weiter markiert, bleibt sie
     draussen, und der Plan entsteht noch einmal ohne sie. Markiert die Leitstelle etwas, das das Update nur mitbringt,
     endet der Lauf vor jeder Änderung mit `precheck_version_flagged`.
  4. Laufjournal, dann `npm update <namen>` am Ort, mit demselben `--before` und ohne Install-Skripte (ausser
     `allow_scripts` nennt den Ort): npm löst gleich auf.
  5. Nachprüfen: Jeder Eintrag des Plans ist installiert, sonst `failed_verification`.
- **Was bleibt, wird genannt:** Eine Abhängigkeit, die keine erlaubte Version hebt, steht im Ergebnis des Laufs mit den
  Paketen, die sie festhalten („needs a new release of …“); ebenso eine, deren neueste erlaubte Version selbst einen
  Fund hat. Der Lauf ist dann trotzdem `ok`.
- **Trockenlauf:** `vordr-agent packages --plan-deps <ort>:<name>[,<name>…]` plant für die genannten Abhängigkeiten,
  ohne Leitstelle und ohne etwas zu ändern; die Lock-Datei bleibt unverändert. Eine Abhängigkeit, die innerhalb ihrer
  Bereiche nicht steigen kann, steht dort mit dem Abnehmer, der sie festhält.

### 11.5 Container-Images: veraltete und verwundbare melden, Neubauten per Knopf

Eigene Quelle statt updates2mqtt, zuerst nur melden
([ADR-0081](../docs/adr/0081-container-images-own-source.md)). Gebaut sind: welche Images veraltet sind
([ADR-0113](../docs/adr/0113-report-outdated-container-images.md)), welche bekannten Schwachstellen in ihnen stecken
([ADR-0120](../docs/adr/0120-known-vulnerabilities-inside-container-images.md), unten „Pakete in Images“) und das
Aktualisieren von Compose-Diensten auf den Neubau ihres Tags per Knopf
([ADR-0119](../docs/adr/0119-update-container-images-by-button.md), unten „Per Knopf aktualisieren“). Ohne einen
`image:`-Eintrag in `install.allowed_scopes` meldet Vördr nur und zieht, startet oder ändert keinen Container.

- **Einschalten je Host:** `packages.containers: true` in agent.yaml, Standard aus (neuer Netzverkehr vom Host).
  Nur unter Linux und nur mit `packages.inventory` an; die Images sind Teil des Bestands. `check-config` lehnt sonst ab.
- **Bestand (Agent, Paket `internal/images`):** die laufenden Container über die Engine-API am lokalen Socket
  (`/var/run/docker.sock`; eine Engine mit derselben API, etwa Podmans kompatibler Socket, passt an dieser Stelle),
  nur `GET`, kein CLI:
  - `GET /containers/json`, je Container `GET /containers/<id>/json` (Referenz, mit der er angelegt wurde,
    `Config.Image`) und je Image `GET /images/<id>/json` (`RepoDigests`, `RepoTags`, `Created`, Plattform,
    `Config.Labels`).
  - Ein Eintrag je Image und Tag, mit den Namen der Container. `name` ist das Repository samt Registry
    (`docker.io/library/nginx`), `version` der Tag, `digest` der Repo-Digest, mit dem es gezogen wurde.
  - Festgelegter Digest (`app@sha256:…`): verglichen wird unter dem Tag, den das Image auf dem Host für
    dasselbe Repository trägt (`RepoTags`; bei mehreren zuerst einer mit Versionsform, sonst der alphabetisch erste;
    [ADR-0117](../docs/adr/0117-compare-pinned-images-under-their-tag.md)). Ohne solchen Tag ist `version` der Digest,
    und das Image wird nur aufgeführt. Zwei Referenzen auf dasselbe Image unter demselben Tag sind ein Eintrag.
  - Lokal gebaut: gemeldet, nie verglichen, keine Registry wird gefragt. Lokal heisst ohne Repo-Digest (klassischer
    Image-Speicher) oder von Compose gebaut (Label `com.docker.compose.project` in der Image-Konfiguration): Der
    containerd-Image-Speicher gibt auch lokalen Builds einen Repo-Digest
    ([ADR-0115](../docs/adr/0115-recognize-images-compose-built-on-the-host.md)). Ein Container, der aus einer Image-ID
    angelegt wurde, hat keine Referenz und zählt als `skipped`.
  - Zustand statt Fehlertext: `no_engine` (kein Socket), `engine_unreachable` (Socket da, Engine antwortet nicht).
    Ein Container, der zwischen Liste und Abfrage verschwindet (404), fehlt nur selbst.
  - Über einen Allowlist-Proxy (`packages.container_engine`, nur für eine Instanz auf einem NAS): Die Images kommen
    allein aus der Containerliste und der Inspektion des Images über seine ID, nie aus der Inspektion oder dem Archiv
    eines Containers; ein Proxy, der nicht antwortet, ist `engine_unreachable`
    ([ADR-0272](../docs/adr/0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md)).
- **Ort im Bestand:** `containers`, Art `container`, Ökosystem `oci`. Der Agent schickt ihn nur einer Leitstelle, die
  das Merkmal `containers` ankündigt ([ADR-0067](../docs/adr/0067-hub-announces-features.md)): Eine ältere Leitstelle
  zählte die Images sonst zu den pip/npm-Paketen und hielte die Funde für unbekannt.
- **Registry, anonym:** höchstens alle `outdated_hours`, nur mit `outdated`, über die Distribution-API und HTTPS.
  - Eigener Zeitplan: Ein Check, der die Engine nicht lesen konnte oder dessen Leitstelle noch keine Images annahm,
    vergleicht nichts und hält den nächsten Vergleich nicht auf. Der Ort sagt, wann verglichen wurde (`compared_at`);
    bis dahin sind `outdated` und `ready` an der Leitstelle unbekannt.
  - Antwortet die Registry mit 401 und `WWW-Authenticate: Bearer`, holt der Agent beim genannten Realm (nur `https`)
    ein Token für Lesezugriff, ohne Zugangsdaten. Ein 401 auf ein Token einer früheren Anfrage holt einmal ein frisches
    (die von Docker Hub laufen nach fünf Minuten ab). Erst 401/403 mit frischem Token oder 404 heisst
    `not_in_registry` (privat oder weg). 429, 5xx und Netzfehler zählen als `outdated_failed`.
  - Docker Hub (`docker.io`) antwortet unter `registry-1.docker.io`.
- **Downloads, die als Pull zählen:** `HEAD` zählt bei Docker Hub nicht, ein Manifest-Download schon, auf dieselbe
  anonyme Grenze wie die Pulls des Hosts selbst, oft geteilt mit allen Hosts hinter derselben öffentlichen Adresse.
  - Konfiguration und Bauzeit je Digest und Plattform behält der Agent in `<state_dir>/image-cache.json` (bis 4096,
    die am längsten ungenutzten fallen weg). Ein Digest ändert seinen Inhalt nie: Weder spätere Läufe noch ein
    neu gestarteter Agent laden dieselben Manifeste noch einmal.
  - Höchstens 20 Manifest-Downloads je Registry und Lauf; der Rest zählt als `outdated_failed` und kommt im nächsten
    Lauf dran.
- **Neu gebaut:** `HEAD` auf das Manifest des Tags. Weicht der Digest vom Repo-Digest ab, liest der Agent das Image
  für seine Plattform: Index → Manifest der Plattform → Konfiguration (`created`).
  - Neu gebaut ist es, wenn das eine andere Konfiguration ist als die laufende, unabhängig von der Bauzeit:
    reproduzierbare Builds (distroless, ko, Bazel, Nix) behalten eine feste. Ein Index ändert sich auch, wenn nur eine
    andere Plattform oder eine Attestierung dazukommt; das ist kein Neubau.
  - Die laufende Konfiguration: beim klassischen Image-Speicher der Engine die Image-ID. Beim containerd-Speicher ist
    die ID der gezogene Digest; dann liest der Agent die Konfiguration dahinter aus der Registry. Hat die Registry
    diesen Digest nicht mehr, gilt der Tag als neu gebaut.
  - `rebuilt_candidate`: mindestens `min_age_days` alt.
  - Ein Container mit festem Digest bleibt auf seinem Build. Unter seinem Tag verglichen heisst `rebuilt` dann: Der
    Tag ist seit dem festgelegten Build weitergezogen, die Festlegung ist überholt (ADR-0117).
  - Antwortet `HEAD` auf den laufenden Tag mit 404 (Aufbewahrungsregel hat ihn gelöscht), liest der Agent trotzdem
    die Tag-Liste; erst wenn auch die verschlossen ist oder der Tag keine Form hat, zählt das Image als
    `not_in_registry`.
- **Neuerer Tag derselben Form:** optionales `v`, Zahlen mit Punkten, gleiche Anzahl Zahlen, gleiche Endung (`-`, `_`
  oder `+` und der Rest): `2.4.1-gpu` vergleicht nur mit `x.y.z-gpu`, `16` mit `17`.
  - Eine Zahl mit sechs oder mehr Ziffern ist ein Datum oder eine Build-Nummer (`20250108`), keine Version, und
    vergleicht nur mit einer ebensolchen: `alpine:3` findet das Datums-Tag `20250108` nicht neuer.
  - Tags ohne Zahl (`latest`, `stable`) haben keine Form, ein laufender Vorabversions-Tag (`rc`, `beta` …) auch nicht:
    nur „neu gebaut“.
  - Die Tag-Liste kommt seitenweise (`Link: …; rel="next"`, nur auf demselben Host), höchstens 60 Seiten zu 1000 und
    je 1 MiB, behalten werden nur gültige Tags, höchstens 60000; eine längere gilt als nicht beantwortet, die neuesten
    Tags könnten auf einer ungelesenen Seite stehen. Für weitere Images desselben Repositorys hält ein Lauf höchstens
    120000 Tags. Die Grenze von 60 Seiten:
    [ADR-0121](../docs/adr/0121-read-tag-lists-of-up-to-60000-tags.md).
  - Von den neueren Tags, neueste zuerst, liest der Agent höchstens 5 bis zum ersten, der alt genug ist: `latest` der
    neueste, `candidate` der neueste mit mindestens `min_age_days`, `latest_at` dessen Bauzeit, solange er jünger ist.
    `major`: Die erste Zahl ändert sich. Ein Tag ohne Image für die Plattform des Hosts zählt nicht.
  - Der kleinere Schritt daneben
    ([ADR-0131](../docs/adr/0131-name-the-newest-tag-of-the-running-major-version.md)): Ist `candidate` eine neue
    Hauptversion, oder `latest` eine und kein Tag alt genug, liest der Agent auch die neueren Tags mit der laufenden
    ersten Zahl, neueste zuerst, wieder höchstens 5: `same_major` ist der erste davon mit mindestens `min_age_days`
    (ein Image auf 3.5: `candidate` 4.2, `same_major` 3.9). Liegt `candidate` schon in der laufenden Hauptversion,
    entfällt der zweite Gang. Eine Frage ohne Antwort zählt darin wie jede andere (`compare_failed`).
- **Alter:** `created` der Konfiguration. Vor 2013 (reproduzierbare Builds schreiben 1970) ist das Alter unbekannt:
  gemeldet (neu gebaut oder neuerer Tag), nie Kandidat.
- **Schranken:** höchstens 300 Anfragen je Lauf, Tokens eingerechnet; was danach offen ist, zählt als
  `outdated_failed`.
- **Warum keine Antwort** ([ADR-0126](../docs/adr/0126-say-why-an-image-comparison-got-no-answer.md)): Jedes Image,
  das als `outdated_failed` zählt, trägt im Bestand den Grund (`compare_failed`), aus der Antwort selbst, nie aus
  einem Fehlertext: `rate_limited` (429), `request_budget` (die 300 Anfragen), `manifest_share` (die 20
  Manifest-Downloads der Registry), `tag_list_too_long` (mehr Seiten, Tags oder Bytes als oben), sonst `no_answer`
  (Netz, 5xx, unlesbare Antwort, Zeit um). Es zählt der erste Grund des Images. Die Leitstelle zeigt sie als
  `compare_failed` (Image, Tag, Container, Grund; höchstens 100), HA als Attribut der Entität „Container-Images“,
  nicht im Recorder. Ein Agent davor meldet nur die Zahl.
- **Leitstelle:** bewahrt den Ort wie jeden Bestand, ohne OSV-Abgleich, und zeigt ihn getrennt von den Paketen in der
  Host-Sicht als `containers` (`images`, `local`, `outdated`, `ready`, `compared_at`, `updates` mit höchstens 100
  Images, die mit Kandidat zuerst). Solange die Images nie verglichen wurden (`compared_at` fehlt), sind `outdated` und
  `ready` unbekannt, nicht null. Veraltete Images sind kein Problem des Hosts. Ein Image nur mit `same_major` (die neue
  Hauptversion noch zu neu) zählt als `ready`: Es gibt etwas, das alt genug ist (ADR-0131).
- **Home Assistant:** eine Update-Entität je Host „Container-Images“ (`update.vordr_<id>_containers`). An nur, solange
  ihr Installieren-Knopf etwas nähme
  ([ADR-0150](../docs/adr/0150-the-image-entity-is-on-only-when-its-install-button-would-take-something.md)). Ohne
  erlaubte Dienste ohne Installieren und aus, und die Zusammenfassung beginnt mit „Nur gemeldet, Vördr aktualisiert
  keine Images“; mit erlaubten Diensten siehe „Per Knopf aktualisieren“. Neben einer neuen Hauptversion nennt sie den
  kleineren Schritt: „app 2.2.0 → 3.1.0 (neue Hauptversion, oder 2.4.0 in derselben Hauptversion)“. Die Liste steht
  im Attribut `updates` (mit `same_major`), nicht im Recorder
  ([ADR-0101](../docs/adr/0101-package-lists-stay-out-of-the-recorder.md)).
  - Der Sensor „Veraltete Images“ (`sensor.vordr_<id>_outdated_images`) zählt jedes veraltete Image (`outdated`), auch
    die, die Handarbeit bleiben: ein neuerer Tag, ein Dienst, den der Host nicht erlaubt, ein Host ohne erlaubte
    Dienste. Seine Attribute `ready` und `installable` sagen, wie viele einen Kandidaten haben und wie viele der Knopf
    nähme; `updates` listet sie, nicht im Recorder. Unbekannt, solange die Images nie verglichen wurden.
- Zu den veralteten pip/npm-Paketen (11.3): Liegt ein Paket an zwei Orten, etwa älter per `pip --user` und neuer im
  Interpreter, zeigt `pip list --outdated` nur das erste, Vördr beide Orte.

**Pakete in Images** ([ADR-0120](../docs/adr/0120-known-vulnerabilities-inside-container-images.md)):

- **Einschalten:** `Debian` und/oder `Alpine` in `osv.ecosystems` der Leitstelle. Dann kündigt sie das Merkmal
  `image_contents` an, und nur dann lesen Agenten die Pakete in ihren Images.
- **Agent:** je Image einen seiner Container, über `GET /containers/{id}/archive` der Engine, kein `exec`, kein Pull:
  - `/etc/os-release` (dem Link einmal folgend, sonst `/usr/lib/os-release`): Distribution und Release;
  - `/var/lib/dpkg/status`, bei distroless `/var/lib/dpkg/status.d/`, sonst `/lib/apk/db/installed`: die installierten
    Pakete mit Quellpaket (dpkg `Source`, apk `origin`).
  - Mit jedem Vergleich (`outdated_hours`), ohne `outdated` im selben Takt ohne Vergleich; dazwischen nur für ein
    Image, zu dem der Agent noch nichts hat, und das einmal. Die Antworten bleiben mit dem Vergleich im Zustandsordner.
  - Schranken: os-release 64 KB, Paketdatenbank 16 MB, 5000 Pakete je Image (`too_many_packages`). Passt die
    Inventur nicht in eine Nachricht, fallen zuerst die Pakete des Images mit den meisten weg (Code
    `too_many_packages` ohne Pakete, das Image bleibt); gekürzt wird nach Grösse, nicht nach Anzahl.
  - Zustand statt Fehlertext: `no_package_db` (distroless ohne Datenbank, scratch), `unreadable`, `unknown_release`.
- **Leitstelle:**
  - Sie lädt den Dump einer Distribution nur, solange ein Image eines ihrer Releases läuft, und baut nur für diese
    Releases einen Index (`Debian:13`, `Alpine:v3.23`).
  - Vorher prüft sie den Platz, Dump plus 256 MB (`no_space`).
  - Die Indexe bleiben auf der Platte. Für einen Abgleich lädt sie einen, gleicht jedes Image dieses Releases ab,
    behält die Ergebnisse und verwirft ihn wieder, einen nach dem anderen. Ein Debian-Release braucht im Speicher
    rund 40 MB, ausserhalb des Speichers unter 1 MB.
  - Jedes Release hat seinen eigenen Stand: Ein Index gilt nur für den Dump (ETag) und die Indexversion, aus denen er
    gebaut ist; sonst holt sie den Dump sofort. Ein Release ohne Einträge im Dump ist ein Zustand (`no_entries`), kein
    Fehler. Ein unglaubwürdig geschrumpftes behält seinen alten Index (`implausible_dump`), die anderen nehmen den
    neuen Dump. Ein unlesbarer Index wird vergessen und neu gebaut. Auch das Bauen wartet auf die Abgleichsperre.
  - Abgleich nach Quellpaket und Quellversion, wie Debian und Alpine ihre Meldungen schreiben. Gezählt wird je CVE:
    einmal, auch wenn Debian ihn als DEBIAN-CVE und als DSA veröffentlicht; eine DSA für mehrere CVEs zählt jeden.
    „unimportant“ zählt für dieses Paket nicht, gleich welche Meldung den CVE nennt.
  - Die Quellpakete des Kernels zählen nicht
    ([ADR-0122](../docs/adr/0122-kernel-advisories-in-images-do-not-count.md)): Debian `linux` und die
    versionierten `linux-<version>` (`linux-6.12`), Alpine `linux-lts` und `linux-grsec`. Ein Container läuft auf dem
    Kernel des Hosts; das Image trägt höchstens dessen Header (`linux-libc-dev`). Ihre Meldungen stehen je Image als
    `kernel`, ausser ein anderes Paket des Images hat denselben CVE, dann zählt er dort. Pakete, die nur `linux` im
    Namen tragen (`util-linux`, `linux-pam`, `linux-base`), zählen wie alle.
  - Je Image `fixable` (ein neueres Paket behebt es) und `unfixed` (noch keine Korrektur), mit den IDs; ein Image
    ohne Abgleich mit Grund (`not_read`, `unsupported_distribution`, `unsupported_release`, `no_data`,
    `too_many_packages`). Ein Image nur mit Meldungen des Kernels steht mit `kernel` in der Liste und zählt weder als
    `fixable` noch als `unfixed`.
  - Ob ein neueres Image bereitsteht
    ([ADR-0130](../docs/adr/0130-image-entity-needs-attention-only-with-a-newer-image.md)): je Image `newer`, wenn es
    einen Kandidaten hat (Neubau oder neuerer Tag, alt genug). `fixable_newer` zählt die Images mit `fixable` und
    Kandidat; nil, solange `fixable` nil ist oder die Images nie mit ihren Registries verglichen wurden. Images mit
    `fixable` und Kandidat stehen zuerst. Ein behobenes Paket der Distribution heisst noch nicht, dass ein neueres Image
    da ist: Das kommt erst, wenn der Herausgeber neu baut.
  - In der Datenübersicht (`osv`) erscheinen nur Releases, die ein Image braucht.
- **Home Assistant:** dieselbe Entität „Container-Images“.
  - Schwachstellen allein schalten sie nicht an, auch behebbare nicht: an nur mit einem Kandidaten (ADR-0130), und nur
    mit einem, den der Installieren-Knopf nähme (ADR-0150, wie ADR-0106 für die anderen Update-Entitäten). Ist sie an,
    nennt `latest_version` dazu, für wie viele Images mit behebbaren Meldungen ein neueres Image bereitsteht („1 durch
    neueres Image behebbar“).
  - Die Zusammenfassung sagt je Image, ob ein neueres Image bereit ist: „2 behebbar, neueres Image bereit“ oder „2 in
    der Distribution behoben, noch kein neueres Image“; Meldungen ohne Korrektur wie bisher. Eine Leitstelle vor
    ADR-0130 sendet kein `fixable_newer`; dann bleiben die Zahlen ohne diesen Zusatz.
  - Die Liste steht im Attribut `vulnerable`, nicht im Recorder, je Image mit `kernel`, wo es Meldungen des Kernels
    gibt, und `newer`; die Zusammenfassung nennt die Meldungen des Kernels nicht.
  - Kein Problem des Hosts.
- **Ubuntu** ist noch nicht dabei: OSV schreibt seine Releases anders (`Ubuntu:24.04:LTS`), und sein Dump ist zehnmal
  so gross wie Debians. Ubuntu-Images zeigen `unsupported_distribution`.

**Per Knopf aktualisieren** ([ADR-0119](../docs/adr/0119-update-container-images-by-button.md)):

- **Erlauben je Dienst:** `image:<projekt>/<dienst>` in `install.allowed_scopes`, `*` für einen beliebigen Teil
  (`image:web/*`). Standard: keiner. Braucht `packages.containers` und `packages.outdated`; `default_scope`
  bleibt für die Systempakete und ist nie ein `image:`-Eintrag. `check-config` lehnt sonst ab und nennt die Dienste.
- **Was geht:** nur der Neubau des Tags, den die Compose-Datei nennt, und nur ab `min_age_days`, und nur das Image,
  nie die Konfiguration. Handarbeit bleiben:
  - ein neuerer Tag (1.2 → 1.3) und ein gepinnter Digest: beides braucht eine geänderte Compose-Datei;
  - ein Dienst mit mehr als einem Container (Compose skalierte ihn auf seine Datei);
  - ein Tag, den noch ein anderer Container nutzt (er würde mitwandern). Ausgenommen ist ein gestoppter Container
    desselben Compose-Projekts (`exited`, `created`, `dead`), etwa ein einmaliger Helfer, der vor dem Dienst Rechte
    setzt: Er behält sein Image und nimmt das neue erst, wenn Compose ihn mit dem Projekt neu erstellt
    ([ADR-0123](../docs/adr/0123-stopped-containers-of-the-project-do-not-share-the-tag.md)). Der Lauf startet ihn
    nicht neu (`--no-deps`); einen Dienst, dessen Helfer vor jeder neuen Version laufen muss (Datenbank-Migration),
    nicht erlauben;
  - ein Container ohne Compose-Labels oder von `docker compose run`, ein auf dem Host gebautes Image, ein Projekt,
    dessen Ordner oder Dateien fehlen oder nicht absolut sind;
  - ein Dienst, dessen Compose-Dateien oder Variablen sich seit seinem Start geändert haben (anderer
    Konfigurations-Hash): ihn einmal von Hand hochfahren.
- **Bestand:** Der Agent liest die laufenden Container und meldet je Image die Dienste, die er aktualisieren darf und
  kann (`updatable`, ohne die Hash-Prüfung, die erst der Lauf macht); die Leitstelle bietet nur diese an
  (`capabilities.image_updates`), zeigt sie je Image (`services`) und zählt, was der Knopf nähme (`installable`: ein
  Neubau, alt genug, eines solchen Dienstes).
- **Aufträge:** `image:<projekt>/<dienst>` für einen Dienst, `images` für jeden erlaubten (der Agent wählt). Der
  Auftrag nennt nur Namen, kein Image, keinen Tag, kein Argument. `min_interval_h` hält sie nicht auf (wie pip/npm),
  ein Lauf mit Änderung zählt aber als Installationslauf. Die Sicherung vor dem Lauf (ADR-0030, ADR-0096) gilt wie für
  jedes `install`.
- **Lauf je Dienst,** jede Prüfung vor der ersten Änderung:
  1. Compose ist da und mindestens 2.22 (`up --pull`), sonst `rejected_unsupported`. Compose spricht immer mit der
     Engine des Agenten (`DOCKER_HOST`), gleich welcher Docker-Kontext für root gilt.
  2. Der Dienst lässt sich bewegen (siehe oben), sonst `rejected_scope_not_allowed` mit Grund.
  3. `docker compose … config --hash <dienst>` gibt den Hash aus dem Label des Containers, sonst
     `rejected_scope_not_allowed`.
  4. Die Registry jetzt fragen, worauf der Tag zeigt (nicht die Antwort der letzten Inventur; ihr Cache wird nur
     gelesen): kein Neubau → `ok` ohne Änderung; jünger als `min_age_days` → `precheck_version_too_new`; keine Antwort
     → `precheck_repo_unreachable`.
  5. Platz: das Vierfache des Downloads plus 256 MB im Datenordner der Engine (und bei containerd-Image-Store in
     dessen Ordner, wo es ihn gibt); zu wenig oder nicht lesbar → `precheck_disk_space`.
  6. Den Neubau über die Engine-API **nach Digest** für die geprüfte Plattform ziehen. Scheitert das, ist nichts
     geändert (`failed_package_manager`).
  7. Lauf-Journal schreiben. Ab hier läuft der Dienst zu Ende oder zurück, mit eigenem Zeitrahmen (30 min), auch
     wenn `install.timeout_min` abläuft oder der Agent stoppt.
  8. Das laufende Image als `<repo>:vordr-previous.<projekt>.<dienst>` behalten, den Tag der Compose-Datei auf den
     Neubau legen und `docker compose --project-name … --project-directory … --file … up --detach --no-deps --no-build
     --pull never <dienst>` mit den Dateien aus den Labels.
  9. Gesund: Der Container läuft mit dem neuen Image, mit Healthcheck `healthy`, und dann 30 s ohne Neustart, binnen
     3 min; dann `health` aus agent.yaml. Ein Container, der nach Sekunden stirbt und neu gestartet wird, kommt nie
     dahin.
  10. Sonst zurück: Das alte Image bekommt den Tag wieder, Compose erzeugt den Dienst erneut, das Behalten-Tag geht
      zurück (an den Rückweg des Laufs davor, falls es ihn gab), das neue Image wird entfernt; `failed_health` (bei
      gescheitertem Compose `failed_package_manager`) mit „rolled back“ im Detail.
  11. Gelingt es, entfernt der Agent das Image des Laufs davor, wenn es kein Name und kein Container mehr hält: eine
      Generation bleibt als Rückweg.
- `images` arbeitet die Dienste nacheinander ab. Nicht bewegbare, zu neue und ohne Antwort bleiben liegen und stehen
  mit Grund im Detail; ein Fehler nach einer Änderung wird zurückgenommen und beendet den Lauf. Ist nichts geschehen,
  sagt der Code warum (`precheck_disk_space`, `precheck_repo_unreachable`).
- **Home Assistant:** „Container-Images“ installiert (`install_images`), wenn der Host Dienste erlaubt und die
  Leitstelle etwas zählt, das der Knopf nähme (`installable`), mit Fortschritt; die Zusammenfassung beginnt dann mit
  „Neu gebaute Images der freigegebenen Dienste nimmt der Installieren-Knopf, neuere Tags bleiben Handarbeit“. Für
  Handarbeit allein bleibt die Entität aus (ADR-0150): Home Assistant führte sie sonst als Update, das sich nicht
  installieren lässt. Der Sensor „Veraltete Images“ zählt sie. Die Aktion `vordr.update_image` (Feld `service`:
  `<projekt>/<dienst>`) aktualisiert einen Dienst, mit `reason` auch ausserhalb des Fensters, ebenso
  `vordr.install_outside_window` für alle.

## 12. Leitstelle

- Go, eine Binary, systemd-Dienst. Zustand in Dateien wie im Vorbild-Projekt: Register (`registry.json`), Ereignisprotokoll
  (`events.jsonl`, nur anhängend, auf Wunsch nach Grösse gewechselt, siehe unten), Einstellungen und Ringe (`hub.yaml`).
  Keine Datenbank
  ([ADR-0011](../docs/adr/0011-state-in-files.md); Ort: [ADR-0054](../docs/adr/0054-hub-in-own-container.md)).
- Schnittstellen: Tunnel-Endpunkt (WebSocket über TLS, Zertifikat wird bei Erneuerung ohne Neustart nachgeladen),
  Home-Assistant-Endpunkt `/v1/ha` auf demselben Port ([ha-integration.de.md](ha-integration.de.md)), Download der
  Agent-Binaries (HTTPS: mit dem Token eines `agent_update`-Auftrags unter `/v1/agent/`, für einen neuen Host mit einem
  Einmal-Token aus Home Assistant unter `/v1/agent-download/`, 10.4). Keine Weboberfläche.
- Verwaltung nur lokal über einen Unix-Socket (`admin_socket`, Modus 0600 in einem 0700-Ordner): `vordr-hub list |
  show <node> | approve <node> --fingerprint <fp> | reject <node> | forget <node> | unhold <node> | check <node> |
  backup <node> | events`, für Home-Assistant-Clients (eigenes Register `clients.json`) `clients | approve-client <name> --fingerprint
  <fp> | reject-client <name> | forget-client <name> | client-role <name> --role <rolle>`. Ohne Socket: `key`,
  `check-config`, `version`. Noch nicht gebaut: ein Befehl für die Ringe (`rings`)
  ([ADR-0010](../docs/adr/0010-administration-only-local.md)). Die eine Ausnahme: Wo `hub.yaml` `ha_approves_hosts`
  setzt, darf ein Home-Assistant-Client mit Rolle `admin` auch einen wartenden Host freigeben (10.1,
  [ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
- **Beenden** (SIGTERM): Die Leitstelle nimmt nichts Neues mehr an, schliesst die Verbindungen der Agents und
  Home-Assistant-Clients und wartet bis zu 10 s, bis fertig ist, was sie angestossen haben (eine Meldung, die gerade
  gespeichert wird, das Ergebnis eines Jobs). Das Warten auf Job-Ergebnisse endet dabei mit `hub_stopping`, ohne
  etwas einzutragen: der Lauf bleibt offen, der nächste Hello des Agents klärt ihn
  ([ADR-0142](../docs/adr/0142-the-hub-waits-for-its-sessions-work-when-it-stops.md)).
- **Backup-Prüfung ansehen** (`vordr-hub backup <node>`): was die Prüfung vor einem Install jetzt entschiede (10.2);
  fragt den Backup-Server, schickt nichts.
- **Hosts lesen** (`vordr-hub list [--json]`, `vordr-hub show <node> [--json]`,
  [ADR-0171](../docs/adr/0171-the-hub-command-line-gives-programs-a-versioned-host-view.md)):
  - `list` zeigt eine Zeile je Host für Menschen, `show` einen Host vollständig: Agent und seit wann, System,
    Hardware, Richtlinie, Updates, Neustart, Problem, letzter Lauf, Warteschlange, Backup, Pakete. Dieser Text kann
    sich mit jeder Release ändern.
  - `--json` gibt ein Dokument für Programme aus: `format`, `code`, `ha_protocol`, `hub_version`, `at` und `nodes`
    (nie null; `show`: der eine Host, oder keiner bei einer Ablehnung). Jeder Host trägt, was das Register weiss
    (Zustand, Fingerprint, zuerst gesehen und entschieden, Agent-Version und seit wann, Fakten, Verben, Richtlinie,
    ausstehend seit, letzte Installation, die Zahlen des letzten Berichts) und, wenn freigegeben, `view`: die
    Host-Sicht genau so, wie Home Assistant sie bekommt (Abschnitt 8, `wire.HostView`).
  - Das Dokument ist eine stabile Schnittstelle. Innerhalb von `format` 1 kommen Felder nur hinzu; alles andere
    erhöht `format`. `view` ändert sich unverträglich nur zusammen mit `ha_protocol`. Ein Programm prüft beide Nummern
    und übergeht unbekannte Felder; fehlt ein Feld oder ist es null, ist es unbekannt oder trifft nicht zu.
  - Exit-Status: 0 `ok`; 1 die Leitstelle lehnt ab, mit dem Grund in `code` (`unknown_node`, `bad_request`), oder
    `hub.yaml` hat Mängel; 2 keine brauchbare Antwort: falsche Befehlszeile, keine `hub.yaml`, der Socket antwortet
    nicht, oder die laufende Leitstelle ist älter als der Befehl (Binary ersetzt, Dienst nicht neu gestartet). Bei 2
    steht nichts auf stdout.
  - Keine öffentlichen Schlüssel, Tokens oder Signaturen: der Fingerprint benennt den Schlüssel. Die Buchführung des
    Registers für automatische Installationen und der rohe Bericht bleiben intern.
- **Ereignisprotokoll lesen** (`vordr-hub events [<node>] [--event <name>] [--since <wann>] [--limit <n>]`):
  - Die Leitstelle liest `events.jsonl` selbst und gibt die passenden Zeilen über den Socket zurück. Wer lesen darf,
    entscheidet der Socket, nicht die Dateirechte des Zustandsordners.
  - Gezeigt werden die neuesten passenden Zeilen, standardmässig 50, höchstens 5000, älteste oben.
  - `--since` nimmt eine Dauer zurück (`90m`, `24h`, `7d`), ein Datum (Mitternacht Ortszeit) oder eine Zeit nach
    RFC 3339.
  - Gelesen wird ohne die Schreibsperre: Die Leitstelle schreibt weiter. Eine Zeile, die gerade entsteht, ist dann
    unvollständig und wird als unlesbar gezählt und genannt, nicht übersprungen ohne Wort.
  - Gelesen wird auch über die gewechselten Dateien (unten): Die Leitstelle öffnet sie und die aktuelle Datei unter
    der Sperre und hat so einen stimmigen Satz, beginnt mit der neuesten Datei und liest eine ältere nur, solange diese
    noch etwas zur Antwort beitragen kann.
- **Grenze des Ereignisprotokolls** (`event_log` in `hub.yaml`,
  [ADR-0172](../docs/adr/0172-the-event-log-is-rotated-by-size-and-keeps-a-fixed-number-of-files.md)):
  - Ohne den Abschnitt wächst die Datei nur, wie bisher. Mit ihm (`max_size_mb`, Standard 32; `keep`, Standard 8)
    beginnt eine Zeile, die `events.jsonl` über die Grenze brächte, zuerst eine neue Datei: Die volle wird zu
    `events.jsonl.1`, die älteren rücken eine Nummer hoch, und was über `keep` hinausgeht, wird gelöscht. Auf der
    Platte bleiben höchstens (`keep` + 1) × `max_size_mb`. `check-config` sagt, was gilt.
  - Der Wechsel läuft unter der Sperre jedes Schreibens: Keine Zeile geht verloren oder steht doppelt. Jeder Schritt
    prüft zuerst, ob sein Ziel frei ist, und bricht sonst mit `target_exists` ab; nichts wird überschrieben. Eine
    Leitstelle, die mittendrin stehen bleibt, hinterlässt die Dateien in ihrer Reihenfolge (höhere Nummer, ältere
    Datei); ihr nächster Start öffnet oder erzeugt `events.jsonl`, und der nächste Wechsel füllt eine Lücke.
  - Die neue Datei beginnt mit dem Ereignis `event_log_rotated`. Ein Wechsel, der abbricht, schreibt
    `event_log_rotation_failed` mit seinem Code (`check_failed`, `target_exists`, `remove_failed`, `rename_failed`,
    `reopen_failed`); die Leitstelle schreibt in die Datei weiter, die sie hat, und versucht es nach einer Minute
    wieder. Jede Zeile geht auch ins Dienstprotokoll.
  - Was `events.jsonl` anderswohin kopiert ([ADR-0060](../docs/adr/0060-event-log-off-host.md)), kopiert die
    nummerierten Dateien mit.
- **Rollen der HA-Clients** ([ADR-0039](../docs/adr/0039-ha-client-roles.md)):
  - `observe`: nur Sichten.
  - `operate`: Prüfen, Installieren, ein ungebrauchtes .NET-Paket entfernen (ADR-0228), Agent-Update und ein Release
    in einem anderen Zweig zurückstellen (ADR-0208). Das ist der Standard.
  - `admin`: zusätzlich Neustart, und die Agent-Release für einen neuen Host (`agent_download`, 10.4,
    [ADR-0167](../docs/adr/0167-home-assistant-gets-one-time-downloads-of-the-signed-agent-release.md)); wo `hub.yaml`
    `ha_approves_hosts` setzt, auch das Freigeben eines wartenden Hosts (`approve_host`, 10.1,
    [ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)). Ein
    Rollenwechsel schickt einem verbundenen Client seinen Status erneut, damit das Merkmal sofort kommt oder geht.

  Die Richtlinie des Hosts hat ohnehin das letzte Wort. Die Rolle begrenzt, was ein übernommenes Home Assistant
  die Leitstelle signieren lassen kann. Eine Ablehnung heisst `role_forbids`, HA zeigt dafür einen eigenen Text.
- **Warteschlange je Host** ([ADR-0043](../docs/adr/0043-queue-per-host.md),
  [ADR-0044](../docs/adr/0044-same-command-joins-running-run.md)):
  Ein Agent führt einen Auftrag nach dem anderen aus. „Alle aktualisieren“
  in HA drückt aber mehrere Knöpfe eines Hosts in derselben Sekunde; ohne Warteschlange liefe etwa das Agent-Update,
  und das Installieren endete mit `rejected_busy`.
  - Kommt ein HA-Befehl, während auf dem Host noch ein Lauf geht, wartet er, statt gesendet zu werden.
  - Ein Befehl, der schon wartet, wartet nicht doppelt; höchstens 3 warten (sonst `queue_full`).
  - Ein Befehl gleich dem laufenden (Verb und Umfang) wartet gar nicht. Die Antwort ist `ok` mit der `job_id` des
    laufenden Laufs, das Ereignisprotokoll vermerkt `command_already_running`. Sonst wartete etwa ein zweiter Tipp
    auf „Jetzt neu starten“ und endete nach dem ersten Neustart mit `rejected_rate_limited`.
  - Nach dem Ende des Laufs startet die Leitstelle nach 30 s den nächsten. Ein Agent, der eben neu gestartet hat,
    prüft zuerst.
  - Die Host-Sicht zeigt die Warteschlange (`queued`), HA am Sensor „Letzter Lauf“.
  - Ein Lauf, der älter ist als sein Auftrag dauern darf, hält die Warteschlange nicht auf.
  - Dieselbe Sicht „beschäftigt“ gilt für das automatische Installieren und die Agent-Verteilung: ein Lauf ohne
    Ergebnis, höchstens so lange, wie sein Auftrag dauern darf, oder ein Hypervisor, der gerade einen Gast sichert.
    Ohne diese Frist hielte ein Lauf, dessen Ergebnis verloren ging, den Host für immer von beiden fern.
  - Ein Ergebnis, auf das niemand mehr wartet, schliesst den Lauf ab und startet den nächsten wartenden Befehl. Das
    kommt vor, wenn die Leitstelle während des Laufs neu startete oder der Tunnel abriss und der Lauf weiterging.
  - Meldet ein wartender Befehl beim Start `already_in_state` (der Agent hat die Release schon), kommt der nächste
    dran.
  - Die Backup-Prüfung vor dem Installieren gilt zum Zeitpunkt des Befehls.
  - Ob der Client ihn starten darf, wird neu entschieden, wenn er an der Reihe ist: Der Client ist noch freigegeben,
    und seine Rolle erlaubt das Verb noch. Sonst wird nichts signiert, `queued_job_started` trägt
    `client_not_approved` oder `role_forbids`, und der nächste wartende Befehl kommt dran
    ([ADR-0281](../docs/adr/0281-a-waiting-command-is-decided-again-when-its-turn-comes.md)).
  Ergebnisse als feste Codes (`ok`, `unknown_node`, `fingerprint_mismatch`, `not_connected`, `not_approved`,
  `verb_unsupported_by_agent`, `timeout`, …). `vordr-hub key` zeigt den öffentlichen Hub-Schlüssel für
  `agent.yaml`, den hybriden und den Ed25519-Schlüssel; dort darf jeder der beiden stehen (6.2).
- Browser-Verbindungen (mit `Origin`-Kopfzeile) werden abgewiesen. Höchstens `max_pending` Hosts warten auf Freigabe;
  ein bekannter Host mit anderem Schlüssel wird abgewiesen, bis er mit `forget` entfernt ist. Das Register behält die
  Felder eines Hello, eines Berichts, eines Inventars und eines Auftragsstatus nur innerhalb ihrer Grenzen (6.2).
- Prüft HA-Befehle gegen die gemeldete Richtlinie des Hosts, bevor er signiert.
- **Grösse dessen, was ein Client bekommt**
  ([ADR-0278](../docs/adr/0278-one-hosts-reports-cost-no-other-host-its-view.md)): Ein Client liest eine Nachricht von höchstens
  4 MiB, und der Snapshot enthält die Sicht jedes Hosts.
  - Die Sicht eines Hosts hat höchstens 256 KiB JSON (`wire.MaxHostView`). Darüber schickt die Leitstelle eine
    verkleinerte Sicht: wer der Host ist, was Leitstelle und Richtlinie des Hosts sagen, vom letzten Lauf das, woran
    man denselben Lauf erkennt, und das Problem `view_too_large` als ersten seiner Gründe. Was der Host meldet,
    fehlt, und `last_report` ist leer; die Entitäten, die von einer Meldung abhängen, bleiben also und zeigen
    unbekannt. Ist auch das zu gross, eine blosse Sicht: Name, Verbindung, Problem, vom Lauf Auftrag, Verb und
    Zustand.
  - Alle Sichten zusammen passen in eine Nachricht. Wenn nicht, werden die grössten zuerst in denselben Schritten
    gekürzt, gleich grosse nach Namen, im Snapshot wie in jeder Änderung danach.
  - Gekürzt wird, was hinausgeht. Ringe und automatisches Installieren urteilen über die ganze Sicht, und
    `vordr-hub show --json` gibt sie aus; dort lässt sich lesen, was sie gross gemacht hat.
  - Das Ereignis `host_view_cut` nennt den Host (`cut`: `reduced` oder `bare`, `bytes`, `sent`, und `limit`, wo die
    Sicht allein darüber lag), höchstens einmal je Stunde und Host; `snapshot_too_large` sagt, dass auch blosse
    Sichten nicht in eine Nachricht passen.
- **Sicherheitsfunde** von Windows-Hosts ([security-findings.de.md](security-findings.de.md) 6,
  [ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)): Die Leitstelle
  behält pro Host das letzte Sicherheitsinventar und die Fundliste, die ihr ein freigegebener Client mit Rolle
  `operate` gegeben hat (`<state_dir>/security/<node>.json`), gleicht nach jedem neuen das eine mit dem anderen ab, mit
  der Funktion von `vordr-agent inventory`, und zeigt das Ergebnis in der Host-Sicht (`security_findings`). Nichts von
  der Liste erreicht den Agenten, und die Leitstelle liest nichts auf dem Host: Ein Pfad, den das Inventar nicht
  abdeckt, bleibt `unknown`.
- **Messwerte** (7.7): Die Leitstelle behält die letzte Messung je Host und gibt sie in der Host-Sicht weiter
  (`readings`). Sie beurteilt nichts: Die Codes sind die des Agenten.
- **Software** (7.8): Die Leitstelle behält die letzte Liste je Host (`<state_dir>/software/<node>.json`) und gibt sie in
  der Host-Sicht weiter (`software`). Ihr Ereignisprotokoll behält Zahlen, keine Namen.
- Meldet Problemfälle: Host stumm (`offline`), `stale`, wartende Freigaben, gescheiterte Agent-Updates.

## 13. Plattformen und Bau

- Go 1.27, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w"`: statische Binaries ohne Laufzeitumgebung.
- Ziele des Agenten: `linux/amd64`, `linux/arm64`, `linux/arm` (GOARM=7), `windows/amd64`. Hub: `linux/amd64`.
- Grössenordnung bei der Wahl der Sprache: Ein Kern mit TLS, WebSocket, Ed25519 und JSON ergab 6,2–7,0 MB je Ziel
  (gzip 2,6–2,9 MB) und 12 MB RSS nach einer TLS-Verbindung.
- Rust wäre kleiner (geschätzt 1,5–3 MB und 2–5 MB RSS, nicht gemessen). Das lohnt sich erst auf Geräten mit sehr
  wenig Speicher, und die bekommen hier keinen Agenten (Nicht-Ziele in Abschnitt 1). Go erlaubt dagegen, die erprobten
  Teile des Vorbild-Projekts zu übernehmen (Abschnitt 14; [ADR-0003](../docs/adr/0003-go.md)).
- Windows-Binaries bleiben ohne Authenticode-Signatur; ihre Echtheit sichert das Betreiber-Manifest
  ([ADR-0084](../docs/adr/0084-windows-self-update-without-code-signing.md)).

## 14. Übernahme aus dem Vorbild-Projekt

Kopiert und angepasst, ohne gemeinsame Bibliothek, damit beide Projekte unabhängig releasen
([ADR-0012](../docs/adr/0012-copy-parts-of-the-earlier-agent.md)). Ein gemeinsames Modul
lohnt sich erst, wenn beide parallel weiterwachsen.

| Vorbild-Projekt (`agent/`) | Vördr | Anpassung |
|---|---|---|
| `identity.go` | Agent-Identität | Ed25519, DPAPI unter Windows, unverändert |
| `tunnel.go` | Tunnel-Client | Challenge/`hello`, Backoff; statt Proxy-Datenströmen signierte Aufträge und Meldungen |
| `updater.go` | Selbst-Update | Fehlerarten von Anfang an englisch |
| `service_windows.go`, `install_windows.go`, `setup_windows.go` | Windows-Dienst, Einrichtung mit `install-service` (11.1) | Dienst unter LocalSystem (Windows Update verlangt es); keine Einrichtung per Doppelklick |
| `mqtt.go` (`syncDiscovery`) | nur das Muster | Tri-State beim Anlegen und Löschen von Entitäten (8.4); der MQTT-Code selbst ist entfernt ([ADR-0026](../docs/adr/0026-remove-mqtt.md)) |
| `sign.ps1` | – | nicht übernommen: Windows-Binaries bleiben ohne Authenticode-Signatur ([ADR-0084](../docs/adr/0084-windows-self-update-without-code-signing.md)) |

Von der Server-Seite des Vorbild-Projekts übernimmt der Hub nur Muster (Register mit Freigabe, Rollout mit
Kanarienvogel, Ereignisprotokoll), keinen Code.

## 15. Ausbaustufen

| Stufe | Inhalt | Stand |
|---|---|---|
| 1 | Agent mit Quelle `apt` und Verb `check`; Hub mit Anmeldung, Freigabe und HA-Entitäten | gebaut |
| 2 | `install` und `reboot` mit Richtlinie, Laufjournal und den Codes aus 7.3 | gebaut (10.2) |
| 3 | Selbst-Update, Ringe, `install.auto: hub` | gebaut (10.3, 10.4); `install.auto: local` noch nicht |
| 4 | Quellen `winget` und `winupdate` | gebaut (11.1); Neustart unter Windows noch nicht |
| 5 | Apps, HA-Blueprint inklusive „hängt“ für Integrationen | Apps per Knopf gebaut (8.1); Blueprints für Benachrichtigungen gebaut (8.5); Update-Entität je App und der Blueprint „hängt“ für Integrationen noch nicht |
| 6 | pip, pipx, npm: Bestand und OSV-Funde, veraltete Pakete, Aktualisieren per Knopf; Container-Images | gebaut (11.2–11.5) |

## 16. Früher offene Fragen

1. `install.auto` je Host-Klasse: Wer löst aus, und welcher Umfang (nur Sicherheit oder alles)?
   → [ADR-0058](../docs/adr/0058-site-decision.md),
   [ADR-0059](../docs/adr/0059-own-auto-scope.md), [ADR-0088](../docs/adr/0088-hypervisor-updates-by-button-only.md),
   [ADR-0108](../docs/adr/0108-automatic-installs-take-every-update-on-linux-guests.md)
2. Neustart: Welche Hosts dürfen selbst neu starten? Proxmox-Hosts vermutlich nie.
   → Ablauf: [ADR-0041](../docs/adr/0041-reboot-with-window-and-proof.md); der Hypervisor nie über Vördr
   ([ADR-0088](../docs/adr/0088-hypervisor-updates-by-button-only.md))
3. Welche Hosts sind Kanarienvögel? → je Standort in `auto_install.canary` und `agent_update.canary` der `hub.yaml`;
   Muster: [ADR-0058](../docs/adr/0058-site-decision.md)
4. Wo läuft der Hub? → [ADR-0054](../docs/adr/0054-hub-in-own-container.md); ein MQTT-Konto braucht er nicht mehr
   ([ADR-0026](../docs/adr/0026-remove-mqtt.md))
5. unattended-upgrades: ablösen oder daneben laufen lassen?
   → [ADR-0080](../docs/adr/0080-security-updates-everywhere-unattended-upgrades-off.md)
6. Docker: eigene Quelle `docker-image` oder updates2mqtt einbinden?
   → [ADR-0081](../docs/adr/0081-container-images-own-source.md)
7. Lizenz und Veröffentlichung → [ADR-0082](../docs/adr/0082-repo-stays-private-for-now.md),
   [ADR-0100](../docs/adr/0100-publish-as-a-new-repository-with-one-start-commit.md), MIT
   ([ADR-0135](../docs/adr/0135-mit-license.md)), Arbeit im eigenen Repo mit geprüften Ständen auf GitHub
   ([ADR-0140](../docs/adr/0140-work-stays-private-the-public-repository-gets-snapshots.md))
8. Appliances ohne Agent (NAS, Firewall, Mesh-WLAN, Gateways)? → über einen Stellvertreter-Agenten in eigenem
   Container, nicht über die Leitstelle, mit Konfigurationssicherung vor jedem Update: Entwurf
   [proxy-agent.de.md](proxy-agent.de.md), [ADR-0089](../docs/adr/0089-appliances-through-a-proxy-agent.md),
   [ADR-0090](../docs/adr/0090-appliance-installs-need-a-fresh-config-backup.md)
