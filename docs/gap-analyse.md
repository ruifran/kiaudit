# Gap-Analyse (Dezember 2026)

Stand der Analyse: 2c-2 (Commit `1623726`). Grundlage: die Reviews in [review-2026-12.md](review-2026-12.md) und
die Rückfrage von ChatGPT dazu. Geprüft am Quellcode, nicht an der Doku.

Entscheid: Umgesetzt wird nur, was bestehende Funktionen verbessert. Das ist in Version 2c-3 geschehen und unten
mit «(2c-3)» markiert. Neue Ereignistypen, Signaturen, NAS und Architekturänderungen bleiben offen.

Kategorien: **vollständig**, **teilweise**, **fehlt**, **nicht sinnvoll**, **geplant** (Phase oder Ausblick).

## 1. Ausfallzeiten des Collectors

| Thema | Stand | Beleg |
|---|---|---|
| eslogger endet → WARNUNG und Neustart (bis 20×, mit Pause) | vollständig | `main_live`, Zweig `art == "ende"` |
| Daemon stürzt ab → launchd startet neu | vollständig | `ch.kiaudit.daemon.plist`: `KeepAlive`, `ThrottleInterval` 10 |
| Unsauberes Ende erkennen (Zustand, halbe Zeile) | vollständig | `Roh._letzten_hash_laden` (M4) |
| Verlorene Ereignisse zählen | vollständig | Lücke in `global_seq_num` → WARNUNG und Eintrag `luecke`; Summe `luecke_ereignisse` (2c-2) |
| Puls jede Minute im Rohprotokoll | vollständig | `Daemon.takt`, Eintrag `puls` |
| Daemon schreibt nicht mehr → Mitteilung | vollständig | `kiaudit_mitteilung.py` (5 Min.) |
| Dauer einer Unterbrechung | vollständig (2c-3) | `Daemon.ausfall_melden`: Abstand zur letzten Rohzeile, Eintrag `ausfall`, INFO nach sauberem Stopp, HINWEIS nach Absturz |
| Ruhezustand von Ausfall unterscheiden | nicht nötig | Im Ruhezustand läuft der Daemon weiter und startet nicht neu; gemeldet werden nur echte Neustarts. |
| Tagesbericht zeigt, ob die Überwachung vollständig war | vollständig (2c-3) | Kopfzeile «Überwachung: lückenlos / mit Lücken: …» (`ueberwachung_text`). Der Bericht entsteht weiterhin nur an Tagen mit Agenten-Aktivität. |

## 2. Dateirechte und Metadaten

| Ereignis | Stand | Bemerkung |
|---|---|---|
| `setmode` (chmod) | **fehlt** | Nicht abonniert (`ES_EREIGNISSE`). Wichtig für `chmod +x` auf Skripte und Rechte in `~/.ssh`. Erwartetes Volumen: mittel (git checkout, npm install, Builds). |
| `setowner` (chown) | **fehlt** | Selten; als Benutzer kaum möglich, darum wenig Nutzen. |
| `setflags` (chflags) | **fehlt** | Z.B. versteckte oder unveränderliche Dateien. Selten. |
| `setextattr` | **fehlt** | Sehr häufig (Quarantäne, Spotlight, Finder, Herkunftsangaben). Hohes Volumen, kleiner Nutzen. `com.apple.quarantine` beim Browser-Download von Claude wird heute schon indirekt über den Start von `xattr` gesehen. |
| Verfügbarkeit | **gemessen** | `eslogger --list-events` bietet alle vier auf macOS 27 an (`messungen.md`, Abschnitt 7). |
| Kosten | **gemessen (kurz)** | 77 s: rund 230 `setmode`/min, fast alles `cfprefsd`; mit Time Machine über 1000 `setflags`/min. Keine Treffer auf heiklen Pfaden. eslogger filtert nicht nach Pfaden; der Daemon müsste vorfiltern (wie `modified:false`). |

**Vorschlag:** `setmode` für heikle Pfade (u.a. `~/.ssh/`, `~/.aws/`, Shell-Profile, LaunchAgents) aufnehmen,
`setowner` und `setflags` mit, `setextattr` nicht. Zuerst auf dem Mac 30 Minuten Alltag mit
`eslogger setmode setowner setflags` aufnehmen und das Volumen in `messungen.md` festhalten. Aufwand klein bis
mittel.

## 3. Prozessattribution

| Thema | Stand | Beleg |
|---|---|---|
| Prozessbaum aus `fork`/`exec`/`exit`, Vererbung des Agenten | vollständig | `Prozessbaum` |
| PID-Wiederverwendung bei gesehenem `fork` | vollständig | `Prozessbaum.fork` ersetzt den alten Knoten |
| Eigene Hilfsprozesse freigeben | vollständig | H1 |
| Elternteil beim Start merken (Prozess fällt später an launchd) | vollständig | Felder `sp`, `sx`, `sa` |
| Zuordnung über *responsible process* | vollständig | `zuordnen`, Schritt 2 |
| PID-Wiederverwendung bei **verpasstem** `fork` oder `exit` | vollständig (2c-3, 2c-4) | Knoten tragen `pidversion`; `exec` erhöht sie (in den Aufnahmen gemessen: 13 von 13). Andere Version ohne `fork`/`exec` → neuer Knoten, seit 2c-4 nur, wenn auch Programm oder Elternprozess abweichen (fehlgeschlagener `exec` erhöht die Version auch). |
| Claude Code (native) nicht als Claude Desktop | vollständig (2c-4) | Gleiche Team-ID; Desktop nur noch über Signing-ID oder App-Pfad, CLI-Label geht vor, Muster mit Signing-ID. |
| Datei des Agenten umbenannt | vollständig (2c-4) | Urheber wandert zum neuen Namen, alter Name wird vergessen. |
| Start über launchd (`open`, `launchctl submit`) | **fehlt** | Als Grenze dokumentiert. Gemessen (Dezember 2026): kein Feld zeigt auf den Aufrufer, nur die Zeit verbindet Aufruf und Folgeprozess (`messungen.md`, Abschnitt 6). |
| Unsichere Zuordnung kennzeichnen | vollständig, ohne Zahlen | «Benutzer/claude-desktop?» (Computer Use), «unbekannt» mit HINWEIS «möglicher neuer Agent». Vertrauenswerte als Zahlen: **nicht sinnvoll**. |

## 4. Integrität der Protokolle

| Thema | Stand |
|---|---|
| SHA-256-Kette pro Zeile, Verkettung über Tagesdateien | vollständig |
| Prüfung (`kiaudit_pruefen.py`), unsauberes Ende, Aufbewahrungs-Anker | vollständig |
| Kürzen der letzten Datei erkennen (Zustand nicht in der Datei) | vollständig |
| Kopie ausserhalb des Macs (NAS-Syslog) | geplant (Phase 4) |
| Lokale Signatur, Secure Enclave, signierte Checkpoints | nicht sinnvoll: schützt nicht gegen root auf demselben Mac |

## 5. Architektur

| Thema | Stand |
|---|---|
| Lokal, keine Netzwerkverbindungen, nur Standardbibliothek | vollständig |
| Netzwerk über LuLu, nicht in KIAudit | vollständig (bewusst) |
| Privilege Separation | geplant (Ausblick) |
| Santa für heikle Pfade | geplant (Ausblick) |
| Dashboard, Visualisierung, Cloud, eigene Netzwerküberwachung | nicht sinnvoll für dieses Projekt |
| Verhaltensregeln über mehrere Ereignisse | teilweise: Massenänderung, Massenlöschung, heikle Pfade, Persistenz, Dienst gestoppt. Weitere Korrelation erst nach dem Probebetrieb. |

## 6. Tests

| Thema | Stand |
|---|---|
| Echte Aufnahmen, synthetische Kernfälle, 37 Audit- und Review-Fälle, Lasttest | vollständig |
| PID-Wiederverwendung mit verpasstem `exit` | vollständig (2c-3, R4) |
| Verstümmelte Ausgaben von `ps`, `lsof`, `launchctl` | vollständig (2c-3, R8) |
| Doppelte `global_seq_num` | vollständig (2c-3, R5; vorher fälschlich «Zähler neu begonnen») |
| Korrekturen aus Review 3 | vollständig (2c-4, R9–R15; jeder Fall scheitert gegen 2c-3) |
| Lasttest ohne Vorfilter | fehlt |
| Echter eslogger, Installer, Starter | geplant (Phase 3 und 6, nur auf dem Mac) |

## Weitere Kleinigkeiten (2c-3)

- `fsync` beim atomaren Schreiben (`schreibe_text_atomar`, `schreibe_json_atomar`).
- `codesign --verify --strict` für den Starter im Installer.
- HINWEIS, wenn `WARNUNGEN.log` grösser als 20 MB wird.

## Korrekturen 2c-4 (dritte Runde)

- Protokollordner: Prüfung auf Symlink, Besitzer, Austausch und Rechte des Elternordners (Daemon und Installer).
- Absturz kurz nach Mitternacht ergibt keine falsche WARNUNG «Hash fehlt» mehr.
- zsh-Transportdatei: muss dem Benutzer gehören und darf nur einen Namen haben (kein Hardlink).
- Uhr beim Neustart zurückgestellt → HINWEIS statt keiner Meldung.

## Offen

1. **`setmode` für heikle Pfade** (Abschnitt 2): neuer Ereignistyp, darum vorerst nicht. Volumen kurz gemessen
   (`messungen.md`, Abschnitt 7).
2. **Lasttest ohne Vorfilter**, Zahl in `messungen.md`.
3. **Messungen auf dem Mac** (launchd-Start, Signatur von Claude Code und `setmode`-Volumen sind seit Dezember 2026 gemessen) und Probebetrieb mit den
   Kennzahlen. Gehört zu Phase 3 und 6.
4. **NAS-Kopie** (Phase 4), **Privilege Separation** und **Santa** (Ausblick).
