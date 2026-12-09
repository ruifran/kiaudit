# Architektur

Stand: Version 2c-6. Englische Kurzfassung im [README](../README.md).

KIAudit protokolliert auf einem Mac, was KI-Agenten tun: Dateiänderungen, Programmstarts, Hintergrundobjekte,
Änderungen an ihrer eigenen Konfiguration. Dazu kommen ein Inventar der Hintergrundprozesse und alle im Terminal
eingegebenen Befehle. Grundlage ist Apples Endpoint Security über `/usr/bin/eslogger`.

Grundsätze:

- Ein LaunchDaemon läuft als root. Kein Agent erhält root.
- `/usr/bin/python3` von macOS (3.9), nur Standardbibliothek, keine Netzwerkverbindungen.
- Nur protokollieren und warnen. KIAudit blockiert nichts und macht nichts rückgängig.
- Keine Screenshots, keine Gesprächsinhalte.

## Dateien und Orte

| Datei | Ort auf dem Mac | Rechte |
|---|---|---|
| `kiaudit-starter` (aus `kiaudit-starter.c`) | `/Library/Application Support/KIAudit/bin/` | root:wheel 0755, ad-hoc signiert |
| `kiaudit_daemon.py`, `kiaudit_zusatz.py`, `kiaudit_pruefen.py`, `kiaudit_mitteilung.py` | `/Library/Application Support/KIAudit/bin/` | root:wheel 0644 |
| `agenten.conf` (JSON), `kiaudit.zsh` (Hook) | `/Library/Application Support/KIAudit/` | root:wheel 0644 |
| `zustand.json` (letzter Hash), `zusatz.json`, `inventar.json` | `/Library/Application Support/KIAudit/` | root 0600 |
| `ch.kiaudit.daemon.plist` | `/Library/LaunchDaemons/` | root:wheel 0644 |
| `ch.kiaudit.mitteilung.plist` (läuft als Benutzer) | `/Library/LaunchAgents/` | root:wheel 0644 |
| Protokolle | `/Library/Logs/KIAudit/` | root:admin 0750/0640 |
| Transportdatei des zsh-Hooks | `~/Library/Logs/KIAudit-zsh/befehle.tsv` | Benutzer, Ordner 0700 |
| Zustand des Mitteilungsdienstes | `~/Library/Application Support/KIAudit-Mitteilung/stand.json` | Benutzer |

Der Mitteilungsdienst liegt bewusst in `/Library/LaunchAgents/` und nicht in `~/Library/LaunchAgents/`: Dort
könnte ihn jeder Prozess mit Benutzerrechten entfernen.

## Start und Festplattenvollzugriff

`launchd` → `kiaudit-starter` → `/usr/bin/python3 -I -B kiaudit_daemon.py` → `/usr/bin/eslogger`

eslogger verlangt Festplattenvollzugriff für den verantwortlichen Prozess. Das ist `kiaudit-starter`, ein kleines
C-Programm, das nur den Daemon startet, Signale weiterleitet und selbst weiterläuft. So erhält nur dieses
Programm Festplattenvollzugriff und nicht `python3`, mit dem jedes beliebige Skript laufen könnte. Die
Ad-hoc-Signatur hängt am Programminhalt. `installieren.sh` baut den Starter darum nur neu, wenn sich
`kiaudit-starter.c` geändert hat, sonst müsste der Festplattenvollzugriff neu erteilt werden.

## Ablauf im Daemon

1. eslogger abonniert `create`, `rename`, `unlink`, `close`, `clone`, `copyfile`, `link`, `truncate`, `exec`,
   `fork`, `exit`, `btm_launch_item_add/remove`, `tcc_modify` (nur die, die `eslogger --list-events` kennt).
2. Vorfilter ohne JSON-Parsing: Zeilen mit `"modified":false` (rund 90 % des Stroms) werden nur gezählt.
   `global_seq_num` wird vorher per Regex gelesen, die Lückenprüfung umfasst also den ganzen Strom.
3. `fork`/`exit` pflegen einen Prozessbaum im Speicher. Beim Start wird er aus `ps` und libproc gefüllt. Jeder
   Knoten merkt sich den Elternprozess beim Start und dessen Agenten, auch wenn der Prozess später an launchd fällt.
   Jeder Knoten trägt die `pidversion` aus dem `audit_token` (2c-3). `exec` erhöht sie (gemessen). Kommt ein
   Ereignis mit bekannter pid, aber anderer Version, ohne dass `fork` oder `exec` gesehen wurde (nach einer Lücke),
   gilt es als neuer Prozess und erbt nicht das Agenten-Label des alten. Seit 2c-4 nur noch, wenn auch Programm oder
   Elternprozess abweichen (Elternprozess seit 2c-5 über `original_ppid`, das beim Wechsel zu launchd gleich bleibt;
   fehlt es, über `ppid`): Ein fehlgeschlagener oder abgelehnter `exec` erhöht die Version ebenfalls, ohne
   Ereignis (Apple-Forum, Thread 759939). Gezählt wird jeder Versionswechsel.
4. Eigene Prozesse (Daemon, eslogger, `ps`/`lsof`/`launchctl` des Inventars und deren Kinder) werden verworfen.
   Endet ein solcher Prozess, wird seine pid wieder freigegeben (2c, Befund H1).
5. Zuordnung pro Ereignis, in dieser Reihenfolge:
   1. der Prozess selbst passt auf ein Agentenprofil (ein erkannter CLI-Agent geht einer Desktop-App vor, 2c-4),
   2. der *responsible process* passt (so wird Claudes Linux-VM erkannt),
   3. ein Vorfahre im Prozessbaum ist ein Agent (CLI-Agent oder Desktop-App, Quelle «Kindprozess»),
   4. sonst «Benutzer» (Quelle «Terminal», wenn der responsible process eine Terminal-App ist).
6. Behalten werden: alles von Agenten; Programmstarts unter Terminal; Schreibzugriffe des Benutzers auf heikle
   Pfade; Löschen oder Umbenennen von Dateien, die ein Agent geschrieben hat; Hintergrundobjekte; TCC-Änderungen;
   Zugriffe fremder Prozesse auf KIAudits eigene Dateien (immer WARNUNG). Der Rest wird verworfen.
7. Hauptschleife: alle 2 s Hook-Datei abholen; der Inventar-Thread liefert alle 15 Min. eine Aufnahme; in jedem
   Takt zsh-Abgleich, einmal pro Tag Aufbewahrung, ab 20:00 Tagesbericht.

## Agentenprofile (`agenten.conf`)

Klassen:

- **desktop**: Desktop-App, erkannt an signing_id oder App-Pfad. Mehrere Schreibwege möglich. Die team_id zählt
  seit 2c-4 nicht mehr (Feld `team_ids` bleibt als Angabe im Profil): Anthropic signiert Claude Desktop und Claude Code mit derselben Team-ID
  `Q6L2SF6YDW`. Claude Code hat die Signing-ID `com.anthropic.claude-code` (laut Rückmeldungen, lokal noch nicht
  gemessen) und ein eigenes Muster im Profil `claude-code`.
- **cli**: CLI-Agent, erkannt an exec-Mustern (Programm und Argumente, z.B. `node …/@google/gemini-cli`).
  Das Agenten-Label vererbt sich im Prozessbaum an alle Kinder. Ein Muster kann `programm_regex`, `arg_regex`,
  `signing_ids` und `team_ids` enthalten; alle angegebenen Teile müssen passen (2c-2). ES meldet beim `exec` den
  aufgelösten Pfad, also bei Claude Code aus dem nativen Installer `~/.local/share/claude/versions/<Version>` statt
  `~/.local/bin/claude`.
- **modellserver**: lokaler Modellserver, nur im Inventar.

Mitgeliefert: `claude-desktop`, `github-copilot` (nur Erkennung), `claude-code`, `gemini-cli`, `codex`,
`copilot-cli`, `aider`, `ollama`. Ein neuer Agent ist ein neuer Eintrag.

Pro Profil:

- `eigenbetrieb_pfade`: Caches, Einstellungen, Logs der App. Nur gezählt (eine Summenzeile pro Minute im
  Rohprotokoll), nicht einzeln protokolliert.
- `beobachten_pfade` (2c, H3): Pfade innerhalb des Eigenbetriebs, die trotzdem als HINWEIS gemeldet werden, z.B.
  `claude_desktop_config.json` (MCP-Server) und `Claude Extensions/`.
- `konfig`: Konfigurationsdateien und -ordner fürs Inventar. Bei JSON mit `json_schluessel` werden nur diese
  Schlüssel verglichen und nur Namen angezeigt (z.B. MCP-Server-Namen, ohne Argumente und Token).

Agenten im Browser oder in einem Editor lassen sich nicht vom Benutzer trennen und erscheinen als Browser bzw.
Editor.

### Schreibwege von Claude Desktop

Gemessen in den Aufnahmen aus [messungen.md](messungen.md):

| Schreibweg | Erkennung |
|---|---|
| Shell | Prozess `com.apple.Virtualization.VirtualMachine`, ppid 1, responsible process = Claude.app |
| Browser-Download | Claude.app selbst, Temp-Datei `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<6 Zeichen>` |
| App (atomar) | Claude.app, Temp-Datei `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<Name>.<6 Zeichen>` (2c) |
| Rückkopie | Claude.app, Temp-Datei `.<name>.<pid>.<6 Zeichen>.tmp` + rename |
| Kindprozess | über den Prozessbaum (Claude startet Kinder über `Contents/Helpers/disclaimer`, z.B. lokale MCP-Server) |
| App | alles andere von Claude.app |

Atomares Schreiben (Temp-Datei + rename) wird im lesbaren Protokoll zu einer Zeile zusammengefasst.

## Computer Use

Schreibt eine von Claude gesteuerte App (z.B. TextEdit), sieht macOS nur die App. Ein direkter Bezug zu Claude
fehlt im Ereignis. KIAudit arbeitet darum mit einem Zeitfenster:

- Signal: Claude startet `Claude.app/Contents/Helpers/app-cu-helper`. Fenster = Laufzeit des Helfers + 120 s.
- Im Fenster werden Dateien, die GUI-Apps im Home (ausserhalb `~/Library`) schreiben, App-Starts,
  Programmstarts im Terminal und eingegebene Befehle als «Benutzer/claude-desktop?» markiert.
- Grenze: Aktionen vor dem Start des Helfers fallen nicht ins Fenster.

## Lesbare Protokolle

Einheitliches Zeilenformat:

```
Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID
2026-11-16 12:07:37 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/Hello-World-master.zip | #13163
```

Stufen: INFO, HINWEIS, WARNUNG. ID = `#global_seq_num` oder ein Bereich.

```
/Library/Logs/KIAudit/
  WARNUNGEN.log                 alle WARNUNG-Zeilen, fortlaufend
  agenten/<name>/JJJJ-MM-TT.log pro Agent, pro Minute zusammengefasst
  terminal/JJJJ-MM-TT.log       eingegebene Befehle und Programmstarts unter Terminal
  hintergrund/AKTUELL.md        Inventar, aktueller Stand
  hintergrund/verlauf.log       Änderungen am Inventar
  system/JJJJ-MM-TT.log         Daemon, Lücken, heikle Pfade, Computer Use
  tagesbericht/JJJJ-MM-TT.md    Tagesbericht
  roh/JJJJ-MM-TT.jsonl          Rohprotokoll mit Hash-Kette
```

Agentenzeilen werden pro Minute gepuffert: atomares Schreiben → eine Zeile, Sammelzeilen ab 20 Dateien pro
Ordner und Minute, liegengebliebene Temp-Dateien als «angelegt». Passwörter und Token in Befehlszeilen werden durch
`[ENTFERNT]` ersetzt (Regeln in `argumente_entfernen_regex`).

## Rohprotokoll und Hash-Kette

`roh/JJJJ-MM-TT.jsonl` (Lokaldatum), gekürzte Felder. Jede Zeile trägt `h = sha256(h der Vorzeile + Zeile ohne h)`.
Die Kopfzeile jeder Datei verweist auf den letzten Hash der Vordatei. Dateien älter als gestern werden mit gzip
gepackt. `kiaudit_pruefen.py` prüft die ganze Kette.

Unsauberes Ende (2c, M4): Der Zustand wird jede Minute gesichert. Liegt der gesicherte Hash nach einem Absturz
weiter vorne in derselben Datei, meldet der Daemon einen HINWEIS «nicht sauber beendet» statt einer WARNUNG. Eine
halb geschriebene letzte Zeile wird abgeschlossen, und es folgt ein Eintrag `abbruch`. `kiaudit_pruefen.py`
akzeptiert genau dieses Muster.

Die Hash-Kette zeigt nachträgliche Änderungen. Sie verhindert sie nicht: Wer root hat, kann die Kette neu
berechnen. Echten Schutz bringt erst eine Kopie ausserhalb des Macs (z.B. Syslog an ein NAS, noch nicht gebaut).

## Wächter

- Lücke in `global_seq_num` → WARNUNG; Zähler-Neubeginn → HINWEIS; dieselbe Nummer zweimal → nur gezählt
  (`seq_doppelt`, 2c-3); eslogger endet → WARNUNG und Neustart.
- Neustart des Daemons nach mehr als 2 Min. ohne Rohzeile → «Überwachung unterbrochen: X Min.» (2c-3), INFO nach
  sauberem Stopp (Mac aus, Daemon angehalten), HINWEIS nach Absturz. Der Ruhezustand löst das nicht aus, weil der
  Daemon dabei weiterläuft.
- `WARNUNGEN.log` grösser als `warnungen_log_hinweis_mb` (20 MB) → HINWEIS, einmal pro Tag (2c-3).
- Letzte Rohzeile liegt beim Start mehr als 2 Min. in der Zukunft → HINWEIS «Uhr zurückgestellt?» (2c-4).
- Protokollordner beim Start und alle 10 Min. geprüft (2c-4): kein Symlink, root-eigen, seit dem Start derselbe
  Ordner, Elternordner root-eigen und nicht für Gruppe oder andere beschreibbar. Sonst WARNUNG, einmal pro Tag. Der
  Installer bricht im gleichen Fall ab. Unter macOS ist `/Library/Logs` `root:wheel 755`.
- 100 Ereignisse ohne `global_seq_num` in Folge → WARNUNG «Lückenprüfung ausgesetzt» (2c, M6).
- Massenänderung ≥ 500 pro Minute, Massenlöschung ≥ 50 pro Minute und Agent → WARNUNG.
- Agent schreibt einen heiklen Pfad → WARNUNG (eine pro Agent, Bereich und Minute, 2c) oder registriert ein
  Hintergrundobjekt → WARNUNG.
- `launchctl bootout/unload/disable/remove/kill/stop` mit «kiaudit» im Befehl → WARNUNG (2c, M1).
- Speicher: gesamt > 2 GB oder Rohprotokoll heute > 200 MB → WARNUNG; ein Ereignistyp > 10× Mittel → HINWEIS.
- Programm mit KI-Merkmal (Team-ID oder Name), aber ohne Profil → HINWEIS «möglicher neuer Agent».
- «Interner Fehler» höchstens 5× pro Stunde als WARNUNG, der Rest wird gezählt (2c, M3).
- Warteschlange zwischen eslogger und Auswertung zur Hälfte voll → HINWEIS «Rückstau» (höchstens einmal pro
  Stunde, 2c-2).

## Kennzahlen (2c-2)

Alle 10 Minuten schreibt der Daemon einen Eintrag `kennzahlen` ins Rohprotokoll, einmal pro Stunde eine Zeile ins
Systemprotokoll:

| Feld | Bedeutung |
|---|---|
| `ereignisse_10min` | gelesene ES-Ereignisse in den letzten 10 Minuten, inklusive Vorfilter |
| `gelesen`, `behalten` | Summen seit dem Start |
| `luecke_ereignisse` | Summe der fehlenden `global_seq_num` seit dem Start |
| `baum`, `agent_pfade`, `zsh_offen`, `zsh_es` | Grösse der Strukturen im Speicher |
| `versionswechsel` | Ereignisse mit anderer `pidversion` ohne `fork`/`exec` (2c-3) |
| `prozess_ersetzt` | davon als anderer Prozess behandelt, weil auch Programm oder Elternprozess abweichen (2c-4) |
| `rss_max_mb`, `cpu_s` | höchster Speicherbedarf und verbrauchte CPU-Zeit des Daemons (nur live) |
| `warteschlange` | Zeilen, die auf die Auswertung warten (nur live, höchstens 20'000) |

Damit lässt sich im Probebetrieb prüfen, ob Speicher und Last stabil bleiben und ob Lücken mit Lastspitzen
zusammenfallen. `tests/lasttest.py` prüft Durchsatz und Grösse des Prozessbaums mit einem künstlichen Strom.

## Inventar (alle 15 Min.)

Ein Thread sammelt nur (`ps`, `lsof` für TCP-LISTEN und UDP, `launchctl list` für System und Benutzer, Dateien).
Ausgewertet wird in der Hauptschleife, weil dafür der Prozessbaum nötig ist.

- Abgekoppelte Prozesse (ppid 1, ohne Systempfade), Prozesse von Agenten (ohne App-Helfer, z.B. MCP-Server),
  lauschende Ports, launchd-Dateien, Agenten-Konfiguration, geöffnete Apps.
- Starter: launchd-Label, sonst der Elternprozess beim Start, sonst «abgekoppelt, Starter unbekannt».
- Konfigurationsordner: Anzahl, Grösse, neueste Datei und neu die Namen der ersten Ebene (2c, H3). Eine neue
  Desktop-Extension erscheint so als «Konfiguration geändert (neu: …)».
- Mitteilungsdienst-Wächter (2c, M1): Läuft das Dock (grafische Sitzung), aber kein `kiaudit_mitteilung.py`,
  folgt eine WARNUNG.
- Änderungen → `verlauf.log`, Stand → `AKTUELL.md`.

## zsh-Hook und Abgleich

- Der Daemon liest die Transportdatei relativ zum geöffneten Ordner (`dir_fd`, 2c-2): Der Ordner wird einmal
  ohne Symlink geöffnet und sein Besitzer geprüft, Umbenennen, Lesen und Löschen laufen danach über diesen
  Deskriptor. Ein später eingeschmuggelter Symlink wirkt nicht mehr auf fremde Ordner.
- Der Hook liegt root-eigen in `/Library/Application Support/KIAudit/kiaudit.zsh` und wird aus `~/.zshrc`
  eingebunden. Er startet keine externen Programme, damit er selbst keine Programmstarts erzeugt.
- Pro Befehl zwei Zeilen: B (Nummer, Art des ersten Worts, Ordner, Befehl wie eingegeben) und E (Exit-Code).
- Der Daemon ordnet die ES-Programmstarts unter Terminal den eingegebenen Befehlen zu. Eine Zeile pro Befehl, z.B.
  `eingegeben (Exit 0, 6.0 s, ES: 31 Programme (make, cc))`.
- HINWEIS bei: externem Befehl ohne Programmstart, Befehl während Computer Use, Login-Shell ohne Hook, Shell,
  deren Hook verstummt ist.
- Grenze: Jeder Prozess mit Benutzerrechten kann Zeilen in die Transportdatei schreiben oder den Hook abschalten.
  Massgebend bleibt Endpoint Security; der Hook liefert den Wortlaut und zeigt Abweichungen.

## Tagesbericht und Mitteilungen

- Tagesbericht täglich ab 20:00 (nachgeholt, wenn der Mac schlief), nur an Tagen mit Agenten-Aktivität.
- Kopfzeile «Überwachung» (2c-3): «lückenlos» oder «mit Lücken: …» (Lücken mit Anzahl fehlender Ereignisse,
  Unterbrechungen nach Absturz, eslogger-Neustarts, ausgesetzte Lückenprüfung). Zeiten, in denen der Mac aus war,
  stehen in Klammern und gelten nicht als Lücke. Bei Lücken steht das auch in der Kurzfassung der Mitteilung.
- `kiaudit_mitteilung.py` läuft als Benutzer: neue Warnungen (gebündelt, höchstens jede Minute), neuer
  Tagesbericht, Daemon schreibt seit 5 Min. nicht mehr. Über `terminal-notifier`, sonst `osascript`.
  Der Zustand wird nur bei Änderung gespeichert (2c, L3).

## Aufbewahrung

Rohprotokoll 90 Tage, lesbare Tagesdateien 365 Tage, `WARNUNGEN.log` unbegrenzt. Vor dem Löschen alter
Rohdateien hält der Daemon deren letzten Hash im Eintrag `aufbewahrung` fest und sichert ihn (2c, L1). So bleibt
die Kette prüfbar, auch wenn der Daemon beim Löschen abbricht.

## Installation

`installieren.sh` (2c, H2):

1. Kopiert alle Dateien in einen Ordner unter `/private/var/root`, in den nur root schreiben kann.
2. Prüft sie dort gegen `PRUEFSUMMEN.sha256` und zeigt die Prüfsumme dieser Datei. Sie wird mit einer
   unabhängigen Quelle verglichen (README auf GitHub oder `--pruefsumme <wert>`).
3. Installiert nur aus dieser geprüften Kopie. Was danach im Quellordner geändert wird, hat keine Wirkung.

Danach Schritt für Schritt mit Erklärung: Voraussetzungen, Ordner, Starter, Dateien, Hook-Zeile in `~/.zshrc`,
Festplattenvollzugriff (von Hand), Daemon, Mitteilungsdienst, Prüfung der Hash-Kette. `--nur-pruefen` ändert nichts.

`deinstallieren.sh` entfernt alles und sichert dabei den letzten Hash zu den Protokollen, falls sie bleiben (2c, L7).

## Grenzen

- Was Claude in seiner Linux-VM ausführt (Befehle, Netzwerk), ist für macOS unsichtbar. Sichtbar sind nur
  Dateiänderungen in freigegebenen Ordnern.
- Computer Use nur über ein Zeitfenster.
- CLI-Agenten werden über Programmpfad und Argumente erkannt, auf Wunsch auch über die Signatur. Ein umbenanntes
  oder an einen fremden Ort kopiertes Programm ohne passende Signatur gilt als «Benutzer». Nach Updates eines
  Agenten (neue Helfer, andere Pfade) können Profile veralten.
- Startet ein Agent ein Programm über launchd statt als Kind (z.B. `open -a Terminal skript.command`,
  `launchctl submit`), ist launchd der Elternprozess, und der *responsible process* ist nicht der Agent. Der
  Folgeprozess erscheint dann als «Benutzer». Sichtbar bleibt nur der Aufruf von `open` bzw. `launchctl` unter dem
  Agenten. Gemessen im Dezember 2026: kein Feld zeigt auf den Aufrufer, siehe
  [messungen.md](messungen.md#6-start-über-launchd-dezember-2026).
- Prozesse mit Benutzerrechten können die Protokolle lesen (Gruppe admin).
- Daemon und Mitteilungsdienst laufen beide mit `/usr/bin/python3`. Startet python3 nicht (z.B. Xcode-Lizenz
  nach einem Update nicht bestätigt), fallen beide aus, und es kommt keine Mitteilung. Der Installer prüft python3
  vor der Installation; im Betrieb bemerkt erst ein unabhängiger Empfänger (NAS-Syslog, Phase 4) den fehlenden Puls.
- Der Daemon öffnet seine Protokolldateien über den Pfad. Gegen einen Austausch des Ordners schützen die Rechte von
  `/Library/Logs` (nur root); KIAudit prüft das und warnt, schreibt aber nicht über `dir_fd` (2c-4).
- Der zsh-Hook läuft im Benutzerkontext: Jeder Prozess mit Benutzerrechten kann ihn abschalten oder falsche Zeilen
  in die Transportdatei schreiben und so den Abgleich der getippten Befehle verfälschen. Die Programmstarts aus
  Endpoint Security sind davon nicht betroffen.
- Lastspitzen: Kommt die Auswertung in Python nicht nach, bremst eslogger, und Endpoint Security verwirft
  Ereignisse. Das wird als Lücke gemeldet, aber nicht verhindert. Wie oft das im Alltag vorkommt, ist noch nicht
  gemessen (Kennzahlen, Probebetrieb).
- Die Auswertung läuft als root mit Festplattenvollzugriff (geerbt vom Starter). Eingaben aus dem Home des
  Benutzers werden ohne Symlinks gelesen, aber eine Trennung der Rechte (Privilege Separation) gibt es nicht.
- Der Schutz vor Fälschung beruht darauf, dass Agenten kein root haben.
- KIAudit meldet nur, nachdem etwas geschehen ist. Es blockiert nichts.

## Ausblick

Nicht umgesetzt, als Optionen festgehalten (siehe [review-2026-12.md](review-2026-12.md)):

- **Privilege Separation:** Nur eslogger und das Inventar (`ps`, `lsof`) laufen als root, die Auswertung unter einem
  eigenen Systembenutzer (z.B. `_kiaudit`) ohne Festplattenvollzugriff.
- **Santa (File Access Authorization):** heikle Pfade wie `~/.ssh` für Agenten sperren statt nur melden.
  Blockieren braucht ES-AUTH-Ereignisse; das geht mit eslogger nicht.
- **NAS-Kopie** (Syslog an ein NAS): der einzige wirksame Schutz der Protokolle gegen root.
- **Installationspaket** (signiert und notarisiert), erst wenn andere KIAudit nutzen sollen.
