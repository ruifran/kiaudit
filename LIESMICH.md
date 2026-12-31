# KIAudit

**Ein lokales Protokoll dessen, was KI-Agenten auf einem Mac tun.**

[English: README.md](README.md)

KIAudit hält fest, was KI-Agenten wie Claude Desktop, Claude Code, die Gemini-App oder Codex unter macOS tun: welche
Dateien sie anlegen, ändern oder löschen, welche Programme sie starten, welche Hintergrundobjekte sie registrieren
und wann sich ihre eigene Konfiguration ändert (zum Beispiel ein neuer MCP-Server). Dazu kommen ein Inventar der
Hintergrundprozesse und lauschenden Ports sowie alle im Terminal eingegebenen Befehle. Warnungen erscheinen als
macOS-Mitteilung, ein Tagesbericht fasst den Tag zusammen.

Grundlage ist Apples Endpoint Security über `/usr/bin/eslogger`. KIAudit läuft als root-LaunchDaemon, braucht nur
die Standardbibliothek von Python 3.9 aus macOS und baut nie eine Netzwerkverbindung auf.

> **Stand: experimentell.** KIAudit ist mit echten `eslogger`-Aufnahmen und künstlichen Ereignissen getestet
> (siehe [Tests](#tests)). Version 2c-22 läuft auf einem echten Mac und hat dort den Probebetrieb vom 9. bis
> 31. Dezember 2026 bestanden (siehe [Probebetrieb](#probebetrieb)). Lies den Code, bevor du etwas installierst, das
> als root läuft.

## Warum

KI-Agenten bearbeiten heute selbständig Dateien, führen Befehle aus, installieren Pakete und richten MCP-Server
ein. Der Gesprächsverlauf zeigt, was der Agent tun *wollte*; das Betriebssystem weiss, was tatsächlich geschah.
KIAudit schreibt die Sicht des Betriebssystems auf, pro Agent, in einfachen Textdateien, die sich mit `less` oder
`grep` lesen lassen, ohne etwas irgendwohin zu senden. Es ist für Leute gedacht, die Agenten auf dem eigenen Mac
arbeiten lassen und danach die Frage «was hat er angefasst?» beantworten wollen.

## Beispielausgabe

Die Zeilen sind erfunden, haben aber das echte Format. `WARNUNGEN.log` (jede Warnung erscheint auch als
macOS-Mitteilung):

```
2026-12-10 14:21:07 | WARNUNG | claude-code | CLI | heikler Pfad: geändert | ~/.zshrc | #482113
2026-12-10 14:23:40 | WARNUNG | codex | Wächter | Massenlöschung: 50 Dateien in einer Minute |  |
2026-12-10 15:02:11 | WARNUNG | gemini-cli | CLI | LaunchAgent registriert | ~/Library/LaunchAgents/com.example.sync.plist → ~/code/sync/run.sh | #501877
2026-12-10 15:40:52 | WARNUNG | KIAudit | Daemon | Lücke im ES-Strom: 5 Ereignisse fehlen |  | #511020–511024
```

Weitere Beispiele (Agentenprotokoll, Tagesbericht) stehen im [README](README.md#example-output).

## Probebetrieb

KIAudit läuft seit dem 9. Dezember 2026 auf dem Mac des Autors (macOS 27, ein Admin-Konto und ein zweites
Testkonto), mit Claude Desktop, Claude Code, der Gemini-App mit Google Antigravity und Ollama, seit dem 23. Dezember
auch mit Hermes Agent. Die Protokolle wurden alle paar Tage mit `tests/werkzeuge/probebetrieb.py` geprüft (in der
ersten Woche fast täglich). Am 31. Dezember war der Probebetrieb bestanden: sieben Tage am Stück ohne unerklärte
Warnung, Lücken nur direkt nach dem Aufwachen, Hash-Kette intakt. Die Prüfung läuft jetzt einmal pro Woche. Was
geschah:

- **Ein neuer Agent wurde ohne neues Profil erkannt.** Als Google Antigravity KIAudit auf dem Mac prüfte, ordnete
  KIAudit seinen Helfer (`agy` in der Gemini-App) vom ersten Ereignis an dem Profil der Gemini-App zu. Seine eigenen
  Arbeitsdateien unter `~/.gemini/antigravity/` lösten zuerst Warnungen aus; seit 2c-16 gelten sie als Eigenbetrieb,
  Schreibzugriffe auf seine Einstellungen (`~/.gemini/config/`, Sandbox-Profile) bleiben eine WARNUNG.
- **Ein Agent ohne Profil gilt als Benutzer.** Hermes Agent startet seinen Gateway als Hintergrunddienst über launchd,
  nicht unter der App, und stand in der ersten Woche als «Benutzer» im Protokoll. Seit 2c-21 hat er ein eigenes Profil.
- **Fehlalarme zeigten sich schnell und wurden behoben.** Eine von Claude Desktop gestartete Shell legte KIAudits
  eigene Terminal-Datei an und löste eine Warnung aus; das Schliessen eines Terminalfensters gab einen HINWEIS zum
  zsh-Hook; das Aufräumen der Google-Caches durch die Gemini-App sah wie eine Massenlöschung aus; jeder
  Schreibvorgang von `claude_desktop_config.json` gab zwei HINWEISE. Jeder Fall wurde innert eines Tages behoben,
  mit einem Testfall, der gegen die Vorversion fehlschlägt (2c-17 bis 2c-20, siehe [CHANGELOG.md](CHANGELOG.md)).
- **Lücken werden gemeldet, nicht versteckt.** Nach dem Aufwachen, besonders mit Anmeldung, verwirft Endpoint
  Security Ereignisse (bis etwa 145 000 auf einmal). Diese Lücken stehen im Protokoll; die Prüfung gleicht
  sie mit den Aufwachzeiten aus `pmset -g log` ab. Einzelne Lücken kamen ohne Aufwachen, zum Beispiel am 16. Dezember: Da gingen
  bei einer Spitze von Dateiereignissen und Programmstarts durch Claude Code rund 10 700 Ereignisse verloren, obwohl
  der Daemon selbst Schritt hielt.
- **Ein Update von KIAudit unterbricht das Protokoll.** Der Installer hält den Daemon an und wartet danach bei jedem
  Schritt auf Enter. Beim Update auf 2c-22 blieb er stehen, 36 Minuten wurden nicht protokolliert (siehe
  [Update](#update)).
- **Arbeit mit Claude Code gibt viele Warnungen.** Am ersten vollen Arbeitstag mit Claude Code (16. Dezember) kamen
  rund 200 Warnungen, meist zu seinen eigenen Dateien unter `~/.claude/` (Sitzungen, Verlauf, Caches). Sie bleiben
  bewusst eingeschaltet.
- **Last.** Die stärksten 10 Minuten brachten etwa 3,1 Millionen Ereignisse (25. Dezember); der Daemon verarbeitete
  das ohne Lücke, mit etwa 35 MB Speicher. Kurz nach Mitternacht am 18. und 20. Dezember war die Warteschlange für
  kurze Zeit voll (2000 Blöcke); dadurch gingen keine Ereignisse verloren.
- **Erstes macOS-Update.** Am 15. Dezember aktualisierte sich der Mac in der Nacht von macOS 27.2.1 auf 27.3.
  KIAudit protokollierte den Neustart als Unterbruch von 7 Minuten und startete von selbst wieder. Der Funktionstest
  nach dem Update (siehe [Installation](#installation)) war grün: Eine von Claude angelegte
  Datei wurde weiterhin `claude-desktop` zugeordnet, die Hash-Kette war intakt.
- **Externe Prüfungen.** Neben Claude, das den grössten Teil des Codes schrieb, haben ChatGPT, Mistral, Gemini,
  DeepSeek und Google Antigravity den Code geprüft oder getestet; die Befunde stehen in
  [docs/review-2026-12.md](docs/review-2026-12.md).

Ein Agent, der etwas Unerwartetes tat, ist bisher nicht aufgefallen. Dafür ist ein Protokoll da, es heisst aber
auch, dass die Warnungen bisher vor allem durch Tests geprüft sind, nicht durch echte Vorfälle.

## Was erfasst wird

| Bereich | Was protokolliert wird |
|---|---|
| Dateien | Anlegen, Ändern, Umbenennen, Löschen durch einen Agenten und seine Kindprozesse. Atomares Schreiben (Temp-Datei + rename) wird zu einer Zeile. |
| Programme | Programmstarts unter einem Agenten oder einer Terminal-App. Passwörter und Token in Argumenten werden zu `[ENTFERNT]`. |
| Terminal | Jeder eingegebene Befehl (zsh-Hook), abgeglichen mit den Programmstarts aus Endpoint Security. Abweichungen werden markiert. |
| Hintergrund | Alle 15 Minuten: abgekoppelte Prozesse, Agenten-Prozesse (z.B. MCP-Server), lauschende Ports, LaunchAgents/-Daemons, Agenten-Konfiguration. Änderungen kommen in einen Verlauf. |
| Heikle Pfade | Schreibzugriffe auf Shell-Startdateien, `~/.ssh`, `~/.aws`, LaunchAgents, `/opt/homebrew/` und ähnliches. |
| Computer Use | Solange Claudes Computer-Use-Helfer läuft, werden Aktionen von Apps als `Benutzer/<agent>?` (Quelle «Computer Use?») markiert, also «du oder Agent via Computer Use». |
| Warnungen | Massenänderungen und -löschungen (je Agent in 60 Sekunden), heikle Pfade, Lücken im Ereignisstrom, Hintergrundobjekte von Agenten, Abschalten von KIAudit. Ein möglicher neuer KI-Agent ist ein HINWEIS im Systemprotokoll, keine WARNUNG. |

Zeilenformat in allen Protokollen:

```
Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID
2026-11-16 12:07:37 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/Hello-World-master.zip | #13163
```

Das Rohprotokoll (`roh/*.jsonl`) trägt eine SHA-256-Hash-Kette. `kiaudit_pruefen.py` erkennt damit nachträgliche
Änderungen.

## Aufbau

```
launchd ─▶ kiaudit-starter (C, als einziges Programm mit Festplattenvollzugriff)
              └─▶ /usr/bin/python3 kiaudit_daemon.py
                     ├─▶ /usr/bin/eslogger  (Endpoint-Security-Ereignisse als JSON)
                     ├─ Prozessbaum im Speicher, Zuordnung zu Agentenprofilen
                     ├─ Inventar-Thread (ps, lsof, launchctl) alle 15 Min.
                     └─▶ /Library/Logs/KIAudit/  (gehört root, lesbar für die Gruppe admin)

LaunchAgent (läuft als Benutzer) ─▶ kiaudit_mitteilung.py ─▶ terminal-notifier
zsh-Hook (root-eigene Datei, aus ~/.zshrc eingebunden) ─▶ ~/Library/Logs/KIAudit-zsh/
```

Zuordnung pro Ereignis: Der Prozess selbst passt auf ein Agentenprofil, sonst sein *responsible process* (so
werden Schreibzugriffe aus Claudes Linux-VM erkannt), sonst ein Vorfahre im Prozessbaum, sonst «Benutzer».
Die Profile stehen in `kiaudit/agenten.conf`. Ein neuer Agent ist ein neuer JSON-Eintrag. Mitgelieferte Profile:
Claude Desktop, Claude Code, Gemini-App (mit Antigravity), Gemini CLI, Codex, GitHub Copilot (App und CLI), Hermes
Agent, aider und Ollama (nur Inventar). Nur ein Teil davon ist auf einem echten Mac gemessen, siehe
[docs/messungen.md](docs/messungen.md).

Mehr dazu (auf Englisch): [docs/architektur.md](docs/architektur.md), [docs/messungen.md](docs/messungen.md)
(Messungen, auf denen der Aufbau beruht), [docs/audit.md](docs/audit.md) (Audit vor der Installation und
Korrekturen).

## Voraussetzungen

- macOS 13 oder neuer (`eslogger`), getestet mit macOS 27
- `/usr/bin/python3` (Xcode oder Command Line Tools), `clang` und `codesign` für das kleine Startprogramm
- ein Administratorkonto für `sudo`
- optional [`terminal-notifier`](https://github.com/julienXX/terminal-notifier) für anklickbare Mitteilungen

## Installation

KIAudit läuft als root. Installiere es nur aus einem Ordner, in den kein KI-Agent schreiben kann, und prüfe die
Dateien vorher.

1. Repository in einen Ordner klonen, der für **keinen** Agenten freigegeben ist:
   ```sh
   git clone https://github.com/ruifran/kiaudit.git
   cd kiaudit/kiaudit
   ```
2. Dateien prüfen und die Prüfsumme der Prüfsummendatei mit dem Wert unten vergleichen:
   ```sh
   shasum -a 256 -c PRUEFSUMMEN.sha256
   shasum -a 256 PRUEFSUMMEN.sha256
   ```
   SHA-256 von `kiaudit/PRUEFSUMMEN.sha256` für Version 2c-22:
   `7919d1fcc28af6011b9d6b667f6a35a658776656733253e9d3fdfab494123a5a`
   Mit einer zweiten Quelle ausserhalb dieses Repos vergleichen (z.B. dem Wert, den du beim Durchsehen dieser
   Version notiert hast). Eine Prüfsumme, die nur neben dem Code steht, schützt vor Übertragungsfehlern, nicht vor
   jemandem, der das Repo ändern kann.
3. Trockenlauf, ändert nichts:
   ```sh
   sudo bash installieren.sh --nur-pruefen
   ```
4. Installieren. Das Skript kopiert alle Dateien in einen root-eigenen Ordner, prüft sie dort und installiert nur
   aus dieser Kopie. Jeder Schritt wird erklärt und wartet auf Enter:
   ```sh
   sudo bash installieren.sh --pruefsumme <Wert aus Schritt 2>
   ```
5. Wenn das Skript danach fragt: `kiaudit-starter` Festplattenvollzugriff geben (Systemeinstellungen →
   Datenschutz & Sicherheit).

Eigene heikle Pfade (z.B. ein privater Ordner) gehören in `/Library/Application Support/KIAudit/agenten-lokal.conf`
(`{"heikle_pfade": ["~/Ordner/"]}`). Der Installer legt sie einmal leer an und überschreibt sie nie; Updates
ersetzen nur `agenten.conf`. Danach den Daemon neu laden: `sudo launchctl kickstart -k system/ch.kiaudit.daemon`.

Nach jedem macOS-Update ein kurzer Funktionstest: Einen Agenten eine Datei in einem freigegebenen Ordner anlegen
lassen und prüfen, ob sie in `agenten/<name>/` steht. Das Ausgabeformat von eslogger ist nicht garantiert;
umbenannte Felder würden die Auswertung still lahmlegen (erkannt wird nur eine fehlende `global_seq_num`).

Entfernen mit `sudo bash deinstallieren.sh`. Das Skript fragt, ob die Protokolle bleiben sollen.

### Update

`git pull`, dann die Schritte 2 bis 4 mit der neuen Prüfsumme wiederholen. Der Installer hält den laufenden Daemon an
und startet am Schluss die neue Version; dazwischen wird nichts protokolliert. Die Schritte ohne Pause durchgehen und
prüfen, dass das Skript bis zum Ende läuft.

## Tests

Alle Tests laufen ohne root unter macOS oder Linux, ab Python 3.7:

```sh
bash tests/alle_tests.sh
```

- Drei echte `eslogger`-Aufnahmen, gekürzt und anonymisiert (`tests/aufnahmen/`), werden nachgespielt und mit
  Referenzausgaben (`tests/erwartet/`) verglichen. Die gekürzten Aufnahmen liefern genau dieselben Protokolle wie
  die Originale.
- Künstliche Kernfälle, die Teile aus 2b (zsh-Abgleich, Inventar, Tagesbericht, Aufbewahrung) und ein Fall pro
  Audit-Korrektur (`tests/test_2c.py`, 14 Fälle; gegen die Vorversion 2b-1 schlagen alle fehl), dazu 59 Fälle
  aus den externen Reviews und dem Betrieb in den Versionen 2c-2 bis 2c-22
  ([docs/review-2026-12.md](docs/review-2026-12.md)). Jeder Fall scheitert gegen die Version vor seiner Korrektur.
- Ein synthetischer Lasttest (`tests/lasttest.py`) prüft Durchsatz und dass der Prozessbaum begrenzt bleibt. Er
  ersetzt keinen Probebetrieb auf einem echten Mac.

Installer und Startprogramm lassen sich nur auf einem echten Mac prüfen.

Für die regelmässige Prüfung fasst `tests/werkzeuge/probebetrieb.py` die Protokolle seit dem letzten Lauf zusammen
(höchstens 7 Tage, länger mit `--tage`): Gesundheit von Daemon und eslogger, Hash-Kette, Warnungen mit «NEU» (in den
7 Tagen davor nicht vorgekommen), Lücken im Vergleich mit den Aufwachzeiten aus `pmset -g log`, Hinweise, Terminal,
häufigste Ordner und Verlauf pro Tag. Es liest nur, braucht kein sudo (Admin-Konto) und schreibt die Zusammenfassung
nach `~/Projekte/KIAudit-Archiv/probebetrieb/` (`--ausgabe`). Es ist kein Teil der Installation. Alles, was angeschaut werden muss, steht oben unter «Zu prüfen».
Weil Agenten in diesen Ordner schreiben können, folgt das Skript dort keinem Symlink und meldet einen Merker
(`letzter-lauf.txt`), der nicht zur letzten gespeicherten Zusammenfassung passt.

```sh
/usr/bin/python3 -I tests/werkzeuge/probebetrieb.py
```

## Grenzen

Kurz gesagt ist KIAudit **nicht**:

- **eine Sandbox oder Sperre.** Es beobachtet und warnt im Nachhinein; es hält nichts auf und macht nichts rückgängig.
- **sicher gegen root.** Die Hash-Kette zeigt Änderungen, aber wer root hat, kann sie neu berechnen. Gib keinem
  Agenten root oder `sudo` ohne Passwort.
- **eine Netzwerküberwachung.** Es baut keine Verbindungen auf und protokolliert keine. Dafür eine eigene Firewall
  verwenden (zum Beispiel LuLu).
- **ein Gesprächsprotokoll.** Es sieht Prozesse und Dateien, keine Eingaben, Antworten oder Überlegungen des Agenten.
- **für jeden Agenten vollständig.** Agenten im Browser oder Editor lassen sich nicht vom Benutzer trennen, und was
  in Claudes Linux-VM läuft, ist bis auf Dateiänderungen in freigegebenen Ordnern unsichtbar.
- **auf vielen Macs erprobt.** Bisher läuft es auf einem Mac. Rückmeldungen von anderen Systemen sind willkommen.

Im Einzelnen:

- Was Claude in seiner Linux-VM ausführt (Befehle, Netzwerk), sieht macOS nicht. Sichtbar sind nur
  Dateiänderungen in freigegebenen Ordnern.
- Computer Use lässt sich nur über ein Zeitfenster zuordnen, weil die gesteuerte App selbst schreibt.
- CLI-Agenten werden über Programmpfad und Argumente erkannt, auf Wunsch auch über die Signatur. Ein umbenanntes
  Programm ohne passende Signatur gilt als «Benutzer». Ändert ein Agent seine Helfer oder Pfade, kann ein Profil
  veralten.
- Programme, die ein Agent über launchd statt als Kind startet (`open`, `launchctl submit`), erscheinen als
  «Benutzer». Gemessen im Dezember 2026: kein Feld zeigt auf den Aufrufer ([docs/messungen.md](docs/messungen.md)).
- Jeder Prozess mit Benutzerrechten kann die Protokolle lesen (Gruppe admin) und den zsh-Hook fälschen. Das kann
  den Abgleich der getippten Befehle verfälschen, nicht die Programmstarts aus Endpoint Security.
- Bei hoher Last kann die Auswertung in Python nicht nachkommen; Endpoint Security verwirft dann Ereignisse. Kurze
  Spitzen (Aufwachen, ein Agent startet Hunderte Programme) können auch dann Lücken geben, wenn die Auswertung
  nachkommt. Lücken werden gemeldet, nicht verhindert. Dafür schreibt KIAudit alle 10 Minuten Kennzahlen.
- Die Auswertung läuft als root mit Festplattenvollzugriff; eine Trennung der Rechte gibt es noch nicht.
- Die Hash-Kette zeigt Änderungen, verhindert sie aber nicht: Wer root hat, kann sie neu berechnen. Der Schutz
  beruht darauf, dass Agenten kein root haben.
- Apple garantiert das JSON-Format von eslogger nicht. Werden Felder bei einem macOS-Update umbenannt, können
  Filter und Zuordnung still ausfallen. Nach jedem Update kurz testen.
- Änderungen werden beim Schliessen einer Datei sichtbar. Schreiben über `mmap` oder in lange offene Dateien
  erscheint spät oder gar nicht.
- Jeder Prozess mit Benutzerrechten kann die Mitteilungen stoppen (`launchctl bootout`, Fokus,
  Mitteilungseinstellungen). Das Stoppen des Dienstes steht in `WARNUNGEN.log`, das Stummschalten nicht.
- KIAudit beobachtet und warnt nur. Es blockiert nichts und macht nichts rückgängig.

## Sicherheit

Wie du eine Schwachstelle meldest, steht in [SECURITY.md](SECURITY.md).

## Lizenz

[GNU General Public License v3.0](LICENSE). Du darfst KIAudit nutzen, untersuchen, verändern und weitergeben.
Veränderte Versionen, die du weitergibst, müssen unter derselben Lizenz stehen.
