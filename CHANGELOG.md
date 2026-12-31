# Changelog

Versionen nach Projektabschnitt. Die Version steht in `VERSION` in `kiaudit/kiaudit_daemon.py` und in jeder
Startzeile des Rohprotokolls.

## 2c-22 (Dezember 2026)

Befund nach der Installation von 2c-21. Nur Verbesserung einer bestehenden Funktion (Eigenbetrieb im Profil `hermes`).

### Geändert
- Der Gateway von Hermes legt etwa jede Minute `~/.hermes/.space-probe-<8 Zeichen>` an und löscht die Datei gleich
  wieder (rund 1400 Zeilen am Tag im Agentenprotokoll). Sie zählt jetzt als Eigenbetrieb. Test R52 ergänzt.

## 2c-21 (Dezember 2026)

Neues Profil `hermes` für Hermes Agent von Nous Research (Mac-App 1.1.1), gemessen am 31.12.2026.

### Neu
- Profil `hermes`: App, Gateway-Dienst (LaunchAgent `ai.hermes.gateway`), Befehl `hermes`, mitgelieferte Werkzeuge
  und alle ihre Kindprozesse. Bisher erschienen sie als «Benutzer» oder gar nicht. Ein Hermes auf einem anderen Gerät
  (z.B. NAS) sieht KIAudit nicht.
- Heikle Pfade: Einstellungen, Zugangsdaten, `hooks/` und `plugins/` unter `~/.hermes/`. Der laufende Zustand
  (`state/`, `logs/`, `gateway_state.json`, Zeitgeber unter `cron/`) zählt als Eigenbetrieb.

### Geändert
- Auch ein Desktop-Profil kann jetzt `exec_muster` haben. Nötig, weil launchd den Gateway über `osascript` startet:
  weder «responsible process» noch Elternprozess ist die App, und Kindprozesse lösen sich ab.
- Test R52.

## 2c-20 (Dezember 2026)

Befund aus dem Probebetrieb mit 2c-19 (Tagesbericht 12.12., `kicheck` 13.12.). Nur Verbesserung einer bestehenden
Funktion (Eigenbetrieb im Profil `gemini-desktop`).

### Geändert
- Die Gemini-App schreibt laufend in die Google-Bibliotheken `~/Library/Caches/PHTPhenotype/` und
  `~/Library/Caches/CCTClearcutLogger/`. Das waren die häufigsten Ordner im Agentenprotokoll, und das Aufräumen des
  Cache löste am 12.12. 08:14 die WARNUNG «Massenlöschung» aus. Beide Ordner zählen jetzt als Eigenbetrieb von
  `gemini-desktop` (nur Summenzeile im Rohprotokoll). Andere Agenten bleiben dort sichtbar.
- Test R51.

## 2c-19 (Dezember 2026)

Befund aus dem Probebetrieb mit 2c-18 (erster Lauf von `kicheck`). Nur Verbesserung einer bestehenden Funktion.

### Korrigiert
- HINWEIS «zsh-Hook meldet keine Befehle mehr, Programme laufen aber» kam 14× in zwei Tagen, jedes Mal beim
  Schliessen eines Terminal-Fensters oder -Tabs nach mehr als einer Minute ohne Befehl: zsh startet beim Beenden
  ohne eingegebenen Befehl `cat`, `mv`, `rm`, `touch`, `find` (Sitzung sichern, `/etc/zshrc_Apple_Terminal`).
  Jetzt kommt der HINWEIS nur, wenn die Shell bei der Auswertung noch läuft. Die Programmstarts stehen weiterhin im
  Terminalprotokoll.
- Test R50.

## 2c-18 (Dezember 2026)

Befund aus dem Probebetrieb mit 2c-17. Nur Verbesserung einer bestehenden Funktion.

### Geändert
- Claude.app schreibt `~/Library/Application Support/Claude/claude_desktop_config.json` rund 9× am Tag atomar
  (Temp-Datei + rename). Bisher gab jeder Schreibvorgang zwei HINWEIS-Zeilen: eine im Agentenprotokoll und eine
  «Agenten-Konfiguration: umbenannt» mit dem langen Temp-Namen im Systemprotokoll. Jetzt steht der HINWEIS einmal im
  Systemprotokoll als «Agenten-Konfiguration: überschrieben» mit dem Namen der Datei; die Temp-Datei selbst gibt
  keinen HINWEIS. Im Agentenprotokoll steht der Schreibvorgang als INFO. Das Rohprotokoll bleibt unverändert.
- Tagesbericht: gleiche Zeilen «Agenten-Konfiguration» werden zu einer Sammelzeile mit Anzahl und Zeitraum.
- Test R49.

## 2c-17 (Dezember 2026)

Befund aus dem Probebetrieb mit 2c-16. Nur Verbesserung einer bestehenden Funktion.

### Korrigiert
- Der Daemon holt `~/Library/Logs/KIAudit-zsh/befehle.tsv` alle 2 s ab; jede neue zsh legt die Datei wieder an.
  Startete Claude.app eine zsh (um die Umgebung zu lesen), kam täglich eine WARNUNG «heikler Pfad». Jetzt gilt
  Anlegen und Anhängen durch `/bin/zsh` genau an dieser Datei als Eigenbetrieb (Summenzeile im Rohprotokoll).
  Ein anderes Programm, das die Datei schreibt, und zsh beim Löschen oder Umbenennen bleiben heikel.
- Test R48.

## 2c-16 (Dezember 2026)

Befund aus dem Probebetrieb mit 2c-15. Nur Verbesserung einer bestehenden Funktion.

### Korrigiert
- Antigravity (`agy`) schreibt unter `~/.gemini/antigravity/` auch `conversations/` und `annotations/`. Die Liste in
  2c-15 nannte nur einen Teil der Unterordner, darum kamen weiter WARNUNGEN «heikler Pfad» (sensitive path). Jetzt
  ist der ganze Ordner Eigenbetrieb von `gemini-desktop`.
- Einstellungen bleiben heikel: `~/.gemini/config/`, `~/.gemini/GEMINI.md`, `~/.gemini/settings.json` liegen
  ausserhalb des Ordners. Ältere Einstellungsorte im Ordner (`mcp_config.json`, `global_workflows/`, `skills/`)
  stehen in `beobachten_pfade`; ein beobachteter Pfad wird von `eigenbetrieb_heikel` nie still geschaltet.
- Test R40.

### Korrigiert aus der Gesamtprüfung von 2c-15 (Antigravity führt aus, Mistral liest)
Auswertung in `docs/review-2026-12.md`.
- Über 50'000 Dateien eines Agenten in einer Minute verschwanden still aus dem Agentenprotokoll. Der Puffer wird
  jetzt nur verworfen, wenn das Schreiben scheitert (Antigravity 4.2, R41).
- `kiaudit_pruefen.py`: eine kaputte `.gz` ergibt FEHLER statt Absturz; ein Hash in `zustand.json`, der in der
  Kette nicht vorkommt (Ende abgeschnitten, letzte Datei gelöscht, Zustand verändert), ergibt FEHLER statt HINWEIS
  (Antigravity 3.1, R42).
- Mitteilungsdienst: Eine Warnung im 60-s-Bündelungsfenster ging bei einem Neustart verloren (Antigravity 3.4, R43).
- Tagesbericht: «angelegt, dann gelöscht» in Sammelzeilen zählte 0 Dateien (Antigravity 2.3, R44). Tage ohne
  Agenten schliessen den Zeitraum nicht mehr ab; ihre Warnungen kommen in den nächsten Bericht (Antigravity 3.3, R47).
- Uhr zurückgestellt: Agentenprotokolle, Puls und Massenwarnung liefen erst weiter, wenn die alte Zeit wieder
  erreicht war (Antigravity 2.1, R45).
- Falsche Typen: Ziel ohne Ordner wurde als «/» protokolliert, Zahlen als Pfad, pid oder Argumente lösten
  Ausnahmen aus (Antigravity 2.4, R46). zsh: `nan`/`inf` als Zeit und zu kurze Zeilen zählen als kaputt
  (Antigravity 3.2).
- Lange Befehlszeilen werden vor dem Schwärzen gekürzt (Durchsatz bei Builds, Antigravity 4.1).
- Eine gepackte jüngste Rohdatei wird nie wieder geöffnet (Antigravity 2.2).
- Ordner-Label der Eigenbetriebszeile in NFC (Mistral F4); Gegenprobe «fremder Agent im Antigravity-Ordner warnt»
  in R40 (Mistral F7); Schwellen in `agenten.conf` erklärt (Mistral F2); Installationsreihenfolge in
  `docs/architektur.md` (Mistral F10, Antigravity 5.1).

## 2c-15 (Dezember 2026)

Prüfung von 2c-14 durch Ausführen (Google Antigravity) und ein Befund aus dem Probebetrieb. Auswertung in
`docs/review-2026-12.md`. Nur Verbesserungen bestehender Funktionen.

### Korrigiert
- Hash-Kette: Ein Eintrag mit Zeit vor Mitternacht, der erst nach Mitternacht ankommt (zsh-Befehl über Mitternacht,
  Uhr zurückgestellt), öffnete die Rohdatei des Vortags wieder und brach die Kette. Er kommt jetzt in die aktuelle
  Datei und behält seine Zeit (Antigravity 3.1, 4.1).
- Heikle Pfade mit Umlauten: Vergleich in NFC; macOS meldet Pfade oft zerlegt (NFD) (Antigravity 3.2).
- Ein Ereignis ohne `global_seq_num` in einer Sammelgruppe blockierte die Agentenprotokolle dauerhaft
  (Antigravity 4.2).
- Das erste Ereignis einer neuen Minute wurde mit der alten Minute ausgegeben und spaltete Sammelzeilen
  (Antigravity 2.1, 4.4).
- Massenänderung und Massenlöschung in einem gleitenden Fenster von 60 s statt pro Kalenderminute; gelöschte
  Temp-Dateien (atomares Schreiben) zählen nicht mehr (Antigravity 4.6).
- Computer Use: Ging das `exit` des Helfers verloren, blieb das Fenster für immer offen. Jetzt alle 10 Minuten
  geprüft (Antigravity 4.5).
- Tagesbericht zählt «in den Papierkorb» als gelöscht und «verknüpft» mit (Antigravity 4.3).
- Mitteilungsdienst meldet auch den allerersten Tagesbericht (Antigravity 4.7).
- Gültiges JSON mit falschen Typen zählt als kaputte Zeile statt eine Ausnahme auszulösen; das Nachspielen
  überspringt kaputte Zeilen am Anfang (Antigravity 3.3).
- Steuerzeichen in Dateinamen (ESC, Nullbyte, U+2028) erscheinen in den lesbaren Protokollen maskiert
  (Antigravity 3.4).
- Probebetrieb: Antigravity (`agy` in der Gemini-App) schrieb jede Minute eine WARNUNG «heikler Pfad» für seine
  Logs und Gesprächsdaten unter `~/.gemini/antigravity/`. Neues Profilfeld `eigenbetrieb_heikel`: Eigenbetrieb
  unter einem heiklen Pfad, nur für diesen Agenten. Einstellungen unter `~/.gemini/` bleiben heikel.
- Toter Code entfernt, irreführende Kommentare in `agenten.conf` korrigiert (Antigravity 4.8).

### Tests
- `tests/test_2b.sh` läuft jetzt auch auf einem echten Mac (eigene Konfiguration nur mit Pfaden im Test-Home)
  (Antigravity 1.1).
- Fälle R29–R39 in `tests/test_2c.py`, alle scheitern gegen 2c-14. Referenzausgaben neu geschrieben (Version,
  Minutenwechsel in `test_2b`).

### Doku
- README, LIESMICH, `docs/architektur.md`: Fallzahlen, Stufe von «möglicher neuer Agent», Bezeichnung bei Computer
  Use, Messung des Starts über launchd, Warteschlange, Quelle `CLI` (Antigravity 5.1–5.3).

## 2c-14 (Dezember 2026)

### Neu
- Profil `gemini-desktop` für die Gemini-App von Google für macOS. Nach der Installation von 2c-13 meldete KIAudit
  sie als «möglicher neuer Agent» (FinderSync-Erweiterung). Erkannt über die Signing-ID `com.google.GeminiMacOS`
  oder den App-Pfad, gemessen mit `codesign` am 9.12.2026. Die App bringt MCP-Server (git, apple_apps, obsidian,
  blender, autodesk) und `agy` mit; deren Schreibzugriffe erscheinen als Schreibweg «MCP-Server» bzw. «agy».
  Eigenbetrieb nach den Ordnern der App. Das Computer-Use-Signal (`apple_apps_mcp_server`) ist vorbereitet, aber
  aus, bis gemessen ist, wann der Server läuft. Die Team-ID `EQHXZ8M8AV` zählt nicht zur Erkennung (auch Chrome und
  Drive).

### Tests
- Fall R28 in `tests/test_2c.py`, scheitert gegen 2c-13.

## 2c-13 (Dezember 2026)

Gesamtprüfung von 2c-12 durch Gemini und Mistral (Auswertung in `docs/review-2026-12.md`). Nur Verbesserungen
bestehender Funktionen.

### Korrigiert
- Verschiebt ein Agent Dateien in den Papierkorb (`~/.Trash`, `/Volumes/*/.Trashes`), steht im Protokoll
  «in den Papierkorb», und das zählt für die Massenlöschung (Schwelle 50 statt 500) (Gemini 1.1).
- Während Computer Use werden Schreibzugriffe einer App auf heikle Pfade auch ausserhalb des Home und in
  `~/Library` (z.B. LaunchAgents) als «Computer Use?» markiert und kommen nach `WARNUNGEN.log`. Vorher stand das
  nur einmal pro Tag als INFO «Benutzer», und auch heikle Pfade im Home kamen nicht in `WARNUNGEN.log`
  (Gemini 2.2).
- `plist_stand` öffnet plists wie `datei_stand` mit `O_NOFOLLOW` und `O_NONBLOCK` und prüft danach den Dateityp.
  Eine zwischen `lstat` und `open` untergeschobene Pipe hätte das Inventar angehalten (Gemini 3.4).
- zsh-Abgleich: Programme, die ein langer Befehl nach der Wartezeit startet, gelten als «gestartet (während
  Befehl N läuft)» und nicht mehr als «ohne eingegebenen Befehl». Das gab den falschen HINWEIS «zsh-Hook meldet
  keine Befehle mehr» (B3, Mistral 3.2). Höchstens `befehl_max_sekunden` (3600) nach der B-Zeile.
- Der Minutenpuffer der lesbaren Protokolle wird erst nach dem Schreiben geleert. Bei einem Schreibfehler gingen
  die Zeilen bisher verloren (Mistral 2.2).
- Der Installer startet den Mitteilungsdienst vor dem Daemon. Sonst meldete die erste Inventaraufnahme bei jedem
  Update «Mitteilungsdienst läuft nicht» (B4, Mistral 4.2).

### Neu (Ersatz für bisheriges Verhalten)
- `agenten-lokal.conf` neben `agenten.conf` für eigene heikle Pfade (`{"heikle_pfade": [...]}`). Der Installer
  legt sie einmal leer an und überschreibt sie nie. Bisher ersetzte jedes Update die installierte `agenten.conf`,
  eigene Pfade waren danach nicht mehr aktiv (Mistral 4.1). Ist die Datei kaputt, ein Symlink oder nicht
  root-eigen, läuft der Daemon ohne sie und meldet eine WARNUNG.

### Tests
- Fälle R21–R27 in `tests/test_2c.py`, alle scheitern gegen 2c-12.

## 2c-12 (Dezember 2026)

Prüfung von 2c-11 durch Gemini und Mistral.

### Korrigiert
- Startet eslogger neu, entfernt der Daemon die alte pid aus den eigenen Prozessen. eslogger blendet sein eigenes
  exit aus, die pid blieb deshalb stehen und hätte einen späteren fremden Prozess mit derselben pid verborgen
  (Mistral 2.5).
- Beim Beenden wartet der Daemon bis 3 s auf eslogger und beendet ihn sonst hart. Seit 2c-11 läuft eslogger in
  eigener Prozessgruppe und wird von launchd nicht mehr mitbeendet (Gemini 3.2, Mistral 3.2). Gemessen auf dem Mac:
  nach Neustart und nach hartem Absturz des Daemons blieb kein alter eslogger stehen; das ist eine Vorsichtsmassnahme.

### Tests
- Fall R20 in `tests/test_2c.py`, scheitert gegen 2c-11.

## 2c-11 (Dezember 2026)

Ursache der Lücken im ES-Strom gefunden (Einzelheiten im Installationsprotokoll).

### Korrigiert
- eslogger läuft in eigener Prozessgruppe (`start_new_session=True`). eslogger blendet Ereignisse von Prozessen seiner
  eigenen Prozessgruppe aus (man eslogger), deren `global_seq_num` sind aber verbraucht. Weil eslogger in der Gruppe
  des Daemons lief, erschienen die Ereignisse der Inventaraufnahme (ps, lsof, launchctl, Lesen der plists) und des
  Starts als WARNUNG «Lücke im ES-Strom». Gemessen: eslogger und ein einziges `ps` in derselben Gruppe, ohne Last,
  ergaben Lücken von 54 und 4 Ereignissen. Es ging also nichts Fremdes verloren. Die eigenen Prozesse filtert der
  Daemon wie bisher selbst (`eigene_pids`, Kinder über fork). Eine Lücke ist danach ein echter Verlust.
- Die Massnahmen aus 2c-9 (GIL) und 2c-10 (Blöcke) beruhten auf einer falschen Annahme. Sie bleiben, weil sie nicht
  schaden; die Kommentare sind nachgeführt.

### Tests
- Fall R19 in `tests/test_2c.py` (eslogger mit eigener Prozessgruppe), scheitert gegen 2c-10.

## 2c-10 (Dezember 2026)

Lücken im ES-Strom bei der Inventaraufnahme, Messungen auf dem Mac (Einzelheiten im Installationsprotokoll).

### Korrigiert
- Der Leser liest eslogger in Blöcken (bis 16 KB, nur ganze Zeilen) statt Zeile für Zeile und legt ganze Blöcke in
  die Warteschlange. Gemessen: Bei jeder Inventaraufnahme fehlten dem Daemon gut 100 Ereignisse, eine zweite,
  unabhängige eslogger-Aufnahme hatte zur selben Zeit keine Lücke. Die Ereignisse gingen also auf dem Weg zum Daemon
  verloren: Er leerte die Pipe kurz zu langsam. Die Massnahmen aus 2c-9 (GIL) reichten nicht; sie bleiben drin.
- Die Warteschlange zählt jetzt Blöcke: höchstens 2000 (≈ 32 MB), HINWEIS «Rückstau» ab 1000.

### Verbessert
- Die Inventaraufnahme schreibt die Dauer jedes Schritts (ps, lsof, launchctl, Dateien, Programmpfade, Auswertung)
  in ihren Eintrag im Rohprotokoll. Damit lässt sich eine weitere Lücke einem Schritt zuordnen.

### Tests
- Fall R18 in `tests/test_2c.py` (Leser in Blöcken, Zeile über Blockgrenze, Zeile ohne Zeilenende), scheitert
  gegen 2c-9.

## 2c-9 (Dezember 2026)

Erste Betriebsstunde auf dem Mac und Prüfung des Installationsprotokolls durch Mistral.

### Korrigiert
- Lücken im ES-Strom bei jeder Inventaraufnahme (gemessen: 125 Ereignisse 30 s nach dem Start, 111 Ereignisse
  15 Min. später, beide Male genau zur Inventarzeit). Die Inventaraufnahme rechnet in einem eigenen Thread und hielt
  das GIL so lange, dass der Leser-Thread die Pipe von eslogger nicht rechtzeitig leerte. Jetzt gibt der Daemon das
  GIL häufiger ab (`sys.setswitchinterval(0.001)`), und die zwei Schleifen der Inventaraufnahme machen kurze Pausen.
- `installieren.sh` Schritt 9: Scheitert `launchctl bootstrap`, endet das Skript nicht mehr ohne Erklärung
  (`set -e`), sondern läuft in die bestehende Prüfung mit Hinweisen und «Trotzdem weiterfahren?» (Mistral F1.2).
- Zwei Kommentare im Installer nannten 2c-7 statt 2c-8 (Mistral Sonst.1).

## 2c-8 (Dezember 2026)

Zweiter Fehler bei der Installation auf dem Mac (Phase 3).

### Korrigiert
- `installieren.sh` Schritt 5: `kiaudit-starter.c` liess sich nicht übersetzen (`'errno.h' file not found`). Der
  Installer rief den clang der Xcode-Toolchain direkt auf (Pfad von `xcrun --find clang`); so aufgerufen kennt er
  das macOS-SDK nicht, und unter `sudo` ist kein `SDKROOT` gesetzt. Jetzt mit `-isysroot` und dem Pfad von
  `xcrun --sdk macosx --show-sdk-path`.

### Verbessert
- Schritt 2 (Voraussetzungen, auch `--nur-pruefen`) sucht das SDK und übersetzt `kiaudit-starter.c` probeweise
  (`-fsyntax-only`). Ein solcher Fehler fällt damit schon im Trockenlauf auf.
- Der Starter wird im root-eigenen Prüfordner gebaut; bei einem Abbruch bleibt kein leerer Bauordner zurück.

## 2c-7 (Dezember 2026)

Fehler beim ersten Trockenlauf auf dem Mac (Phase 3).

### Korrigiert
- `installieren.sh` brach in Schritt 1 immer ab («Prüfsummen stimmen nicht»): `PRUEFSUMMEN.sha256` listet auch
  `installieren.sh` und `deinstallieren.sh`, die Prüfkopie unter `/private/var/root` enthielt sie aber nicht.
  Die beiden Skripte werden jetzt mitkopiert und mitgeprüft (nicht installiert). Seit 2c-1r vorhanden, weil der
  Installer nur auf macOS mit root läuft und von den Tests nicht erfasst wurde.

### Verbessert
- `deinstallieren.sh` entfernt zusätzlich eine liegengebliebene Prüfkopie eines abgebrochenen Installers
  (`/private/var/root/kiaudit-install.*`), kontrolliert am Schluss, ob noch ein Teil von KIAudit vorhanden oder
  geladen ist, nennt, was bewusst bleibt (Protokolle, Sicherungen der `~/.zshrc`), und öffnet die Einstellungen
  für den Festplattenvollzugriff. Im Kopf steht die Liste aller Orte, die die Installation anlegt.

### Tests
- `tests/alle_tests.sh` Teil 6: Die Liste der Dateien für die Prüfkopie muss genau `PRUEFSUMMEN.sha256`
  entsprechen. Scheitert gegen 2c-6.

## 2c-6 (Dezember 2026)

Fünftes externes Review (fünf Befunde, Bewertung in `docs/review-2026-12.md`).

### Verbessert
- Schwärzung in Befehlszeilen: zusätzlich freistehende Schlüssel ohne Variablennamen davor (`github_pat_…`,
  Slack `xox?-…`, Google `AIza…`, AWS-Schlüssel-ID `AKIA…`/`ASIA…`), Parameter `key=`/`sig=`/`access_token=` in
  URLs und `aws configure set aws_secret_access_key <wert>`. Nur neue Regeln in `agenten.conf`.

### Dokumentation
- Gemeinsame Abhängigkeit von Daemon und Mitteilungsdienst von `/usr/bin/python3` (Audit M5).
- Installationsanleitung: Prüfsumme mit einer zweiten Quelle ausserhalb des Repos vergleichen.

### Tests
- Fall R17 in `tests/test_2c.py`, scheitert gegen 2c-5.

## 2c-5 (Dezember 2026)

Rückmeldung von Gemini Pro zu den Apple-Fakten hinter 2c-4.

### Verbessert
- Prozessvergleich bei anderer `pidversion` nutzt `original_ppid` (bleibt laut Apple gleich, wenn der Prozess an
  launchd fällt), sonst wie bisher `ppid`. Ein Kind, dessen Agent endet und das dabei einen fehlgeschlagenen
  `exec` hat, bleibt beim Agenten.

### Tests
- Fall R16 in `tests/test_2c.py`, scheitert gegen 2c-4.

## 2c-4 (Dezember 2026)

Korrekturen aus der dritten Review-Runde (Antworten von Gemini, ChatGPT, DeepSeek und Mistral auf neun Fragen,
[docs/review-2026-12.md](docs/review-2026-12.md#third-round-nine-questions-to-four-ais-december-2026)). Nur
Verbesserungen bestehender Funktionen.

### Korrigiert
- Claude Code aus dem nativen Installer wurde als «claude-desktop» protokolliert (gleiche Team-ID `Q6L2SF6YDW`).
  Die Team-ID zählt für Desktop-Profile nicht mehr (nur Signing-ID oder App-Pfad), ein erkannter CLI-Agent geht vor, und
  `claude-code` hat ein Muster mit der Signing-ID `com.anthropic.claude-code`.
- Ein fehlgeschlagener `exec` erhöht die `pidversion` ohne Ereignis; 2c-3 verlor dann das Agenten-Label. Ein neuer
  Prozess wird nur noch angenommen, wenn auch Programm oder Elternprozess abweichen. `versionswechsel` zählt weiter,
  neu `prozess_ersetzt`.
- Absturz kurz nach Mitternacht: keine falsche WARNUNG «Hash im Zustand fehlt» mehr, sondern der HINWEIS «nicht
  sauber beendet» (Hash steht als `vorher` in der Kopfzeile).
- Umbenennen einer Datei des Agenten: Der Urheber wandert zum neuen Namen, der alte Name wird vergessen.

### Verbessert
- Protokollordner: Daemon prüft beim Start und alle 10 Min. Symlink, Besitzer, Austausch und Rechte des
  Elternordners und warnt. Installer bricht ab, Deinstaller schreibt nicht hinein, wenn etwas nicht stimmt.
- zsh-Transportdatei wird nur gelesen, wenn sie dem Benutzer gehört und keinen zweiten Namen (Hardlink) hat.
- Zurückgestellte Uhr beim Neustart → HINWEIS «Uhr zurückgestellt?».

### Tests
- Neun Fälle R9–R15 in `tests/test_2c.py`. Jeder scheitert gegen 2c-3 (`python3 tests/test_2c.py --code <2c-3>`).

## 2c-3 (Dezember 2026)

Verbesserungen an bestehenden Funktionen aus der zweiten Review-Runde ([docs/gap-analyse.md](docs/gap-analyse.md)).
Keine neuen Ereignistypen, keine Architekturänderung.

### Verbessert
- Prozessbaum mit `pidversion`: Nach einer Lücke (verpasstes `fork`/`exit`) erbt ein neuer Prozess mit alter pid
  nicht mehr das Agenten-Label des alten. Kennzahl `versionswechsel`.
- Neustart des Daemons meldet, wie lange die Überwachung unterbrochen war (INFO nach sauberem Stopp, HINWEIS nach
  Absturz), Eintrag `ausfall` im Rohprotokoll.
- Tagesbericht: Kopfzeile «Überwachung: lückenlos / mit Lücken: …»; bei Lücken auch in der Mitteilung.
- Dieselbe `global_seq_num` zweimal ergibt keinen falschen HINWEIS «Zähler neu begonnen» mehr.
- Atomares Schreiben mit `fsync` (`schreibe_text_atomar`, `schreibe_json_atomar`).
- HINWEIS, wenn `WARNUNGEN.log` grösser als 20 MB wird (Schwelle `warnungen_log_hinweis_mb`).
- Installer prüft die Signatur des Starters mit `codesign --verify --strict`.

### Tests
- Sieben Fälle R4–R8 in `tests/test_2c.py` (pidversion, exec, doppelte Sequenznummer, Unterbrechung,
  Tagesbericht, Grösse von `WARNUNGEN.log`, kaputte ps/lsof/launchctl-Ausgaben).

### Dokumentation
- `docs/gap-analyse.md`; zweite Runde (Mistral, ChatGPT) in `docs/review-2026-12.md`.

## 2c-2 (Dezember 2026)

Korrekturen aus einem externen Review ([docs/review-2026-12.md](docs/review-2026-12.md)).

### Behoben
- Claude Code aus dem nativen Installer wurde nicht erkannt: ES meldet den aufgelösten Pfad
  `~/.local/share/claude/versions/<Version>`, das Profil erwartete `…/claude`. Neues Muster im Profil `claude-code`.
- Lesen der zsh-Transportdatei: Zwischen der Prüfung des Ordners und dem Umbenennen konnte ein Prozess mit
  Benutzerrechten den Ordner durch einen Symlink ersetzen. Jetzt wird der Ordner einmal ohne Symlink geöffnet, und
  alle weiteren Schritte laufen relativ dazu (`dir_fd`).

### Neu
- exec-Muster in `agenten.conf` können `signing_ids` und `team_ids` verlangen. Ein Muster nur mit Signatur erkennt
  ein Programm unabhängig von Name und Ort.
- Kennzahlen: alle 10 Minuten ein Eintrag `kennzahlen` im Rohprotokoll, stündlich eine Zeile im Systemprotokoll
  (Ereignisse, Prozessbaum, Lücken, Speicher, CPU, Warteschlange). HINWEIS «Rückstau», wenn die Warteschlange
  halb voll ist. Die Statistik am Ende enthält `luecke_ereignisse`.
- Tests: sechs Fälle in `tests/test_2c.py` (R1–R3), synthetischer Lasttest `tests/lasttest.py`.

### Dokumentation
- `docs/review-2026-12.md`: Bewertung des Reviews mit Belegstellen.
- Grenzen ergänzt (Start über launchd, zsh-Hook im Benutzerkontext, Lastspitzen, fehlende Privilege Separation),
  Abschnitte Kennzahlen und Ausblick in `docs/architektur.md`, offene Messungen in `docs/messungen.md`.

## 2c-1r (Dezember 2026)

Korrekturen aus dem Audit vor der Installation ([docs/audit.md](docs/audit.md)). Diese Version ist eine
Rekonstruktion: Eine erste Fassung von 2c-1 ging verloren und wurde anhand der Audit-Befunde aus 2b-1 neu gebaut.

### Behoben
- H1: Eigene Hilfsprozesse werden bei `exit` vergessen. Vorher konnte eine wiederverwendete pid einen fremden
  Prozess (z.B. Claudes VM) unsichtbar machen.
- H2: `installieren.sh` kopiert alle Dateien zuerst in einen root-eigenen Ordner, prüft sie gegen
  `PRUEFSUMMEN.sha256` und installiert nur aus dieser Kopie. Neue Option `--pruefsumme`.
- H3: Änderungen an `claude_desktop_config.json` und `Claude Extensions/` werden als HINWEIS gemeldet
  (`beobachten_pfade`). Das Inventar vergleicht in Konfigurationsordnern die Namen der ersten Ebene.
- M1: WARNUNG, wenn der Mitteilungsdienst fehlt, obwohl eine grafische Sitzung läuft, und bei
  `launchctl bootout/disable/…` mit «kiaudit». Zustandsordner des Mitteilungsdienstes ist heikel.
- M2: Neue heikle Pfade `/opt/homebrew/`, `~/.local/bin/`, `~/.condarc`, `~/.config/gh/`. `/etc/` entfernt
  (macOS meldet `/private/etc/`). Meldungen pro Bereich zusammengefasst.
- M3: «Interner Fehler» höchstens 5× pro Stunde als WARNUNG.
- M4: Kein falscher Alarm «Rohprotokoll verändert» nach Absturz oder Stromausfall. Halbe Zeilen werden mit einem
  Eintrag `abbruch` abgeschlossen, `kiaudit_pruefen.py` akzeptiert sie.
- M6: WARNUNG, wenn eslogger keine `global_seq_num` mehr liefert. Regex verträgt Leerzeichen.
- L1: Aufbewahrung hält den letzten Hash fest, bevor sie löscht.
- L2: Warteschlange 20'000 statt 200'000 Zeilen.
- L3: Mitteilungsdienst schreibt seinen Zustand nur bei Änderung.
- L4: Umlaute im osascript-Ersatzweg.
- L6: Installer: Statusabfrage von launchd ohne Pipe (pipefail).
- L7: `deinstallieren.sh` sichert den letzten Hash zu den Protokollen.

### Geändert
- Muster für Browser-Downloads und Rückkopie enger (6 Zeichen), neuer Schreibweg «App (atomar)» für Claude.app.
- Repository-Aufbau: `kiaudit/` (installierbare Dateien), `tests/`, `docs/`.
- Testdaten: echte Aufnahmen gekürzt und anonymisiert (`tests/aufnahmen/`), Referenzvergleich mit
  `tests/alle_tests.sh`.

### Offen
- M5 (Abhängigkeit von `/usr/bin/python3`), L5 (Uhrsprung über Mitternacht), L8 (erster Benutzer ab uid 501),
  inaktive Signale aufräumen.

## 2b-1 (16.11.2026)

Inventar alle 15 Minuten, zsh-Hook mit Abgleich, Tagesbericht, Aufbewahrung, Mitteilungsdienst,
Installations- und Deinstallationsskript.

## 2a (November 2026)

Kern: Daemon mit eslogger, Agentenprofile, Prozessbaum, Zuordnung, lesbare Protokolle, Rohprotokoll mit
Hash-Kette, Computer-Use-Zeitfenster, Startprogramm `kiaudit-starter`.
