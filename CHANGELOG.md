# Changelog

Versionen nach Projektabschnitt. Die Version steht in `VERSION` in `kiaudit/kiaudit_daemon.py` und in jeder
Startzeile des Rohprotokolls.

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
