# CLAUDE.md

Hinweise für Entwickler und KI-Assistenten, die an diesem Repository arbeiten.

## Projekt

KIAudit protokolliert auf macOS, was KI-Agenten tun (Endpoint Security über `/usr/bin/eslogger`). Ein Daemon läuft
als root. Architektur: `docs/architektur.md`. Messungen, auf denen die Erkennung beruht: `docs/messungen.md`.

## Regeln

- `kiaudit/` muss mit `/usr/bin/python3` von macOS laufen: **Python 3.9, nur Standardbibliothek**. Kein `match`,
  keine `X | Y`-Typannotationen, keine Pakete von PyPI. Prüfen mit `vermin -t=3.9- kiaudit/*.py`.
- Keine Netzwerkverbindungen im Code.
- Code, Kommentare und Meldungen auf Deutsch (Schweizer Schreibweise, kein ß).
- Doku in `docs/` und `README.md` auf Englisch (britische Schreibweise), `LIESMICH.md` auf Deutsch. Deutsche
  Begriffe aus Protokollen und `agenten.conf` wörtlich zitieren, bei Bedarf mit Übersetzung in Klammern.
- Der Daemon läuft als root: Pfade aus dem Home des Benutzers nie blind folgen (`lstat`, `O_NOFOLLOW`).
- Echte eslogger-Aufnahmen nie einchecken. Nur über `tests/werkzeuge/reduzieren.py` und von Hand geprüft.
- Nach jeder Änderung in `kiaudit/` die Prüfsummen neu schreiben (Befehl in `CONTRIBUTING.md`) und die
  Prüfsumme von `PRUEFSUMMEN.sha256` in `README.md` und `LIESMICH.md` nachführen.
- Neue Version: `CHANGELOG.md` und `VERSIONEN.md` ergänzen, Versionsangabe (und Zahl der Testfälle) in `README.md`,
  `LIESMICH.md` und `docs/architektur.md` nachführen. Messungen und Erfahrungen aus dem Betrieb: `docs/messungen.md`.

## Tests

```sh
bash tests/alle_tests.sh          # alles, ohne root, auch unter Linux
bash tests/alle_tests.sh --neu    # Referenzen neu schreiben, nur nach gewollten Änderungen
python3 tests/test_2c.py --code <ordner>   # Audit- und Review-Fälle gegen einen anderen Stand
python3 tests/lasttest.py                  # synthetischer Lasttest
python3 tests/werkzeuge/probebetrieb.py    # «kicheck»: Zusammenfassung für die regelmässige Prüfung (nur lesen, auf dem Mac)
```

Nachspielen einer Aufnahme von Hand:

```sh
python3 kiaudit/kiaudit_daemon.py --konfig kiaudit/agenten.conf --home /Users/user \
  --eingabe aufnahme.jsonl --ausgabe /tmp/kiaudit-test
python3 kiaudit/kiaudit_pruefen.py --roh /tmp/kiaudit-test/roh --zustand /tmp/kiaudit-test/zustand.json
```

Beim Nachspielen treiben die Zeitstempel der Ereignisse die Uhr. `close` ohne Änderung wird vom Vorfilter
verworfen und bewegt die Uhr nicht.

## Dateien

| Datei | Inhalt |
|---|---|
| `kiaudit/kiaudit_daemon.py` | Kern: Konfiguration, Prozessbaum, Zuordnung, Rohprotokoll mit Hash-Kette, lesbare Protokolle, Wächter, Live-Betrieb, Nachspielen |
| `kiaudit/kiaudit_zusatz.py` | Inventar, zsh-Abgleich, Tagesbericht, Aufbewahrung |
| `kiaudit/kiaudit_pruefen.py` | Prüfung der Hash-Kette |
| `kiaudit/kiaudit_mitteilung.py` | Mitteilungsdienst (läuft als Benutzer) |
| `kiaudit/kiaudit-starter.c` | Startprogramm, einziges Programm mit Festplattenvollzugriff |
| `kiaudit/kiaudit.zsh` | zsh-Hook |
| `kiaudit/agenten.conf` | Agentenprofile, heikle Pfade, Schwellen (JSON) |
| `kiaudit/installieren.sh`, `deinstallieren.sh` | Installation mit sudo, Schritt für Schritt |
