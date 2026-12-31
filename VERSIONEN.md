# Versionen

| Datum | Commit | Änderung |
|---|---|---|
| 16.11.2026 | `b949c51` | KIAudit 2a: erste lauffähige Architektur |
| 16.11.2026 | `021a416` | KIAudit 2b-1: Mitteilungen, Zusatzmodul, Installer, Tests (auditiert, nicht installiert) |
| 05.12.2026 | `414cf16` | README: Versionen mit Commits statt Tags |
| 05.12.2026 | `a5f2c4a` | README vereinheitlicht |
| 08.12.2026 | `9e9abb3` | KIAudit 2c-1r: Audit-Korrekturen, anonymisierte Testdaten, Dokumentation, GPL-3.0 |
| 08.12.2026 | `1623726` | KIAudit 2c-2: Korrekturen aus dem externen Review (Claude Code, zsh-Datei, Kennzahlen, Lasttest) |
| 08.12.2026 | `9899d5d` | KIAudit 2c-3: Verbesserungen aus der zweiten Review-Runde (pidversion, Unterbrechungen, Tagesbericht, fsync) |
| 08.12.2026 | `27f40c7` | KIAudit 2c-4: Korrekturen aus der dritten Review-Runde (Claude Code vs. Desktop, pidversion, Mitternacht, Umbenennen, Protokollordner) |
| 08.12.2026 | `a8f39bf` | KIAudit 2c-5: `original_ppid` beim Prozessvergleich (Rückmeldung Gemini) |
| 09.12.2026 | `1d872f8` | KIAudit 2c-6: Schwärzung freistehender Schlüssel, Doku zu python3 und Prüfsumme (fünftes Review) |
| 09.12.2026 | `4b967ea` | KIAudit 2c-7: Installer kopiert installieren.sh und deinstallieren.sh in die Prüfkopie (Trockenlauf auf dem Mac), Deinstallation vollständiger |
| 09.12.2026 | `336d7cc` | KIAudit 2c-8: Starter mit macOS-SDK übersetzen, Probeübersetzung im Trockenlauf |
| 09.12.2026 | `3b3bbda` | KIAudit 2c-9: keine ES-Lücken mehr durch die Inventaraufnahme, bootstrap-Fehler abgefangen |
| 09.12.2026 | `b8323a8` | KIAudit 2c-10: eslogger in Blöcken lesen (Lücken bei der Inventaraufnahme), Dauer der Inventarschritte |
| 09.12.2026 | `d7ad1af` | KIAudit 2c-11: eslogger in eigener Prozessgruppe (Ursache der Lücken im ES-Strom) |
| 09.12.2026 | `c5be61c` | KIAudit 2c-12: alte eslogger-pid beim Neustart entfernen, eslogger beim Beenden sicher stoppen |
| 09.12.2026 | `8f51505` | KIAudit 2c-13: Gesamtprüfung durch Gemini und Mistral: Papierkorb, Computer Use auf heiklen Pfaden, langer Befehl im zsh-Abgleich, agenten-lokal.conf, Startreihenfolge im Installer |
| 09.12.2026 | `8cd4702` | KIAudit 2c-14: Profil gemini-desktop (Gemini-App für macOS) |
| 09.12.2026 | `d247f10` | KIAudit 2c-15: Prüfung durch Ausführen (Antigravity): Hash-Kette über Mitternacht, Umlaute in heiklen Pfaden, Massenwarnung gleitend, Rauschen von Antigravity |
| 09.12.2026 | `73849dc` | KIAudit 2c-16: Antigravity-Ordner ganz als Eigenbetrieb; Korrekturen aus der Gesamtprüfung von 2c-15 (Antigravity, Mistral) |
| 10.12.2026 | `6c934f6` | KIAudit 2c-17: zsh-Hook legt befehle.tsv an, keine WARNUNG mehr unter Claude.app |
| 10.12.2026 | `fa1e20d` | KIAudit 2c-18: atomares Schreiben der Agenten-Konfiguration als eine HINWEIS-Zeile, Sammelzeile im Tagesbericht |
| 10.12.2026 | `b3792d7` | KIAudit 2c-19: kein HINWEIS «zsh-Hook meldet keine Befehle mehr» beim Schliessen eines Terminal-Fensters |
| 14.12.2026 | `c143f9d` | KIAudit 2c-20: Google-Caches der Gemini-App (`PHTPhenotype`, `CCTClearcutLogger`) als Eigenbetrieb |
| 31.12.2026 | `48e6e03` | KIAudit 2c-21: Profil `hermes` (Hermes Agent, App und Gateway-Dienst) |
| 31.12.2026 | `8cfdc68` | KIAudit 2c-22: Speicherplatz-Prüfung von Hermes (`.space-probe-…`) als Eigenbetrieb |

Ab 2c-1r stehen die Einzelheiten jeder Version in [CHANGELOG.md](CHANGELOG.md). Neue Versionen: dort beschreiben und hier eine Zeile ergänzen.
