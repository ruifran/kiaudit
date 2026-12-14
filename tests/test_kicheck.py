#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fälle für «kicheck» (werkzeuge/probebetrieb.py) aus der Prüfung vom 14.12.2026 (Antigravity, Mistral).
Teil von Schritt 7 in alle_tests.sh. Aufruf: python3 test_kicheck.py <arbeitsordner> <synth-ausgabe> <kiaudit_pruefen.py>
Gibt pro Fall eine Zeile aus; die Referenz steht in erwartet/probebetrieb.txt.
"""

import os
import re
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
HIER = os.path.dirname(os.path.abspath(__file__))
SKRIPT = os.path.join(HIER, "werkzeuge", "probebetrieb.py")
sys.path.insert(0, os.path.join(HIER, "werkzeuge"))
import probebetrieb as pb  # noqa: E402

W, SYNTH, PRUEFEN = sys.argv[1], sys.argv[2], sys.argv[3]


def z(*t):
    return " | ".join(t + ("",)) + "\n"


def baum(name, system=(), warnungen=(), hinweise_inv=()):
    d = os.path.join(W, name)
    os.makedirs(os.path.join(d, "system"))
    os.makedirs(os.path.join(d, "hintergrund"))
    tage = {}
    for zeile in system:
        tage.setdefault(zeile[:10], []).append(zeile)
    for tag, zz in tage.items():
        with open(os.path.join(d, "system", tag + ".log"), "w", encoding="utf-8") as f:
            f.writelines(zz)
    with open(os.path.join(d, "WARNUNGEN.log"), "w", encoding="utf-8") as f:
        f.writelines(warnungen)
    with open(os.path.join(d, "hintergrund", "verlauf.log"), "w", encoding="utf-8") as f:
        f.writelines(hinweise_inv)
    return d


def lauf(logs, jetzt, *extra, ausgabe=None, pmset=None, tage="1"):
    args = [sys.executable, "-B", SKRIPT, "--ohne-system", "--logs", logs, "--home", "/Users/user",
            "--pruefen", PRUEFEN, "--zustand", "/nicht/da", "--jetzt", jetzt]
    if pmset:
        args += ["--pmset", pmset]
    if ausgabe:
        args += ["--ausgabe", ausgabe]
    else:
        args += ["--nur-anzeigen"]
    if tage:
        args += ["--tage", tage]
    p = subprocess.run(args + list(extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def zu_pruefen(text):
    for zeile in text.splitlines():
        if zeile.startswith("Zu prüfen:"):
            return zeile
    return "(keine Zeile «Zu prüfen»)"


def fall(name, text):
    print("%-28s %s" % (name, text))


START = z("2026-11-20 09:00:00", "INFO", "KIAudit", "Daemon", "Daemon gestartet",
          "Version 2c-20, Home /Users/user, 9 Prozesse im Baum")

# 1. «Wake Requests» ist kein Aufwachen, «FullWake» schon (Antigravity 2.1)
pm = os.path.join(W, "pmset.txt")
with open(pm, "w", encoding="utf-8") as f:
    f.write("2026-11-20 10:00:00 +0100 Wake Requests       \t[process=x request=Maintenance]\n"
            "2026-11-20 11:00:00 +0100 FullWake            \tFullWake from Sleep\n")
d = baum("wake", [START], [
    z("2026-11-20 10:00:30", "WARNUNG", "KIAudit", "Daemon", "Lücke im ES-Strom: 7 Ereignisse fehlen", ""),
    z("2026-11-20 11:00:30", "WARNUNG", "KIAudit", "Daemon", "Lücke im ES-Strom: 9 Ereignisse fehlen", "")])
fall("Wake Requests / FullWake", zu_pruefen(lauf(d, "2026-11-20 20:00:00", pmset=pm)[1]))

# 2. Daemon-Ereignisse: SIGTERM und sauberer Unterbruch nicht rot, der Rest rot (Antigravity 2.3, Mistral 1.1, 1.2)
d = baum("daemon", [
    START,
    z("2026-11-20 10:00:00", "HINWEIS", "KIAudit", "Daemon", "Daemon beendet", "SIGTERM"),
    z("2026-11-20 10:10:00", "INFO", "KIAudit", "Daemon", "Überwachung unterbrochen: 10 Min. nicht aktiv "
      "(Daemon gestoppt oder Mac aus)", "seit 2026-11-20 10:00:00"),
    z("2026-11-20 12:00:00", "HINWEIS", "KIAudit", "Daemon", "Überwachung unterbrochen: 5 Min. nicht aktiv "
      "(nicht sauber beendet)", "seit 2026-11-20 11:55:00"),
    z("2026-11-20 13:00:00", "HINWEIS", "KIAudit", "Daemon", "Rückstau: 1500 von 2000 Blöcken in der Warteschlange",
      ""),
    z("2026-11-20 13:01:00", "HINWEIS", "KIAudit", "Daemon", "Rückstau: 1600 von 2000 Blöcken in der Warteschlange",
      ""),
    z("2026-11-20 14:00:00", "WARNUNG", "KIAudit", "Daemon", "eslogger beendet", "Code 1")])
fall("Daemon-Ereignisse", zu_pruefen(lauf(d, "2026-11-20 20:00:00")[1]))

# 3. NEU ab Gruppe 26 und Konfiguration öfter als 20× (Antigravity 2.2, 2.3)
w = [z("2026-11-19 12:00:00", "WARNUNG", "claude-code", "CLI", "heikler Pfad: geändert", "/Users/user/.alt")]
for i in range(30):
    for k in range(2):
        w.append(z("2026-11-20 1%d:%02d:%02d" % (i // 10, i, k), "WARNUNG", "claude-code", "CLI",
                   "heikler Pfad: geändert", "/Users/user/.ssh/a%s" % "bcdefghijklmnopqrstuvwxyzABCDE"[i]))
w.append(z("2026-11-20 19:00:00", "WARNUNG", "gemini-cli", "CLI", "heikler Pfad: angelegt", "/Users/user/.zshrc"))
s = [START, z("2026-11-19 09:00:00", "INFO", "KIAudit", "Daemon", "Daemon gestartet", "Version 2c-20, Home x")]
s += [z("2026-11-20 08:%02d:00" % i, "HINWEIS", "claude-desktop", "App", "Agenten-Konfiguration: überschrieben",
        "/Users/user/Library/Application Support/Claude/claude_desktop_config.json") for i in range(21)]
d = baum("neu26", s, w)
r = lauf(d, "2026-11-20 20:00:00")[1]
fall("NEU ab Gruppe 26", zu_pruefen(r))
fall("  Abschnitt 3 zuerst", [x for x in r.splitlines() if x.startswith(("NEU", "     "))][0].strip())

# 4. Gruppenschlüssel: Hash-Ordner gleich, neue Datei im selben Ordner NEU, Pfeil → (Antigravity 2.4, Mistral 2.3)
le = pb.Leser("/x", "/Users/user")
g = [le.gruppe([0, "INFO", "a", "q", "x", "/Users/user/Library/Caches/C/0/2844-com.x-e8397138512ebdcff27cbe8fe6b2/"
                "f"]),
     le.gruppe([0, "INFO", "a", "q", "x", "/Users/user/Library/Caches/C/0/327-com.x-2bea18652dbc18aff67f91b8af0/f"]),
     le.gruppe([0, "WARNUNG", "a", "q", "x", "/Users/user/.ssh/known_hosts"]),
     le.gruppe([0, "WARNUNG", "a", "q", "x", "/Users/user/.ssh/authorized_keys"]),
     le.gruppe([0, "WARNUNG", "a", "q", "x", "~/a/x.tmp.4f3a9c1e-1b2c → ~/.gemini/config/config.json"]),
     le.gruppe([0, "HINWEIS", "a", "q", "x", "TCP *:4444 /tmp/nc (Starter: sh (pid 12))"])]
fall("Gruppen Hash-Ordner gleich", g[0] == g[1])
fall("Gruppen Datei im Ordner", g[2] != g[3])
fall("Gruppe Umbenennen", g[4][3])
fall("Gruppe Port", g[5][3])

# 5. Sommerzeit: kein Tag fehlt (Antigravity 2.6)
fall("Kalendertage Sommerzeit", ",".join(pb.tage_zwischen(pb.lokal_zu_ts("2026-03-28 23:30:00"),
                                                         pb.lokal_zu_ts("2026-03-30 12:00:00"))))

# 6. Hash-Kette verändert -> rot (Antigravity 1.1)
k = os.path.join(W, "kette")
shutil.copytree(SYNTH, k)
roh = sorted(n for n in os.listdir(os.path.join(k, "roh")) if n.endswith(".jsonl"))[-1]
p = os.path.join(k, "roh", roh)
with open(p, encoding="utf-8") as f:
    zz = f.readlines()
zz[3] = re.sub(r'"ereignisse_10min":(\d+)', lambda m: '"ereignisse_10min":%d' % (int(m.group(1)) + 1), zz[3], count=1)
with open(p, "w", encoding="utf-8") as f:
    f.writelines(zz)
fall("Kette verändert", zu_pruefen(lauf(k, "2026-11-18 20:00:00")[1])[:60])

# 7. Merker: Zukunft, passt nicht zur letzten Ausgabe, kurzer Zeitraum (Antigravity 3.1, Mistral 4.1)
a = os.path.join(W, "aus")
d = baum("merker", [START])
lauf(d, "2026-11-20 08:00:00", ausgabe=a, tage=None)
fall("Merker normal", zu_pruefen(lauf(d, "2026-11-20 20:00:00", ausgabe=a, tage=None)[1]))
with open(os.path.join(a, "letzter-lauf.txt"), "w") as f:
    f.write("2026-11-20 21:59:00\n")
fall("Merker verschoben", zu_pruefen(lauf(d, "2026-11-20 22:00:00", "--nur-anzeigen", ausgabe=a, tage=None)[1]))
with open(os.path.join(a, "letzter-lauf.txt"), "w") as f:
    f.write("2026-11-30 00:00:00\n")
fall("Merker Zukunft", zu_pruefen(lauf(d, "2026-11-20 22:00:00", "--nur-anzeigen", ausgabe=a, tage=None)[1]))

# 8. Ausgabeordner als Symlink und vorbereiteter Name: nichts ausserhalb schreiben (Antigravity 3.2, 3.3)
fremd = os.path.join(W, "fremd")
os.makedirs(fremd)
os.symlink(fremd, os.path.join(W, "umgeleitet"))
rc, t = lauf(d, "2026-11-20 20:00:00", ausgabe=os.path.join(W, "umgeleitet"), tage=None)
fall("Ausgabe über Symlink", "rc=%d, fremd=%s" % (rc, sorted(os.listdir(fremd))))
os.makedirs(os.path.join(W, "fall"))
open(os.path.join(W, "fall", "2026-11-20_2000.txt"), "w").write("Zu prüfen: nichts (gefälscht)\n")
rc, t = lauf(d, "2026-11-20 20:00:00", ausgabe=os.path.join(W, "fall"), tage=None)
fall("Name schon vorhanden", "rc=%d, %s" % (rc, "NICHT GESPEICHERT" in t))

# 9. Steuerzeichen und rohes CR aus einer Protokolldatei (Antigravity 3.4)
d = baum("steuer", [START], [z("2026-11-20 12:00:00", "WARNUNG", "x", "CLI", "heikler Pfad: angelegt",
                              "/Users/user/a\x1b[2Jb\rc")])
r = lauf(d, "2026-11-20 20:00:00")[1]
fall("Steuerzeichen", [x for x in r.splitlines() if "heikler Pfad" in x and "×" in x][0].strip()[:70])

# 10. --tage 0 abgelehnt
fall("--tage 0", "rc=%d" % lauf(d, "2026-11-20 20:00:00", tage="0")[0])
