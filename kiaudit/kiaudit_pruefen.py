#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
KIAudit: Hash-Kette des Rohprotokolls prüfen.

  sudo /usr/bin/python3 -I kiaudit_pruefen.py            # Standardpfade
  python3 kiaudit_pruefen.py --roh /tmp/kiaudit-test/roh  # Testausgabe

Prüft jede Zeile aller roh/JJJJ-MM-TT.jsonl(.gz) in Datumsreihenfolge:
  - Hash jeder Zeile = sha256(Hash der Vorzeile + Zeile ohne h)
  - Kopfzeile jeder Datei verweist auf den letzten Hash der Vortagesdatei
  - Pausen ohne Puls (> 5 Min.) und gemeldete Lücken im ES-Strom
  - Aufbewahrung (2b): Wurden alte Dateien gelöscht, darf die erste verbliebene
    Datei auf einen Hash verweisen, den der Daemon vor dem Löschen in einem
    Eintrag "aufbewahrung" festgehalten hat. Sonst fehlt der Anfang -> FEHLER.
Rückgabewert 0 = Kette intakt, 1 = Fehler gefunden.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import sys

NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$")


def zeit_sekunden(t):
    # "2026-11-16T11:06:48.996559Z" oder Zeitstempel aus Puls-/Meldezeilen ohne t
    if not t or len(t) < 19:
        return None
    import calendar
    import time
    try:
        return calendar.timegm(time.strptime(t[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roh", default="/Library/Logs/KIAudit/roh")
    ap.add_argument("--zustand", default="/Library/Application Support/KIAudit/zustand.json")
    a = ap.parse_args()

    try:
        dateien = sorted(n for n in os.listdir(a.roh) if NAME_RE.match(n))
    except OSError as e:
        print("Ordner nicht lesbar: %s" % e)
        return 1
    if not dateien:
        print("Keine Rohdateien gefunden.")
        return 1

    # Aufbewahrungs-Einträge vorab sammeln: letzter Hash der gelöschten Dateien
    geloescht = {}
    for n in dateien:
        oeffnen = gzip.open if n.endswith(".gz") else open
        with oeffnen(os.path.join(a.roh, n), "rt", encoding="utf-8") as f:
            for zeile in f:
                if '"aufbewahrung"' in zeile:
                    try:
                        rec = json.loads(zeile)
                    except ValueError:
                        continue
                    if rec.get("e") == "aufbewahrung" and rec.get("letzter_hash"):
                        geloescht[rec["letzter_hash"]] = (rec.get("letzte_datei", "?"), n)

    vorher = "0" * 64
    erste_zeile = True
    fehler = 0
    zeilen = 0
    luecken = []
    starts = stopps = 0
    letzte_t = None
    for n in dateien:
        pfad = os.path.join(a.roh, n)
        oeffnen = gzip.open if n.endswith(".gz") else open
        with oeffnen(pfad, "rt", encoding="utf-8") as f:
            for nr, zeile in enumerate(f, 1):
                if not zeile.strip():
                    continue
                zeilen += 1
                try:
                    rec = json.loads(zeile)
                    h = rec.pop("h")
                except Exception:
                    print("FEHLER %s:%d nicht lesbar" % (n, nr))
                    fehler += 1
                    continue
                if erste_zeile:
                    erste_zeile = False
                    v = rec.get("vorher")
                    if rec.get("e") == "kopf" and v and v != vorher:
                        if v in geloescht and geloescht[v][0] < n:
                            print("INFO Kette beginnt bei %s; ältere Dateien bis %s gemäss Aufbewahrung gelöscht "
                                  "(festgehalten in %s)" % (n, geloescht[v][0], geloescht[v][1]))
                            vorher = v
                        else:
                            print("FEHLER %s:%d Anfang der Kette fehlt (Vordatei gelöscht ohne Aufbewahrungs-Eintrag)"
                                  % (n, nr))
                            fehler += 1
                            vorher = v
                rumpf = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                soll = hashlib.sha256((vorher + rumpf).encode("utf-8")).hexdigest()
                if soll != h:
                    print("FEHLER %s:%d Hash stimmt nicht (Zeile verändert, eingefügt oder entfernt)" % (n, nr))
                    fehler += 1
                if rec.get("e") == "kopf" and rec.get("vorher") != vorher:
                    print("FEHLER %s:%d Kopf verweist nicht auf das Ende der Vordatei" % (n, nr))
                    fehler += 1
                e = rec.get("e")
                if e == "luecke":
                    luecken.append("%s: ES-Ereignisse %s–%s fehlen" % (n, rec.get("von"), rec.get("bis")))
                elif e == "aufbewahrung":
                    print("INFO %s:%d Aufbewahrung: %s gelöscht" % (n, nr, ", ".join(rec.get("geloescht", []))))
                elif e == "start":
                    starts += 1
                elif e == "stopp":
                    stopps += 1
                t = zeit_sekunden(rec.get("t"))
                if t is not None:
                    if letzte_t is not None and t - letzte_t > 300:
                        print("HINWEIS %s:%d %d Min. ohne Ereignis mit Zeitstempel" % (n, nr, (t - letzte_t) // 60))
                    letzte_t = t
                vorher = h

    z = {}
    try:
        with open(a.zustand, encoding="utf-8") as f:
            z = json.load(f)
    except Exception:
        pass
    if z.get("h") and z["h"] != vorher:
        print("HINWEIS Zustand nennt anderen letzten Hash (%s…) als die Datei (%s…). "
              "Normal, solange der Daemon läuft." % (z["h"][:12], vorher[:12]))

    print("%d Dateien, %d Zeilen, %d Starts, %d Stopps, letzter Hash %s…"
          % (len(dateien), zeilen, starts, stopps, vorher[:16]))
    for l in luecken:
        print("LÜCKE " + l)
    print("Kette intakt." if not fehler else "%d FEHLER." % fehler)
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
