#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Synthetischer Lasttest (2c-2, Review: Dauerbetrieb). Ersetzt keinen Probebetrieb auf dem Mac.

Erzeugt einen Ereignisstrom wie bei einem Build oder `npm install`: viele unveränderte close (Vorfilter), viele
Prozesse mit fork/exec/exit und PID-Wiederverwendung, verpasste exit, Dateiänderungen von Benutzer und Agent.
Misst den Durchsatz des Daemons und prüft, dass der Prozessbaum begrenzt bleibt.

  python3 lasttest.py [--code <ordner>] [--n 200000] [--min-rate 3000]

Ohne root, auch unter Linux. Nur Standardbibliothek.
"""
import argparse
import importlib
import json
import os
import random
import shutil
import sys
import tempfile
import time

H = "/Users/user"


def P(pid, ppid, exe, rp=None, sid=None, tid=None):
    return {"audit_token": {"pid": pid, "pidversion": 1}, "ppid": ppid,
            "responsible_audit_token": {"pid": rp if rp is not None else pid},
            "executable": {"path": exe}, "signing_id": sid, "team_id": tid}


def strom(n, pid_bereich=4000, seed=1):
    """Liefert n eslogger-Zeilen (bytes)."""
    r = random.Random(seed)
    t0 = 1794830400.0
    term = P(500, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")
    agent = P(600, 500, H + "/.local/share/claude/versions/2.1.336", rp=500)
    lebend = []
    seq = -1
    for nr in range(n):
        t = t0 + nr * 0.0005  # ≈ 2000 Ereignisse pro Sekunde Ereigniszeit
        zs = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % int((t % 1) * 1e6)
        x = r.random()
        if nr == 0:
            o = {"process": term, "event": {"fork": {"child": agent}}}
        elif nr == 1:
            o = {"process": agent, "event": {"exec": {"target": agent, "args": ["claude"]}}}
        elif x < 0.85:
            o = {"process": term, "event": {"close": {"modified": False,
                                                       "target": {"path": "/usr/lib/libx%d.dylib" % (nr % 50)}}}}
        elif x < 0.90:
            pid = r.randrange(1000, 1000 + pid_bereich)  # PID-Wiederverwendung im engen Bereich
            eltern = agent if r.random() < 0.5 else term
            kind = P(pid, eltern["audit_token"]["pid"], "/usr/bin/cc", rp=500)
            o = {"process": eltern, "event": {"fork": {"child": kind}}}
            lebend.append(kind)
        elif x < 0.93 and lebend:
            k = lebend[r.randrange(len(lebend))]
            o = {"process": k, "event": {"exec": {"target": k, "args": ["cc", "-c", "datei%d.c" % nr]}}}
        elif x < 0.96 and lebend:
            k = lebend.pop(r.randrange(len(lebend)))
            if r.random() < 0.2:
                continue  # verpasster exit
            o = {"process": k, "event": {"exit": {"stat": 0}}}
        else:
            wer = agent if r.random() < 0.5 else term
            o = {"process": wer, "event": {"close": {"modified": True,
                                                      "target": {"path": H + "/proj/build/o%d.o" % (nr % 3000)}}}}
        seq += 1
        o["time"] = zs
        o["global_seq_num"] = seq
        yield json.dumps(o, separators=(",", ":")).encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--code", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "kiaudit"))
    ap.add_argument("--n", type=int, default=200000)
    ap.add_argument("--min-rate", type=float, default=3000.0,
                    help="Mindestdurchsatz in Ereignissen pro Sekunde (grosszügig, CI-Rechner sind langsam)")
    a = ap.parse_args()
    code = os.path.abspath(a.code)
    sys.path.insert(0, code)
    sys.dont_write_bytecode = True
    os.environ.setdefault("TZ", "Europe/Zurich")
    if hasattr(time, "tzset"):
        time.tzset()
    M = importlib.import_module("kiaudit_daemon")
    Z = importlib.import_module("kiaudit_zusatz")
    Z.einrichten(M)
    zeilen = list(strom(a.n))
    tmp = tempfile.mkdtemp(prefix="kiaudit-last-")
    try:
        konf = M.Konfig(os.path.join(code, "agenten.conf"), H)
        d = M.Daemon(konf, tmp, os.path.join(tmp, "zustand.json"), False, lambda pid: None)
        d.inventar = Z.Inventar(d, os.path.join(tmp, "inventar.json"), None)
        d.start(1794830400.0, M.ES_EREIGNISSE, "Lasttest")
        c0 = time.process_time()
        w0 = time.time()
        for z in zeilen:
            d.verarbeite(z)
            d.takt(d.jetzt)
        cpu = time.process_time() - c0
        wand = time.time() - w0
        voll = sum(1 for z in zeilen if b'"modified":false' not in z)
        d.stopp(d.jetzt + 1, "Lasttest")
        rate = len(zeilen) / max(cpu, 1e-6)
        baum = len(d.baum.k)
        print("Ereignisse: %d, CPU: %.2f s, Wanduhr: %.2f s, Durchsatz: %d/s (CPU)" % (len(zeilen), cpu, wand, rate))
        print("davon voll verarbeitet (JSON): %d, untere Schranke dafür ≈ %d/s"
              % (voll, voll / max(cpu, 1e-6)))
        print("Prozessbaum: %d Knoten, Agent-Pfade: %d, behalten: %d, Lücken: %d"
              % (baum, len(d.agent_pfade), d.statistik["behalten"], d.statistik["luecke_ereignisse"]))
        fehler = []
        if rate < a.min_rate:
            fehler.append("Durchsatz unter %d/s" % a.min_rate)
        if baum > 4000 + 100:
            fehler.append("Prozessbaum wächst über den PID-Bereich hinaus")
        if d.statistik["luecke_ereignisse"]:
            fehler.append("Lücke gemeldet, obwohl der Strom lückenlos ist")
        for f in fehler:
            print("FEHLER " + f)
        return 1 if fehler else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
