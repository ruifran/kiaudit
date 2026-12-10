#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
KIAudit Ergänzungen (Phase 2b), vom Daemon importiert.

  Inventar        alle 15 Min.: abgekoppelte Hintergrundprozesse, Agenten-Prozesse,
                  lauschende Ports, LaunchAgents/-Daemons, Agenten-Konfiguration
                  -> hintergrund/AKTUELL.md (Stand) und hintergrund/verlauf.log (Änderungen)
  ZshAbgleich     eingegebene Befehle aus dem zsh-Hook mit den ES-Programmstarts abgleichen
                  -> terminal/JJJJ-MM-TT.log (eine Zeile pro Befehl)
  tagesbericht()  Bericht seit dem letzten Bericht -> tagesbericht/JJJJ-MM-TT.md
  aufbewahrung()  Roh 90 Tage, lesbare Dateien 1 Jahr, WARNUNGEN.log unbegrenzt

Python ab 3.7 (macOS /usr/bin/python3 = 3.9), nur Standardbibliothek.
Hilfsfunktionen kommen aus dem Daemon-Modul (einrichten()).
"""

import collections
import errno
import gzip
import hashlib
import json
import os
import plistlib
import re
import stat
import subprocess
import time

H = None  # Daemon-Modul, gesetzt durch einrichten()

STUFEN = {"INFO": 0, "HINWEIS": 1, "WARNUNG": 2}
DATUM_DATEI_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(log|md)$")
APP_HAUPT_RE = re.compile(r"\.app/Contents/MacOS/[^/]+$")


# Lesen der zsh-Transportdatei relativ zum geöffneten Ordner (2c-2)
DIR_FD_OK = all(f in os.supports_dir_fd for f in (os.open, os.stat, os.rename, os.unlink))


def einrichten(modul):
    global H
    H = modul


# --------------------------------------------------------------------------
# kleine Hilfen
# --------------------------------------------------------------------------

def zelle(s, n=None):
    s = "" if s is None else str(s)
    s = s.replace("|", "¦").replace("\n", " ").replace("\r", " ")
    if n and len(s) > n:
        s = s[:n - 1] + "…"
    return s


def sha(b):
    return hashlib.sha256(b).hexdigest()


def lauf(cmd, timeout=90):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
        return r.stdout.decode("utf-8", "replace")
    except Exception:
        return None


def _dauer(dauer, name, t0):
    """2c-10: Dauer eines Inventarschritts eintragen, gibt die neue Startzeit zurück."""
    t1 = time.time()
    dauer[name] = round(t1 - t0, 3)
    return t1


def pause_fuer_leser():
    """2c-9: Die Inventaraufnahme läuft in einem eigenen Thread. Ihre reinen Python-Schleifen halten das GIL so lange,
    dass der Leser-Thread die Pipe von eslogger nicht schnell genug leert; dann verwirft Endpoint Security Ereignisse
    (gemessen: Lücken genau zu den Inventarzeitpunkten). Eine kurze Pause gibt das GIL frei.
    2c-11: Die Lücken hatten eine andere Ursache (eslogger in der Prozessgruppe des Daemons). Die Pause bleibt,
    sie kostet fast nichts."""
    time.sleep(0.001)


def datum_von(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def schreibe_text_atomar(pfad, text, live):
    tmp = pfad + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())  # 2c-3: sonst kann nach Stromausfall eine leere Datei übrig bleiben
    H.rechte(tmp, live)
    os.rename(tmp, pfad)


def ist_loopback(adr):
    a = adr.rsplit(":", 1)[0]
    return a.startswith("127.") or a in ("[::1]", "localhost", "[::ffff:127.0.0.1]")


# --------------------------------------------------------------------------
# Parser für die Ausgaben von ps, lsof, launchctl (getrennt, damit testbar)
# --------------------------------------------------------------------------

def parse_ps(text):
    """/bin/ps -axww -o pid=,ppid=,uid=,etime=,args="""
    aus = []
    for z in (text or "").splitlines():
        t = z.strip().split(None, 4)
        if len(t) < 4:
            continue
        try:
            pid, ppid, uid = int(t[0]), int(t[1]), int(t[2])
        except ValueError:
            continue
        aus.append({"pid": pid, "ppid": ppid, "uid": uid, "etime": t[3], "args": t[4] if len(t) > 4 else ""})
    return aus


def parse_lsof(text, proto_std):
    """lsof -F pcPn: Zeilen p<pid>, c<befehl>, f<fd>, P<protokoll>, n<adresse>"""
    aus = []
    pid, cmd, proto = None, "", proto_std
    for z in (text or "").splitlines():
        if not z:
            continue
        k, v = z[0], z[1:]
        if k == "p":
            try:
                pid = int(v)
            except ValueError:
                pid = None
            cmd = ""
        elif k == "c":
            cmd = v
        elif k == "f":
            proto = proto_std
        elif k == "P":
            proto = v
        elif k == "n" and pid is not None:
            if "->" in v:
                continue  # verbundener Socket, lauscht nicht
            aus.append({"pid": pid, "cmd": cmd, "proto": proto, "adr": v})
    return aus


def parse_launchctl(text):
    """launchctl list: PID<TAB>Status<TAB>Label -> {pid: label}"""
    aus = {}
    for z in (text or "").splitlines():
        t = z.split("\t")
        if len(t) < 3:
            continue
        try:
            aus[int(t[0])] = t[2].strip()
        except ValueError:
            continue
    return aus


def etime_text(e):
    """ps-etime [[dd-]hh:]mm:ss -> '3 T 4 h' / '2 h 5 Min.' / '7 Min.'"""
    try:
        tage = 0
        if "-" in e:
            t, e = e.split("-", 1)
            tage = int(t)
        teile = [int(x) for x in e.split(":")]
        while len(teile) < 3:
            teile.insert(0, 0)
        h, m, _ = teile
    except ValueError:
        return e
    if tage:
        return "%d T %d h" % (tage, h)
    if h:
        return "%d h %d Min." % (h, m)
    return "%d Min." % m


# --------------------------------------------------------------------------
# Dateistand (Konfiguration, launchd-Dateien) ohne Symlinks zu folgen
# --------------------------------------------------------------------------

def ordner_stand(pfad, grenze=50000):
    try:
        st = os.lstat(pfad)
    except OSError:
        return {"da": False}
    if stat.S_ISLNK(st.st_mode):
        return {"da": True, "symlink": os.readlink(pfad)}
    if not stat.S_ISDIR(st.st_mode):
        return {"da": True, "fehler": "kein Ordner"}
    n = groesse = 0
    neu_t, neu_p = 0, ""
    try:
        # H3: Namen der ersten Ebene (z.B. installierte Erweiterungen), damit Neues auffällt
        namen = sorted(x for x in os.listdir(pfad) if not x.startswith("."))[:500]
    except OSError:
        namen = []
    for wurzel, _, dateien in os.walk(pfad):
        for d in dateien:
            p = os.path.join(wurzel, d)
            try:
                s = os.lstat(p)
            except OSError:
                continue
            n += 1
            groesse += s.st_size
            if s.st_mtime > neu_t:
                neu_t, neu_p = s.st_mtime, p
        if n >= grenze:
            break
    return {"da": True, "n": n, "gr": groesse, "neu_t": int(neu_t), "neu_p": neu_p, "voll": n >= grenze,
            "namen": namen}


def datei_stand(pfad, schluessel=None):
    try:
        st = os.lstat(pfad)
    except OSError:
        return {"da": False}
    if stat.S_ISLNK(st.st_mode):
        return {"da": True, "symlink": os.readlink(pfad)}
    if not stat.S_ISREG(st.st_mode):
        return {"da": True, "fehler": "keine Datei"}
    r = {"da": True, "gr": st.st_size, "mt": int(st.st_mtime)}
    if st.st_size > 5 * 1024 * 1024:
        r["sha"] = "zu gross (%d MB)" % (st.st_size // 1048576)
        return r
    try:
        fd = os.open(pfad, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            b = f.read()
    except OSError as e:
        r["fehler"] = "nicht lesbar (%s)" % e.strerror
        return r
    if schluessel:
        try:
            j = json.loads(b.decode("utf-8"))
            teil = {k: j.get(k) for k in schluessel} if isinstance(j, dict) else {}
            r["sha"] = sha(json.dumps(teil, sort_keys=True).encode("utf-8"))
            namen = []
            for k in schluessel:
                v = teil.get(k)
                if isinstance(v, dict):
                    namen.extend(sorted(str(x) for x in v.keys()))
            r["namen"] = namen  # nur Namen (z.B. MCP-Server), keine Argumente/Umgebung (Token)
            r["nur"] = list(schluessel)
            return r
        except Exception:
            pass
    r["sha"] = sha(b)
    return r


def plist_stand(pfad):
    try:
        st = os.lstat(pfad)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return {"symlink": os.readlink(pfad), "mt": int(st.st_mtime)}
    if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
        return {"fehler": "unerwartet", "mt": int(st.st_mtime)}
    try:
        # 2c-13 (Gemini 3.4): wie datei_stand ohne Symlink und ohne Warten (Pipe statt Datei untergeschoben)
        fd = os.open(pfad, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            sf = os.fstat(f.fileno())
            if not stat.S_ISREG(sf.st_mode):
                return {"fehler": "unerwartet", "mt": int(st.st_mtime)}
            b = f.read(1024 * 1024 + 1)
    except OSError as e:
        return {"fehler": "nicht lesbar (%s)" % e.strerror, "mt": int(st.st_mtime)}
    r = {"sha": sha(b), "mt": int(st.st_mtime), "uid": st.st_uid}
    try:
        p = plistlib.loads(b)
        r["label"] = str(p.get("Label", ""))
        prog = p.get("Program") or ((p.get("ProgramArguments") or [""])[0])
        r["prog"] = str(prog)
        if p.get("Disabled"):
            r["aus"] = True
    except Exception:
        r["fehler"] = "kein gültiges plist"
    return r


# --------------------------------------------------------------------------
# Inventar
# --------------------------------------------------------------------------

class Inventar(object):
    """Sammeln (Thread, nur lesen) und Auswerten (Hauptschleife, braucht den Prozessbaum) sind getrennt."""

    def __init__(self, d, zustand_pfad, uid_benutzer):
        self.d = d
        k = d.k
        c = k.daten.get("inventar", {})
        self.intervall = float(c.get("intervall_sekunden", 900))
        self.launchd_ordner = [k.erweitern(x) for x in c.get(
            "launchd_ordner", ["~/Library/LaunchAgents/", "/Library/LaunchAgents/", "/Library/LaunchDaemons/"])]
        self.system_rx = re.compile(c.get(
            "system_regex", r"^(/System/|/usr/libexec/|/usr/sbin/|/sbin/|/Library/Apple/)"))
        self.ps_befehl = c.get("ps", ["/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,etime=,args="])
        self.lsof = c.get("lsof", "/usr/sbin/lsof")
        self.uid = uid_benutzer
        self.konfig = []  # (agent, pfad, art, schluessel)
        for p in k.agenten:
            for e in p.get("konfig", []):
                pfad = k.erweitern(e["pfad"])
                art = "ordner" if pfad.endswith("/") else "datei"
                self.konfig.append((p["name"], pfad, art, e.get("json_schluessel")))
        self.zustand_pfad = zustand_pfad
        self.vorher = H.lade_json(zustand_pfad).get("stand")
        # M1: läuft der Mitteilungsdienst, solange jemand grafisch angemeldet ist (Dock läuft)?
        self.melder_rx = re.compile(c.get("mitteilungsdienst_regex", r"kiaudit_mitteilung\.py"))
        self.gui_rx = re.compile(c.get("gui_regex", r"/CoreServices/Dock\.app/Contents/MacOS/Dock$"))
        self.melder_fehlt = False

    # ---- Sammeln (darf im Thread laufen) ----
    def sammeln(self, nachschlagen):
        r = {"t": time.time()}
        # 2c-10: Dauer jedes Schritts (Sekunden), steht im Rohprotokoll beim Eintrag «inventar»
        dauer = r["dauer"] = {}
        t0 = time.time()
        r["ps"] = lauf(self.ps_befehl)
        t0 = _dauer(dauer, "ps", t0)
        r["tcp"] = lauf([self.lsof, "-nP", "-w", "-iTCP", "-sTCP:LISTEN", "-F", "pcPn"])
        t0 = _dauer(dauer, "tcp", t0)
        r["udp"] = lauf([self.lsof, "-nP", "-w", "-iUDP", "-F", "pcPn"])
        t0 = _dauer(dauer, "udp", t0)
        r["lc_system"] = lauf(["/bin/launchctl", "list"])
        t0 = _dauer(dauer, "lc_system", t0)
        r["lc_benutzer"] = lauf(["/bin/launchctl", "asuser", str(self.uid), "/bin/launchctl", "list"]) \
            if self.uid else ""
        t0 = _dauer(dauer, "lc_benutzer", t0)
        r["dateien"] = self.dateien_lesen()
        t0 = _dauer(dauer, "dateien", t0)
        pids = set(x["pid"] for x in parse_ps(r["ps"]))
        r["exe"] = {}
        for n, pid in enumerate(pids):
            if n % 50 == 49:
                pause_fuer_leser()
            e = nachschlagen(pid)
            if e:
                r["exe"][pid] = e
        _dauer(dauer, "exe", t0)
        return r

    def dateien_lesen(self):
        launchd = {}
        for o in self.launchd_ordner:
            try:
                namen = sorted(os.listdir(o))
            except OSError:
                continue
            for n in namen:
                if n.startswith("."):
                    continue
                pause_fuer_leser()
                s = plist_stand(os.path.join(o, n))
                if s is not None:
                    launchd[os.path.join(o, n)] = s
        konfig = {}
        for agent, pfad, art, schl in self.konfig:
            s = ordner_stand(pfad.rstrip("/")) if art == "ordner" else datei_stand(pfad, schl)
            s["agent"] = agent
            s["art"] = art
            konfig[pfad] = s
        return {"launchd": launchd, "konfig": konfig}

    # ---- Zuordnung ----
    def agent_fuer(self, pid, ppid, exe, args):
        d = self.d
        for p in d.k.server:
            if any(H.exec_passt(mu, exe, args) for mu in p["_exec"]):
                return p["name"]
        n = d.baum.k.get(pid)
        i = {"pid": pid, "pp": (n.get("sp") if n and n.get("sp") else ppid),
             "rp": (n.get("rp") if n and n.get("rp") else pid), "x": exe,
             "sid": n.get("sid") if n else None, "tid": n.get("tid") if n else None}
        prof, _ = d.zuordnen(i)
        if prof is not None:
            return prof["name"]
        if n and n.get("sa"):
            return n["sa"]
        for p in d.k.cli:
            if any(H.exec_passt(mu, exe, args) for mu in p["_exec"]):
                return p["name"]
        return None

    def starter(self, pid, ppid, lmap, exe=""):
        if pid in lmap:
            return "launchd (%s)" % lmap[pid]
        if exe and self.system_rx.search(exe):
            return "System"
        n = self.d.baum.k.get(pid)
        if n and n.get("sx") and n.get("sp") not in (None, 0, 1):
            return "%s (pid %s)" % (os.path.basename(n["sx"]), n["sp"])
        if ppid not in (0, 1):
            e = self.d.baum.exe_von(ppid)
            return "%s (pid %s)" % (os.path.basename(e) if e else "?", ppid)
        if n and n.get("t", 0) == 0:
            return "abgekoppelt, Starter unbekannt (lief schon vor dem Daemon-Start)"
        return "abgekoppelt, Starter unbekannt"

    # ---- Auswerten (Hauptschleife) ----
    def auswerten(self, ts, r):
        d = self.d
        k = d.k
        t_auswerten = time.time()
        if r.get("ps") is None:
            d.meldung(ts, "HINWEIS", "Inventar: ps lieferte nichts", quelle="Inventar")
            return
        lmap = parse_launchctl(r.get("lc_system"))
        lmap.update(parse_launchctl(r.get("lc_benutzer")))
        prozesse = parse_ps(r["ps"])
        exe_map = r.get("exe") or {}
        stand = {"hg": {}, "ag": {}, "ports": {}, "launchd": {}, "konfig": {}, "apps": []}
        info = {}
        for x in prozesse:
            pid = x["pid"]
            if pid in d.eigene_pids:
                continue
            args = k.entfernen(x["args"])[:1000]
            exe = exe_map.get(pid) or (args.split(" ")[0] if args else "")
            info[pid] = (exe, args, x)
            if not exe or self.system_rx.search(exe):
                continue
            agent = self.agent_fuer(pid, x["ppid"], exe, args)
            eintrag = {"agent": agent, "exe": k.kurz(exe), "args": k.kurz(args)[:300], "pid": pid,
                       "uid": x["uid"], "lauf": etime_text(x["etime"])}
            schluessel = "%s\x00%s" % (k.kurz(exe), k.kurz(args)[:300])
            if x["ppid"] == 1 and APP_HAUPT_RE.search(exe):
                stand["apps"].append(os.path.basename(exe))
                continue
            if x["ppid"] == 1:
                eintrag["starter"] = self.starter(pid, x["ppid"], lmap)
                stand["hg"][schluessel] = eintrag
            elif agent:
                prof = k.profil.get(agent) or {}
                if prof.get("app_pfad") and exe.startswith(prof["app_pfad"]):
                    continue  # Helfer im App-Bundle (Renderer, GPU usw.) sind Eigenbetrieb
                eintrag["starter"] = self.starter(pid, x["ppid"], lmap)
                stand["ag"][schluessel] = eintrag
        for proto, text in (("TCP", r.get("tcp")), ("UDP", r.get("udp"))):
            for p in parse_lsof(text, proto):
                pid = p["pid"]
                if pid in d.eigene_pids:
                    continue
                exe, args, x = info.get(pid, (exe_map.get(pid, p["cmd"]), "", {"ppid": 0}))
                if proto == "UDP" and (not exe or self.system_rx.search(exe)):
                    continue  # UDP vom System (mDNSResponder usw.) nicht aufführen
                agent = self.agent_fuer(pid, x.get("ppid", 0), exe or "", args)
                schl = "%s %s %s" % (p["proto"], p["adr"], k.kurz(exe or p["cmd"]))
                stand["ports"][schl] = {"agent": agent, "proto": p["proto"], "adr": p["adr"],
                                        "exe": k.kurz(exe or p["cmd"]), "pid": pid,
                                        "extern": not ist_loopback(p["adr"]),
                                        "starter": self.starter(pid, x.get("ppid", 0), lmap, exe or "")}
        dat = r.get("dateien") or {}
        for pfad, s in (dat.get("launchd") or {}).items():
            stand["launchd"][k.kurz(pfad)] = s
        for pfad, s in (dat.get("konfig") or {}).items():
            stand["konfig"][k.kurz(pfad)] = s
        stand["apps"] = sorted(set(stand["apps"]), key=str.lower)
        self.melder_pruefen(ts, prozesse, exe_map)
        # nach einem Neustart fehlt der Prozessbaum: Agent und Starter aus der letzten Aufnahme übernehmen
        if self.vorher:
            for bereich in ("hg", "ag", "ports"):
                frueher = {}
                for b2 in ("hg", "ag", "ports"):
                    frueher.update(self.vorher.get(b2, {}))
                for schl, e in stand[bereich].items():
                    f = frueher.get(schl)
                    if f is None:
                        continue
                    if not e.get("agent") and f.get("agent"):
                        e["agent"] = f["agent"]
                        e["agent_alt"] = True
                    if e.get("starter", "").startswith("abgekoppelt") and f.get("starter") \
                            and not f["starter"].startswith("abgekoppelt"):
                        e["starter"] = f["starter"] + " (frühere Aufnahme)"
            # Port-Schlüssel enthalten keinen Befehl: Agent über die pid aus hg/ag übernehmen
            pid_agent = {}
            for b2 in ("hg", "ag"):
                for e in stand[b2].values():
                    if e.get("agent"):
                        pid_agent[e["pid"]] = (e["agent"], e.get("starter"))
            for e in stand["ports"].values():
                if not e.get("agent") and e["pid"] in pid_agent:
                    e["agent"], st = pid_agent[e["pid"]]
                    if e.get("starter", "").startswith("abgekoppelt") and st:
                        e["starter"] = st

        aend = self.vergleichen(self.vorher, stand) if self.vorher else None
        if aend is None:
            d.les.hintergrund(ts, "INFO", "KIAudit", "Inventar", "Ausgangslage aufgenommen",
                              "%d Hintergrundprozesse, %d Agenten-Prozesse, %d Ports, %d launchd-Dateien"
                              % (len(stand["hg"]), len(stand["ag"]), len(stand["ports"]), len(stand["launchd"])), "")
        else:
            for stufe, agent, aktion, ziel in aend:
                d.les.hintergrund(ts, stufe, agent or "Benutzer", "Inventar", aktion, ziel, "")
        roh_stand = json.dumps(stand, sort_keys=True, ensure_ascii=False).encode("utf-8")
        d.roh.schreibe({"e": "inventar", "n": {x: len(stand[x]) for x in ("hg", "ag", "ports", "launchd", "konfig")},
                        "sha": sha(roh_stand),
                        "aend": [[a[0], a[1], a[2], a[3][:300]] for a in (aend or [])][:200],
                        # 2c-10: Dauer der Schritte (Sekunden), «auswerten» bis hier
                        "dauer": dict(r.get("dauer") or {}, auswerten=round(time.time() - t_auswerten, 3))}, ts)
        self.aktuell_schreiben(ts, stand)
        H.schreibe_json_atomar(self.zustand_pfad, {"stand": stand, "zeit": int(ts)}, d.live)
        self.vorher = stand
        self.letzte = ts

    def melder_pruefen(self, ts, prozesse, exe_map):
        """M1: WARNUNG, wenn der Mitteilungsdienst fehlt, obwohl eine grafische Sitzung läuft."""
        d = self.d
        gui = False
        melder = False
        for x in prozesse:
            exe = exe_map.get(x["pid"]) or (x["args"].split(" ")[0] if x["args"] else "")
            if self.gui_rx.search(exe) and (self.uid is None or x["uid"] == self.uid):
                gui = True
            if self.melder_rx.search(x["args"]):
                melder = True
        fehlt = gui and not melder
        if fehlt and not self.melder_fehlt:
            d.meldung(ts, "WARNUNG", "Mitteilungsdienst ch.kiaudit.mitteilung läuft nicht (abgeschaltet?)",
                      "Warnungen erscheinen nur noch in WARNUNGEN.log", quelle="Inventar")
        elif self.melder_fehlt and not fehlt and gui:
            d.meldung(ts, "INFO", "Mitteilungsdienst läuft wieder", quelle="Inventar")
        self.melder_fehlt = fehlt

    def vergleichen(self, alt, neu):
        """-> Liste (stufe, agent, aktion, ziel)"""
        aus = []

        def proz(bereich, titel):
            a, n = alt.get(bereich, {}), neu.get(bereich, {})
            for s in sorted(set(n) - set(a)):
                e = n[s]
                stufe = "HINWEIS" if (bereich == "hg" and e.get("agent")) else "INFO"
                aus.append((stufe, e.get("agent"), "%s neu" % titel,
                            "%s (Starter: %s)" % (e["args"] or e["exe"], e.get("starter", "?"))))
            for s in sorted(set(a) - set(n)):
                e = a[s]
                aus.append(("INFO", e.get("agent"), "%s beendet" % titel, e["args"] or e["exe"]))
        # Agenten-Prozess, dessen Starter endete und der abgekoppelt weiterläuft: eine Meldung statt zwei
        wechsel = set(alt.get("ag", {})) & set(neu.get("hg", {})) - set(alt.get("hg", {}))
        for s in sorted(wechsel):
            e = neu["hg"][s]
            aus.append(("HINWEIS", e.get("agent") or alt["ag"][s].get("agent"),
                        "Agenten-Prozess läuft abgekoppelt weiter",
                        "%s (Starter: %s)" % (e["args"] or e["exe"], e.get("starter", "?"))))
        alt = dict(alt)
        alt["hg"] = dict(alt.get("hg", {}))
        for s in wechsel:
            alt["hg"][s] = neu["hg"][s]
        neu_ag = dict(neu.get("ag", {}))
        for s in wechsel:
            neu_ag[s] = alt["ag"][s]
        neu = dict(neu)
        neu["ag"] = neu_ag
        proz("hg", "Hintergrundprozess")
        proz("ag", "Agenten-Prozess")

        a, n = alt.get("ports", {}), neu.get("ports", {})
        for s in sorted(set(n) - set(a)):
            e = n[s]
            stufe = "HINWEIS" if (e.get("agent") and e.get("extern")) else "INFO"
            aus.append((stufe, e.get("agent"), "Port offen" + (" (alle Schnittstellen)" if e.get("extern") else ""),
                        "%s %s %s (Starter: %s)" % (e["proto"], e["adr"], e["exe"], e.get("starter", "?"))))
        for s in sorted(set(a) - set(n)):
            e = a[s]
            aus.append(("INFO", e.get("agent"), "Port geschlossen", "%s %s %s" % (e["proto"], e["adr"], e["exe"])))

        a, n = alt.get("launchd", {}), neu.get("launchd", {})
        for p in sorted(set(n) | set(a)):
            if p not in a:
                aus.append(("HINWEIS", "unbekannt", "launchd-Datei neu", "%s (%s → %s)"
                            % (p, n[p].get("label", "?"), n[p].get("prog", n[p].get("symlink", "?")))))
            elif p not in n:
                aus.append(("HINWEIS", "unbekannt", "launchd-Datei entfernt", "%s (%s)" % (p, a[p].get("label", "?"))))
            elif a[p].get("sha") != n[p].get("sha") or a[p].get("symlink") != n[p].get("symlink"):
                aus.append(("HINWEIS", "unbekannt", "launchd-Datei geändert", "%s (%s → %s)"
                            % (p, n[p].get("label", "?"), n[p].get("prog", "?"))))

        a, n = alt.get("konfig", {}), neu.get("konfig", {})
        for p in sorted(set(n) | set(a)):
            x, y = a.get(p, {"da": False}), n.get(p, {"da": False})
            agent = y.get("agent") or x.get("agent")
            if x.get("da") != y.get("da"):
                aus.append(("HINWEIS", agent, "Konfiguration %s" % ("angelegt" if y.get("da") else "entfernt"), p))
            elif y.get("da") and y.get("art") == "datei" and x.get("sha") != y.get("sha"):
                zus = ""
                if "namen" in y:
                    dazu = sorted(set(y["namen"]) - set(x.get("namen", [])))
                    weg = sorted(set(x.get("namen", [])) - set(y["namen"]))
                    teile = []
                    if dazu:
                        teile.append("neu: " + ", ".join(dazu))
                    if weg:
                        teile.append("entfernt: " + ", ".join(weg))
                    zus = " (%s %s)" % ("/".join(y.get("nur", [])), "; ".join(teile) if teile else "geändert")
                aus.append(("HINWEIS", agent, "Konfiguration geändert", p + zus))
            elif y.get("da") and y.get("art") == "ordner" and "namen" in x and "namen" in y \
                    and x["namen"] != y["namen"]:
                # H3: neuer oder entfernter Eintrag in einem Konfigurationsordner (z.B. Desktop-Extension)
                dazu = sorted(set(y["namen"]) - set(x["namen"]))
                weg = sorted(set(x["namen"]) - set(y["namen"]))
                teile = []
                if dazu:
                    teile.append("neu: " + ", ".join(dazu))
                if weg:
                    teile.append("entfernt: " + ", ".join(weg))
                aus.append(("HINWEIS", agent, "Konfiguration geändert", "%s (%s)" % (p, "; ".join(teile))))
            elif y.get("symlink") != x.get("symlink"):
                aus.append(("HINWEIS", agent, "Konfiguration ist Symlink", "%s → %s" % (p, y.get("symlink"))))
        return aus

    def aktuell_schreiben(self, ts, s):
        L = []
        L.append("# KIAudit: Hintergrund, aktueller Stand\n")
        L.append("Stand: %s. Nächste Aufnahme in %d Min. Änderungen stehen in verlauf.log.\n"
                 % (H.zeit_lokal(ts), int(self.intervall // 60)))

        def tabelle(titel, kopf, zeilen, leer):
            L.append("\n## %s (%d)\n" % (titel, len(zeilen)))
            if not zeilen:
                L.append("\n%s\n" % leer)
                return
            L.append("\n| " + " | ".join(kopf) + " |")
            L.append("|" + "|".join("---" for _ in kopf) + "|")
            for z in zeilen:
                L.append("| " + " | ".join(zelle(x, 120) for x in z) + " |")

        def sort_agent(e):
            return (0 if e.get("agent") else 1, e.get("agent") or "", e["exe"])
        hg = sorted(s["hg"].values(), key=sort_agent)
        tabelle("Abgekoppelte Hintergrundprozesse", ["Agent", "Programm", "Befehl", "Starter", "PID", "läuft seit"],
                [[e.get("agent") or "", e["exe"], e["args"], e.get("starter", ""), e["pid"], e["lauf"]] for e in hg],
                "Keine (ausser Systemprozessen).")
        ag = sorted(s["ag"].values(), key=sort_agent)
        tabelle("Prozesse von Agenten (ohne App-Helfer)", ["Agent", "Programm", "Befehl", "Starter", "PID", "läuft seit"],
                [[e.get("agent") or "", e["exe"], e["args"], e.get("starter", ""), e["pid"], e["lauf"]] for e in ag],
                "Keine.")
        po = sorted(s["ports"].values(), key=lambda e: (0 if e.get("agent") else 1, not e["extern"], e["proto"], e["adr"]))
        tabelle("Lauschende Ports", ["Agent", "Protokoll", "Adresse", "erreichbar", "Programm", "Starter", "PID"],
                [[e.get("agent") or "", e["proto"], e["adr"], "alle Schnittstellen" if e["extern"] else "nur lokal",
                  e["exe"], e.get("starter", ""), e["pid"]] for e in po], "Keine.")
        la = []
        for p in sorted(s["launchd"]):
            e = s["launchd"][p]
            la.append([os.path.dirname(p) + "/", os.path.basename(p), e.get("label", ""),
                       e.get("prog", e.get("symlink", e.get("fehler", ""))),
                       H.zeit_lokal(e["mt"])[:16] if e.get("mt") else "", "deaktiviert" if e.get("aus") else ""])
        tabelle("LaunchAgents und LaunchDaemons (ohne /System)", ["Ordner", "Datei", "Label", "Programm", "geändert", ""],
                la, "Keine.")
        ko = []
        for p in sorted(s["konfig"]):
            e = s["konfig"][p]
            if not e.get("da"):
                ko.append([e.get("agent"), p, "fehlt", "", "", ""])
                continue
            if e.get("symlink"):
                ko.append([e.get("agent"), p, "Symlink → " + e["symlink"], "", "", ""])
                continue
            if e.get("art") == "ordner":
                ko.append([e.get("agent"), p, "%d Dateien%s" % (e.get("n", 0), "+" if e.get("voll") else ""),
                           "%.1f MB" % (e.get("gr", 0) / 1048576.0),
                           H.zeit_lokal(e["neu_t"])[:16] if e.get("neu_t") else "",
                           self.d.k.kurz(e.get("neu_p", ""))])
            else:
                inhalt = ("%s: %s" % ("/".join(e.get("nur", [])), ", ".join(e["namen"]) or "keine")) \
                    if "namen" in e else (e.get("fehler") or "sha " + str(e.get("sha", ""))[:12])
                ko.append([e.get("agent"), p, inhalt, "%.1f KB" % (e.get("gr", 0) / 1024.0),
                           H.zeit_lokal(e["mt"])[:16] if e.get("mt") else "", ""])
        tabelle("Agenten-Konfiguration", ["Agent", "Pfad", "Inhalt", "Grösse", "zuletzt geändert", "neueste Datei"],
                ko, "Keine Pfade in agenten.conf eingetragen.")
        L.append("\n## Geöffnete Apps (%d)\n\n%s\n" % (len(s["apps"]), ", ".join(s["apps"]) or "keine"))
        pfad = os.path.join(self.d.logs, "hintergrund", "AKTUELL.md")
        schreibe_text_atomar(pfad, "\n".join(L) + "\n", self.d.live)


# --------------------------------------------------------------------------
# zsh-Hook und Abgleich mit ES
# --------------------------------------------------------------------------

_ESC_RE = re.compile(r"\\(.)")
_ESC = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}


def unescape(s):
    return _ESC_RE.sub(lambda m: _ESC.get(m.group(1), m.group(1)), s)


class ZshAbgleich(object):
    """
    Hook-Zeilen (Tab-getrennt, von kiaudit.zsh):
      K1  zeit  shell-pid  ppid  tty  S  hook-version
      K1  zeit  shell-pid  ppid  tty  B  nr  typ  cwd  befehl     (preexec, vor dem Befehl)
      K1  zeit  shell-pid  ppid  tty  E  nr  exitcode              (precmd, nach dem Befehl)
    ES-Programmstarts unter Terminal werden hier gepuffert und zu den eingegebenen
    Befehlen sortiert. Eine Zeile pro Befehl, Abweichungen als HINWEIS.
    """

    def __init__(self, d):
        self.d = d
        c = d.k.daten.get("zsh", {})
        self.datei = d.k.erweitern(c.get("datei", "~/Library/Logs/KIAudit-zsh/befehle.tsv"))
        self.warte = float(c.get("wartezeit_sekunden", 15))
        self.hook_frist = float(c.get("hook_frist_sekunden", 30))
        # 2c-13: so lange gelten Programmstarts einer Shell nach einer B-Zeile ohne E-Zeile als Teil des Befehls
        self.befehl_max = float(c.get("befehl_max_sekunden", 3600))
        self.aktiv = bool(c.get("aktiv", True))
        self.shells = {}                       # pid -> Zustand
        self.erwartet = {}                     # Login-zsh (ES) -> Zeit, Hook-Startzeile erwartet
        self.offen = collections.OrderedDict()  # (sh, nr) -> Befehl
        self.es = collections.deque()          # gepufferte ES-Programmstarts unter Terminal
        self.uid = None
        self.fehler_gemeldet = set()

    # ---- Eingang Hook ----
    def zeile(self, text):
        t = text.rstrip("\n").split("\t")
        if len(t) < 6 or t[0] != "K1":
            self.d.statistik["zsh_kaputt"] += 1
            return
        try:
            zeit, sh = float(t[1].replace(",", ".")), int(t[2])
        except ValueError:
            self.d.statistik["zsh_kaputt"] += 1
            return
        # 2c-16 (Antigravity 3.2): nan/inf und unsinnige Zeiten (die Datei ist für den Benutzer beschreibbar)
        # und B/E-Zeilen mit zu wenigen Feldern zählen als kaputt statt eine Ausnahme auszulösen
        if not (0 < zeit < 4e9) or (t[5] == "B" and len(t) < 10) or (t[5] == "E" and len(t) < 8):
            self.d.statistik["zsh_kaputt"] += 1
            return
        art = t[5]
        s = self.shells.get(sh)
        if s is None:
            s = self.shells[sh] = {"start": zeit, "tty": t[4], "pp": t[3], "letzte": zeit, "aussen": 0,
                                   "still": False, "hook": True}
        s["letzte"] = zeit
        self.erwartet.pop(sh, None)
        self.d.statistik["zsh"] += 1
        if art == "S":
            self.d.roh.schreibe({"e": "zsh_start", "sh": sh, "pp": t[3], "tty": t[4],
                                 "v": t[6] if len(t) > 6 else ""}, zeit)
        elif art == "B" and len(t) >= 10:
            befehl = self.d.k.entfernen(unescape("\t".join(t[9:]))[:2500])[:2000]  # 2c-16 (Antigravity 4.1)
            self.offen[(sh, t[6])] = {"sh": sh, "nr": t[6], "t0": zeit, "t1": None, "typ": t[7],
                                      "cwd": unescape(t[8]), "befehl": befehl, "rc": None, "tty": t[4]}
            s["aussen"] = 0
            s["still"] = False
            s["laeuft"] = t[6]  # 2c-13 (B3): Befehl läuft, bis seine E-Zeile kommt
            s["laeuft_t"] = zeit
        elif art == "E" and len(t) >= 8:
            if s.get("laeuft") == t[6]:
                s["laeuft"] = None
            c = self.offen.get((sh, t[6]))
            if c is not None:
                c["t1"] = zeit
                c["rc"] = t[7]

    def datei_lesen(self, ts):
        """Live: Transportdatei des Hooks übernehmen. Sicher gegen Symlinks (Daemon läuft als root).

        2c-2 (Review): Der Ordner wird einmal ohne Symlink geöffnet und geprüft. Umbenennen, Lesen und Löschen
        laufen danach relativ zu diesem Ordner (dir_fd). Wird der Ordner zwischendurch durch einen Symlink
        ersetzt, wirkt das nicht mehr auf fremde Ordner."""
        if not self.aktiv:
            return
        if not DIR_FD_OK:
            return self._fehler(ts, "dir_fd", "zsh-Hook: Python ohne dir_fd, Transportdatei nicht gelesen", self.datei)
        ordner = os.path.dirname(self.datei)
        name = os.path.basename(self.datei)
        lesen = name + ".lesen"
        try:
            dfd = os.open(ordner, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                self._fehler(ts, "ordner", "zsh-Hook: Ordner ist kein Ordner (Symlink?)", ordner)
            return
        try:
            so = os.fstat(dfd)
            if not stat.S_ISDIR(so.st_mode):
                return self._fehler(ts, "ordner", "zsh-Hook: Ordner ist kein Ordner (Symlink?)", ordner)
            if self.uid is not None and so.st_uid != self.uid:
                return self._fehler(ts, "besitz", "zsh-Hook: Ordner gehört nicht dem Benutzer", ordner)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                return
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                if stat.S_ISLNK(st.st_mode):
                    self._fehler(ts, "symlink", "zsh-Hook: Datei ist ein Symlink, nicht gelesen", self.datei)
                return
            try:
                os.rename(name, lesen, src_dir_fd=dfd, dst_dir_fd=dfd)
            except OSError:
                return
            time.sleep(0.05)  # ein zsh, das gerade schreibt, ist damit fertig
            daten = b""
            try:
                fd = os.open(lesen, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                             dir_fd=dfd)
                with os.fdopen(fd, "rb") as f:
                    sf = os.fstat(f.fileno())
                    # 2c-4: Die Datei selbst muss dem Benutzer gehören und darf keinen zweiten Namen haben
                    # (Hardlink auf eine fremde Datei würde sonst als root gelesen und danach entfernt).
                    if not stat.S_ISREG(sf.st_mode):
                        pass
                    elif self.uid is not None and sf.st_uid != self.uid:
                        self._fehler(ts, "dateibesitz", "zsh-Hook: Transportdatei gehört nicht dem Benutzer, "
                                     "nicht gelesen", self.datei)
                    elif sf.st_nlink != 1:
                        self._fehler(ts, "hardlink", "zsh-Hook: Transportdatei hat mehrere Namen (Hardlink), "
                                     "nicht gelesen", self.datei)
                    else:
                        daten = f.read(20 * 1024 * 1024)
            except OSError:
                pass
            finally:
                try:
                    os.unlink(lesen, dir_fd=dfd)
                except OSError:
                    pass
        finally:
            os.close(dfd)
        for z in daten.decode("utf-8", "replace").splitlines():
            if z:
                self.zeile(z)

    def _fehler(self, ts, art, text, ziel):
        if art not in self.fehler_gemeldet:
            self.fehler_gemeldet.add(art)
            self.d.meldung(ts, "WARNUNG", text, self.d.k.kurz(ziel), agent="Benutzer", quelle="zsh-Hook")

    # ---- Eingang ES ----
    def es_exec(self, ts, pid, vorfahren, befehl, exe, agent, quelle, seq):
        self.es.append({"ts": ts, "pid": pid, "anc": vorfahren, "befehl": befehl, "exe": exe,
                        "agent": agent, "quelle": quelle, "seq": seq, "weg": False})

    def login_shell(self, ts, pid):
        if self.aktiv:
            self.erwartet[pid] = ts

    # ---- Abgleich ----
    def takt(self, ts, ende=False):
        d = self.d
        for key in list(self.offen.keys()):
            c = self.offen[key]
            fertig = c["t1"] is not None and ts >= c["t1"] + 2
            if ende or fertig or ts - c["t0"] > self.warte:
                del self.offen[key]
                self.auswerten(c, ts)
        # ES-Starts, die keinem Befehl gehören
        grenze = ts - self.warte - 5
        while self.es and (ende or self.es[0]["ts"] < grenze):
            e = self.es.popleft()
            if e["weg"]:
                continue
            aktion = "gestartet"
            for sh in e["anc"]:
                s = self.shells.get(sh)
                if s is not None and s.get("laeuft") is not None \
                        and 0 <= e["ts"] - s["laeuft_t"] <= self.befehl_max:
                    # 2c-13 (B3, Mistral 3.2): Ein langer Befehl (länger als die Wartezeit) startet weiter
                    # Programme. Das ist kein Zeichen für einen abgeschalteten Hook.
                    aktion = "gestartet (während Befehl %s läuft)" % s["laeuft"]
                    break
                if s is not None:
                    aktion = "gestartet (ohne eingegebenen Befehl)"
                    s["aussen"] += 1
                    # 2c-19 (Probebetrieb): Beim Schliessen eines Fensters startet zsh Programme ohne eingegebenen
                    # Befehl (zshexit in /etc/zshrc_Apple_Terminal: Sitzung sichern mit cat, mv, rm, touch, find).
                    # Ist die Shell bei der Auswertung schon beendet, war der Hook nicht abgeschaltet.
                    if s["aussen"] >= 5 and e["ts"] - s["letzte"] > 60 and not s["still"] and sh in d.baum.k:
                        s["still"] = True
                        d.meldung(e["ts"], "HINWEIS", "zsh-Hook meldet keine Befehle mehr, Programme laufen aber",
                                  "zsh pid %d (%s)" % (sh, s["tty"]), agent="Benutzer", quelle="zsh-Hook")
                    break
            d.les.terminal(e["ts"], "INFO", e["agent"], e["quelle"], aktion, e["befehl"], "#%s" % e["seq"])
        # Login-zsh ohne Hook-Startzeile
        for pid, t0 in list(self.erwartet.items()):
            if ende or ts - t0 > self.hook_frist:
                del self.erwartet[pid]
                if ende or pid not in d.baum.k:
                    continue  # Shell schon beendet oder Aufnahme zu Ende
                d.meldung(ts, "HINWEIS", "zsh ohne KIAudit-Hook gestartet (Hook entfernt oder .zshrc geändert?)",
                          "zsh pid %d" % pid, agent="Benutzer", quelle="zsh-Hook")
        if len(self.shells) > 500:
            for sh in list(self.shells.keys()):
                if sh not in d.baum.k and ts - self.shells[sh]["letzte"] > 3600:
                    del self.shells[sh]

    def auswerten(self, c, ts):
        d = self.d
        t0 = c["t0"] - 0.5
        t1 = (c["t1"] if c["t1"] is not None else ts) + 0.5
        treffer = []
        for e in self.es:
            if not e["weg"] and c["sh"] in e["anc"] and t0 <= e["ts"] <= t1:
                e["weg"] = True
                treffer.append(e)
        typ = c["typ"]
        erwartet = typ in ("extern", "alias:extern") and c["rc"] not in ("126", "127")
        cu = d.cu_agent(c["t0"])
        agent = "Benutzer/%s?" % cu if cu else "Benutzer"
        quelle = "zsh-Hook, Computer Use?" if cu else "zsh-Hook"
        stufe = "INFO"
        teile = []
        if c["rc"] is not None:
            teile.append("Exit %s" % c["rc"])
            teile.append("%.1f s" % max(0.0, c["t1"] - c["t0"]))
        else:
            teile.append("läuft noch")
        if treffer:
            namen = []
            for e in treffer:
                b = os.path.basename(e["exe"])
                if b not in namen:
                    namen.append(b)
            teile.append("ES: %d Programm%s (%s%s)" % (len(treffer), "" if len(treffer) == 1 else "e",
                                                      ", ".join(namen[:4]), ", …" if len(namen) > 4 else ""))
        elif erwartet:
            stufe = "HINWEIS"
            teile.append("kein Programmstart im ES-Strom")
        else:
            teile.append("ES: keine (%s)" % typ)
        if cu and stufe == "INFO":
            stufe = "HINWEIS"
        seqs = [e["seq"] for e in treffer if e["seq"] is not None]
        ident = "zsh %d/%s" % (c["sh"], c["nr"])
        if seqs:
            ident += " #%d" % min(seqs) + ("–%d" % max(seqs) if max(seqs) != min(seqs) else "")
        d.les.terminal(c["t0"], stufe, agent, quelle, "eingegeben (%s)" % ", ".join(teile),
                       d.k.kurz(c["befehl"]), ident)
        d.roh.schreibe({"e": "zsh", "sh": c["sh"], "nr": c["nr"], "typ": typ, "cmd": c["befehl"],
                        "cwd": c["cwd"], "rc": c["rc"], "tty": c["tty"],
                        "dauer": round(c["t1"] - c["t0"], 3) if c["t1"] is not None else None,
                        "es": len(treffer), "s0": min(seqs) if seqs else None, "s1": max(seqs) if seqs else None,
                        "a": agent, "cu": 1 if cu else None, "abw": 1 if stufe == "HINWEIS" and not cu else None},
                       c["t0"])


# --------------------------------------------------------------------------
# Tagesbericht
# --------------------------------------------------------------------------

def _zeilen_lesen(pfad, von, bis):
    try:
        f = open(pfad, encoding="utf-8", errors="replace")
    except OSError:
        return
    with f:
        for z in f:
            t = z.rstrip("\n").split(" | ")
            if len(t) < 7:
                continue
            try:
                ts = time.mktime(time.strptime(t[0], "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                continue
            if von <= ts < bis:
                yield [ts] + t[1:7]


SAMMEL_RE = re.compile(r"^Sammel: (\d+) Dateien \((.*)\)$")
SAMMEL_TEIL_RE = re.compile(r"(.+?) (\d+)(?:, |$)")
SAMMEL_X_RE = re.compile(r"^Sammel: (\d+)× gestartet$")
DATEI_AKTIONEN = ("angelegt", "geändert", "gelöscht", "umbenannt", "heruntergeladen", "überschrieben", "kopiert",
                  "verknüpft")


def _datei_wort(aktion):
    """Erstes Wort einer Dateiaktion. 2c-15 (Antigravity 4.3): «in den Papierkorb» zählt als gelöscht."""
    if aktion.startswith("in den Papierkorb"):
        return "gelöscht"
    return aktion.split(" ")[0].split(",")[0]


LUECKE_RE = re.compile(r"Lücke im ES-Strom: (\d+) Ereignisse")


def ueberwachung_text(system):
    """2c-3: eine Zeile, ob die Überwachung im Zeitraum vollständig war (aus den Zeilen des Systemprotokolls)."""
    luecken = fehlend = neustarts = unterbrochen = ausgesetzt = pausen = 0
    for z in system:
        m = LUECKE_RE.match(z[4])
        if m:
            luecken += 1
            fehlend += int(m.group(1))
        elif z[4].startswith("Lückenprüfung ausgesetzt"):
            ausgesetzt += 1
        elif z[4].startswith("eslogger beendet"):
            neustarts += 1
        elif z[4].startswith("Überwachung unterbrochen"):
            # nach sauberem Stopp (INFO): Mac aus oder Daemon angehalten, keine Lücke im engeren Sinn
            if z[1] == "INFO":
                pausen += 1
            else:
                unterbrochen += 1
    teile = []
    if luecken:
        teile.append("%d Lücke%s (%d Ereignisse fehlen)" % (luecken, "" if luecken == 1 else "n", fehlend))
    if unterbrochen:
        teile.append("%d× unterbrochen" % unterbrochen)
    if neustarts:
        teile.append("%d× eslogger neu gestartet" % neustarts)
    if ausgesetzt:
        teile.append("Lückenprüfung ausgesetzt")
    pause = " (%d× aus: Mac aus oder Daemon gestoppt)" % pausen if pausen else ""
    if not teile:
        return "lückenlos" + pause
    return "mit Lücken: " + ", ".join(teile) + pause + " (Einzelheiten unter «KIAudit selbst»)"


def _hinweise_verdichten(hinweise):
    """2c-18 (Probebetrieb): Gleiche HINWEIS-Zeilen zur Agenten-Konfiguration (gleicher Agent, Schreibweg, Aktion
    und Pfad, z.B. claude_desktop_config.json rund 9× am Tag) werden zu einer Sammelzeile mit Anzahl. Sie steht
    beim letzten Vorkommen und trägt [ts, ..., anzahl, erstes_ts]. Alle anderen Hinweise bleiben einzeln."""
    gruppen = collections.OrderedDict()
    for z in hinweise:
        if z[4].startswith("Agenten-Konfiguration: "):
            gruppen.setdefault((z[2], z[3], z[4], z[5]), []).append(z)
    letzte = {}
    for g in gruppen.values():
        if len(g) > 1:
            letzte[id(g[-1])] = g
    aus = []
    for z in hinweise:
        if z[4].startswith("Agenten-Konfiguration: ") and len(gruppen[(z[2], z[3], z[4], z[5])]) > 1:
            g = letzte.get(id(z))
            if g is not None:
                aus.append(list(z[:7]) + [len(g), g[0][0]])
            continue
        aus.append(z)
    return aus


def tagesbericht(logs, von, bis):
    """-> (markdown, aktiv, kurztext)"""
    tage = []
    t = von - 86400
    while t <= bis + 86400:
        tage.append(datum_von(t))
        t += 86400
    tage = sorted(set(tage))

    agenten = collections.OrderedDict()
    adir = os.path.join(logs, "agenten")
    try:
        namen = sorted(os.listdir(adir))
    except OSError:
        namen = []
    for name in namen:
        z = collections.Counter()
        for tag in tage:
            for ts, stufe, agent, quelle, aktion, ziel, ident in _zeilen_lesen(
                    os.path.join(adir, name, tag + ".log"), von, bis):
                z["zeilen"] += 1
                z[stufe] += 1
                if agent.startswith("Benutzer"):
                    z["benutzer"] += 1
                m = SAMMEL_RE.match(aktion)
                mx = SAMMEL_X_RE.match(aktion)
                if m:
                    # 2c-16 (Antigravity 2.3): «angelegt, dann gelöscht 25» enthält selbst ein Komma
                    for a, n in SAMMEL_TEIL_RE.findall(m.group(2)):
                        w = _datei_wort(a)
                        if w in DATEI_AKTIONEN:
                            z[w] += int(n)
                            if "dann gelöscht" in a:
                                z["gelöscht"] += int(n)
                elif mx:
                    z["programme"] += int(mx.group(1))
                elif aktion.startswith("gestartet"):
                    z["programme"] += 1
                elif aktion in ("App gestartet", "Agent gestartet"):
                    z["starts"] += 1
                elif aktion.startswith("Computer Use aktiv"):
                    z["cu"] += 1
                elif "registriert" in aktion:
                    z["hintergrund"] += 1
                else:
                    w = _datei_wort(aktion)
                    if w in DATEI_AKTIONEN:
                        z[w] += 1
                        if "dann gelöscht" in aktion:
                            z["gelöscht"] += 1
                    else:
                        z["sonst"] += 1
        if z["zeilen"]:
            agenten[name] = z

    warnungen = list(_zeilen_lesen(os.path.join(logs, "WARNUNGEN.log"), von, bis))
    hinweise, system, terminal = [], [], collections.Counter()
    term_hinweise = []
    for tag in tage:
        for z in _zeilen_lesen(os.path.join(logs, "system", tag + ".log"), von, bis):
            if z[1] == "HINWEIS":
                hinweise.append(z)
            if z[4].startswith("Daemon") or z[4].startswith("Lücke") or z[4].startswith("Aufbewahrung") \
                    or z[4].startswith("eslogger") or z[4].startswith("Überwachung"):
                system.append(z)
        for z in _zeilen_lesen(os.path.join(logs, "terminal", tag + ".log"), von, bis):
            if z[3].startswith("zsh-Hook"):
                terminal["eingegeben"] += 1
            elif z[4].startswith("gestartet"):
                terminal["nur_es"] += 1
            if z[1] != "INFO":
                term_hinweise.append(z)
    inventar = [z for z in _zeilen_lesen(os.path.join(logs, "hintergrund", "verlauf.log"), von, bis)]
    hinweise += [z for z in inventar if z[1] == "HINWEIS"]
    hinweise.sort(key=lambda z: z[0])

    aktiv = bool(agenten)
    L = []
    L.append("# KIAudit Tagesbericht %s\n" % time.strftime("%d.%m.%Y", time.localtime(bis)))
    L.append("Zeitraum: %s bis %s\n" % (time.strftime("%d.%m.%Y %H:%M", time.localtime(von)),
                                         time.strftime("%d.%m.%Y %H:%M", time.localtime(bis))))
    ueberwachung = ueberwachung_text(system)
    L.append("Überwachung: %s\n" % ueberwachung)
    kurz_teile = []
    L.append("## Agenten\n")
    if not agenten:
        L.append("Keine Agenten-Aktivität.\n")
    for name, z in agenten.items():
        datei_teile = ["%s %d" % (a, z[a]) for a in DATEI_AKTIONEN if z[a]]
        dateien = sum(z[a] for a in DATEI_AKTIONEN if a != "gelöscht") + z["gelöscht"]
        L.append("**%s**: %d Zeilen%s" % (name, z["zeilen"],
                                          " (%d WARNUNG, %d HINWEIS)" % (z["WARNUNG"], z["HINWEIS"])
                                          if z["WARNUNG"] or z["HINWEIS"] else ""))
        if datei_teile:
            L.append("- Dateien: " + ", ".join(datei_teile))
        if z["programme"]:
            L.append("- Programmstarts: %d" % z["programme"])
        if z["starts"]:
            L.append("- App/Agent gestartet: %d×" % z["starts"])
        if z["cu"]:
            L.append("- Computer Use: %d Fenster" % z["cu"])
        if z["hintergrund"]:
            L.append("- Hintergrundobjekte registriert: %d" % z["hintergrund"])
        if z["benutzer"]:
            L.append("- davon durch Benutzer oder Computer Use (nicht sicher zuzuordnen): %d Zeilen" % z["benutzer"])
        L.append("- Einzelheiten: agenten/%s/\n" % name)
        kurz_teile.append("%s: %d Datei%s, %d Programm%s" % (name, dateien, "" if dateien == 1 else "en",
                                                             z["programme"], "" if z["programme"] == 1 else "e"))

    L.append("## Warnungen (%d)\n" % len(warnungen))
    for z in warnungen[:50]:
        L.append("- %s %s, %s: %s %s" % (time.strftime("%d.%m. %H:%M", time.localtime(z[0])), z[2], z[3], z[4], z[5]))
    if len(warnungen) > 50:
        L.append("- … weitere %d in WARNUNGEN.log" % (len(warnungen) - 50))
    if not warnungen:
        L.append("Keine.")
    L.append("\n## Hinweise (%d)\n" % len(hinweise))
    for z in _hinweise_verdichten(hinweise)[:50]:
        if len(z) > 7:
            L.append("- %d× %s, %s: %s %s (%s bis %s)" % (
                z[7], z[2], z[3], z[4], z[5], time.strftime("%d.%m. %H:%M", time.localtime(z[8])),
                time.strftime("%H:%M", time.localtime(z[0]))))
            continue
        L.append("- %s %s, %s: %s %s" % (time.strftime("%d.%m. %H:%M", time.localtime(z[0])), z[2], z[3], z[4], z[5]))
    if not hinweise:
        L.append("Keine.")
    L.append("\n## Terminal\n")
    L.append("- eingegebene Befehle (zsh-Hook): %d" % terminal["eingegeben"])
    L.append("- Programmstarts ohne Hook-Eintrag: %d" % terminal["nur_es"])
    if term_hinweise:
        L.append("- Abweichungen und Computer Use: %d" % len(term_hinweise))
        for z in term_hinweise[:20]:
            L.append("  - %s %s: %s" % (time.strftime("%H:%M", time.localtime(z[0])), z[4], z[5]))
    L.append("\n## Hintergrund-Inventar (%d Änderungen)\n" % len(inventar))
    for z in inventar[:30]:
        L.append("- %s %s %s: %s" % (time.strftime("%d.%m. %H:%M", time.localtime(z[0])), z[2], z[4], z[5]))
    if len(inventar) > 30:
        L.append("- … weitere in hintergrund/verlauf.log")
    L.append("\n## KIAudit selbst\n")
    for z in system[:30]:
        L.append("- %s %s %s" % (time.strftime("%d.%m. %H:%M", time.localtime(z[0])), z[4], z[5]))
    if not system:
        L.append("Keine Starts, Stopps oder Lücken.")
    kurz = "; ".join(kurz_teile) if kurz_teile else "keine Agenten-Aktivität"
    kurz += "; %d Warnung%s" % (len(warnungen), "" if len(warnungen) == 1 else "en")
    if not ueberwachung.startswith("lückenlos"):
        kurz += "; Überwachung mit Lücken"
    L.insert(2, "Kurz: %s\n" % kurz)
    return "\n".join(L) + "\n", aktiv, kurz


# --------------------------------------------------------------------------
# Aufbewahrung
# --------------------------------------------------------------------------

def _letzter_hash(pfad):
    letzter = None
    if pfad.endswith(".gz"):
        with gzip.open(pfad, "rt", encoding="utf-8") as f:
            for z in f:
                if z.strip():
                    letzter = z
    else:
        letzter = H.letzte_zeile(pfad)
    return json.loads(letzter)["h"] if letzter else None


def aufbewahrung(d, ts):
    c = d.k.daten.get("aufbewahrung", {})
    roh_tage = int(c.get("roh_tage", 90))
    les_tage = int(c.get("lesbar_tage", 365))
    roh_grenze = datum_von(ts - roh_tage * 86400)
    les_grenze = datum_von(ts - les_tage * 86400)

    # Rohprotokoll: Hash der letzten gelöschten Zeile festhalten, damit die Kette prüfbar bleibt
    alte = [n for n in d.roh._dateien() if H.ROH_NAME_RE.match(n).group(1) < roh_grenze]
    if alte:
        try:
            h = _letzter_hash(os.path.join(d.roh.ordner, alte[-1]))
        except Exception as e:
            d.meldung(ts, "WARNUNG", "Aufbewahrung: letzte Zeile von %s nicht lesbar (%s), nichts gelöscht"
                      % (alte[-1], e))
            alte, h = [], None
        if alte:
            # L1: zuerst den Hash festhalten und sichern, dann löschen. Bricht der Daemon dazwischen ab,
            # ist höchstens zu wenig gelöscht, nie die Kette unprüfbar.
            d.roh.schreibe({"e": "aufbewahrung", "geloescht": alte, "letzte_datei": alte[-1],
                            "letzter_hash": h, "tage": roh_tage}, ts)
            d.roh.sichern()
            for n in alte:
                try:
                    os.unlink(os.path.join(d.roh.ordner, n))
                except OSError:
                    pass

    # lesbare Tagesdateien
    n_les = 0
    for wurzel in ("agenten", "terminal", "system", "tagesbericht"):
        basis = os.path.join(d.logs, wurzel)
        ordner = [basis]
        if wurzel == "agenten":
            try:
                ordner = [os.path.join(basis, x) for x in os.listdir(basis)]
            except OSError:
                ordner = []
        for o in ordner:
            try:
                namen = os.listdir(o)
            except OSError:
                continue
            for n in namen:
                m = DATUM_DATEI_RE.match(n)
                if m and m.group(1) < les_grenze:
                    try:
                        os.unlink(os.path.join(o, n))
                        n_les += 1
                    except OSError:
                        pass

    # verlauf.log (fortlaufend): Zeilen älter als 1 Jahr entfernen, höchstens monatlich
    n_verlauf = 0
    vpfad = os.path.join(d.logs, "hintergrund", "verlauf.log")
    try:
        with open(vpfad, encoding="utf-8", errors="replace") as f:
            erste = f.readline()
        if erste[:10] < datum_von(ts - (les_tage + 30) * 86400):
            with open(vpfad, encoding="utf-8", errors="replace") as f:
                zeilen = f.readlines()
            behalten = [z for z in zeilen if z[:10] >= les_grenze]
            n_verlauf = len(zeilen) - len(behalten)
            schreibe_text_atomar(vpfad, "".join(behalten), d.live)
    except OSError:
        pass

    # Ausgabe von launchd (stdout/stderr des Daemons) klein halten
    apfad = os.path.join(d.logs, "system", "daemon-ausgabe.log")
    try:
        if os.path.getsize(apfad) > 10 * 1024 * 1024:
            with open(apfad, "rb") as f:
                f.seek(-1024 * 1024, 2)
                rest = f.read()
            with open(apfad + ".alt", "wb") as f:
                f.write(rest)
            H.rechte(apfad + ".alt", d.live)
            with open(apfad, "r+b") as f:
                f.truncate(0)
    except OSError:
        pass

    if alte or n_les or n_verlauf:
        d.les.system(ts, "INFO", "Aufbewahrung: %d Rohdateien (älter als %s), %d lesbare Dateien (älter als %s), "
                     "%d Zeilen verlauf.log gelöscht" % (len(alte), roh_grenze, n_les, les_grenze, n_verlauf))
