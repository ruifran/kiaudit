#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
KIAudit Daemon (Phase 2a Kern, 2b Ergänzungen in kiaudit_zusatz.py)

Liest den Endpoint-Security-Strom von /usr/bin/eslogger, filtert sofort im
Speicher, ordnet jedes Ereignis einem KI-Agenten oder dem Benutzer zu und
schreibt:
  roh/JJJJ-MM-TT.jsonl          gekürztes Rohprotokoll mit Hash-Kette
  agenten/<name>/JJJJ-MM-TT.log lesbar, pro Minute zusammengefasst
  terminal/JJJJ-MM-TT.log       Programmstarts unter Terminal
  hintergrund/verlauf.log       Registrierung von Hintergrundobjekten
  system/JJJJ-MM-TT.log         Daemon, Lücken, heikle Pfade, Computer Use
  WARNUNGEN.log                 alle WARNUNG-Zeilen, fortlaufend
  hintergrund/AKTUELL.md        Inventar alle 15 Min. (2b)
  tagesbericht/JJJJ-MM-TT.md    Tagesbericht um 20:00 (2b)

Python 3.9 (macOS /usr/bin/python3), nur Standardbibliothek.

Betriebsarten:
  live:        sudo /usr/bin/python3 -I kiaudit_daemon.py
  nachspielen: python3 kiaudit_daemon.py --eingabe aufnahme.jsonl \
                 --ausgabe /tmp/kiaudit-test --home /Users/<name> --konfig agenten.conf \
                 [--zsh befehle.tsv] [--inventar inventar-test.json]
"""

import argparse
import calendar
import collections
import ctypes
import gzip
import hashlib
import json
import os
import pwd
import queue
import re
import resource
import signal
import stat
import subprocess
import sys
import threading
import time
import unicodedata

# kiaudit_zusatz.py liegt im selben root-eigenen Ordner (python3 -I nimmt ihn nicht in sys.path auf)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kiaudit_zusatz as Z  # noqa: E402

VERSION = "2c-21"
ZSH_PROGRAMME = ("/bin/zsh",)  # 2c-17: Programme, deren Schreiben in befehle.tsv als Hook gilt
UHR_ZURUECK = 120  # 2c-16: so viele Sekunden rückwärts gelten als Zurückstellen der Uhr

ESLOGGER = "/usr/bin/eslogger"
LOGSTREAM = "/usr/bin/log"
STD_KONFIG = "/Library/Application Support/KIAudit/agenten.conf"
LOKAL_NAME = "agenten-lokal.conf"  # 2c-13: eigene Ergänzungen, vom Installer nie überschrieben
STD_LOGS = "/Library/Logs/KIAudit"
STD_ZUSTAND = "/Library/Application Support/KIAudit/zustand.json"
GRUPPE_ADMIN = 80  # Gruppe admin: der Benutzer kann lesen, nicht schreiben

ES_EREIGNISSE = [
    "create", "rename", "unlink", "close", "clone", "copyfile", "link", "truncate",
    "exec", "fork", "exit",
    "btm_launch_item_add", "btm_launch_item_remove", "tcc_modify",
]
DATEI_EREIGNISSE = {"create", "rename", "unlink", "close", "clone", "copyfile", "link", "truncate"}

# M6: auch mit Leerzeichen um den Doppelpunkt (Formatänderung von eslogger)
SEQ_RE = re.compile(rb'"global_seq_num"\s*:\s*(\d+)')
OHNE_SEQ_GRENZE = 100  # M6: so viele Ereignisse ohne global_seq_num in Folge -> WARNUNG
FEHLER_PRO_STUNDE = 5  # M3: höchstens so viele «Interner Fehler»-Warnungen pro Stunde
ROH_NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$")
STUFEN = {"INFO": 0, "HINWEIS": 1, "WARNUNG": 2}
LAUNCHCTL_STOPP_RE = re.compile(r"\b(bootout|unload|disable|remove|kill|stop)\b")

BTM_TYP = {0: "Benutzerobjekt", 1: "App", 2: "Anmeldeobjekt", 3: "LaunchAgent", 4: "LaunchDaemon"}


# --------------------------------------------------------------------------
# Hilfsfunktionen
# --------------------------------------------------------------------------

_zeit_cache = {}


def es_zeit(s):
    """ES-Zeit '2026-11-16T11:06:48.996559Z' (auch 9 Nachkommastellen) -> Epoche."""
    if not isinstance(s, str) or len(s) < 19:
        return None
    sek = s[:19]
    basis = _zeit_cache.get(sek)
    if basis is None:
        try:
            basis = calendar.timegm(time.strptime(sek, "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            return None
        if len(_zeit_cache) > 4096:
            _zeit_cache.clear()
        _zeit_cache[sek] = basis
    bruch = 0.0
    if len(s) > 20 and s[19] == ".":
        ziffern = re.match(r"\d+", s[20:])
        if ziffern:
            bruch = int(ziffern.group(0)[:6].ljust(6, "0")) / 1e6
    return basis + bruch


def zeit_lokal(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def datum_lokal(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def minute_von(ts):
    return int(ts // 60)


# 2c-15 (Antigravity 3.4): übrige Steuerzeichen (Nullbyte, ESC für Terminal-Farben, Unicode-Zeilentrenner)
# sichtbar machen, damit ein präparierter Dateiname die Anzeige im Terminal nicht verändern kann
STEUER_RE = re.compile("[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")


def feld(s):
    """Feld für das Zeilenformat: kein | und keine Zeilenumbrüche oder Steuerzeichen."""
    s = "" if s is None else str(s)
    s = s.replace("|", "¦").replace("\n", "\\n").replace("\r", "\\r")
    return STEUER_RE.sub(lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 256
                         else "\\u%04x" % ord(m.group()), s)


AUSFALL_AB = 120  # Sekunden ohne Rohzeile vor einem Start, ab denen eine Unterbrechung gemeldet wird


def dauer_text(minuten):
    if minuten < 60:
        return "%d Min." % minuten
    if minuten < 1440:
        return "%d h %d Min." % (minuten // 60, minuten % 60)
    return "%d T %d h" % (minuten // 1440, (minuten % 1440) // 60)


def nfc(p):
    """2c-15 (Antigravity 3.2): macOS liefert Pfade mit Umlauten oft zerlegt (NFD), die Konfiguration enthält sie
    meist zusammengesetzt (NFC). Für Vergleiche beide Seiten in NFC; protokolliert wird der Pfad unverändert."""
    if not p or p.isascii():
        return p
    return unicodedata.normalize("NFC", p)


def datei_pfad(obj):
    if not isinstance(obj, dict):
        return None
    p = obj.get("path")
    return p if isinstance(p, str) else None  # 2c-16 (Antigravity 2.4)


def _ziel(ordner, name):
    """2c-16 (Antigravity 2.4): Zielpfad aus Ordner und Name; ohne Ordner kein Ziel (vorher «/»)."""
    if not ordner:
        return None
    return ordner.rstrip("/") + "/" + (name if isinstance(name, str) else "")


def _zahl(x):
    return x if isinstance(x, int) and not isinstance(x, bool) else None


def _text(x):
    return x if isinstance(x, str) else None


def _dict(x):
    return x if isinstance(x, dict) else {}


def proc_infos(proc):
    proc = _dict(proc)  # 2c-15 (Antigravity 3.3): falsche Typen nicht als Ausnahme durchreichen
    at = _dict(proc.get("audit_token"))
    rt = _dict(proc.get("responsible_audit_token"))
    pid = _zahl(at.get("pid"))  # 2c-16 (Antigravity 2.4): Typen prüfen
    rp = _zahl(rt.get("pid"))
    return {
        "pid": pid,
        "pv": _zahl(at.get("pidversion")),  # 2c-3: Version der pid, ändert sich bei fork und exec
        "pp": _zahl(proc.get("ppid")),
        "op": _zahl(proc.get("original_ppid")),  # 2c-5: bleibt gleich, wenn der Prozess an launchd fällt
        "rp": rp if rp is not None else pid,
        "x": _text(_dict(proc.get("executable")).get("path")) or "",
        "sid": _text(proc.get("signing_id")),
        "tid": _text(proc.get("team_id")),
    }


def _proc_pidpath_fabrik():
    """Programmpfad eines laufenden Prozesses über libproc (nur macOS)."""
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = lib.proc_pidpath
        fn.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        fn.restype = ctypes.c_int

        def nachschlagen(pid):
            if not pid or pid <= 0:
                return None
            puffer = ctypes.create_string_buffer(4096)
            n = fn(int(pid), puffer, 4096)
            if n <= 0:
                return None
            return puffer.value.decode("utf-8", "replace")
        return nachschlagen
    except Exception:
        return lambda pid: None


# --------------------------------------------------------------------------
# Konfiguration (agenten.conf)
# --------------------------------------------------------------------------

def exec_muster_laden(m):
    """Ein exec-Muster: Programmpfad (Regex), Argumente (Regex), Signatur (signing_ids, team_ids).

    Alle angegebenen Teile müssen passen. Ein Muster nur mit Signatur erkennt ein Programm unabhängig von
    Name und Ort (2c-2, Review: umbenannte oder versionierte Programme)."""
    return (re.compile(m["programm_regex"]) if m.get("programm_regex") else None,
            re.compile(m["arg_regex"]) if m.get("arg_regex") else None,
            frozenset(m.get("signing_ids", [])), frozenset(m.get("team_ids", [])))


def exec_passt(muster, exe, befehl, sid=None, tid=None):
    pr, ar, sids, tids = muster
    if pr is None and ar is None and not sids and not tids:
        return False
    if pr is not None and not pr.search(exe or ""):
        return False
    if ar is not None and not ar.search(befehl or ""):
        return False
    if sids and sid not in sids:
        return False
    if tids and tid not in tids:
        return False
    return True


class Konfig(object):
    def _lokal_laden(self, pfad):
        """agenten-lokal.conf lesen: nur «heikle_pfade» (Liste von Pfaden). Fehlt die Datei, gilt nichts. Ist sie
        kaputt oder unsicher, läuft der Daemon ohne sie weiter und meldet das als WARNUNG."""
        try:
            st = os.lstat(pfad)
        except FileNotFoundError:
            return {}
        except OSError as e:
            self.lokal_meldungen.append(("WARNUNG", "agenten-lokal.conf nicht lesbar (%s)" % e.strerror))
            return {}
        if not stat.S_ISREG(st.st_mode):
            self.lokal_meldungen.append(("WARNUNG", "agenten-lokal.conf ist keine Datei (Symlink?), nicht verwendet"))
            return {}
        if os.geteuid() == 0 and (st.st_uid != 0 or st.st_mode & 0o022):
            self.lokal_meldungen.append(("WARNUNG", "agenten-lokal.conf gehört nicht root oder ist für andere "
                                                    "schreibbar, nicht verwendet"))
            return {}
        try:
            fd = os.open(pfad, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, encoding="utf-8") as f:
                d = json.load(f)
            pfade = d.get("heikle_pfade", []) if isinstance(d, dict) else None
            if not isinstance(pfade, list) or not all(isinstance(q, str) and q for q in pfade):
                raise ValueError("«heikle_pfade» muss eine Liste von Pfaden sein")
        except (OSError, ValueError) as e:
            self.lokal_meldungen.append(("WARNUNG", "agenten-lokal.conf fehlerhaft, nicht verwendet: %s" % e))
            return {}
        if pfade:
            self.lokal_meldungen.append(("INFO", "agenten-lokal.conf: %d zusätzliche heikle Pfade" % len(pfade)))
        return {"heikle_pfade": pfade}

    def __init__(self, pfad, home):
        with open(pfad, encoding="utf-8") as f:
            roh = json.load(f)
        self.home = home.rstrip("/")
        self.daten = roh
        x = self.erweitern

        self.agenten = []
        self.profil = {}
        for a in roh.get("agenten", []):
            p = dict(a)
            p["klasse"] = a.get("klasse", "desktop")
            p["app_pfad"] = x(a["app_pfad"]) if a.get("app_pfad") else ""
            p["signing_ids"] = set(a.get("signing_ids", []))
            p["team_ids"] = set(a.get("team_ids", []))
            p["eigenbetrieb_pfade"] = tuple(x(q) for q in a.get("eigenbetrieb_pfade", []))
            # H3: Pfade innerhalb des Eigenbetriebs, die trotzdem gemeldet werden (MCP-Konfiguration, Erweiterungen)
            p["beobachten_pfade"] = tuple(x(q) for q in a.get("beobachten_pfade", []))
            # 2c-15: Eigenbetrieb des Agenten unter einem heiklen Pfad (z.B. Logs und Gesprächsdaten von Antigravity
            # unter ~/.gemini/antigravity/). Gilt nur für diesen Agenten; andere Prozesse lösen weiter WARNUNG aus.
            p["eigenbetrieb_heikel"] = tuple(x(q) for q in a.get("eigenbetrieb_heikel", []))
            wege = []
            for w in a.get("schreibwege", []):
                w2 = dict(w)
                w2["_tmp"] = re.compile(w["tmp_regex"]) if w.get("tmp_regex") else None
                w2["_prog"] = re.compile(w["programm_regex"]) if w.get("programm_regex") else None
                wege.append(w2)
            if not wege:
                wege.append({"name": "App", "signing_id": "*", "_tmp": None, "_prog": None})
            p["schreibwege"] = wege
            p["_exec"] = [exec_muster_laden(m) for m in a.get("exec_muster", [])]
            p["_unterdr"] = [exec_muster_laden(m) for m in a.get("exec_unterdruecken", [])]
            cu = a.get("computer_use") or {}
            p["cu"] = cu if cu.get("aktiv") else None
            self.agenten.append(p)
            self.profil[p["name"]] = p

        self.desktop = [p for p in self.agenten if p["klasse"] == "desktop"]
        # 2c-21: auch eine Desktop-App kann exec_muster haben (Hermes: Dienst über launchd, nicht unter der App)
        self.cli = [p for p in self.agenten if p["klasse"] == "cli" or (p["klasse"] == "desktop" and p["_exec"])]
        self.server = [p for p in self.agenten if p["klasse"] == "modellserver"]

        ki = roh.get("ki_erkennung", {})
        self.ki_teams = dict(ki.get("team_ids", {}))
        self.ki_regex = re.compile(ki["pfad_regex"]) if ki.get("pfad_regex") else None
        self.ki_ausnahmen = re.compile(ki["ausnahmen_regex"]) if ki.get("ausnahmen_regex") else None

        # 2c-13 (Mistral 4.1): eigene Ergänzungen in agenten-lokal.conf neben agenten.conf. Der Installer legt sie
        # einmal leer an und überschreibt sie nie; so überstehen private heikle Pfade jedes Update.
        self.lokal_pfad = os.path.join(os.path.dirname(os.path.abspath(pfad)), LOKAL_NAME)
        self.lokal_meldungen = []  # (stufe, text), meldet der Daemon beim Start
        lokal = self._lokal_laden(self.lokal_pfad)
        self.heikel = tuple(x(h) for h in list(roh.get("heikle_pfade", [])) + lokal.get("heikle_pfade", []))
        self.eigene_pfade = tuple(x(h) for h in roh.get("eigene_pfade", []))
        # 2c-17 (Probebetrieb): Transportdatei des zsh-Hooks. Jede neue zsh legt sie an, auch eine, die Claude.app
        # startet; das ist kein Zugriff des Agenten auf einen heiklen Pfad.
        self.zsh_datei = nfc(x((roh.get("zsh") or {}).get("datei", "~/Library/Logs/KIAudit-zsh/befehle.tsv")))
        self.terminal_apps = tuple(roh.get("terminal_apps", []))
        self.rauschen = set((roh.get("rauschen") or {}).get("signing_ids", []))
        self.tmp_allgemein = [re.compile(r) for r in roh.get("tmp_regex_allgemein", [])]
        self.tmp_ablauf = float(roh.get("tmp_ablauf_sekunden", 120))
        self.schwellen = dict(roh.get("schwellen", {}))
        self.geheim = []
        for r in roh.get("argumente_entfernen_regex", []):
            if r.startswith("_info"):
                continue
            self.geheim.append(re.compile(r))

        # Signale für Computer Use
        self.cu_es_signale = []   # (agentname, signalname, signing_id)
        self.cu_log_signale = []  # (agentname, signalname, praedikat)
        self.cu_exec_signale = []  # (agentname, signalname, programm_regex)
        for p in self.agenten:
            if not p["cu"]:
                continue
            for s in p["cu"].get("signale", []):
                if not s.get("aktiv"):
                    continue
                if s.get("art") == "es_prozess":
                    self.cu_es_signale.append((p["name"], s.get("name", "es"), s.get("signing_id")))
                elif s.get("art") == "es_exec" and s.get("programm_regex"):
                    self.cu_exec_signale.append((p["name"], s.get("name", "exec"), re.compile(s["programm_regex"])))
                elif s.get("art") == "unified_log":
                    self.cu_log_signale.append((p["name"], s.get("name", "log"), s.get("praedikat")))
        self.cu_signal_bytes = [s[2].encode() for s in self.cu_es_signale if s[2]]

    def erweitern(self, p):
        p = nfc(p)
        if p.startswith("~/") or p == "~":
            return self.home + p[1:]
        return p

    def kurz(self, p):
        """Pfad für lesbare Zeilen: /Users/<name> -> ~"""
        if p is None:
            return ""
        if p == self.home or p.startswith(self.home + "/"):
            return "~" + p[len(self.home):]
        return p

    @staticmethod
    def unter(pfad, praefixe):
        if not pfad:
            return False
        pfad = nfc(pfad)
        for h in praefixe:
            if h.endswith("/"):
                if pfad.startswith(h) or pfad + "/" == h:
                    return True
            elif pfad == h or pfad.startswith(h):
                return True
        return False

    def heikel_bereich(self, pfad):
        """Eintrag aus heikle_pfade, unter den der Pfad fällt, sonst None."""
        if not pfad:
            return None
        pfad = nfc(pfad)
        for h in self.heikel:
            if h.endswith("/"):
                if pfad.startswith(h) or pfad + "/" == h:
                    return h
            elif pfad == h:
                return h
        return None

    def ist_heikel(self, pfad):
        return self.heikel_bereich(pfad) is not None

    def ist_tmp(self, pfad):
        return any(r.search(pfad) for r in self.tmp_allgemein)

    def entfernen(self, text):
        def ersetzen(m):
            d = m.groupdict()
            return (d.get("v") or "") + "[ENTFERNT]" + (d.get("n") or "")
        for r in self.geheim:
            text = r.sub(ersetzen, text)
        return text


# --------------------------------------------------------------------------
# Prozessbaum (nur im Speicher)
# --------------------------------------------------------------------------

class Prozessbaum(object):
    def __init__(self, nachschlagen):
        self.k = {}
        self.nachschlagen = nachschlagen
        self.versionswechsel = 0  # 2c-3: andere pidversion ohne fork/exec (auch fehlgeschlagener exec)
        self.prozess_ersetzt = 0  # 2c-4: davon als anderer Prozess behandelt (Programm oder Eltern weichen ab)

    def _neu(self, pid, ppid, exe, sid, tid, jetzt, pv=None, op=None):
        par = self.k.get(ppid)
        # sp/sx: Elternprozess beim Start (bleibt, wenn der Prozess später an launchd fällt)
        # sa: Agent des Elternprozesses beim Start (setzt der Daemon), rp: responsible pid
        n = {"ppid": ppid, "exe": exe or "", "sid": sid, "tid": tid,
             "agent": None, "args": "", "t": jetzt, "sp": ppid,
             "sx": par["exe"] if par is not None else "", "sa": None, "rp": None, "pv": pv,
             "op": op if op is not None else ppid}
        if par is not None and par["agent"]:
            n["agent"] = par["agent"]
        self.k[pid] = n
        return n

    def merke(self, i, jetzt):
        pid = i["pid"]
        if pid is None:
            return None
        n = self.k.get(pid)
        pv = i.get("pv")
        if n is not None and pv is not None and n.get("pv") is not None and pv != n["pv"]:
            # 2c-3: gleiche pid, andere Version, ohne dass fork oder exec gesehen wurde.
            # 2c-4: Auch ein fehlgeschlagener oder abgelehnter exec erhöht die Version, ohne Ereignis (Apple-Forum
            # 759939). Darum nur dann ein anderer Prozess, wenn auch Programm oder Elternprozess abweichen.
            self.versionswechsel += 1
            anderes_prog = bool(i["x"]) and bool(n["exe"]) and i["x"] != n["exe"]
            if i.get("op") is not None and n.get("op") is not None:
                # 2c-5: original_ppid ändert sich beim Reparenting nicht (Apple: es_process_t.original_ppid)
                anderer_elter = i["op"] != n["op"]
            else:
                anderer_elter = i["pp"] is not None and n["ppid"] is not None and i["pp"] != n["ppid"]
            if anderes_prog or anderer_elter:
                self.prozess_ersetzt += 1
                del self.k[pid]
                n = None
        if n is None:
            return self._neu(pid, i["pp"], i["x"], i["sid"], i["tid"], jetzt, pv, i.get("op"))
        if pv is not None:
            n["pv"] = pv
        if i["x"] and n["exe"] != i["x"]:
            n["exe"], n["sid"], n["tid"] = i["x"], i["sid"], i["tid"]
        if i["pp"] is not None:
            n["ppid"] = i["pp"]
        if i.get("rp"):
            n["rp"] = i["rp"]
        n["t"] = jetzt
        return n

    def fork(self, kind, jetzt):
        """Kind ersetzt einen alten Eintrag mit gleicher pid und erbt das Agenten-Label."""
        pid = kind["pid"]
        if pid is None:
            return None
        self.k.pop(pid, None)
        return self._neu(pid, kind["pp"], kind["x"], kind["sid"], kind["tid"], jetzt, kind.get("pv"), kind.get("op"))

    def exec(self, vorher, ziel, args, jetzt):
        n = self.merke(vorher, jetzt)
        if n is None:
            return None
        n["exe"], n["sid"], n["tid"] = ziel["x"], ziel["sid"], ziel["tid"]
        n["args"] = args
        if ziel.get("pv") is not None:
            n["pv"] = ziel["pv"]  # exec erhöht die Version (gemessen in den Aufnahmen)
        return n

    def exit(self, pid):
        self.k.pop(pid, None)

    def exe_von(self, pid):
        n = self.k.get(pid)
        if n is not None and n["exe"]:
            return n["exe"]
        e = self.nachschlagen(pid)
        if e:
            if n is None:
                self.k[pid] = {"ppid": None, "exe": e, "sid": None, "tid": None,
                               "agent": None, "args": "", "t": 0, "sp": None, "sx": "", "sa": None, "rp": None}
            else:
                n["exe"] = e
        return e or ""

    def agent_von(self, pid):
        schritte = 0
        while pid and pid > 1 and schritte < 64:
            n = self.k.get(pid)
            if n is None:
                return None
            if n["agent"]:
                return n["agent"]
            pid = n["ppid"]
            schritte += 1
        return None

    def aufraeumen(self, lebt):
        for pid in list(self.k.keys()):
            if not lebt(pid):
                del self.k[pid]


# --------------------------------------------------------------------------
# Rohprotokoll mit Hash-Kette, täglicher Rotation und gzip
# --------------------------------------------------------------------------

class Roh(object):
    def __init__(self, ordner, zustand_pfad, live):
        self.ordner = ordner
        self.zustand_pfad = zustand_pfad
        self.live = live
        self.f = None
        self.datum = None
        self.h = "0" * 64
        self.meldungen = []
        self.bytes_heute = 0
        self.letzter_eintrag = None  # 2c-3: letzte vollständige Zeile vor dem Start (für die Ausfallzeit)
        self.datum_min = None        # 2c-15: Datum der jüngsten Rohdatei; die Kette läuft nie in eine ältere zurück
        mache_ordner(ordner, live)
        self._letzten_hash_laden()

    def _dateien(self):
        try:
            namen = os.listdir(self.ordner)
        except OSError:
            return []
        return sorted(n for n in namen if ROH_NAME_RE.match(n))

    def _zeilen_lesen(self, name):
        """Alle Zeilen einer Rohdatei als bytes (gz oder offen)."""
        pfad = os.path.join(self.ordner, name)
        if name.endswith(".gz"):
            with gzip.open(pfad, "rb") as f:
                return f.read().split(b"\n")
        with open(pfad, "rb") as f:
            return f.read().split(b"\n")

    def _letzten_hash_laden(self):
        dateien = self._dateien()
        hashes = []      # Hashes der letzten Datei, in Reihenfolge
        halb = None      # M4: unvollständige letzte Zeile (Absturz, Stromausfall)
        kopf_vorher = None  # 2c-4: letzter Hash der Vordatei (steht in der Kopfzeile)
        if dateien:
            self.datum_min = ROH_NAME_RE.match(dateien[-1]).group(1)
            if dateien[-1].endswith(".gz"):
                # 2c-16 (Antigravity 2.2): gepackte Datei nie wieder öffnen, sonst lägen <datum>.jsonl und
                # <datum>.jsonl.gz nebeneinander und die Prüfung läse sie in falscher Reihenfolge
                t = time.mktime(time.strptime(self.datum_min + " 12:00", "%Y-%m-%d %H:%M")) + 86400
                self.datum_min = time.strftime("%Y-%m-%d", time.localtime(t))
            try:
                zeilen = self._zeilen_lesen(dateien[-1])
            except Exception as e:
                zeilen = []
                self.meldungen.append(("WARNUNG", "Rohprotokoll nicht lesbar: %s (%s)" % (dateien[-1], e)))
            # nach split steht am Ende b"" wenn die Datei mit \n endet; sonst ist das letzte Stück halb geschrieben
            if zeilen and zeilen[-1].strip():
                halb = zeilen[-1]
            for z in zeilen[:-1] if halb is not None else zeilen:
                if not z.strip():
                    continue
                try:
                    rec = json.loads(z.decode("utf-8"))
                    hashes.append(rec["h"])
                    self.letzter_eintrag = rec
                    if rec.get("e") == "kopf":
                        kopf_vorher = rec.get("vorher")
                except Exception:
                    pass
            if halb is not None:
                try:
                    hashes.append(json.loads(halb.decode("utf-8"))["h"])
                    halb = None  # vollständige Zeile, nur der Zeilenumbruch fehlt
                    self._abschliessen(dateien[-1], None)
                except Exception:
                    pass
        if hashes:
            self.h = hashes[-1]
        if halb is not None and not dateien[-1].endswith(".gz"):
            self._abschliessen(dateien[-1], halb)
            self.meldungen.append(("HINWEIS", "Letzte Rohzeile in %s war unvollständig (%d Bytes, Daemon "
                                   "unsauber beendet?). Als «abbruch» vermerkt, Kette läuft weiter."
                                   % (dateien[-1], len(halb))))
        z = lade_json(self.zustand_pfad)
        if z.get("h") and z["h"] != self.h:
            if z["h"] in hashes or (kopf_vorher and z["h"] == kopf_vorher):
                # M4: Zustand wird nur jede Minute gesichert. Liegt er weiter vorne in derselben Kette,
                # wurde der Daemon nicht sauber beendet; das Protokoll ist nicht verändert.
                # 2c-4: Absturz kurz nach Mitternacht: der gesicherte Hash ist der letzte der Vordatei und steht
                # hier nur als «vorher» in der Kopfzeile.
                hinter = len(hashes) - 1 - hashes.index(z["h"]) if z["h"] in hashes else len(hashes)
                self.meldungen.append(("HINWEIS", "Daemon wurde nicht sauber beendet (Absturz, Stromausfall?): "
                                       "%d Rohzeilen nach dem letzten gesicherten Zustand, Kette intakt." % hinter))
            else:
                self.meldungen.append(("WARNUNG", "Hash im Zustand (%s…) fehlt in der letzten Rohdatei (%s…). "
                                       "Rohprotokoll verändert oder Zustand veraltet." % (z["h"][:12], self.h[:12])))

    def _abschliessen(self, name, halb):
        """M4: Zeilenumbruch ergänzen und (bei halber Zeile) einen Eintrag «abbruch» anhängen."""
        pfad = os.path.join(self.ordner, name)
        with open(pfad, "a", encoding="utf-8") as f:
            f.write("\n")
            if halb is not None:
                rec = {"e": "abbruch", "bytes": len(halb), "sha": hashlib.sha256(halb).hexdigest(),
                       "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "v": VERSION}
                f.write(self._zeile(rec))

    def _wechsel(self, datum):
        if self.f:
            self.f.flush()
            os.fsync(self.f.fileno())
            self.f.close()
        pfad = os.path.join(self.ordner, datum + ".jsonl")
        neu = not os.path.exists(pfad) or os.path.getsize(pfad) == 0
        self.f = oeffne_anhang(pfad, self.live)
        self.datum = datum
        self.bytes_heute = os.path.getsize(pfad)
        if neu:
            self._schreibe_roh({"e": "kopf", "datei": datum + ".jsonl", "vorher": self.h, "v": VERSION})
        self.packen()

    def packen(self):
        """Rohdateien, die älter als gestern sind, mit gzip packen."""
        if not self.datum:
            return
        grenze = self.datum_minus_1()
        for n in self._dateien():
            m = ROH_NAME_RE.match(n)
            if m.group(2) or m.group(1) >= grenze:
                continue
            quelle = os.path.join(self.ordner, n)
            ziel = quelle + ".gz"
            tmp = ziel + ".tmp"
            with open(quelle, "rb") as fi, gzip.open(tmp, "wb", compresslevel=9) as fo:
                while True:
                    block = fi.read(1 << 20)
                    if not block:
                        break
                    fo.write(block)
            rechte(tmp, self.live)
            os.rename(tmp, ziel)
            os.unlink(quelle)

    def datum_minus_1(self):
        t = time.mktime(time.strptime(self.datum + " 12:00", "%Y-%m-%d %H:%M")) - 86400
        return time.strftime("%Y-%m-%d", time.localtime(t))

    def _zeile(self, rec):
        rumpf = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        self.h = hashlib.sha256((self.h + rumpf).encode("utf-8")).hexdigest()
        return rumpf[:-1] + ',"h":"' + self.h + '"}\n'

    def _schreibe_roh(self, rec):
        zeile = self._zeile(rec)
        self.f.write(zeile)
        self.bytes_heute += len(zeile.encode("utf-8"))

    def schreibe(self, rec, ts):
        d = datum_lokal(ts)
        # 2c-15 (Antigravity 3.1, 4.1): Ein Eintrag mit älterem Datum (zsh-Befehl über Mitternacht, Uhr zurück)
        # kommt in die aktuelle Datei; «t» behält seine Zeit. Sonst würde die Vortagesdatei wieder geöffnet und
        # die Hash-Kette bräche.
        grenze = self.datum or self.datum_min
        if grenze and d < grenze:
            d = grenze
        if d != self.datum:
            self._wechsel(d)
        rec = {k: v for k, v in rec.items() if v is not None}
        if "t" not in rec:
            rec["t"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
        self._schreibe_roh(rec)

    def sichern(self):
        if self.f:
            self.f.flush()
            try:
                os.fsync(self.f.fileno())
            except OSError:
                pass
        schreibe_json_atomar(self.zustand_pfad, {"h": self.h, "datum": self.datum,
                                                 "zeit": int(time.time()), "v": VERSION}, self.live)

    def schliessen(self):
        self.sichern()
        if self.f:
            self.f.close()
            self.f = None


# --------------------------------------------------------------------------
# Lesbare Protokolle
# --------------------------------------------------------------------------

class Lesbar(object):
    """Zeitnahe Zeilen (system, terminal, Warnungen) sofort, Agentenzeilen pro Minute zusammengefasst."""

    def __init__(self, ordner, konf, live):
        self.o = ordner
        self.k = konf
        self.live = live
        self.puffer = collections.OrderedDict()
        self.tmp = {}
        self.minute = None
        self.verworfen = 0  # 2c-16: Einträge, die wegen dauerhaft scheiternden Schreibens verworfen wurden
        s = konf.schwellen
        self.sammel_ab = int(s.get("sammelzeile_ab_dateien_pro_ordner_und_minute", 20))
        for unter in ("agenten", "terminal", "hintergrund", "system", "roh"):
            mache_ordner(os.path.join(ordner, unter), live)

    # --- Format ---
    def zeile(self, ts, stufe, agent, quelle, aktion, ziel, ident):
        return " | ".join([zeit_lokal(ts), stufe, feld(agent), feld(quelle), feld(aktion),
                           feld(ziel), feld(ident)]) + "\n"

    def _anhaengen(self, relpfad, text):
        pfad = os.path.join(self.o, relpfad)
        mache_ordner(os.path.dirname(pfad), self.live)
        with oeffne_anhang(pfad, self.live) as f:
            f.write(text)

    # --- sofort geschriebene Zeilen ---
    def warnung(self, ts, agent, quelle, aktion, ziel, ident):
        z = self.zeile(ts, "WARNUNG", agent, quelle, aktion, ziel, ident)
        self._anhaengen("WARNUNGEN.log", z)
        self._anhaengen("system/%s.log" % datum_lokal(ts), z)

    def system(self, ts, stufe, aktion, ziel="", ident="", agent="KIAudit", quelle="Daemon"):
        if stufe == "WARNUNG":
            return self.warnung(ts, agent, quelle, aktion, ziel, ident)
        self._anhaengen("system/%s.log" % datum_lokal(ts),
                        self.zeile(ts, stufe, agent, quelle, aktion, ziel, ident))

    def terminal(self, ts, stufe, agent, quelle, aktion, ziel, ident):
        self._anhaengen("terminal/%s.log" % datum_lokal(ts),
                        self.zeile(ts, stufe, agent, quelle, aktion, ziel, ident))

    def hintergrund(self, ts, stufe, agent, quelle, aktion, ziel, ident):
        z = self.zeile(ts, stufe, agent, quelle, aktion, ziel, ident)
        self._anhaengen("hintergrund/verlauf.log", z)
        if stufe == "WARNUNG":
            self._anhaengen("WARNUNGEN.log", z)

    # --- Agentenpuffer ---
    def _eintrag(self, ts, log, agent, quelle, aktion, ziel, seq, stufe, art, zusatz=None):
        return {"ts": ts, "log": log, "agent": agent, "quelle": quelle, "aktion": aktion,
                "ziel": ziel, "s0": seq, "s1": seq, "n": 1, "stufe": stufe, "art": art,
                "zusatz": zusatz}

    def _staerker(self, a, b):
        return a if STUFEN.get(a, 0) >= STUFEN.get(b, 0) else b

    def _neue_minute(self, ts):
        """2c-15 (Antigravity 2.1, 4.4): Gehört ein Eintrag schon zur nächsten Minute, zuerst die alte Minute
        ausgeben. Sonst landet er bei der alten Minute und spaltet die Sammelzeile der neuen."""
        if ts is not None and self.minute is None:
            self.minute = minute_von(ts)  # 2c-16 (Antigravity 2b-1)
        if self.minute is not None and ts is not None and minute_von(ts) > self.minute:
            try:
                self.takt(ts)
            except OSError:
                pass  # Einträge bleiben im Puffer (R27), der neue Eintrag geht nicht verloren

    def datei(self, ts, log, agent, quelle, aktion, ziel, seq, stufe="INFO", zusatz=None):
        self._neue_minute(ts)
        key = (log, agent, ziel)
        e = self.puffer.get(key)
        if e is None:
            self.puffer[key] = self._eintrag(ts, log, agent, quelle, aktion, ziel, seq, stufe, "datei", zusatz)
            return
        e["n"] += 1
        e["s1"] = seq
        e["stufe"] = self._staerker(e["stufe"], stufe)
        if zusatz and not e["zusatz"]:
            e["zusatz"] = zusatz
        alt = e["aktion"]
        if aktion == alt:
            return
        if aktion == "geändert" and alt in ("angelegt", "heruntergeladen", "überschrieben", "kopiert"):
            return
        if aktion == "gelöscht":
            e["aktion"] = alt + ", dann gelöscht" if "gelöscht" not in alt else alt
            return
        if alt == "angelegt" and aktion in ("heruntergeladen", "überschrieben"):
            e["aktion"] = "heruntergeladen" if aktion == "heruntergeladen" else "angelegt"
            return
        e["aktion"] = aktion

    def umbenennen(self, ts, log, agent, quelle, quelle_pfad, ziel_pfad, ueberschreibt, seq, stufe,
                   aktion="umbenannt"):
        self._neue_minute(ts)
        alt = self.puffer.pop((log, agent, quelle_pfad), None)
        platzhalter = self.puffer.get((log, agent, ziel_pfad))
        zusatz = "überschreibt bestehende Datei" if ueberschreibt else None
        if platzhalter is not None and platzhalter["aktion"] == "angelegt":
            # Ziel wurde in dieser Minute leer angelegt (z.B. Download-Platzhalter): kein Überschreiben
            self.puffer.pop((log, agent, ziel_pfad))
            zusatz = None
        if alt is not None and alt["aktion"] in ("angelegt", "heruntergeladen", "überschrieben", "kopiert"):
            alt["ziel"] = ziel_pfad
            alt["s1"] = seq
            if os.path.dirname(quelle_pfad) == os.path.dirname(ziel_pfad):
                vorher = "zuerst als " + os.path.basename(quelle_pfad)
            else:
                vorher = "zuerst als " + self.k.kurz(quelle_pfad)
            alt["zusatz"] = ", ".join(x for x in (alt["zusatz"], vorher, zusatz) if x)
            alt["stufe"] = self._staerker(alt["stufe"], stufe)
            self.puffer[(log, agent, ziel_pfad)] = alt
            return
        if alt is not None:
            self.puffer[(log, agent, quelle_pfad)] = alt
        self.puffer[(log, agent, quelle_pfad + "\x00" + ziel_pfad)] = self._eintrag(
            ts, log, agent, quelle, aktion, quelle_pfad + " → " + ziel_pfad, seq, stufe, "datei", zusatz)

    def programmstart(self, ts, log, agent, quelle, befehl, prog, seq, stufe="INFO"):
        self._neue_minute(ts)
        self.puffer[(log, agent, "\x01exec", seq)] = self._eintrag(
            ts, log, agent, quelle, "gestartet", befehl, seq, stufe, "exec:" + prog)

    def notiz(self, ts, log, agent, quelle, aktion, ziel, seq, stufe="INFO"):
        self._neue_minute(ts)
        self.puffer[(log, agent, "\x02notiz", seq, aktion)] = self._eintrag(
            ts, log, agent, quelle, aktion, ziel, seq, stufe, "notiz")

    # --- Temp-Dateien (atomares Schreiben) ---
    def tmp_merken(self, ts, log, agent, quelle, pfad, seq, stufe):
        t = self.tmp.get(pfad)
        if t is None:
            self.tmp[pfad] = {"ts": ts, "log": log, "agent": agent, "quelle": quelle, "seq": seq, "stufe": stufe}
        else:
            t["stufe"] = self._staerker(t["stufe"], stufe)

    def tmp_weg(self, pfad):
        return self.tmp.pop(pfad, None)

    # --- Ausgabe ---
    def takt(self, ts, erzwingen=False):
        m = minute_von(ts)
        if self.minute is None:
            self.minute = m
        # 2c-15: die Minute läuft nur vorwärts. 2c-16 (Antigravity 2.1): ausser die Uhr wurde deutlich
        # zurückgestellt; sonst bliebe der Puffer stehen, bis die alte Zeit wieder erreicht ist.
        if not erzwingen and self.minute - UHR_ZURUECK // 60 <= m <= self.minute:
            return
        self.minute = m
        # Temp-Dateien, die liegen bleiben, als normale Dateien melden
        for pfad in list(self.tmp.keys()):
            t = self.tmp[pfad]
            if erzwingen or ts - t["ts"] > self.k.tmp_ablauf:
                del self.tmp[pfad]
                self.datei(t["ts"], t["log"], t["agent"], t["quelle"], "angelegt",
                           pfad, t["seq"], t["stufe"], zusatz="Temp-Datei bleibt bestehen")
        self.ausgeben()

    def ausgeben(self):
        if not self.puffer:
            return
        gruppen = collections.OrderedDict()
        for key, e in list(self.puffer.items()):
            if e["art"] == "datei":
                ordner = os.path.dirname(e["ziel"].split(" → ")[-1])
                g = ("d", e["log"], e["agent"], ordner)
            elif e["art"].startswith("exec:"):
                g = ("x", e["log"], e["agent"], e["art"][5:])
            else:
                g = ("n", id(e))
            gruppen.setdefault(g, []).append((key, e))
        zeilen = []
        for g, paare in gruppen.items():
            liste = [e for _, e in paare]
            if g[0] in ("d", "x") and len(liste) >= self.sammel_ab:
                s0, log, ts, text = self._sammelzeile(g, liste)
                zeilen.append((s0, log, ts, text, [k for k, _ in paare]))
            else:
                for k, e in paare:
                    zeilen.append((e["s0"], e["log"], e["ts"], self._einzelzeile(e), [k]))
        zeilen.sort(key=lambda z: (z[1], z[2], z[0] if z[0] is not None else -1))
        pro_datei = collections.OrderedDict()
        for s0, log, ts, text, keys in zeilen:
            rel = "%s/%s.log" % (log, datum_lokal(ts))
            pro_datei.setdefault(rel, ([], []))
            pro_datei[rel][0].append(text)
            pro_datei[rel][1].extend(keys)
        # 2c-13 (Mistral 2.2): Einträge erst nach erfolgreichem Schreiben aus dem Puffer nehmen. Schlägt eine
        # Datei fehl, bleiben ihre Einträge (und die der folgenden Dateien) für den nächsten Versuch erhalten.
        try:
            for rel, (texte, keys) in pro_datei.items():
                self._anhaengen(rel, "".join(texte))
                for k in keys:
                    self.puffer.pop(k, None)
        except OSError:
            # 2c-16 (Antigravity 4.2): erst verwerfen, wenn das Schreiben scheitert (z.B. Platte voll), nicht schon
            # wegen der Menge. Vorher verschwanden über 50'000 Dateien einer Minute still aus dem Agentenprotokoll.
            if len(self.puffer) > 50000:
                self.verworfen += len(self.puffer)
                self.puffer.clear()
            raise

    def _ident(self, s0, s1):
        if s0 is None:
            return ""
        return "#%d" % s0 if s0 == s1 or s1 is None else "#%d–%d" % (s0, s1)

    def _einzelzeile(self, e):
        aktion = e["aktion"]
        if e["n"] > 1 and e["art"] == "datei" and e["aktion"].startswith("geändert"):
            aktion += " (%d×)" % e["n"]
        if e["zusatz"]:
            aktion += " (%s)" % e["zusatz"]
        ziel = " → ".join(self.k.kurz(t) for t in e["ziel"].split(" → ")) if e["art"] == "datei" else e["ziel"]
        return self.zeile(e["ts"], e["stufe"], e["agent"], e["quelle"], aktion, ziel, self._ident(e["s0"], e["s1"]))

    def _sammelzeile(self, g, liste):
        # 2c-15 (Antigravity 4.2): Einträge ohne global_seq_num auslassen; sonst TypeError, und der Puffer bliebe
        # (wegen R27) dauerhaft stehen
        s0 = min((e["s0"] for e in liste if e["s0"] is not None), default=None)
        s1 = max((e["s1"] for e in liste if e["s1"] is not None), default=None)
        ts = min(e["ts"] for e in liste)
        stufe = "INFO"
        for e in liste:
            stufe = self._staerker(stufe, e["stufe"])
        quellen = sorted(set(e["quelle"] for e in liste))
        if g[0] == "d":
            zaehler = collections.Counter(e["aktion"] for e in liste)
            teile = ", ".join("%s %d" % (a, n) for a, n in zaehler.most_common())
            aktion = "Sammel: %d Dateien (%s)" % (len(liste), teile)
            ziel = self.k.kurz(g[3]) + "/"
        else:
            aktion = "Sammel: %d× gestartet" % len(liste)
            ziel = g[3]
        e0 = liste[0]
        return (s0, e0["log"], ts, self.zeile(ts, stufe, e0["agent"], ",".join(quellen), aktion, ziel,
                                             self._ident(s0, s1)))


# --------------------------------------------------------------------------
# Datei- und Rechtehilfen
# --------------------------------------------------------------------------

def mache_ordner(pfad, live):
    if not os.path.isdir(pfad):
        os.makedirs(pfad, 0o750, exist_ok=True)
        if live:
            try:
                os.chown(pfad, 0, GRUPPE_ADMIN)
                os.chmod(pfad, 0o750)
            except OSError:
                pass


def rechte(pfad, live):
    if live:
        try:
            os.chown(pfad, 0, GRUPPE_ADMIN)
            os.chmod(pfad, 0o640)
        except OSError:
            pass


def oeffne_anhang(pfad, live):
    neu = not os.path.exists(pfad)
    f = open(pfad, "a", encoding="utf-8")
    if neu:
        rechte(pfad, live)
    return f


def letzte_zeile(pfad):
    with open(pfad, "rb") as f:
        f.seek(0, 2)
        groesse = f.tell()
        block = min(groesse, 65536)
        f.seek(groesse - block)
        daten = f.read()
    zeilen = [z for z in daten.split(b"\n") if z.strip()]
    return zeilen[-1].decode("utf-8") if zeilen else None


def lade_json(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def schreibe_json_atomar(pfad, daten, live):
    mache_ordner(os.path.dirname(pfad), False)
    tmp = pfad + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(daten, f)
        f.flush()
        os.fsync(f.fileno())  # 2c-3
    if live:
        try:
            os.chown(tmp, 0, 0)
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.rename(tmp, pfad)


def ordnergroesse(pfad):
    summe = 0
    for wurzel, _, dateien in os.walk(pfad):
        for d in dateien:
            try:
                summe += os.lstat(os.path.join(wurzel, d)).st_size
            except OSError:
                pass
    return summe


# --------------------------------------------------------------------------
# Kern
# --------------------------------------------------------------------------

class Daemon(object):
    def __init__(self, konf, logs, zustand, live, nachschlagen):
        self.k = konf
        self.live = live
        self.logs = logs
        self.baum = Prozessbaum(nachschlagen)
        self.roh = Roh(os.path.join(logs, "roh"), zustand, live)
        self.les = Lesbar(logs, konf, live)
        self.eigene_pids = set()
        self.letzte_seq = None
        self.ohne_seq = 0                              # M6: Ereignisse ohne global_seq_num in Folge
        self.fehler_stunde = None                      # M3: Begrenzung «Interner Fehler»
        self.fehler_n = 0
        self.jetzt = time.time()
        self.agent_pfade = collections.OrderedDict()   # Pfad -> Agent (zuletzt von Agent geschrieben)
        self.gemeldet = set()                          # (datum, art, schlüssel)
        self.cu_bis = {}                               # Agent -> Ende des Computer-Use-Fensters
        self.cu_laeufer = {}                           # pid des CU-Helfers -> Agent
        self.eigen = collections.Counter()             # (agent, ordner) -> Anzahl Eigenbetrieb pro Minute
        self.eigen_minute = None
        self.masse = {}                                # 2c-15: (agent, löschung?) -> Zeiten der letzten Ereignisse
        self.masse_gemeldet = {}                       # (agent, löschung?) -> Zeit der letzten Warnung
        self.zaehler = collections.Counter()           # Ereignisse pro Typ im 10-Min-Fenster
        self.mittel = {}
        self.statistik = collections.Counter()
        self.letzter_puls = None
        self.letzte_pruefung = None
        self.kennzahlen_live = None        # 2c-2: Funktion für Speicher, CPU, Warteschlange (nur live)
        self.kennzahlen_stunde = None
        # 2b
        self.zsh = Z.ZshAbgleich(self)
        self.inventar = None               # wird in main_live / main_nachspielen gesetzt
        self.zusatz_pfad = os.path.join(os.path.dirname(zustand), "zusatz.json")
        self.zusatz = lade_json(self.zusatz_pfad)
        s = konf.schwellen
        self.w_aend = int(s.get("warnung_aenderungen_pro_agent_und_minute", 500))
        self.w_loesch = int(s.get("warnung_loeschungen_pro_agent_und_minute", 50))
        self.w_gesamt = int(s.get("speicher_gesamt_warnung_mb", 2048)) * 1024 * 1024
        self.w_tag = int(s.get("roh_pro_tag_warnung_mb", 200)) * 1024 * 1024
        self.w_warnungen = int(s.get("warnungen_log_hinweis_mb", 20)) * 1024 * 1024
        self.anstieg_faktor = float(s.get("anstieg_faktor", 10))
        self.anstieg_min = int(s.get("anstieg_mindestens_pro_10min", 2000))
        # 2c-4: Protokollordner gegen Austausch prüfen (live: root). None = keine Prüfung (Nachspielen).
        self.ordner_uid = 0 if live else None
        self.ordner_inode = None

    # ---------- Start / Stopp / Takt ----------
    def start(self, ts, ereignisse, info=""):
        self.jetzt = ts
        self.roh.schreibe({"e": "start", "v": VERSION, "pid": os.getpid(),
                           "ereignisse": ",".join(ereignisse)}, ts)
        self.les.system(ts, "INFO", "Daemon gestartet", "Version %s, %s" % (VERSION, info))
        for stufe, text in self.k.lokal_meldungen:
            self.meldung(ts, stufe, text, self.k.kurz(self.k.lokal_pfad), quelle="Konfiguration")
        for stufe, text in self.roh.meldungen:
            self.les.system(ts, stufe, text)
            self.roh.schreibe({"e": "meldung", "stufe": stufe, "text": text}, ts)
        self.ausfall_melden(ts)
        self.ordner_pruefen(ts)

    def ordner_pruefen(self, ts):
        """2c-4 (Review 3): Der Daemon schreibt als root nach Pfad. Ist der Protokollordner ein Symlink, gehört
        er nicht root, wurde er ausgetauscht oder ist der Elternordner für andere beschreibbar, könnte ein
        anderer Prozess die Schreibvorgänge umlenken. Kein Umbau auf dir_fd: nur prüfen und warnen.
        Unter macOS ist /Library/Logs root:wheel 755, der Fall tritt dort ohne root nicht auf."""
        if self.ordner_uid is None:
            return
        heute = datum_lokal(ts)
        probleme = []
        try:
            st = os.lstat(self.logs)
        except OSError:
            st = None
            probleme.append("fehlt")
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                probleme.append("ist ein Symlink")
            elif not stat.S_ISDIR(st.st_mode):
                probleme.append("ist kein Ordner")
            if st.st_uid != self.ordner_uid:
                probleme.append("gehört uid %d" % st.st_uid)
            if st.st_mode & 0o022:
                probleme.append("für Gruppe oder andere beschreibbar")
            if self.ordner_inode is None:
                self.ordner_inode = (st.st_dev, st.st_ino)
            elif (st.st_dev, st.st_ino) != self.ordner_inode:
                probleme.append("wurde seit dem Start ersetzt")
        eltern = os.path.dirname(os.path.abspath(self.logs).rstrip("/")) or "/"
        try:
            se = os.lstat(eltern)
            if se.st_uid not in (0, self.ordner_uid) or se.st_mode & 0o022:
                probleme.append("Elternordner %s gehört uid %d, Rechte %o" % (eltern, se.st_uid, se.st_mode & 0o7777))
        except OSError:
            pass
        if probleme and self.einmal(heute, "ordner", "logs"):
            self.meldung(ts, "WARNUNG", "Protokollordner unsicher: " + ", ".join(probleme), self.logs)

    def ausfall_melden(self, ts):
        """2c-3: Wie lange lief KIAudit nicht? Abstand zur letzten Rohzeile vor dem Start.

        Nach einem sauberen Stopp (Mac ausgeschaltet, Daemon angehalten) INFO, sonst HINWEIS. Der Ruhezustand ist
        hier nicht betroffen: Dabei läuft der Daemon weiter und startet nicht neu."""
        rec = self.roh.letzter_eintrag
        if not rec:
            return
        t0 = es_zeit(rec.get("t", ""))
        if t0 is None:
            return
        if ts - t0 < -AUSFALL_AB:
            # 2c-4: letzte Rohzeile liegt in der Zukunft: Uhr zurückgestellt; die Dauer ist nicht bestimmbar
            self.roh.schreibe({"e": "ausfall", "von": rec.get("t"), "uhr": "zurueck"}, ts)
            self.les.system(ts, "HINWEIS", "Überwachung unterbrochen: Dauer unbekannt (Uhr zurückgestellt? "
                            "letzte Rohzeile %d Min. in der Zukunft)" % int((t0 - ts) // 60),
                            "letzte Rohzeile " + zeit_lokal(t0))
            return
        if ts - t0 < AUSFALL_AB:
            return
        minuten = int((ts - t0) // 60)
        sauber = rec.get("e") == "stopp"
        self.roh.schreibe({"e": "ausfall", "von": rec.get("t"), "min": minuten, "sauber": sauber}, ts)
        if sauber:
            text = "Überwachung unterbrochen: %s nicht aktiv (Daemon gestoppt oder Mac aus)" % dauer_text(minuten)
        else:
            text = "Überwachung unterbrochen: %s nicht aktiv (nicht sauber beendet)" % dauer_text(minuten)
        self.les.system(ts, "INFO" if sauber else "HINWEIS", text, "seit " + zeit_lokal(t0))

    def stopp(self, ts, grund):
        self.zsh.takt(ts, ende=True)
        self.les.takt(ts, erzwingen=True)
        self.eigen_ausgeben(ts)
        self.roh.schreibe({"e": "stopp", "grund": grund, "statistik": dict(self.statistik)}, ts)
        self.les.system(ts, "HINWEIS", "Daemon beendet", grund)
        self.roh.schliessen()

    def takt(self, ts):
        if ts is None:
            return
        self.jetzt = ts
        self.les.takt(ts)
        m = minute_von(ts)
        if self.eigen_minute is None:
            self.eigen_minute = m
        if m != self.eigen_minute:
            self.eigen_minute = m
            self.eigen_ausgeben(ts)
        if self.letzter_puls is None:
            self.letzter_puls = ts
        if ts - self.letzter_puls >= 60 or ts < self.letzter_puls - UHR_ZURUECK:  # 2c-16 (Antigravity 2.1)
            self.letzter_puls = ts
            self.roh.schreibe({"e": "puls", "seq": self.letzte_seq,
                               "n": self.statistik["gelesen"], "k": self.statistik["behalten"]}, ts)
            self.roh.sichern()
        # Computer-Use-Fenster ablaufen lassen
        for agent, bis in list(self.cu_bis.items()):
            if ts > bis:
                del self.cu_bis[agent]
                self.les.system(ts, "INFO", "Computer-Use-Fenster beendet", agent, agent=agent, quelle="Computer Use")
                self.roh.schreibe({"e": "cu", "a": agent, "aktiv": False}, ts)
        if self.letzte_pruefung is None:
            self.letzte_pruefung = ts
        if ts - self.letzte_pruefung >= 600 or ts < self.letzte_pruefung - UHR_ZURUECK:
            self.letzte_pruefung = ts
            self.pruefen(ts)
        # 2b
        self.zsh.takt(ts)
        heute = datum_lokal(ts)
        if self.zusatz.get("aufbewahrung") != heute:
            self.zusatz["aufbewahrung"] = heute
            self.zusatz_sichern()
            try:
                Z.aufbewahrung(self, ts)
            except Exception as e:
                self.meldung(ts, "WARNUNG", "Aufbewahrung fehlgeschlagen: %r" % (e,))
        self.bericht_pruefen(ts)

    def zusatz_sichern(self):
        schreibe_json_atomar(self.zusatz_pfad, self.zusatz, self.live)

    def bericht_pruefen(self, ts):
        """Tagesbericht einmal pro Tag ab der eingestellten Uhrzeit (auch nachgeholt, wenn der Mac schlief)."""
        c = self.k.daten.get("tagesbericht", {})
        if not c.get("aktiv", True):
            return
        heute = datum_lokal(ts)
        if self.zusatz.get("bericht") == heute:
            return
        hh, mm = [int(x) for x in str(c.get("uhrzeit", "20:00")).split(":")]
        lt = time.localtime(ts)
        if (lt.tm_hour, lt.tm_min) < (hh, mm):
            return
        bis = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))
        von = self.zusatz.get("bericht_bis") or bis - 86400
        von = max(von, bis - 7 * 86400)
        self.les.ausgeben()
        self.zusatz["bericht"] = heute
        self.zusatz_sichern()
        try:
            text, aktiv, kurz = Z.tagesbericht(self.logs, von, bis)
        except Exception as e:
            self.meldung(ts, "WARNUNG", "Tagesbericht fehlgeschlagen: %r" % (e,))
            return
        if not aktiv and not c.get("auch_ohne_aktivitaet", False):
            # 2c-16 (Antigravity 3.3): Zeitraum nicht abschliessen. Warnungen und Inventar-Änderungen eines Tages
            # ohne Agenten kommen so in den nächsten Bericht (höchstens 7 Tage zurück).
            self.les.system(ts, "INFO", "Kein Tagesbericht", "keine Agenten-Aktivität seit %s" % zeit_lokal(von))
            return
        self.zusatz["bericht_bis"] = bis
        self.zusatz_sichern()
        ordner = os.path.join(self.logs, "tagesbericht")
        mache_ordner(ordner, self.live)
        pfad = os.path.join(ordner, heute + ".md")
        Z.schreibe_text_atomar(pfad, text, self.live)
        self.roh.schreibe({"e": "tagesbericht", "datei": heute + ".md", "aktiv": aktiv,
                           "sha": Z.sha(text.encode("utf-8"))}, ts)
        self.les.system(ts, "INFO", "Tagesbericht erstellt", kurz, "tagesbericht/%s.md" % heute)

    def vorfahren(self, pid, tiefe=8):
        aus = []
        n = self.baum.k.get(pid)
        vor = n["ppid"] if n else None
        while vor and vor > 1 and len(aus) < tiefe:
            aus.append(vor)
            v = self.baum.k.get(vor)
            if v is None:
                break
            vor = v["ppid"]
        return tuple(aus)

    def pruefen(self, ts):
        """Speicherwächter und Anstiegserkennung, alle 10 Minuten."""
        heute = datum_lokal(ts)
        self.ordner_pruefen(ts)
        gesamt = ordnergroesse(self.logs)
        if gesamt > self.w_gesamt and self.einmal(heute, "speicher", "gesamt"):
            self.meldung(ts, "WARNUNG", "Speicher: KIAudit belegt %d MB (Grenze %d MB)"
                         % (gesamt // 1048576, self.w_gesamt // 1048576), self.logs)
        if self.roh.bytes_heute > self.w_tag and self.einmal(heute, "speicher", "tag"):
            self.meldung(ts, "WARNUNG", "Speicher: Rohprotokoll heute %d MB (Grenze %d MB)"
                         % (self.roh.bytes_heute // 1048576, self.w_tag // 1048576), "roh/%s.jsonl" % heute)
        # 2c-3: WARNUNGEN.log wird nie gekürzt; wird sie gross, ist sie kaum noch lesbar
        try:
            w = os.path.getsize(os.path.join(self.logs, "WARNUNGEN.log"))
        except OSError:
            w = 0
        if w > self.w_warnungen and self.einmal(heute, "speicher", "warnungen"):
            self.meldung(ts, "HINWEIS", "WARNUNGEN.log ist %d MB gross (Hinweis ab %d MB). Alte Einträge von Hand "
                         "archivieren." % (w // 1048576, self.w_warnungen // 1048576), "WARNUNGEN.log")
        for typ, n in self.zaehler.items():
            m = self.mittel.get(typ)
            if m is not None and n > self.anstieg_min and n > self.anstieg_faktor * max(m, 1.0) \
                    and self.einmal(heute, "anstieg", typ):
                self.meldung(ts, "HINWEIS", "Starker Anstieg bei Ereignistyp %s: %d in 10 Min. (sonst ≈ %d)"
                             % (typ, n, int(m)), typ)
            self.mittel[typ] = n if m is None else 0.8 * m + 0.2 * n
        for typ in list(self.mittel.keys()):
            if typ not in self.zaehler:
                self.mittel[typ] *= 0.8
        if self.live:
            self.baum.aufraeumen(lebt)
            self.cu_aufraeumen(ts, lebt)
        self.kennzahlen(ts)
        self.zaehler.clear()

    def kennzahlen(self, ts):
        """2c-2 (Review, Dauerbetrieb): Messwerte alle 10 Minuten ins Rohprotokoll, einmal pro Stunde ins
        Systemprotokoll. Grundlage für den Probebetrieb (Speicher, Last, Lücken)."""
        k = {"e": "kennzahlen", "ereignisse_10min": sum(self.zaehler.values()),
             "gelesen": self.statistik["gelesen"], "behalten": self.statistik["behalten"],
             "luecke_ereignisse": self.statistik["luecke_ereignisse"], "baum": len(self.baum.k),
             "agent_pfade": len(self.agent_pfade), "versionswechsel": self.baum.versionswechsel,
             "prozess_ersetzt": self.baum.prozess_ersetzt, "zsh_offen": len(self.zsh.offen), "zsh_es": len(self.zsh.es)}
        if self.kennzahlen_live is not None:
            try:
                k.update(self.kennzahlen_live())
            except Exception:
                pass
        self.roh.schreibe(k, ts)
        stunde = zeit_lokal(ts)[:13]
        if stunde != self.kennzahlen_stunde:
            self.kennzahlen_stunde = stunde
            teile = ["%s %s" % (n, k[n]) for n in ("ereignisse_10min", "baum", "luecke_ereignisse",
                                                   "rss_max_mb", "cpu_s", "warteschlange") if n in k]
            self.les.system(ts, "INFO", "Kennzahlen", ", ".join(teile), quelle="Kennzahlen")

    def meldung(self, ts, stufe, text, ziel="", agent="KIAudit", quelle="Daemon", ident=""):
        self.les.system(ts, stufe, text, ziel, ident, agent=agent, quelle=quelle)
        self.roh.schreibe({"e": "meldung", "stufe": stufe, "text": text, "ziel": ziel, "a": agent}, ts)

    def einmal(self, datum, art, schluessel):
        k = (datum, art, schluessel)
        if k in self.gemeldet:
            return False
        if len(self.gemeldet) > 10000:
            self.gemeldet = set(x for x in self.gemeldet if x[0] == datum)
        self.gemeldet.add(k)
        return True

    def interner_fehler(self, ts, e):
        """M3: höchstens FEHLER_PRO_STUNDE Warnungen pro Stunde, der Rest wird gezählt."""
        stunde = int(ts // 3600)
        if stunde != self.fehler_stunde:
            if self.fehler_n > FEHLER_PRO_STUNDE:
                self.meldung(ts, "WARNUNG", "Interner Fehler: %d weitere in der letzten Stunde unterdrückt"
                             % (self.fehler_n - FEHLER_PRO_STUNDE))
            self.fehler_stunde = stunde
            self.fehler_n = 0
        self.fehler_n += 1
        self.statistik["interne_fehler"] += 1
        if self.fehler_n <= FEHLER_PRO_STUNDE:
            text = "Interner Fehler: %r" % (e,)
            if self.fehler_n == FEHLER_PRO_STUNDE:
                text += " (weitere in dieser Stunde nur gezählt)"
            self.les.system(ts, "WARNUNG", text)

    # ---------- Sequenzprüfung ----------
    def seq_pruefen(self, seq, ts):
        if seq is None:
            # M6: ohne Sequenznummer verstummt die Lückenprüfung, das soll auffallen
            self.ohne_seq += 1
            if self.ohne_seq == OHNE_SEQ_GRENZE:
                self.meldung(ts, "WARNUNG", "Lückenprüfung ausgesetzt: %d Ereignisse ohne global_seq_num "
                             "(Format von eslogger geändert?)" % OHNE_SEQ_GRENZE)
            return
        if self.ohne_seq >= OHNE_SEQ_GRENZE:
            self.meldung(ts, "INFO", "Lückenprüfung wieder aktiv (global_seq_num vorhanden)")
        self.ohne_seq = 0
        vorher = self.letzte_seq
        self.letzte_seq = seq
        if vorher is None:
            return
        if seq == vorher + 1:
            return
        if seq == vorher:
            # 2c-3: dieselbe Nummer zweimal ist kein Neubeginn des Zählers, nur zählen
            self.statistik["seq_doppelt"] += 1
            return
        if seq < vorher:
            self.meldung(ts, "HINWEIS", "ES-Zähler neu begonnen (eslogger neu gestartet?), vorher %d, jetzt %d"
                         % (vorher, seq), ident="#%d" % seq)
            self.roh.schreibe({"e": "seq_neu", "vorher": vorher, "jetzt": seq}, ts)
        else:
            fehlend = seq - vorher - 1
            self.statistik["luecke_ereignisse"] += fehlend
            self.meldung(ts, "WARNUNG", "Lücke im ES-Strom: %d Ereignisse fehlen" % fehlend,
                         ident="#%d–%d" % (vorher + 1, seq - 1))
            self.roh.schreibe({"e": "luecke", "von": vorher + 1, "bis": seq - 1}, ts)

    # ---------- Zuordnung ----------
    def _passt_desktop(self, p, exe, sid, tid):
        # 2c-4: Die Team-ID allein reicht nicht mehr: Anthropic signiert Claude Desktop und Claude Code mit
        # derselben Team-ID. Sie zählt nicht mehr, nur Signing-ID oder App-Pfad. Andere Programme mit dieser Team-ID
        # werden über ihr eigenes Profil erkannt oder erscheinen als «möglicher neuer Agent».
        if sid is not None and sid in p["signing_ids"]:
            return True
        return bool(p["app_pfad"]) and exe.startswith(p["app_pfad"])

    def zuordnen(self, i):
        """Liefert (profil oder None, quelle). Reihenfolge: Prozess selbst, responsible, Vorfahren."""
        exe, sid, tid, pid, rpid = i["x"], i["sid"], i["tid"], i["pid"], i["rp"]
        # 2c-4: Ein Prozess, der selbst als CLI-Agent erkannt ist, geht vor (Claude Code vor Claude Desktop)
        n0 = self.baum.k.get(pid)
        if n0 is not None and n0["agent"] and n0["agent"] in self.k.profil:
            return self.k.profil[n0["agent"]], "CLI"
        for p in self.k.desktop:
            if self._passt_desktop(p, exe, sid, tid):
                return p, None
        rexe = ""
        if rpid and rpid != pid:
            rexe = self.baum.exe_von(rpid)
            rn = self.baum.k.get(rpid) or {}
            for p in self.k.desktop:
                if self._passt_desktop(p, rexe, rn.get("sid"), rn.get("tid")):
                    return p, None
        # Vorfahren: CLI-Label oder Desktop-App als Elternteil (z.B. Claude -> Helpers/disclaimer -> Kind)
        n = n0  # 2c-15: das eigene CLI-Label ist oben schon geprüft
        vor = i["pp"] if i["pp"] is not None else (n["ppid"] if n else None)
        schritte = 0
        while vor and vor > 1 and schritte < 64:
            v = self.baum.k.get(vor)
            if v is None:
                break
            if v["agent"] and v["agent"] in self.k.profil:
                return self.k.profil[v["agent"]], "CLI"
            for p in self.k.desktop:
                if self._passt_desktop(p, v["exe"], v["sid"], v["tid"]):
                    return p, "Kindprozess"
            vor = v["ppid"]
            schritte += 1
        if not rexe:
            rexe = exe
        if self.k.terminal_apps and rexe.startswith(self.k.terminal_apps):
            return None, "Terminal"
        return None, os.path.basename(exe) or "?"

    def schreibweg(self, p, i, name):
        for w in p["schreibwege"]:
            wsid = w.get("signing_id")
            if wsid and wsid != "*" and wsid != i["sid"]:
                continue
            if w["_prog"] is not None and not w["_prog"].search(i["x"]):
                continue
            if w["_tmp"] is not None and not w["_tmp"].search(name or ""):
                continue
            return w
        return {"name": "App", "_tmp": None}

    def cu_agent(self, ts):
        for a, bis in self.cu_bis.items():
            if ts <= bis:
                return a
        return None

    def cu_aktivieren(self, ts, agent, signal_name, offen=False):
        """offen=True: Fenster bleibt offen, bis der Helfer endet; danach noch fenster_sekunden."""
        p = self.k.profil.get(agent)
        fenster = float(((p or {}).get("cu") or {}).get("fenster_sekunden", 120))
        if agent not in self.cu_bis:
            self.les.system(ts, "HINWEIS", "Computer Use aktiv", "Signal: " + signal_name,
                            agent=agent, quelle="Computer Use")
            self.les.notiz(ts, "agenten/" + agent, agent, "Computer Use", "Computer Use aktiv",
                           "Signal: " + signal_name, None, "HINWEIS")
            self.roh.schreibe({"e": "cu", "a": agent, "aktiv": True, "signal": signal_name}, ts)
        if offen:
            self.cu_bis[agent] = float("inf")
        elif self.cu_bis.get(agent) == float("inf") and agent in self.cu_laeufer.values():
            pass
        else:
            bis = ts + fenster
            alt = self.cu_bis.get(agent, 0)
            self.cu_bis[agent] = bis if alt == float("inf") else max(alt, bis)

    def cu_aufraeumen(self, ts, lebt_fn):
        """2c-15 (Antigravity 4.5): Ging das exit des CU-Helfers in einer Lücke verloren, bliebe das Fenster für
        immer offen. Alle 10 Minuten prüfen, ob der Helfer noch lebt."""
        for pid in list(self.cu_laeufer.keys()):
            if not lebt_fn(pid):
                agent = self.cu_laeufer.pop(pid)
                if agent not in self.cu_laeufer.values():
                    self.cu_aktivieren(ts, agent, "Helfer nicht mehr vorhanden", offen=False)

    def ist_gui_app(self, i):
        return i["pp"] == 1 and i["rp"] == i["pid"] and ".app/Contents/MacOS/" in i["x"] \
            and not i["x"].startswith("/System/Library/") and i["sid"] not in self.k.rauschen

    def ki_verdacht(self, i):
        tid = i["tid"]
        if tid and tid in self.k.ki_teams:
            return "Team %s (%s)" % (tid, self.k.ki_teams[tid])
        if self.k.ki_regex is None:
            return None
        exe = i["x"]
        if self.k.ki_ausnahmen is not None and self.k.ki_ausnahmen.search(exe):
            return None
        teile = [t for t in exe.split("/") if t.endswith(".app")] + [os.path.basename(exe)]
        for t in teile:
            if self.k.ki_regex.search(t):
                return "Name «%s»" % t
        return None

    # ---------- Ereignis verarbeiten ----------
    def verarbeite(self, zeile, wanduhr=None):
        self.statistik["gelesen"] += 1
        m = SEQ_RE.search(zeile)
        seq = int(m.group(1)) if m else None
        ts_vorab = wanduhr if wanduhr is not None else self.jetzt
        self.seq_pruefen(seq, ts_vorab)

        # Vorfilter ohne JSON-Parsing: unveränderte close-Ereignisse (≈ 90 % des Stroms)
        if b'"modified":false' in zeile and not any(b in zeile for b in self.k.cu_signal_bytes):
            self.zaehler["close"] += 1
            return

        try:
            d = json.loads(zeile)
        except ValueError:
            self.statistik["kaputt"] += 1
            return
        # 2c-15 (Antigravity 3.3): gültiges JSON mit falschen Typen zählt wie eine kaputte Zeile
        ev_alle = d.get("event") if isinstance(d, dict) else None
        if not isinstance(ev_alle, dict):
            self.statistik["kaputt"] += 1
            return
        if not ev_alle:
            return
        typ = next(iter(ev_alle))
        ev = _dict(ev_alle[typ])
        self.zaehler[typ] += 1
        proc = _dict(d.get("process"))
        i = proc_infos(proc)
        zs = d.get("time", "")
        ts = es_zeit(zs) if wanduhr is None else wanduhr
        if ts is None:
            ts = self.jetzt
        self.jetzt = ts

        # eigene Prozesse ignorieren (sonst Rückkopplung beim Schreiben der Protokolle)
        if i["pid"] in self.eigene_pids:
            if typ == "fork":
                kind = proc_infos((ev.get("child") or {}))
                if kind["pid"]:
                    self.eigene_pids.add(kind["pid"])
            elif typ == "exit":
                # H1: beendete Hilfsprozesse (ps, lsof, launchctl) vergessen, sonst würde ein
                # fremder Prozess, der später dieselbe pid erhält, komplett ignoriert
                self.eigene_pids.discard(i["pid"])
                self.baum.exit(i["pid"])
            return

        if typ == "fork":
            kind = proc_infos(ev.get("child") or {})
            # H1: pid neu vergeben (exit verpasst): gehört nicht mehr zu KIAudit
            self.eigene_pids.discard(kind["pid"])
            pn = self.baum.merke(i, ts)
            n = self.baum.fork(kind, ts)
            if n is not None and not n["agent"]:
                if pn is not None and pn.get("sa"):
                    n["sa"] = pn["sa"]
                else:
                    p, _ = self.zuordnen(i)
                    n["sa"] = p["name"] if p is not None else None
            return
        if typ == "exit":
            self.baum.exit(i["pid"])
            a_cu = self.cu_laeufer.pop(i["pid"], None)
            if a_cu is not None:
                self.cu_aktivieren(ts, a_cu, "Helfer beendet", offen=False)
            return

        self.baum.merke(i, ts)
        basis = {"t": zs, "s": seq, "e": typ}

        if typ == "exec":
            return self.bei_exec(ev, i, basis, ts, seq)
        if typ in DATEI_EREIGNISSE:
            return self.bei_datei(typ, ev, i, basis, ts, seq)
        if typ in ("btm_launch_item_add", "btm_launch_item_remove"):
            return self.bei_btm(typ, ev, i, basis, ts, seq)
        if typ == "tcc_modify":
            return self.bei_tcc(ev, i, basis, ts, seq)

    def _roh(self, basis, i, agent, **mehr):
        rec = dict(basis)
        rec.update({"pid": i["pid"], "pp": i["pp"], "rp": i["rp"], "x": i["x"],
                    "sid": i["sid"], "tid": i["tid"], "a": agent})
        rec.update(mehr)
        self.roh.schreibe(rec, self.jetzt)
        self.statistik["behalten"] += 1

    # ---------- Dateiereignisse ----------
    def bei_datei(self, typ, ev, i, basis, ts, seq):
        # Signal für Computer Use (Prozess im Auftrag des Agenten, z.B. Sichern-Dialog)
        for agent, sname, sid in self.k.cu_es_signale:
            if i["sid"] == sid:
                p, _ = self.zuordnen(i)
                if p is not None and p["name"] == agent:
                    self.cu_aktivieren(ts, agent, sname)

        if typ == "close" and not ev.get("modified"):
            return

        p1, p2, ueber, aktion = self.datei_pfade(typ, ev)
        if not p1 or p1.startswith("/dev/"):
            return
        if typ in ("rename", "clone", "copyfile", "link") and not p2:
            self.statistik["kaputt"] += 1  # 2c-15 (Antigravity 3.3): Ziel fehlt
            return
        if typ == "rename" and self.in_papierkorb(p2) and not self.in_papierkorb(p1):
            aktion = "in den Papierkorb"  # 2c-13 (Gemini 1.1)
        pfade = [p for p in (p1, p2) if p]

        # Schreibzugriffe auf die eigenen Protokolle durch fremde Prozesse
        if any(Konfig.unter(p, self.k.eigene_pfade) for p in pfade):
            profil, quelle = self.zuordnen(i)
            agent = profil["name"] if profil else "Benutzer"
            self._roh(basis, i, agent, p=p1, p2=p2, hk=1)
            self.les.warnung(ts, agent, quelle or os.path.basename(i["x"]),
                             "Zugriff auf KIAudit-Dateien: " + aktion, self.k.kurz(p2 or p1), "#%s" % seq)
            return

        heikel = any(self.k.ist_heikel(p) for p in pfade)
        profil, quelle = self.zuordnen(i)

        # 2c-17: zsh schreibt über den Hook in befehle.tsv (anlegen, anhängen). Nur /bin/zsh, nur diese eine Datei,
        # kein Löschen oder Umbenennen. Beim Agenten als Eigenbetrieb gezählt (Summenzeile im Rohprotokoll).
        if heikel and typ in ("create", "close", "write") and not p2 and i["x"] in ZSH_PROGRAMME \
                and nfc(p1) == self.k.zsh_datei:
            if profil is not None:
                self.eigen[(profil["name"], self.k.kurz(os.path.dirname(p1)))] += 1
                self.statistik["eigenbetrieb"] += 1
            return

        if profil is not None:
            return self._datei_agent(typ, profil, quelle, i, basis, ts, seq, p1, p2, ueber, aktion, heikel)

        # ---- Benutzerseite ----
        cu = self.cu_agent(ts)
        ziel = p2 or p1
        # 2c-13 (Gemini 2.2): heikle Pfade auch ausserhalb des Home oder in ~/Library (z.B. LaunchAgents)
        if cu and self.ist_gui_app(i) and (heikel or (ziel.startswith(self.k.home + "/")
                                                      and not ziel.startswith(self.k.home + "/Library/"))):
            agent = "Benutzer/%s?" % cu
            q = "Computer Use? (%s)" % os.path.basename(i["x"])
            self._roh(basis, i, agent, p=p1, p2=p2, ue=1 if ueber else None, cu=1, hk=1 if heikel else None)
            self._lesbar_datei(typ, "agenten/" + cu, agent, q, p1, p2, ueber, aktion, seq, ts,
                               "WARNUNG" if heikel else "INFO", None)
            if heikel:
                # 2c-13: auch nach WARNUNGEN.log (und damit als Mitteilung), eine pro Bereich und Minute
                bereich = self.k.heikel_bereich(p2 or p1) or self.k.heikel_bereich(p1)
                if self.einmal(datum_lokal(ts), "heikel_cu", (cu, bereich, minute_von(ts))):
                    self.les.warnung(ts, agent, q, "heikler Pfad: " + aktion,
                                     self.k.kurz(p1) + ((" → " + self.k.kurz(p2)) if p2 else ""), "#%s" % seq)
            return

        if typ in ("unlink", "rename") and p1 in self.agent_pfade:
            urheber = self.agent_pfade[p1]
            if typ == "rename":
                # 2c-4: Urheber wandert mit der Datei
                self.agent_pfade.pop(p1, None)
                if p2:
                    self.agent_pfade[p2] = urheber
            self._roh(basis, i, "Benutzer", p=p1, p2=p2, ue=1 if ueber else None, von=urheber)
            akt = "gelöscht" if typ == "unlink" else "umbenannt"
            ziel_txt = self.k.kurz(p1) + ((" → " + self.k.kurz(p2)) if p2 else "")
            self.les.notiz(ts, "agenten/" + urheber, "Benutzer", os.path.basename(i["x"]),
                           "%s (Datei von %s)" % (akt, urheber), ziel_txt, seq)
            if typ == "unlink":
                self.agent_pfade.pop(p1, None)
            return

        if heikel and i["sid"] not in self.k.rauschen:
            self._roh(basis, i, "Benutzer", p=p1, p2=p2, ue=1 if ueber else None, hk=1)
            bereich = self.k.heikel_bereich(p2 or p1) or self.k.heikel_bereich(p1)
            # M2: pro Programm und Bereich einmal am Tag (z.B. brew upgrade in /opt/homebrew/, Docker jede Minute);
            # jede einzelne Aktion steht im Rohprotokoll
            if not self.einmal(datum_lokal(ts), "heikel", (i["x"], bereich)):
                return
            self.les.system(ts, "INFO", "heikler Pfad: " + aktion,
                            self.k.kurz(p1) + ((" → " + self.k.kurz(p2)) if p2 else ""),
                            "#%s" % seq, agent="Benutzer", quelle=quelle)
            return
        # sonst: Systemrauschen / Benutzeraktivität -> verwerfen

    def _datei_agent(self, typ, profil, quelle, i, basis, ts, seq, p1, p2, ueber, aktion, heikel):
        agent = profil["name"]
        name = os.path.basename(p1)
        weg = self.schreibweg(profil, i, name)
        wname = quelle if quelle in ("CLI", "Kindprozess") else weg["name"]
        ziel = p2 or p1
        eigen = Konfig.unter(ziel, profil["eigenbetrieb_pfade"]) and (not p2 or Konfig.unter(p1, profil["eigenbetrieb_pfade"]))
        beob = any(Konfig.unter(p, profil["beobachten_pfade"]) for p in (p1, p2) if p)
        # 2c-16: beobachtete Pfade (z.B. ältere Einstellungen unter ~/.gemini/antigravity/) bleiben heikel
        if heikel and not beob and Konfig.unter(ziel, profil["eigenbetrieb_heikel"]) and \
                (not p2 or Konfig.unter(p1, profil["eigenbetrieb_heikel"])):
            heikel, eigen = False, True
        if beob:
            eigen = False  # H3: z.B. claude_desktop_config.json, Claude Extensions/
        if eigen and not heikel:
            # Eigenbetrieb (Caches, Einstellungen): nur gezählt, pro Minute eine Summenzeile im Rohprotokoll
            self.eigen[(agent, self._eigen_ordner(ziel, profil))] += 1
            self.statistik["eigenbetrieb"] += 1
            return
        self._roh(basis, i, agent, w=wname, p=p1, p2=p2, ue=1 if ueber else None, hk=1 if heikel else None)

        # 2c-18 (Probebetrieb): Der HINWEIS zu einem beobachteten Pfad steht einmal im Systemprotokoll. Im
        # Agentenprotokoll steht die Datei als INFO, sonst gäbe jeder Schreibvorgang zwei HINWEIS-Zeilen.
        stufe = "WARNUNG" if heikel else "INFO"
        ziel_txt = self.k.kurz(p1) + ((" → " + self.k.kurz(p2)) if p2 else "")
        if heikel:
            # M2: eine WARNUNG pro Agent, Bereich und Minute; jede Datei steht im Agentenprotokoll
            bereich = self.k.heikel_bereich(p2 or p1) or self.k.heikel_bereich(p1)
            if self.einmal(datum_lokal(ts), "heikel_agent", (agent, bereich, minute_von(ts))):
                self.les.warnung(ts, agent, wname, "heikler Pfad: " + aktion, ziel_txt, "#%s" % seq)
        elif beob:
            # 2c-18: Atomares Schreiben (Temp-Datei + rename, z.B. claude_desktop_config.json rund 9× am Tag)
            # wird wie im Agentenprotokoll zu einer Zeile «überschrieben» mit dem Namen der Datei. Die Temp-Datei
            # selbst (anlegen, schreiben, löschen) gibt keinen eigenen HINWEIS; im Rohprotokoll steht alles.
            b_aktion, b_ziel = aktion, ziel_txt
            if typ == "rename" and p2 and self._ist_tmp(p1, weg):
                b_aktion = "überschrieben" if ueber else "angelegt"
                b_ziel = self.k.kurz(p2)
            zwischen = typ != "rename" and self._ist_tmp(p1, weg)
            if not zwischen and self.einmal(datum_lokal(ts), "beobachten", (agent, ziel, minute_von(ts))):
                self.les.system(ts, "HINWEIS", "Agenten-Konfiguration: " + b_aktion, b_ziel, "#%s" % seq,
                                agent=agent, quelle=wname)
        # 2c-13 (Gemini 1.1): Verschieben in den Papierkorb zählt für die Massenlöschung
        # 2c-15 (Antigravity 4.6): Löschen einer Temp-Datei (atomares Schreiben) zählt nicht; sie erscheint auch
        # nicht im Agentenprotokoll
        tmp_loesch = typ == "unlink" and (p1 in self.les.tmp or self.k.ist_tmp(p1) or
                                          (weg.get("_tmp") is not None and weg["_tmp"].search(name)))
        if not tmp_loesch:
            self._masse_zaehlen(ts, agent, "unlink" if aktion == "in den Papierkorb" else typ)
        if typ == "rename" and p2:
            self.agent_pfade.pop(p1, None)  # 2c-4: alter Name gehört nicht mehr dem Agenten
        if typ != "unlink":
            self.agent_pfade[ziel] = agent
            self.agent_pfade.move_to_end(ziel)
            if len(self.agent_pfade) > 50000:
                self.agent_pfade.popitem(last=False)
        else:
            self.agent_pfade.pop(p1, None)
        if profil.get("nur_erkennung"):
            self._erkennung_melden(ts, profil, seq)
        self._lesbar_datei(typ, "agenten/" + agent, agent, wname, p1, p2, ueber, aktion, seq, ts, stufe, weg)

    def _ist_tmp(self, pfad, weg):
        """2c-18: Temp-Datei des atomaren Schreibens (Muster des Schreibwegs, allgemeine Muster, gemerkte Datei)."""
        if weg is not None and weg.get("_tmp") is not None and weg["_tmp"].search(os.path.basename(pfad)):
            return True
        return pfad in self.les.tmp or self.k.ist_tmp(pfad)

    def _lesbar_datei(self, typ, log, agent, quelle, p1, p2, ueber, aktion, seq, ts, stufe, weg):
        """Atomares Schreiben (Temp-Datei + rename) wird zu einer Zeile zusammengefasst."""
        def ist_tmp(pfad):
            if weg is not None and weg.get("_tmp") is not None and weg["_tmp"].search(os.path.basename(pfad)):
                return True
            return self.k.ist_tmp(pfad)

        if typ == "rename":
            if ist_tmp(p1) or self.les.tmp_weg(p1) is not None:
                self.les.tmp_weg(p1)
                if weg is not None and weg.get("aktion"):
                    akt = weg["aktion"]
                else:
                    akt = "überschrieben" if ueber else "angelegt"
                platz = self.les.puffer.get((log, agent, p2))
                zusatz = None
                if ueber and akt != "überschrieben" and not (platz and platz["aktion"] == "angelegt"):
                    zusatz = "überschreibt bestehende Datei"
                if platz and platz["aktion"] == "angelegt":
                    self.les.puffer.pop((log, agent, p2))
                    if akt == "überschrieben":
                        akt = "angelegt"
                self.les.datei(ts, log, agent, quelle, akt, p2, seq, stufe, zusatz)
                return
            self.les.umbenennen(ts, log, agent, quelle, p1, p2, ueber, seq, stufe,
                                "in den Papierkorb" if aktion == "in den Papierkorb" else "umbenannt")
            return
        if typ in ("create", "close", "truncate") and ist_tmp(p1):
            self.les.tmp_merken(ts, log, agent, quelle, p1, seq, stufe)
            return
        if typ == "unlink" and (self.les.tmp_weg(p1) is not None or ist_tmp(p1)):
            return
        if typ in ("clone", "copyfile", "link"):
            self.les.datei(ts, log, agent, quelle, aktion, p2, seq, stufe, zusatz="von " + self.k.kurz(p1))
            return
        self.les.datei(ts, log, agent, quelle, aktion, p1, seq, stufe)

    def datei_pfade(self, typ, ev):
        """-> (pfad, zielpfad, überschreibt, aktion)"""
        if typ == "close":
            return datei_pfad(ev.get("target")), None, False, "geändert"
        if typ == "truncate":
            return datei_pfad(ev.get("target")), None, False, "geändert"
        if typ == "unlink":
            return datei_pfad(ev.get("target")), None, False, "gelöscht"
        if typ == "create":
            ziel = _dict(ev.get("destination"))
            if "existing_file" in ziel:
                return datei_pfad(ziel["existing_file"]), None, False, "angelegt"
            np_ = _dict(ziel.get("new_path"))
            return _ziel(datei_pfad(np_.get("dir")), np_.get("filename")), None, False, "angelegt"
        if typ == "rename":
            q = datei_pfad(ev.get("source"))
            ziel = _dict(ev.get("destination"))
            if "existing_file" in ziel:
                return q, datei_pfad(ziel["existing_file"]), True, "umbenannt"
            np_ = _dict(ziel.get("new_path"))
            return q, _ziel(datei_pfad(np_.get("dir")), np_.get("filename")), False, "umbenannt"
        if typ == "clone":
            q = datei_pfad(ev.get("source"))
            return q, _ziel(datei_pfad(ev.get("target_dir")), ev.get("target_name")), False, "kopiert"
        if typ == "copyfile":
            q = datei_pfad(ev.get("source"))
            if ev.get("target_file"):
                return q, datei_pfad(ev["target_file"]), True, "kopiert"
            return q, _ziel(datei_pfad(ev.get("target_dir")), ev.get("target_name")), False, "kopiert"
        if typ == "link":
            q = datei_pfad(ev.get("source"))
            return q, _ziel(datei_pfad(ev.get("target_dir")), ev.get("target_filename")), False, "verknüpft"
        return None, None, False, typ

    def _eigen_ordner(self, pfad, profil):
        pfad = nfc(pfad)  # 2c-16 (Mistral F4)
        for pr in profil["eigenbetrieb_pfade"] + profil["eigenbetrieb_heikel"]:
            if pfad.startswith(pr):
                rest = pfad[len(pr):].lstrip("/").split("/", 1)[0]
                return self.k.kurz(pr.rstrip("/") + ("/" + rest if rest and "/" in pfad[len(pr):].lstrip("/") else ""))
        return self.k.kurz(os.path.dirname(pfad))

    def eigen_ausgeben(self, ts):
        if not self.eigen:
            return
        pro_agent = collections.defaultdict(dict)
        for (agent, ordner), n in self.eigen.items():
            pro_agent[agent][ordner] = n
        for agent, ordner in pro_agent.items():
            self.roh.schreibe({"e": "eigen", "a": agent, "n": sum(ordner.values()),
                               "o": dict(sorted(ordner.items(), key=lambda x: -x[1])[:15])}, ts)
        self.eigen.clear()

    def in_papierkorb(self, pfad):
        """Papierkorb des Benutzers (~/.Trash) oder eines Volumes (/Volumes/<name>/.Trashes)."""
        if not pfad:
            return False
        return pfad.startswith(self.k.home + "/.Trash/") or \
            (pfad.startswith("/Volumes/") and "/.Trashes/" in pfad)

    def _masse_zaehlen(self, ts, agent, typ):
        """2c-15 (Antigravity 4.6): gleitendes Fenster von 60 s statt fester Kalenderminute (vorher blieben z.B.
        49 Löschungen um :55 und 49 um :05 unbemerkt). Höchstens eine Warnung pro Agent und Art in 60 s."""
        loesch = typ == "unlink"
        schwelle = self.w_loesch if loesch else self.w_aend
        if schwelle <= 0:
            return
        key = (agent, loesch)
        zeiten = self.masse.get(key)
        if zeiten is None:
            zeiten = self.masse[key] = collections.deque(maxlen=schwelle)
        # 2c-16 (Antigravity 2.1): Uhr zurückgestellt: Fenster und Sperre neu beginnen
        if zeiten and ts < zeiten[-1] - UHR_ZURUECK:
            zeiten.clear()
            self.masse_gemeldet.pop(key, None)
        zeiten.append(ts)
        if len(zeiten) < schwelle or ts - zeiten[0] >= 60:
            return
        if ts - self.masse_gemeldet.get(key, float("-inf")) < 60:
            return
        self.masse_gemeldet[key] = ts
        if loesch:
            self.meldung(ts, "WARNUNG", "Massenlöschung: %d Dateien in einer Minute" % schwelle,
                         agent=agent, quelle="Wächter")
        else:
            self.meldung(ts, "WARNUNG", "Massenänderung: %d Dateiereignisse in einer Minute" % schwelle,
                         agent=agent, quelle="Wächter")

    def _erkennung_melden(self, ts, profil, seq):
        m = profil.get("melden") or {}
        if self.einmal(datum_lokal(ts), "erkennung", profil["name"]):
            self.meldung(ts, m.get("stufe", "HINWEIS"), m.get("text", "Agent %s aktiv" % profil["name"]),
                         agent=profil["name"], quelle="Erkennung", ident="#%s" % seq)

    # ---------- Programmstarts ----------
    def bei_exec(self, ev, i, basis, ts, seq):
        tgt = proc_infos(ev.get("target") or {})
        if tgt["pid"] is None:
            tgt["pid"] = i["pid"]
        args = ev.get("args")
        if not isinstance(args, list):
            args = []  # 2c-16 (Antigravity 2.4)
        # 2c-16 (Antigravity 4.1): vor dem Schwärzen grob kürzen; die Regeln liefen sonst über 10 KB lange
        # Befehlszeilen (Builds) und der Durchsatz fiel auf unter 1000 Ereignisse pro Sekunde
        befehl = self.k.entfernen(" ".join(a if isinstance(a, str) else str(a) for a in args)[:1500])[:1000]
        n = self.baum.exec(i, tgt, befehl, ts)
        exe = tgt["x"]

        neu_agent = None
        if n is not None and not n["agent"]:
            for p in self.k.cli:
                for mu in p["_exec"]:
                    if exec_passt(mu, exe, befehl, tgt["sid"], tgt["tid"]):
                        n["agent"] = p["name"]
                        neu_agent = p
                        break
                if neu_agent:
                    break
        for p in self.k.server:
            if any(exec_passt(mu, exe, befehl, tgt["sid"], tgt["tid"]) for mu in p["_exec"]):
                self._roh(basis, tgt, p["name"], cmd=befehl)
                if self.einmal(datum_lokal(ts), "server", p["name"] + exe):
                    self.les.system(ts, "INFO", "Modellserver gestartet", befehl, "#%s" % seq,
                                    agent=p["name"], quelle="Inventar")
                return

        for agent_cu, sname, rx in self.k.cu_exec_signale:
            if rx.search(exe):
                self.cu_laeufer[tgt["pid"]] = agent_cu
                self.cu_aktivieren(ts, agent_cu, sname, offen=True)

        profil, quelle = self.zuordnen(tgt)
        cwd = datei_pfad(ev.get("cwd"))

        # M1: KIAudit-Dienste mit launchctl anhalten oder abschalten (jeder Prozess mit Benutzerrechten kann
        # den Mitteilungsdienst stoppen)
        if os.path.basename(exe) == "launchctl" and "kiaudit" in befehl.lower() and LAUNCHCTL_STOPP_RE.search(befehl):
            self.meldung(ts, "WARNUNG", "KIAudit-Dienst über launchctl angehalten oder abgeschaltet",
                         self.k.kurz(befehl), agent=profil["name"] if profil else "Benutzer",
                         quelle=quelle or "launchctl", ident="#%s" % seq)

        if profil is not None:
            agent = profil["name"]
            eigen = bool(profil["app_pfad"]) and exe.startswith(profil["app_pfad"])
            # von launchd gestartete Dienste im Auftrag der App (XPC, z.B. MTLCompilerService)
            if tgt["pp"] == 1 and tgt["rp"] != tgt["pid"] and quelle is None:
                eigen = True
            unterdr = any(exec_passt(mu, exe, befehl, tgt["sid"], tgt["tid"]) for mu in profil["_unterdr"])
            weg = quelle if quelle in ("CLI", "Kindprozess") else self.schreibweg(profil, tgt, "")["name"]
            self._roh(basis, tgt, agent, w=weg, cmd=befehl, cwd=cwd,
                      eb=1 if eigen else None, ud=1 if unterdr else None)
            if profil.get("nur_erkennung"):
                self._erkennung_melden(ts, profil, seq)
            if neu_agent is not None:
                self.les.system(ts, "INFO", "Agent gestartet", self.k.kurz(befehl), "#%s" % seq,
                                agent=agent, quelle="CLI")
                self.les.notiz(ts, "agenten/" + agent, agent, "CLI", "Agent gestartet",
                               self.k.kurz(befehl), seq)
                return
            if eigen:
                if profil["app_pfad"] and exe.startswith(profil["app_pfad"] + "Contents/MacOS/") and tgt["pp"] == 1:
                    self.les.notiz(ts, "agenten/" + agent, agent, "App", "App gestartet",
                                   self.k.kurz(exe), seq)
                return
            if unterdr:
                return
            self.les.programmstart(ts, "agenten/" + agent, agent, weg, self.k.kurz(befehl),
                                   os.path.basename(exe), seq)
            return

        cu = self.cu_agent(ts)
        if quelle == "Terminal":
            agent = "Benutzer/%s?" % cu if cu else "Benutzer"
            self._roh(basis, tgt, agent, w="Terminal", cmd=befehl, cwd=cwd, cu=1 if cu else None)
            if exe.endswith("/zsh") and args and str(args[0]).startswith("-"):
                self.zsh.login_shell(ts, tgt["pid"])
            # Zeile schreibt der zsh-Abgleich: zum eingegebenen Befehl sortiert oder nach Wartezeit einzeln
            self.zsh.es_exec(ts, tgt["pid"], self.vorfahren(tgt["pid"]), self.k.kurz(befehl), exe, agent,
                             "Terminal" if not cu else "Terminal, Computer Use?", seq)
            return
        if cu and self.ist_gui_app(tgt):
            agent = "Benutzer/%s?" % cu
            self._roh(basis, tgt, agent, w="Computer Use?", cmd=befehl, cu=1)
            self.les.programmstart(ts, "agenten/" + cu, agent, "Computer Use?", self.k.kurz(befehl),
                                   os.path.basename(exe), seq)
            return

        verdacht = self.ki_verdacht(tgt)
        if verdacht:
            self._roh(basis, tgt, "unbekannt", cmd=befehl, ki=verdacht)
            if self.einmal(datum_lokal(ts), "neuer_agent", exe):
                self.meldung(ts, "HINWEIS", "möglicher neuer Agent: %s" % verdacht, self.k.kurz(exe),
                             agent="unbekannt", quelle="Erkennung", ident="#%s" % seq)

    # ---------- Hintergrundobjekte ----------
    def bei_btm(self, typ, ev, i, basis, ts, seq):
        item = ev.get("item") or {}
        instig = ev.get("instigator")
        ii = proc_infos(instig) if isinstance(instig, dict) and instig.get("audit_token") else i
        profil, quelle = self.zuordnen(ii)
        agent = profil["name"] if profil else "Benutzer"
        url = item.get("item_url") or ""
        exep = ev.get("executable_path") or ""
        art = BTM_TYP.get(item.get("item_type"), "Typ %s" % item.get("item_type"))
        dazu = typ == "btm_launch_item_add"
        if dazu:
            stufe = "WARNUNG" if profil else "HINWEIS"
        else:
            stufe = "HINWEIS" if profil else "INFO"
        self._roh(basis, ii, agent, url=url, prog=exep, art=art, dazu=dazu)
        aktion = "%s %s" % (art, "registriert" if dazu else "entfernt")
        ziel = self.k.kurz(url.replace("file://", "")) + ((" → " + self.k.kurz(exep)) if exep else "")
        self.les.hintergrund(ts, stufe, agent, quelle if quelle else "App", aktion, ziel, "#%s" % seq)
        if profil:
            self.les.notiz(ts, "agenten/" + agent, agent, "Hintergrund", aktion, ziel, seq, stufe)

    # ---------- TCC (Bedienungshilfen u.a.) ----------
    def bei_tcc(self, ev, i, basis, ts, seq):
        dienst = str(ev.get("service") or "")
        ident = str(ev.get("identity") or "")
        instig = ev.get("instigator")
        ii = proc_infos(instig) if isinstance(instig, dict) and instig.get("audit_token") else i
        profil, quelle = self.zuordnen(ii)
        agent = profil["name"] if profil else "Benutzer"
        recht = ev.get("right")
        art = ev.get("update_type")
        if profil:
            stufe = "WARNUNG"
        elif "Accessibility" in dienst or "ScreenCapture" in dienst or "SystemPolicyAllFiles" in dienst:
            stufe = "HINWEIS"
        else:
            stufe = "INFO"
        self._roh(basis, ii, agent, dienst=dienst, ident=ident, recht=recht, art=art)
        kurz = dienst.replace("kTCCService", "")
        if kurz == "Accessibility":
            kurz = "Bedienungshilfen"
        self.les.system(ts, stufe, "Datenschutz-Recht %s geändert (Recht %s, Art %s)" % (kurz, recht, art),
                        ident, "#%s" % seq, agent=agent, quelle=quelle or "TCC")


def lebt(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return True


# --------------------------------------------------------------------------
# Live-Betrieb
# --------------------------------------------------------------------------

STOPP = threading.Event()


def konsolen_home():
    try:
        uid = os.stat("/dev/console").st_uid
        if uid != 0:
            return pwd.getpwuid(uid).pw_dir
    except Exception:
        pass
    # Fallback: erster Benutzer mit uid >= 501
    for p in sorted(pwd.getpwall(), key=lambda p: p.pw_uid):
        if p.pw_uid >= 501 and p.pw_dir.startswith("/Users/"):
            return p.pw_dir
    return "/var/root"


def verfuegbare_ereignisse():
    try:
        aus = subprocess.run([ESLOGGER, "--list-events"], capture_output=True, text=True, timeout=20).stdout
        vorhanden = set(aus.split())
        return [e for e in ES_EREIGNISSE if e in vorhanden]
    except Exception:
        return [e for e in ES_EREIGNISSE if e not in ("tcc_modify",)]


def baum_saeen(d, nachschlagen):
    """Prozessbaum mit bereits laufenden Prozessen füllen (ps), CLI-Agenten erkennen."""
    try:
        aus = subprocess.run(["/bin/ps", "-axww", "-o", "pid=,ppid=,args="],
                             capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return 0
    for z in aus.splitlines():
        teile = z.strip().split(None, 2)
        if len(teile) < 2:
            continue
        try:
            pid, ppid = int(teile[0]), int(teile[1])
        except ValueError:
            continue
        args = d.k.entfernen(teile[2] if len(teile) > 2 else "")[:1000]
        exe = nachschlagen(pid) or (args.split(" ")[0] if args else "")
        d.baum.k[pid] = {"ppid": ppid, "exe": exe, "sid": None, "tid": None, "agent": None, "args": args, "t": 0,
                         "sp": ppid, "sx": "", "sa": None, "rp": None}
    for pid, n in d.baum.k.items():
        for p in d.k.cli:
            if any(exec_passt(mu, n["exe"], n["args"]) for mu in p["_exec"]):
                n["agent"] = p["name"]
    for pid in list(d.baum.k.keys()):
        a = d.baum.agent_von(pid)
        if a:
            d.baum.k[pid]["agent"] = a
    for pid, n in d.baum.k.items():
        par = d.baum.k.get(n["ppid"])
        if par is not None:
            n["sx"] = par["exe"]
            if n["ppid"] > 1:
                p, _ = d.zuordnen({"pid": n["ppid"], "pp": par["ppid"], "rp": n["ppid"], "x": par["exe"],
                                   "sid": None, "tid": None})
                n["sa"] = p["name"] if p is not None else None
    return len(d.baum.k)


# 2c-10: Die Warteschlange enthält Blöcke (bis 16 KB, also mehrere Zeilen) statt einzelner Zeilen.
# 2000 Blöcke ≈ 32 MB bei Rückstau (L2: begrenzt statt ≈ 400 MB).
WARTESCHLANGE = 2000
LESEBLOCK = 1 << 14


def rueckstau(d, ts, laenge):
    """2c-2: HINWEIS, wenn der Daemon nicht nachkommt (höchstens einmal pro Stunde). Läuft die Warteschlange voll,
    bremst eslogger, und Endpoint Security verwirft Ereignisse (dann folgt die WARNUNG «Lücke im ES-Strom»)."""
    if laenge >= WARTESCHLANGE // 2 and d.einmal(datum_lokal(ts), "rueckstau", zeit_lokal(ts)[:13]):
        d.meldung(ts, "HINWEIS", "Rückstau: %d von %d Blöcken in der Warteschlange" % (laenge, WARTESCHLANGE),
                  quelle="Kennzahlen")


def leser(rohr, q, art):
    """Liest die Ausgabe von eslogger. 2c-10: in Blöcken statt Zeile für Zeile. Zeilenweise brauchte der Leser für
    jede Zeile das GIL und den Python-Code von queue.put; unter Last (Inventaraufnahme) leerte er die Pipe zu langsam,
    eslogger blockierte, und Endpoint Security verwarf Ereignisse. Gemessen: Eine zweite eslogger-Instanz hatte zur
    selben Zeit keine Lücke. Ein Block enthält nur ganze Zeilen; ein angefangener Rest wartet auf den nächsten Block.
    2c-11: Die Lücken hatten eine andere Ursache (eigene Prozessgruppe, siehe es_starten). Das Lesen in Blöcken
    bleibt, weil es weniger Aufwand pro Zeile braucht."""
    rest = b""
    try:
        while True:
            block = rohr.read1(LESEBLOCK)
            if not block:
                break
            zeilen = (rest + block).splitlines(True)
            rest = zeilen.pop() if not zeilen[-1].endswith(b"\n") else b""
            if zeilen:
                q.put((art, zeilen))
        if rest:
            q.put((art, [rest]))
    finally:
        q.put(("ende", art))


def cu_leser(agent, name, praedikat, q):
    while not STOPP.is_set():
        try:
            p = subprocess.Popen([LOGSTREAM, "stream", "--style", "ndjson", "--predicate", praedikat],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            q.put(("eigen", p.pid))
            for zeile in iter(p.stdout.readline, b""):
                if zeile.startswith(b"{"):
                    q.put(("cu", (agent, name)))
                if STOPP.is_set():
                    break
            p.kill()
        except Exception:
            pass
        STOPP.wait(10)


def inventar_leser(inv, nachschlagen, q):
    STOPP.wait(30)  # zuerst Prozessbaum füllen lassen
    while not STOPP.is_set():
        try:
            q.put(("inventar", inv.sammeln(nachschlagen)))
        except Exception as e:
            q.put(("fehler", "Inventar: %r" % (e,)))
        STOPP.wait(inv.intervall)


def main_live(a):
    if os.geteuid() != 0:
        sys.exit("KIAudit muss als root laufen (LaunchDaemon).")
    os.umask(0o027)
    # 2c-9: GIL häufiger abgeben (Standard 5 ms), damit der Leser-Thread eslogger auch dann zügig abnimmt, wenn ein
    # anderer Thread rechnet. Sonst wartet der Leser pro Zeile bis zu 5 ms auf das GIL, die Pipe läuft voll und
    # Endpoint Security verwirft Ereignisse («Lücke im ES-Strom», gemessen bei der Inventaraufnahme).
    sys.setswitchinterval(0.001)
    home = a.home or konsolen_home()
    konf = Konfig(a.konfig, home)
    nachschlagen = _proc_pidpath_fabrik()
    d = Daemon(konf, a.logs, a.zustand, True, nachschlagen)
    d.eigene_pids.update({os.getpid(), os.getppid()})
    try:
        uid = os.stat(home).st_uid
    except OSError:
        uid = None
    d.zsh.uid = uid
    d.inventar = Z.Inventar(d, os.path.join(os.path.dirname(a.zustand), "inventar.json"), uid)
    anzahl = baum_saeen(d, nachschlagen)
    ereignisse = verfuegbare_ereignisse()
    q = queue.Queue(maxsize=WARTESCHLANGE)  # L2: ≈ 40 MB bei Rückstau statt ≈ 400 MB

    def kennzahlen_live():
        ru = resource.getrusage(resource.RUSAGE_SELF)
        # ru_maxrss: macOS in Byte, Linux in KB
        rss = ru.ru_maxrss / 1048576.0 if sys.platform == "darwin" else ru.ru_maxrss / 1024.0
        return {"rss_max_mb": int(rss), "cpu_s": int(ru.ru_utime + ru.ru_stime), "warteschlange": q.qsize()}
    d.kennzahlen_live = kennzahlen_live

    def es_starten():
        # 2c-11: eslogger in eigener Prozessgruppe. eslogger blendet Ereignisse seiner eigenen Prozessgruppe aus
        # (man eslogger), verbraucht dabei aber deren global_seq_num. In der Gruppe des Daemons erschienen dessen
        # eigene Ereignisse (Inventar, Start) deshalb als «Lücke im ES-Strom» (gemessen: ein einziges ps in der
        # Gruppe von eslogger ergab Lücken von 54 und 4). Die eigenen Prozesse filtert der Daemon selbst
        # (eigene_pids, Kinder über fork), siehe verarbeite.
        p = subprocess.Popen([ESLOGGER] + ereignisse, stdout=subprocess.PIPE, bufsize=1 << 20,
                             start_new_session=True)
        d.eigene_pids.add(p.pid)
        threading.Thread(target=leser, args=(p.stdout, q, "es"), daemon=True).start()
        return p

    def beenden(signum, _frame):
        STOPP.set()
    signal.signal(signal.SIGTERM, beenden)
    signal.signal(signal.SIGINT, beenden)
    signal.signal(signal.SIGHUP, beenden)

    jetzt = time.time()
    d.start(jetzt, ereignisse, "Home %s, %d Prozesse im Baum" % (home, anzahl))
    fehlend = sorted(set(ES_EREIGNISSE) - set(ereignisse))
    if fehlend:
        d.meldung(jetzt, "HINWEIS", "eslogger kennt diese Ereignisse nicht: " + ", ".join(fehlend))
    es = es_starten()
    for agent, name, praed in konf.cu_log_signale:
        threading.Thread(target=cu_leser, args=(agent, name, praed, q), daemon=True).start()
    if konf.daten.get("inventar", {}).get("aktiv", True):
        threading.Thread(target=inventar_leser, args=(d.inventar, nachschlagen, q), daemon=True).start()
    letzte_zsh = 0.0

    neustarts = 0
    grund = "SIGTERM"
    while not STOPP.is_set():
        try:
            art, inhalt = q.get(timeout=1)
        except queue.Empty:
            art, inhalt = None, None
        jetzt = time.time()
        try:
            if art == "es":
                for zeile in inhalt:  # 2c-10: ein Block mit mehreren Zeilen
                    d.verarbeite(zeile, jetzt)
            elif art == "cu":
                d.cu_aktivieren(jetzt, inhalt[0], inhalt[1])
            elif art == "eigen":
                d.eigene_pids.add(inhalt)
            elif art == "inventar":
                d.inventar.auswerten(jetzt, inhalt)
            elif art == "fehler":
                d.meldung(jetzt, "WARNUNG", inhalt)
            elif art == "ende" and inhalt == "es":
                # 2c-12: eslogger blendet sein eigenes exit aus (eigene Prozessgruppe), seine pid würde sonst in
                # eigene_pids bleiben und einen späteren fremden Prozess mit derselben pid verbergen (Mistral 2.5)
                d.eigene_pids.discard(es.pid)
                code = es.wait()
                neustarts += 1
                d.meldung(jetzt, "WARNUNG", "eslogger beendet (Code %s), Neustart %d" % (code, neustarts))
                if neustarts > 20:
                    grund = "eslogger startet nicht"
                    break
                time.sleep(min(30, 2 * neustarts))
                es = es_starten()
            if jetzt - letzte_zsh >= 2:
                letzte_zsh = jetzt
                rueckstau(d, jetzt, q.qsize())
                d.zsh.datei_lesen(jetzt)
            d.takt(jetzt)
        except Exception as e:
            d.interner_fehler(jetzt, e)
    STOPP.set()
    # 2c-12: eslogger läuft in eigener Prozessgruppe und wird von launchd nicht mitbeendet: kurz warten, notfalls
    # hart beenden, damit kein alter eslogger stehen bleibt (Gemini 3.2, Mistral 3.2)
    try:
        es.terminate()
        es.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            es.kill()
            es.wait(timeout=3)
        except Exception:
            pass
    except Exception:
        pass
    d.stopp(time.time(), grund)


# --------------------------------------------------------------------------
# Nachspielen einer eslogger-Aufnahme (Test ohne root)
# --------------------------------------------------------------------------

def main_nachspielen(a):
    if not a.home:
        sys.exit("--home angeben, z.B. /Users/<name>")
    konf = Konfig(a.konfig, a.home)
    # Vorlauf: pid -> Programmpfad aus der ganzen Aufnahme (ersetzt ps/libproc)
    vorlauf = {}
    with open(a.eingabe, "rb") as f:
        for zeile in f:
            try:
                d0 = json.loads(zeile)
            except ValueError:
                continue
            if not isinstance(d0, dict):
                continue
            i = proc_infos(d0.get("process"))
            if i["pid"] and i["pid"] not in vorlauf:
                vorlauf[i["pid"]] = i["x"]
    d = Daemon(konf, a.ausgabe, os.path.join(a.ausgabe, "zustand.json"), False, lambda pid: vorlauf.get(pid))
    d.inventar = Z.Inventar(d, os.path.join(a.ausgabe, "inventar.json"), None)
    zsh = []
    if a.zsh:
        with open(a.zsh, encoding="utf-8") as f:
            for z in f:
                t = z.split("\t")
                if len(t) > 2:
                    zsh.append((float(t[1].replace(",", ".")), z))
        zsh.sort(key=lambda x: x[0])
    inv = []
    if a.inventar:
        with open(a.inventar, encoding="utf-8") as f:
            for r in json.load(f):
                r["exe"] = {int(k): v for k, v in (r.get("exe") or {}).items()}
                r["dateien"] = d.inventar.dateien_lesen()
                inv.append((es_zeit(r["t"]), r))

    def einspeisen(bis):
        while zsh and zsh[0][0] <= bis:
            d.zsh.zeile(zsh.pop(0)[1])
        while inv and inv[0][0] <= bis:
            t, r = inv.pop(0)
            r["dateien"] = d.inventar.dateien_lesen()
            d.inventar.auswerten(t, r)

    erste = None
    with open(a.eingabe, "rb") as f:
        for zeile in f:
            if erste is None:
                # 2c-15 (Antigravity 3.3): kaputte Zeilen am Anfang überspringen
                try:
                    d0 = json.loads(zeile)
                    erste = es_zeit(d0.get("time", "")) if isinstance(d0, dict) else None
                except ValueError:
                    erste = None
                if erste is None:
                    continue
                d.start(erste, ES_EREIGNISSE, "Nachspielen von %s" % os.path.basename(a.eingabe))
            d.verarbeite(zeile)
            einspeisen(d.jetzt)
            d.takt(d.jetzt)
    einspeisen(float("inf"))
    for k in range(1, 4):
        d.takt(d.jetzt + 20 * k)
    d.stopp(d.jetzt + 61, "Ende der Aufnahme")
    print(json.dumps(dict(d.statistik), ensure_ascii=False))


def main():
    Z.einrichten(sys.modules[__name__])
    ap = argparse.ArgumentParser(description="KIAudit Daemon " + VERSION)
    ap.add_argument("--konfig", default=STD_KONFIG)
    ap.add_argument("--logs", default=STD_LOGS)
    ap.add_argument("--zustand", default=STD_ZUSTAND)
    ap.add_argument("--home", default=None, help="Home des Benutzers (Standard: angemeldeter Benutzer)")
    ap.add_argument("--eingabe", help="eslogger-Aufnahme nachspielen statt live")
    ap.add_argument("--ausgabe", help="Ausgabeordner beim Nachspielen")
    ap.add_argument("--zsh", help="Nachspielen: Hook-Datei (befehle.tsv) dazu einspeisen")
    ap.add_argument("--inventar", help="Nachspielen: Inventar-Aufnahmen (JSON-Liste) einspeisen")
    a = ap.parse_args()
    if a.eingabe:
        if not a.ausgabe:
            sys.exit("--ausgabe angeben")
        main_nachspielen(a)
    else:
        main_live(a)


if __name__ == "__main__":
    main()
