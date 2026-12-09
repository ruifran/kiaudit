#!/bin/bash
# KIAudit installieren oder aktualisieren (Phase 3)
#
#   cd <frischer git clone>/kiaudit           # Ordner, in den kein Agent schreiben darf
#   sudo bash installieren.sh                 # Installation, Schritt für Schritt
#   sudo bash installieren.sh --nur-pruefen   # nur Voraussetzungen prüfen, nichts ändern
#   sudo bash installieren.sh --pruefsumme <sha256 von PRUEFSUMMEN.sha256>
#                                             # Prüfsumme automatisch vergleichen
#
# Sicherheit (Audit H2): Das Skript kopiert zuerst alle Dateien in einen Ordner, der nur root
# gehört, prüft sie dort gegen PRUEFSUMMEN.sha256 und installiert nur aus dieser Kopie. Was danach
# im Quellordner geändert wird, hat keine Wirkung mehr. Die Prüfsumme von PRUEFSUMMEN.sha256 selbst
# vergleichst du mit einer unabhängigen Quelle (README auf GitHub, eigene Notiz).
#
# Jeder Schritt wird erklärt und erst nach Enter ausgeführt. Abbruch jederzeit mit Ctrl-C;
# das Skript kann danach einfach neu gestartet werden (alle Schritte sind wiederholbar).

set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

QUELLE="$(cd "$(dirname "$0")" && pwd -P)"
ZIEL="/Library/Application Support/KIAudit"
BIN="$ZIEL/bin"
LOGS="/Library/Logs/KIAudit"
D_LABEL="ch.kiaudit.daemon"
A_LABEL="ch.kiaudit.mitteilung"
D_PLIST="/Library/LaunchDaemons/$D_LABEL.plist"
A_PLIST="/Library/LaunchAgents/$A_LABEL.plist"
HOOK_ZEILE='[[ -r "/Library/Application Support/KIAudit/kiaudit.zsh" ]] && source "/Library/Application Support/KIAudit/kiaudit.zsh"  # KIAudit-Hook'
DATEIEN=(kiaudit_daemon.py kiaudit_zusatz.py kiaudit_pruefen.py kiaudit_mitteilung.py kiaudit-starter.c
         kiaudit.zsh agenten.conf ch.kiaudit.daemon.plist ch.kiaudit.mitteilung.plist)
# 2c-7: Alles, was in PRUEFSUMMEN.sha256 steht, muss in die Prüfkopie, sonst scheitert «shasum -c» dort.
# Die beiden Skripte werden nur geprüft, nicht installiert.
KOPIEREN=("${DATEIEN[@]}" installieren.sh deinstallieren.sh PRUEFSUMMEN.sha256)
NR=0
NUR_PRUEFEN=0
PRUEFSUMME_SOLL=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --nur-pruefen) NUR_PRUEFEN=1 ;;
    --pruefsumme) shift; PRUEFSUMME_SOLL="${1:-}" ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
  shift
done

fett()    { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()      { printf '  \033[32m✓\033[0m %s\n' "$*"; }
achtung() { printf '  \033[33m!\033[0m %s\n' "$*"; }
stopp()   { printf '  \033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
weiter()  { read -r -p "  Weiter mit Enter (Abbruch: Ctrl-C) " _ </dev/tty; }
schritt() {
  NR=$((NR + 1)); fett "Schritt $NR: $1"; shift
  for z in "$@"; do echo "  $z"; done
  weiter
}
frage_ja() { local a; read -r -p "  $1 [j/n] " a </dev/tty; [[ $a == [jJyY]* ]]; }
als_benutzer() { sudo -u "$BENUTZER" "$@"; }
gui_benutzer() { launchctl asuser "$UID_B" sudo -u "$BENUTZER" "$@"; }

# ---------------------------------------------------------------------------
fett "KIAudit installieren"
[[ $EUID -eq 0 ]] || stopp "Bitte mit sudo starten: sudo bash installieren.sh"
BENUTZER="${SUDO_USER:-}"
[[ -n $BENUTZER && $BENUTZER != root ]] || stopp "SUDO_USER fehlt. Bitte aus deinem eigenen Terminal mit sudo starten."
UID_B=$(id -u "$BENUTZER")
HOME_B=$(dscl . -read "/Users/$BENUTZER" NFSHomeDirectory | awk '{print $2}')
echo "  Quelle:   $QUELLE"
echo "  Benutzer: $BENUTZER (uid $UID_B), Home $HOME_B"

# ---------------------------------------------------------------------------
schritt "Dateien in einen root-eigenen Ordner kopieren und Prüfsummen vergleichen" \
  "Alle Dateien kommen nach /private/var/root (nur root kann dort schreiben)." \
  "Dort werden sie mit PRUEFSUMMEN.sha256 verglichen. Installiert wird nur aus dieser Kopie."
[[ -f "$QUELLE/PRUEFSUMMEN.sha256" ]] || stopp "PRUEFSUMMEN.sha256 fehlt im Quellordner"
KOPIE=$(mktemp -d /private/var/root/kiaudit-install.XXXXXX)
trap 'rm -rf "$KOPIE"' EXIT
for f in "${KOPIEREN[@]}"; do
  [[ -f "$QUELLE/$f" && ! -L "$QUELLE/$f" ]] || stopp "Datei fehlt oder ist ein Symlink: $f"
  cp "$QUELLE/$f" "$KOPIE/$f"
done
chown -R root:wheel "$KOPIE"; chmod 0700 "$KOPIE"; chmod 0644 "$KOPIE"/*
for f in "${DATEIEN[@]}"; do
  grep -qE "^[0-9a-f]{64}  $f\$" "$KOPIE/PRUEFSUMMEN.sha256" || stopp "$f steht nicht in PRUEFSUMMEN.sha256"
done
( cd "$KOPIE" && shasum -a 256 -c PRUEFSUMMEN.sha256 ) 2>&1 | sed "s/^/    /" || true
( cd "$KOPIE" && shasum -a 256 -c -s PRUEFSUMMEN.sha256 ) || stopp "Prüfsummen stimmen nicht. Nichts installiert."
ok "alle Dateien stimmen mit PRUEFSUMMEN.sha256 überein"
SUMME_IST=$(shasum -a 256 "$KOPIE/PRUEFSUMMEN.sha256" | awk '{print $1}')
echo "  SHA-256 von PRUEFSUMMEN.sha256: $SUMME_IST"
if [[ -n $PRUEFSUMME_SOLL ]]; then
  [[ $SUMME_IST == "$PRUEFSUMME_SOLL" ]] || stopp "PRUEFSUMMEN.sha256 weicht vom erwarteten Wert ab. Nichts installiert."
  ok "entspricht dem erwarteten Wert"
else
  achtung "Vergleiche diesen Wert jetzt mit dem Wert im README auf GitHub (oder deiner Notiz)."
  frage_ja "Stimmt der Wert überein?" || stopp "Abgebrochen, nichts installiert."
fi
QUELLE="$KOPIE"

# ---------------------------------------------------------------------------
schritt "Voraussetzungen prüfen (ändert nichts)" \
  "Geprüft werden: macOS-Version, eslogger, /usr/bin/python3 (Xcode-Lizenz), Compiler," \
  "codesign, terminal-notifier, Vollständigkeit und Syntax der Dateien."

echo "  macOS $(sw_vers -productVersion) ($(uname -m))"
[[ -x /usr/bin/eslogger ]] && ok "eslogger vorhanden" || stopp "/usr/bin/eslogger fehlt (ab macOS 13)"
if PYV=$(/usr/bin/python3 -I -B -c 'import sys; print(sys.version.split()[0])' 2>&1); then
  ok "/usr/bin/python3 $PYV läuft als root"
else
  echo "$PYV" | sed 's/^/    /'
  stopp "/usr/bin/python3 startet nicht als root. Meist fehlt die Xcode-Lizenz: sudo xcodebuild -license accept"
fi
/usr/bin/python3 -I -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' \
  || stopp "Python ab 3.7 nötig"
CLANG=$(xcrun --find clang 2>/dev/null || true)
[[ -x $CLANG ]] && ok "Compiler: $CLANG" || stopp "clang fehlt (Xcode Command Line Tools)"
# 2c-8: Der direkt aufgerufene clang aus der Xcode-Toolchain kennt das macOS-SDK nicht von selbst (sudo setzt kein
# SDKROOT) und findet dann errno.h nicht. Darum SDK ausdrücklich angeben und schon hier probeweise übersetzen.
SDK=$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)
[[ -n $SDK && -d $SDK ]] && ok "macOS-SDK: $SDK" || stopp "macOS-SDK nicht gefunden (xcrun --sdk macosx --show-sdk-path)"
if "$CLANG" -isysroot "$SDK" -fsyntax-only -Wall "$QUELLE/kiaudit-starter.c" 2>"$KOPIE/clang-probe.txt"; then
  ok "kiaudit-starter.c lässt sich übersetzen"
else
  sed 's/^/    /' "$KOPIE/clang-probe.txt"
  stopp "kiaudit-starter.c lässt sich nicht übersetzen"
fi
command -v codesign >/dev/null && ok "codesign vorhanden" || stopp "codesign fehlt"
TN=""
for p in /opt/homebrew/bin/terminal-notifier /usr/local/bin/terminal-notifier; do
  [[ -x $p ]] && TN=$p && break
done
[[ -n $TN ]] && ok "terminal-notifier: $TN" || achtung "terminal-notifier fehlt: Mitteilungen kommen dann ohne Klick-Aktion (osascript)"
ok "alle ${#DATEIEN[@]} Dateien vorhanden (geprüfte Kopie)"
/usr/bin/python3 -I -B -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$QUELLE/agenten.conf" \
  && ok "agenten.conf ist gültiges JSON" || stopp "agenten.conf ist kein gültiges JSON"
for f in kiaudit_daemon.py kiaudit_zusatz.py kiaudit_pruefen.py kiaudit_mitteilung.py; do
  /usr/bin/python3 -I -B -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$QUELLE/$f" \
    || stopp "Syntaxfehler in $f"
done
ok "Python-Dateien fehlerfrei lesbar"
for f in ch.kiaudit.daemon.plist ch.kiaudit.mitteilung.plist; do
  plutil -lint -s "$QUELLE/$f" || stopp "$f ist kein gültiges plist"
done
ok "plists gültig"
if [[ -e $ZIEL && $(stat -f %u "$ZIEL") != 0 ]]; then
  stopp "$ZIEL gehört nicht root. Bitte prüfen (wer hat den Ordner angelegt?), nichts geändert."
fi
if [[ -f $BIN/kiaudit_daemon.py ]]; then achtung "KIAudit ist schon installiert: das wird eine Aktualisierung"; fi
[[ $NUR_PRUEFEN == 1 ]] && { fett "Prüfung abgeschlossen, nichts installiert (die Prüfkopie wird gelöscht)."; exit 0; }

# ---------------------------------------------------------------------------
schritt "Laufende KIAudit-Teile anhalten (nur bei Aktualisierung)" \
  "Der Daemon wird mit launchctl bootout beendet. Er schreibt dabei «Daemon beendet» ins Protokoll." \
  "Ohne das würde der Daemon das Überschreiben seiner eigenen Dateien als WARNUNG melden."
if launchctl print "system/$D_LABEL" >/dev/null 2>&1; then
  launchctl bootout "system/$D_LABEL" && ok "Daemon angehalten" || achtung "bootout meldete einen Fehler"
  sleep 2
else
  ok "Daemon lief nicht"
fi
if launchctl print "gui/$UID_B/$A_LABEL" >/dev/null 2>&1; then
  launchctl bootout "gui/$UID_B/$A_LABEL" && ok "Mitteilungsdienst angehalten" || true
fi

# ---------------------------------------------------------------------------
schritt "Ordner anlegen" \
  "$ZIEL  root:wheel 0755  (Programme, Konfiguration, Zustand)" \
  "$LOGS  root:admin 0750  (Protokolle: du liest mit, schreiben kann nur root)"
install -d -o root -g wheel -m 0755 "$ZIEL" "$BIN"
# 2c-4: Der Daemon schreibt als root in diesen Ordner. Elternordner und Ordner selbst dürfen nicht umlenkbar sein.
ELTERN_LOGS=$(dirname "$LOGS")
if [[ -L $ELTERN_LOGS || ! -d $ELTERN_LOGS ]]; then stopp "$ELTERN_LOGS ist kein Ordner oder ein Symlink"; fi
E_UID=$(stat -f '%u' "$ELTERN_LOGS") || stopp "Rechte von $ELTERN_LOGS nicht lesbar"
E_RECHTE=$(stat -f '%Lp' "$ELTERN_LOGS") || stopp "Rechte von $ELTERN_LOGS nicht lesbar"
[[ $E_UID == 0 && $(( 8#$E_RECHTE & 8#022 )) == 0 ]] \
  || stopp "$ELTERN_LOGS gehört nicht root oder ist für andere beschreibbar (uid $E_UID, Rechte $E_RECHTE)"
if [[ -L $LOGS ]]; then stopp "$LOGS ist ein Symlink"; fi
if [[ -e $LOGS && $(stat -f '%u' "$LOGS") != 0 ]]; then stopp "$LOGS gehört nicht root"; fi
if [[ -e $LOGS && $(( 8#$(stat -f '%Lp' "$LOGS") & 8#022 )) != 0 ]]; then stopp "$LOGS ist für Gruppe oder andere beschreibbar"; fi
install -d -o root -g admin -m 0750 "$LOGS" "$LOGS/system"
ok "angelegt"

# ---------------------------------------------------------------------------
SHA_NEU=$(shasum -a 256 "$QUELLE/kiaudit-starter.c" | awk '{print $1}')
SHA_ALT=$(cat "$BIN/kiaudit-starter.c.sha256" 2>/dev/null || true)
STARTER_NEU=0
if [[ -x $BIN/kiaudit-starter && $SHA_NEU == "$SHA_ALT" ]]; then
  schritt "Starter: unverändert, wird nicht neu gebaut" \
    "kiaudit-starter.c ist gleich wie bei der letzten Installation. Der Festplattenvollzugriff bleibt gültig."
else
  schritt "Starter kompilieren und signieren" \
    "kiaudit-starter ist das kleine C-Programm, das launchd startet. Nur es erhält Festplattenvollzugriff," \
    "nicht python3. Es wird kompiliert und ad-hoc signiert (Kennung ch.kiaudit.starter)." \
    "Achtung: Ein neu gebauter Starter braucht den Festplattenvollzugriff neu (Schritt weiter unten)."
  TMP="$KOPIE/bau"  # 2c-8: im root-eigenen Prüfordner, wird mit ihm gelöscht, auch bei Abbruch
  mkdir -m 0700 "$TMP"
  "$CLANG" -isysroot "$SDK" -O2 -Wall -o "$TMP/kiaudit-starter" "$QUELLE/kiaudit-starter.c"
  codesign -s - -f --identifier ch.kiaudit.starter "$TMP/kiaudit-starter"
  install -o root -g wheel -m 0755 "$TMP/kiaudit-starter" "$BIN/kiaudit-starter"
  echo "$SHA_NEU" > "$BIN/kiaudit-starter.c.sha256"
  chown root:wheel "$BIN/kiaudit-starter.c.sha256"; chmod 0644 "$BIN/kiaudit-starter.c.sha256"
  rm -rf "$TMP"
  codesign -dv "$BIN/kiaudit-starter" 2>&1 | grep -E "Identifier|CDHash" | sed 's/^/    /'
  ok "Starter installiert"
  STARTER_NEU=1
fi
# 2c-3: Signatur des installierten Starters prüfen (auch wenn er nicht neu gebaut wurde)
codesign --verify --strict "$BIN/kiaudit-starter" 2>/dev/null \
  || stopp "Signatur von kiaudit-starter ungültig. Installation abgebrochen."
ok "Signatur von kiaudit-starter gültig"

# ---------------------------------------------------------------------------
schritt "Programme, Konfiguration und launchd-Dateien kopieren" \
  "Python-Dateien nach $BIN (root:wheel 0644), kiaudit.zsh und agenten.conf nach $ZIEL," \
  "$D_PLIST und $A_PLIST. Eine geänderte agenten.conf wird vorher gesichert."
for f in kiaudit_daemon.py kiaudit_zusatz.py kiaudit_pruefen.py kiaudit_mitteilung.py; do
  install -o root -g wheel -m 0644 "$QUELLE/$f" "$BIN/$f"
done
install -o root -g wheel -m 0644 "$QUELLE/kiaudit.zsh" "$ZIEL/kiaudit.zsh"
if [[ -f $ZIEL/agenten.conf ]] && ! cmp -s "$QUELLE/agenten.conf" "$ZIEL/agenten.conf"; then
  ALT="$ZIEL/agenten.conf.alt-$(date +%Y%m%d-%H%M%S)"
  cp -p "$ZIEL/agenten.conf" "$ALT"
  achtung "bisherige agenten.conf gesichert: $ALT"
  echo "    Eigene Änderungen daraus gehören in agenten-lokal.conf (heikle Pfade), sonst gehen sie beim Update verloren."
fi
install -o root -g wheel -m 0644 "$QUELLE/agenten.conf" "$ZIEL/agenten.conf"
# 2c-13 (Mistral 4.1): eigene Ergänzungen (z.B. private heikle Pfade) gehören in agenten-lokal.conf.
# Sie wird nur angelegt, wenn sie fehlt, und nie überschrieben.
if [[ -L $ZIEL/agenten-lokal.conf ]]; then
  achtung "agenten-lokal.conf ist ein Symlink und wird vom Daemon nicht verwendet"
elif [[ ! -e $ZIEL/agenten-lokal.conf ]]; then
  printf '{\n  "heikle_pfade": []\n}\n' > "$ZIEL/agenten-lokal.conf"
  chown root:wheel "$ZIEL/agenten-lokal.conf"; chmod 0644 "$ZIEL/agenten-lokal.conf"
  ok "agenten-lokal.conf angelegt (leer, für eigene heikle Pfade)"
else
  ok "agenten-lokal.conf bleibt unverändert"
fi
install -o root -g wheel -m 0644 "$QUELLE/ch.kiaudit.daemon.plist" "$D_PLIST"
install -o root -g wheel -m 0644 "$QUELLE/ch.kiaudit.mitteilung.plist" "$A_PLIST"
ok "kopiert"
ls -l "$BIN" "$ZIEL" | sed 's/^/    /'

# ---------------------------------------------------------------------------
ZSHRC="$HOME_B/.zshrc"
if [[ -f $ZSHRC ]] && grep -qF 'KIAudit/kiaudit.zsh' "$ZSHRC"; then
  schritt "zsh-Hook: ist schon in ~/.zshrc eingetragen" "Nichts zu tun."
else
  schritt "zsh-Hook in ~/.zshrc eintragen" \
    "Am Ende von ~/.zshrc kommt diese Zeile dazu (vorher wird eine Sicherung angelegt):" \
    "  $HOOK_ZEILE" \
    "Der Hook selbst liegt root-eigen in $ZIEL und kann von Agenten nicht verändert werden." \
    "Da ~/.zshrc ein heikler Pfad ist, protokolliert KIAudit diese Änderung später als Benutzer-Aktion."
  if frage_ja "Zeile eintragen?"; then
    if [[ -f $ZSHRC ]]; then
      als_benutzer cp -p "$ZSHRC" "$ZSHRC.vor-kiaudit-$(date +%Y%m%d-%H%M%S)"
    fi
    printf '\n%s\n' "$HOOK_ZEILE" | als_benutzer tee -a "$ZSHRC" >/dev/null
    ok "eingetragen (wirkt in neuen Terminal-Fenstern)"
  else
    achtung "übersprungen: eingegebene Befehle werden nicht abgeglichen, ES-Programmstarts schon"
  fi
fi
als_benutzer mkdir -p -m 0700 "$HOME_B/Library/Logs/KIAudit-zsh"

# ---------------------------------------------------------------------------
FDA=$(sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
  "select auth_value from access where service='kTCCServiceSystemPolicyAllFiles' and client='$BIN/kiaudit-starter';" \
  2>/dev/null || true)
if [[ $FDA == "2" && $STARTER_NEU == 0 ]]; then
  schritt "Festplattenvollzugriff: schon erteilt" "kiaudit-starter hat Festplattenvollzugriff."
else
  schritt "Festplattenvollzugriff für kiaudit-starter erteilen (von Hand)" \
    "eslogger verlangt Festplattenvollzugriff. Nach Enter öffnen sich die Systemeinstellungen" \
    "(Datenschutz & Sicherheit → Festplattenvollzugriff) und ein Finder-Fenster mit kiaudit-starter." \
    "1. kiaudit-starter aus dem Finder-Fenster in die Liste ziehen" \
    "   (oder «+», dann Cmd+Shift+G und $BIN eingeben)." \
    "2. Schalter neben kiaudit-starter einschalten." \
    "3. Steht dort noch ein alter Eintrag kiaudit-starter, diesen mit «−» entfernen." \
    "Nur kiaudit-starter, nicht python3 und nicht Terminal."
  gui_benutzer open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" || true
  gui_benutzer open -R "$BIN/kiaudit-starter" || true
  echo "  Wenn der Schalter eingeschaltet ist:"
  weiter
fi

# ---------------------------------------------------------------------------
schritt "Mitteilungsdienst starten" \
  "ch.kiaudit.mitteilung läuft als $BENUTZER und meldet WARNUNGEN, den Tagesbericht und einen" \
  "stehengebliebenen Daemon. Danach kommt eine Test-Mitteilung." \
  "Er startet vor dem Daemon: sonst meldet die erste Inventaraufnahme «Mitteilungsdienst läuft nicht» (B4)."
# 2c-13 (B4, Mistral 4.2): vor dem Daemon starten
launchctl bootstrap "gui/$UID_B" "$A_PLIST" && ok "gestartet" || achtung "bootstrap meldete einen Fehler (läuft er schon?)"
if [[ -n $TN ]]; then
  launchctl asuser "$UID_B" sudo -u "$BENUTZER" "$TN" -title KIAudit -subtitle "Installation" \
    -message "Mitteilungen funktionieren." -group kiaudit-test >/dev/null 2>&1 || true
  echo "  Ist die Test-Mitteilung erschienen? (Sonst: Systemeinstellungen → Mitteilungen → terminal-notifier)"
fi

# ---------------------------------------------------------------------------
schritt "Daemon starten und prüfen" \
  "launchctl bootstrap startet ch.kiaudit.daemon (läuft ab jetzt bei jedem Systemstart)." \
  "Danach 20 s warten und prüfen: läuft der Daemon, läuft eslogger, steht «Daemon gestartet» im Protokoll."
# 2c-9: Ein Fehler beim bootstrap führt in die Prüfung unten (mit Hinweisen und «Trotzdem weiterfahren?»),
# statt das Skript über set -e ohne Erklärung zu beenden.
if ! launchctl bootstrap system "$D_PLIST"; then
  achtung "launchctl bootstrap meldete einen Fehler (lief der Daemon schon? Hat BlockBlock das plist blockiert?)"
fi
for _ in $(seq 20); do sleep 1; printf '.'; done; echo
HEUTE=$(date +%Y-%m-%d)
FEHLER=0
# L6: Ausgabe zuerst speichern. «launchctl print | grep -q» kann mit pipefail fälschlich scheitern,
# weil grep -q früh beendet und launchctl dann SIGPIPE erhält.
D_STATUS=$(launchctl print "system/$D_LABEL" 2>/dev/null || true)
if [[ $D_STATUS == *"state = running"* ]]; then ok "Daemon läuft"; else achtung "Daemon läuft nicht"; FEHLER=1; fi
if pgrep -x eslogger >/dev/null; then ok "eslogger läuft"; else achtung "eslogger läuft nicht"; FEHLER=1; fi
if grep -q "Daemon gestartet" "$LOGS/system/$HEUTE.log" 2>/dev/null; then ok "«Daemon gestartet» im Protokoll"; else achtung "keine Startzeile im Protokoll"; FEHLER=1; fi
if grep -q "eslogger beendet" "$LOGS/system/$HEUTE.log" 2>/dev/null; then
  achtung "eslogger wurde beendet: meist fehlt der Festplattenvollzugriff für kiaudit-starter"; FEHLER=1
fi
echo "  Letzte Zeilen system/$HEUTE.log:"
tail -n 8 "$LOGS/system/$HEUTE.log" 2>/dev/null | sed 's/^/    /' || true
if [[ -s $LOGS/system/daemon-ausgabe.log ]]; then
  echo "  daemon-ausgabe.log:"; tail -n 8 "$LOGS/system/daemon-ausgabe.log" | sed 's/^/    /'
fi
if [[ $FEHLER == 1 ]]; then
  achtung "Nicht alles grün. Daemon wieder anhalten mit: sudo launchctl bootout system/$D_LABEL"
  frage_ja "Trotzdem weiterfahren?" || exit 1
fi

# ---------------------------------------------------------------------------
schritt "Abschluss: Hash-Kette prüfen" "kiaudit_pruefen.py liest das Rohprotokoll und prüft die Kette."
/usr/bin/python3 -I -B "$BIN/kiaudit_pruefen.py" || true

fett "Fertig."
cat <<T
  Protokolle:      $LOGS  (im Finder: Cmd+Shift+G, /Library/Logs/KIAudit)
  Warnungen:       $LOGS/WARNUNGEN.log
  Inventar:        $LOGS/hintergrund/AKTUELL.md  (erste Aufnahme ca. 30 s nach dem Start)
  Tagesbericht:    $LOGS/tagesbericht/  (20:00, nur an Tagen mit Agenten-Aktivität)
  Eigene heikle Pfade: sudo nano "$ZIEL/agenten-lokal.conf"  (bleibt bei Updates erhalten)
  Daemon neu laden nach Änderung an agenten.conf oder agenten-lokal.conf:
                   sudo launchctl kickstart -k system/$D_LABEL
  Entfernen:       sudo bash deinstallieren.sh
  Neues Terminal-Fenster öffnen, damit der zsh-Hook aktiv wird.
T
