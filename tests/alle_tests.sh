#!/bin/bash
# Alle Tests ohne root, unter macOS oder Linux, nur mit python3 (ab 3.7):
#   bash tests/alle_tests.sh          # prüfen
#   bash tests/alle_tests.sh --neu    # Referenzausgaben in tests/erwartet/ neu schreiben (nach gewollten Änderungen)
#
# 1. Drei echte eslogger-Aufnahmen (gekürzt, anonymisiert) nachspielen und mit den Referenzen vergleichen
# 2. Künstliche Kernfälle (test_synth.py)
# 3. 2b-Teile: zsh-Abgleich, Inventar, Tagesbericht, Aufbewahrung (test_2b.sh)
# 4. Ein Fall pro Audit-Korrektur (test_2c.py), dazu die Fälle aus dem Review (2c-2)
# 5. Synthetischer Lasttest (lasttest.py): Durchsatz und begrenzter Prozessbaum
# 6. Installer: Prüfkopie enthält alle Dateien aus PRUEFSUMMEN.sha256 (2c-7)
# 7. Lese-Skript für den Probebetrieb (werkzeuge/probebetrieb.py, «kicheck», Fälle in test_kicheck.py)
set -u
cd "$(dirname "$0")" || exit 1
CODE=../kiaudit
export TZ=Europe/Zurich PYTHONDONTWRITEBYTECODE=1
NEU=0; [[ ${1:-} == "--neu" ]] && NEU=1
T=$(mktemp -d "${TMPDIR:-/tmp}/kiaudit-tests.XXXXXX")
trap 'rm -rf "$T"' EXIT
FEHLER=0

sammeln() {  # lesbare Protokolle eines Ausgabeordners in fester Reihenfolge
  (cd "$1" && find . -type f \( -name '*.log' -o -name '*.md' \) | LC_ALL=C sort | while read -r f; do
    echo "== $f"; cat "$f"; done)
}

vergleichen() {  # name, datei
  local soll="erwartet/$1.txt"
  if [[ $NEU == 1 ]]; then cp "$2" "$soll"; echo "  neu geschrieben: $soll"; return; fi
  if diff -u "$soll" "$2" > "$T/diff.txt"; then
    echo "  OK      $1"
  else
    echo "  FEHLER  $1 weicht ab:"; head -40 "$T/diff.txt" | sed 's/^/    /'; FEHLER=1
  fi
}

kette() {  # ausgabeordner
  if python3 -B $CODE/kiaudit_pruefen.py --roh "$1/roh" --zustand "$1/zustand.json" > "$T/kette.txt"; then
    echo "  OK      Hash-Kette intakt"
  else
    echo "  FEHLER  Hash-Kette:"; sed 's/^/    /' "$T/kette.txt"; FEHLER=1
  fi
}

echo "1. Echte Aufnahmen (gekürzt, anonymisiert)"
for gz in aufnahmen/*.jsonl.gz; do
  n=$(basename "$gz" .jsonl.gz)
  gunzip -c "$gz" > "$T/$n.jsonl"
  python3 -B $CODE/kiaudit_daemon.py --konfig $CODE/agenten.conf --home /Users/user \
    --ausgabe "$T/$n" --eingabe "$T/$n.jsonl" > "$T/$n.statistik"
  { sammeln "$T/$n"; echo "== Statistik"; cat "$T/$n.statistik"; } > "$T/$n.txt"
  vergleichen "aufnahme-$n" "$T/$n.txt"
  kette "$T/$n"
done

echo "2. Künstliche Kernfälle"
python3 test_synth.py "$T/synth.jsonl" > /dev/null
python3 -B $CODE/kiaudit_daemon.py --konfig $CODE/agenten.conf --home /Users/user \
  --ausgabe "$T/synth" --eingabe "$T/synth.jsonl" > "$T/synth.statistik"
{ sammeln "$T/synth"; echo "== Statistik"; cat "$T/synth.statistik"; } > "$T/synth.txt"
vergleichen synth "$T/synth.txt"
kette "$T/synth"

echo "3. Teile aus 2b"
bash test_2b.sh > "$T/test_2b.txt" 2>&1
vergleichen test_2b "$T/test_2b.txt"

echo "4. Audit-Korrekturen"
if python3 test_2c.py --code $CODE > "$T/2c.txt"; then
  echo "  OK      $(tail -1 "$T/2c.txt")"
else
  sed 's/^/    /' "$T/2c.txt"; FEHLER=1
fi

echo "5. Synthetischer Lasttest"
if python3 lasttest.py --code $CODE > "$T/last.txt"; then
  sed 's/^/  OK      /' "$T/last.txt"
else
  sed 's/^/    /' "$T/last.txt"; FEHLER=1
fi

echo "6. Installer"
# Nur die Zuweisungen von DATEIEN und KOPIEREN auswerten, nicht das Skript ausführen (braucht macOS und root).
# DATEIEN=( … ) endet an der ersten Zeile mit «)», KOPIEREN=( … ) steht auf einer Zeile.
awk '/^DATEIEN=\(/{d=1} d{print; if (/\)/) d=0} /^KOPIEREN=\(.*\)$/{print}' $CODE/installieren.sh > "$T/listen.sh"
touch "$T/install.diff"
( source "$T/listen.sh"
  printf '%s\n' "${KOPIEREN[@]}" | grep -vx PRUEFSUMMEN.sha256 | LC_ALL=C sort > "$T/kopie.txt"
  awk '{print $2}' $CODE/PRUEFSUMMEN.sha256 | LC_ALL=C sort > "$T/summen.txt"
  diff "$T/summen.txt" "$T/kopie.txt" > "$T/install.diff" )
if [[ -s $T/listen.sh && ! -s $T/install.diff ]] && grep -q '^KOPIEREN=(' "$T/listen.sh"; then
  echo "  OK      Prüfkopie enthält alle Dateien aus PRUEFSUMMEN.sha256"
else
  echo "  FEHLER  Prüfkopie und PRUEFSUMMEN.sha256 passen nicht zusammen:"; sed 's/^/    /' "$T/install.diff"; FEHLER=1
fi

echo "7. Lese-Skript Probebetrieb"
# Auf der Ausgabe von Schritt 2 (Lücke, Warnungen, Kennzahlen) und Schritt 3 (Terminal, Inventar, Tagesbericht).
# Aufwachzeiten aus einer festen pmset-Zeile: die Lücke um 23:58:07 liegt 27 s nach dem Wake.
printf '2026-11-16 23:57:30 +0100 DarkWake            \tDarkWake from Deep Idle\n2026-11-16 23:57:40 +0100 Wake                \tWake from Deep Idle\n' > "$T/pmset.txt"
K="python3 -B werkzeuge/probebetrieb.py --ohne-system --pruefen $CODE/kiaudit_pruefen.py"
{ echo "== synth, 3 Tage"
  $K --logs "$T/synth" --zustand "$T/synth/zustand.json" --home /Users/user --ausgabe "$T/kc" \
    --jetzt "2026-11-18 20:00:00" --tage 3 --pmset "$T/pmset.txt" 2>/dev/null
  echo "== Merker: zweiter Lauf beginnt beim ersten"
  $K --logs "$T/synth" --zustand "$T/synth/zustand.json" --home /Users/user --ausgabe "$T/kc" \
    --jetzt "2026-11-19 20:00:00" 2>/dev/null | head -1
  echo "== Dateien"; (cd "$T/kc" && ls)
  echo "== Von Hand: NEU gegen Vortag, Lücken nach Start, unter älterer Version und ohne Aufwachen"
  H="$T/hand"; mkdir -p "$H/system"
  z() { printf '%s | %s | %s | %s | %s | %s | \n' "$@"; }
  { z "2026-11-19 09:00:00" INFO KIAudit Daemon "Daemon gestartet" "Version 2c-17, Home /Users/user, 9 Prozesse im Baum"
    z "2026-11-20 09:00:00" INFO KIAudit Daemon "Daemon gestartet" "Version 2c-17, Home /Users/user, 9 Prozesse im Baum"
    z "2026-11-20 09:50:00" HINWEIS KIAudit Daemon "Daemon beendet" "SIGTERM"
    z "2026-11-20 10:00:00" INFO KIAudit Daemon "Daemon gestartet" "Version 2c-18, Home /Users/user, 9 Prozesse im Baum"
  } > "$H/system/all.log"
  grep '^2026-11-19' "$H/system/all.log" > "$H/system/2026-11-19.log"
  grep '^2026-11-20' "$H/system/all.log" > "$H/system/2026-11-20.log"; rm "$H/system/all.log"
  { z "2026-11-19 12:00:00" WARNUNG claude-desktop App "heikler Pfad: angelegt" "/Users/user/.ssh/a"
    z "2026-11-20 09:30:00" WARNUNG KIAudit Daemon "Lücke im ES-Strom: 40 Ereignisse fehlen" ""
    z "2026-11-20 10:00:30" WARNUNG KIAudit Daemon "Lücke im ES-Strom: 7 Ereignisse fehlen" ""
    z "2026-11-20 10:00:31" WARNUNG KIAudit Daemon "Lücke im ES-Strom: 3 Ereignisse fehlen" ""
    z "2026-11-20 10:30:00" WARNUNG KIAudit Daemon "Lücke im ES-Strom: 12 Ereignisse fehlen" ""
    z "2026-11-20 11:00:00" WARNUNG claude-desktop App "heikler Pfad: angelegt" "/Users/user/.ssh/b"
    z "2026-11-20 11:05:00" WARNUNG gemini-cli CLI "heikler Pfad: geändert" "/Users/user/.zshrc"
  } > "$H/WARNUNGEN.log"
  printf '2026-11-20 08:00:00 +0100 Wake                \tWake from Deep Idle\n' > "$T/pmset2.txt"
  $K --logs "$H" --zustand /nicht/da --home /Users/user --pruefen /nicht/da/pruefen.py \
    --jetzt "2026-11-20 20:00:00" --tage 1 --pmset "$T/pmset2.txt" --nur-anzeigen | sed -n '2p;/^## 2/,/^## 5/p'
  echo "== 2b"
  $K --logs /tmp/kiaudit-2b-test/aus --zustand /tmp/kiaudit-2b-test/aus/zustand.json \
    --home /tmp/kiaudit-2b-test/home/user --jetzt "2026-11-16 21:00:00" --tage 1 --nur-anzeigen
  echo "== Fälle aus der Prüfung vom 14.12.2026 (test_kicheck.py)"
  mkdir -p "$T/kf"
  python3 -B test_kicheck.py "$T/kf" "$T/synth" "$CODE/kiaudit_pruefen.py"
} > "$T/kc.txt" 2>&1
vergleichen probebetrieb "$T/kc.txt"

echo
if [[ $FEHLER == 0 ]]; then echo "Alle Tests bestanden."; else echo "Es gibt FEHLER."; fi
exit $FEHLER
