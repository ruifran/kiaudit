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

echo
if [[ $FEHLER == 0 ]]; then echo "Alle Tests bestanden."; else echo "Es gibt FEHLER."; fi
exit $FEHLER
