#!/bin/bash
# KIAudit entfernen
#   sudo bash deinstallieren.sh
# Fragt, ob die Protokolle bleiben sollen (Standard: ja, sie bleiben).
# Das Anhalten des Daemons steht als «Daemon beendet» im Protokoll und (ab Phase 4) auf dem NAS.
#
# Entfernt alles, was installieren.sh anlegt:
#   /Library/Application Support/KIAudit/                Programme, agenten.conf (auch Sicherungen), agenten-lokal.conf, Zustand
#   /Library/LaunchDaemons/ch.kiaudit.daemon.plist       von macOS vorgegebener Ort für Daemons
#   /Library/LaunchAgents/ch.kiaudit.mitteilung.plist    von macOS vorgegebener Ort für Benutzerdienste
#   ~/.zshrc: die Hook-Zeile (Sicherung daneben)
#   ~/Library/Logs/KIAudit-zsh/, ~/Library/Application Support/KIAudit-Mitteilung/,
#   ~/Library/Logs/KIAudit-Mitteilung.log                 Dateien der Teile, die als Benutzer laufen
#   /private/var/root/kiaudit-install.*                  Prüfkopie eines abgebrochenen Installers
#   /Library/Logs/KIAudit/                               nur auf Wunsch (Frage am Schluss)
# Von Hand bleibt: Eintrag kiaudit-starter im Festplattenvollzugriff (macOS lässt ihn nur dort entfernen).

set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
ZIEL="/Library/Application Support/KIAudit"
LOGS="/Library/Logs/KIAudit"
D_LABEL="ch.kiaudit.daemon"
A_LABEL="ch.kiaudit.mitteilung"

fett()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()    { printf '  \033[32m✓\033[0m %s\n' "$*"; }
frage_ja() { local a; read -r -p "  $1 [j/n] " a </dev/tty; [[ $a == [jJyY]* ]]; }

[[ $EUID -eq 0 ]] || { echo "Bitte mit sudo starten."; exit 1; }
BENUTZER="${SUDO_USER:-}"
[[ -n $BENUTZER && $BENUTZER != root ]] || { echo "SUDO_USER fehlt."; exit 1; }
UID_B=$(id -u "$BENUTZER")
HOME_B=$(dscl . -read "/Users/$BENUTZER" NFSHomeDirectory | awk '{print $2}')

fett "KIAudit entfernen"
frage_ja "KIAudit wirklich anhalten und entfernen?" || exit 0

launchctl bootout "gui/$UID_B/$A_LABEL" 2>/dev/null && ok "Mitteilungsdienst angehalten" || true
launchctl bootout "system/$D_LABEL" 2>/dev/null && ok "Daemon angehalten" || true
rm -f "/Library/LaunchDaemons/$D_LABEL.plist" "/Library/LaunchAgents/$A_LABEL.plist"
ok "launchd-Dateien entfernt"
# L7: letzten Hash der Kette aufbewahren, solange die Protokolle bleiben (sonst ist das Ende der Kette
# nicht mehr belegbar). Er kommt zu den Protokollen nach system/.
# 2c-4: nur in einen echten, root-eigenen Ordner schreiben
if [[ -f "$ZIEL/zustand.json" && -d "$LOGS/system" && ! -L $LOGS && ! -L $LOGS/system && $(stat -f '%u' "$LOGS/system") == 0 ]]; then
  SICHER="$LOGS/system/zustand-bei-deinstallation-$(date +%Y%m%d-%H%M%S).json"
  cp -p "$ZIEL/zustand.json" "$SICHER"
  chown root:admin "$SICHER"; chmod 0640 "$SICHER"
  ok "letzter Hash gesichert: $SICHER"
fi
rm -rf "$ZIEL"
ok "$ZIEL entfernt (Programme, agenten.conf, agenten-lokal.conf)"

ZSHRC="$HOME_B/.zshrc"
if [[ -f $ZSHRC ]] && grep -qF 'KIAudit/kiaudit.zsh' "$ZSHRC"; then
  sudo -u "$BENUTZER" cp -p "$ZSHRC" "$ZSHRC.vor-kiaudit-entfernen-$(date +%Y%m%d-%H%M%S)"
  sudo -u "$BENUTZER" sed -i '' '/KIAudit\/kiaudit\.zsh/d' "$ZSHRC"
  ok "Hook-Zeile aus ~/.zshrc entfernt (Sicherung liegt daneben)"
fi
rm -rf "$HOME_B/Library/Logs/KIAudit-zsh" "$HOME_B/Library/Application Support/KIAudit-Mitteilung"
rm -f "$HOME_B/Library/Logs/KIAudit-Mitteilung.log"
ok "Dateien in deinem Library-Ordner entfernt (KIAudit-zsh, KIAudit-Mitteilung)"
# 2c-7: Prüfkopie eines abgebrochenen Installers (normalerweise löscht der Installer sie selbst)
for k in /private/var/root/kiaudit-install.*; do
  [[ -d $k && ! -L $k ]] && rm -rf "$k" && ok "alte Prüfkopie entfernt: $k"
done

if frage_ja "Auch alle Protokolle in $LOGS löschen?"; then
  rm -rf "$LOGS"
  ok "Protokolle gelöscht"
else
  ok "Protokolle bleiben in $LOGS"
fi

# 2c-7: Kontrolle, ob noch etwas übrig ist
fett "Kontrolle"
REST=0
for p in "$ZIEL" "/Library/LaunchDaemons/$D_LABEL.plist" "/Library/LaunchAgents/$A_LABEL.plist" \
         "$HOME_B/Library/Logs/KIAudit-zsh" "$HOME_B/Library/Application Support/KIAudit-Mitteilung"; do
  if [[ -e $p || -L $p ]]; then printf '  \033[33m!\033[0m noch vorhanden: %s\n' "$p"; REST=1; fi
done
if launchctl print "system/$D_LABEL" >/dev/null 2>&1; then echo "  ! Daemon ist noch geladen"; REST=1; fi
if launchctl print "gui/$UID_B/$A_LABEL" >/dev/null 2>&1; then echo "  ! Mitteilungsdienst ist noch geladen"; REST=1; fi
if [[ -f $ZSHRC ]] && grep -qF 'KIAudit/kiaudit.zsh' "$ZSHRC"; then echo "  ! Hook-Zeile steht noch in ~/.zshrc"; REST=1; fi
if pgrep -x eslogger >/dev/null; then
  echo "  ! eslogger läuft noch (KIAudit oder ein anderes Programm): pgrep -lf eslogger"; REST=1
fi
[[ $REST == 0 ]] && ok "keine Programmteile von KIAudit mehr vorhanden"
[[ -d $LOGS ]] && echo "  Protokolle bleiben: $LOGS"
for z in "$ZSHRC".vor-kiaudit*; do
  [[ -e $z ]] && echo "  Sicherung deiner ~/.zshrc bleibt (kannst du löschen): $z"
done

fett "Noch von Hand:"
echo "  Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff:"
echo "  Eintrag kiaudit-starter mit «−» entfernen (die Einstellungen öffnen sich jetzt)."
echo "  Falls du in BlockBlock eine Regel für KIAudit gemerkt hast: dort entfernen."
launchctl asuser "$UID_B" sudo -u "$BENUTZER" open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" 2>/dev/null || true
