#!/bin/bash
# KIAudit entfernen
#   sudo bash deinstallieren.sh
# Fragt, ob die Protokolle bleiben sollen (Standard: ja, sie bleiben).
# Das Anhalten des Daemons steht als «Daemon beendet» im Protokoll und (ab Phase 4) auf dem NAS.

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
rm -rf "$ZIEL"
ok "$ZIEL entfernt (Programme, agenten.conf, Zustand)"

ZSHRC="$HOME_B/.zshrc"
if [[ -f $ZSHRC ]] && grep -qF 'KIAudit/kiaudit.zsh' "$ZSHRC"; then
  sudo -u "$BENUTZER" cp -p "$ZSHRC" "$ZSHRC.vor-kiaudit-entfernen-$(date +%Y%m%d-%H%M%S)"
  sudo -u "$BENUTZER" sed -i '' '/KIAudit\/kiaudit\.zsh/d' "$ZSHRC"
  ok "Hook-Zeile aus ~/.zshrc entfernt (Sicherung liegt daneben)"
fi
rm -rf "$HOME_B/Library/Logs/KIAudit-zsh" "$HOME_B/Library/Application Support/KIAudit-Mitteilung"
rm -f "$HOME_B/Library/Logs/KIAudit-Mitteilung.log"

if frage_ja "Auch alle Protokolle in $LOGS löschen?"; then
  rm -rf "$LOGS"
  ok "Protokolle gelöscht"
else
  ok "Protokolle bleiben in $LOGS"
fi

fett "Noch von Hand:"
echo "  Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff:"
echo "  Eintrag kiaudit-starter mit «−» entfernen."
