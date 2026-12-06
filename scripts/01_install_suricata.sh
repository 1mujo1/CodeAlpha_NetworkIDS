#!/usr/bin/env bash
# Steps 12-15: install Suricata, point it at our network, load rules, prove it alerts.
# Run with:  sudo bash scripts/01_install_suricata.sh
set -euo pipefail

IFACE="wlo1"                                   # the Wi-Fi card Suricata will watch
HOME_NET="[192.168.18.0/24,172.16.0.0/12]"     # LAN + Docker networks (attacker container later)
CONF=/etc/suricata/suricata.yaml
LOG="$(dirname "$0")/../logs/01_install.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee "$LOG") 2>&1                      # keep a copy of everything for review

echo "== Step 12: install Suricata from the official OISF PPA =="
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update -q
apt-get install -y suricata
systemctl stop suricata                        # don't run until it's configured
suricata -V

echo "== Step 13: configure HOME_NET and capture interface =="
[ -f "$CONF.orig" ] || cp "$CONF" "$CONF.orig"  # untouched backup, made once
sed -i -E "s|^(\s*)HOME_NET:.*|\1HOME_NET: \"$HOME_NET\"|" "$CONF"
sed -i -E "0,/- interface: eth0/s//- interface: $IFACE/" "$CONF"   # first match = af-packet section
[ -f /etc/default/suricata ] && sed -i -E "s/^IFACE=.*/IFACE=$IFACE/" /etc/default/suricata
grep -nE '^\s*HOME_NET:|- interface: '"$IFACE" "$CONF"

echo "== Step 14: download the ET Open ruleset =="
suricata-update
suricata -T -c "$CONF"                         # config + rules syntax test

echo "== Step 15: start and trigger a known test alert =="
systemctl enable --now suricata
echo "waiting for rules to load..."
for i in $(seq 1 60); do
  grep -q "Engine started" /var/log/suricata/suricata.log 2>/dev/null && break
  sleep 2
done
# Rule 2100498 fires on the text "uid=0(root)" (output of `id` on a hacked box) in any packet.
# testmynids.org is gone, so we put that text in an outbound HTTP request ourselves.
curl -s -m 10 -o /dev/null "http://example.com/?q=uid=0(root)" || echo "trigger request failed (no internet?)"
sleep 5

# let the normal user read alerts (dashboard/response scripts) - takes effect on next login
[ -n "${SUDO_USER:-}" ] && usermod -aG suricata "$SUDO_USER"
echo "--- fast.log ---"
grep 2100498 /var/log/suricata/fast.log || echo "NO ALERT YET - tell Claude"
echo "== done =="
