#!/usr/bin/env bash
# Steps 16-17: load our custom rules and make Suricata also watch the lab bridge.
# Run with:  sudo bash scripts/02_load_rules.sh   (re-run any time you edit rules/local.rules)
set -euo pipefail
cd "$(dirname "$0")/.."
CONF=/etc/suricata/suricata.yaml

# 1) install our rules where the suricata user can read them
install -D -m 644 rules/local.rules /etc/suricata/rules/local.rules

# 2) tell Suricata to load them (once)
grep -q '/etc/suricata/rules/local.rules' "$CONF" || \
  sed -i 's|^  - suricata.rules$|  - suricata.rules\n  - /etc/suricata/rules/local.rules|' "$CONF"

# 3) also sniff the Docker lab bridge, not just Wi-Fi (once)
grep -q 'interface: br-idslab' "$CONF" || \
  sed -i 's|^af-packet:$|af-packet:\n  - interface: br-idslab\n    cluster-id: 98\n    cluster-type: cluster_flow\n    defrag: yes|' "$CONF"

# 4) syntax check BEFORE restarting - a broken rule must not take the sensor down
#    (-S = test ONLY our file: fast, and any error shown is definitely ours)
echo "checking your rules..."
suricata -T -c "$CONF" -S /etc/suricata/rules/local.rules \
  || { echo "!! rule error above - fix rules/local.rules (sensor NOT restarted)"; exit 1; }

systemctl restart suricata
echo "restarted - waiting for engine..."
sleep 30
grep -E "rules successfully loaded|signatures processed|Engine started|br-idslab" /var/log/suricata/suricata.log | tail -6
