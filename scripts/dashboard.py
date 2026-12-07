#!/usr/bin/env python3
"""NIDS dashboard: turn Suricata's eve.json into a 4-panel PNG report.

    sg suricata -c ".venv/bin/python scripts/dashboard.py"          # -> dashboard.png
    .venv/bin/python scripts/dashboard.py --eve copy.json -o out.png
"""
import argparse
import json
import os
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")                      # draw to a file, no window needed
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
LOCAL_SIDS = range(1000001, 1000100)       # our own rules


def load_alerts(path):
    """Read eve.json line by line and keep only alerts from OUR rules."""
    alerts = []
    with open(path) as f:
        for line in f:
            if '"event_type":"alert"' not in line:   # fast pre-filter before JSON parsing
                continue
            ev = json.loads(line)
            if ev["alert"]["signature_id"] in LOCAL_SIDS:
                ev["time"] = datetime.strptime(ev["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
                alerts.append(ev)
    return alerts


def count_techniques(alerts):
    """Return a Counter like {"T1046": 6, "T1110": 7, ...}."""
    counts = Counter()
    for a in alerts:
        techniques = a["alert"].get("metadata", {}).get("mitre_technique_id", [])
        counts.update(techniques)   # Counter.update(list) adds 1 for every item in the list
    return counts


def count_blocks(path):
    """How many automatic blocks did ids_response.py perform?"""
    if not os.path.exists(path):
        return 0
    with open(path) as f:
        return sum(" BLOCKED " in line for line in f)


def barh(ax, counter, title, color):
    items = counter.most_common(10)[::-1]        # biggest at the top
    if not items:
        ax.text(0.5, 0.5, "no data", ha="center", va="center", transform=ax.transAxes)
    else:
        labels, values = zip(*items)
        ax.barh(labels, values, color=color)
        for i, v in enumerate(values):
            ax.text(v, i, f" {v}", va="center")
    ax.set_title(title, loc="left", fontweight="bold")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--eve", default="/var/log/suricata/eve.json")
    p.add_argument("--blocks", default=os.path.join(HERE, "..", "logs", "response.log"))
    p.add_argument("-o", "--out", default=os.path.join(HERE, "..", "dashboard.png"))
    args = p.parse_args()

    alerts = load_alerts(args.eve)
    if not alerts:
        raise SystemExit("no alerts from local rules found - run the attacks first")

    fig, ax = plt.subplots(2, 2, figsize=(15, 9))
    first, last = min(a["time"] for a in alerts), max(a["time"] for a in alerts)
    fig.suptitle(f"CodeAlpha NIDS - {len(alerts)} alerts from custom rules, "
                 f"{count_blocks(args.blocks)} automatic block(s)   "
                 f"({first:%Y-%m-%d %H:%M} to {last:%Y-%m-%d %H:%M})", fontsize=14, fontweight="bold")

    # 1) timeline: alerts per minute
    #    (only minutes with activity: lab attacks are short bursts hours apart)
    per_min = Counter(a["time"].replace(second=0, microsecond=0) for a in alerts)
    times = sorted(per_min)
    ax[0][0].bar([f"{t:%m-%d %H:%M}" for t in times], [per_min[t] for t in times], color="#c0392b")
    ax[0][0].tick_params(axis="x", rotation=60, labelsize=8)
    ax[0][0].set_title("Alerts per minute (active minutes only)", loc="left", fontweight="bold")

    # 2) which rule fired
    barh(ax[0][1], Counter(a["alert"]["signature"].replace("LOCAL ", "") for a in alerts),
         "Alerts by rule", "#2980b9")
    # 3) who attacked
    barh(ax[1][0], Counter(a["src_ip"] for a in alerts), "Top source IPs (attackers)", "#8e44ad")
    # 4) MITRE ATT&CK view
    barh(ax[1][1], count_techniques(alerts), "Alerts by MITRE ATT&CK technique", "#27ae60")

    fig.tight_layout()
    fig.savefig(args.out, dpi=110)
    print(f"saved {os.path.normpath(args.out)} ({len(alerts)} alerts)")


if __name__ == "__main__":
    main()
