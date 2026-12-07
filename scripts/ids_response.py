#!/usr/bin/env python3
"""Automated response for Suricata: block attacking IPs with ipset + iptables.

Follows /var/log/suricata/eve.json. When an alert passes should_block() and the
source IP is not allowlisted, the IP goes into the ipset "ids_block" with a timeout;
the kernel deletes it by itself when the timeout runs out (auto-expiry).

Run (root needed for iptables):
    sudo python3 scripts/ids_response.py --dry-run   # only log what it WOULD block
    sudo python3 scripts/ids_response.py             # really block
    sudo python3 scripts/ids_response.py --cleanup   # remove firewall rules + set
"""
import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
from datetime import datetime

EVE = "/var/log/suricata/eve.json"
SET = "ids_block"
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs", "response.log")

# ------------------------------------------------------------------ YOUR DECISIONS
# TODO(you) 1: IPs/networks that must NEVER be blocked, even if they trigger an alert.
#   Think: what breaks if you block your own laptop? your router? the Docker gateway?
#   Format: strings like "192.168.18.1" or "10.0.0.0/8".
ALLOWLIST = [
    "127.0.0.1",      # localhost
    "192.168.18.1",   # home router - blocking it kills the internet
    "192.168.18.9",   # this laptop - never lock myself out
    "172.30.0.1",     # Docker lab gateway
]

# TODO(you) 2: how long a block lasts, in seconds (the "auto-expiry").
#   Too short = attacker comes back fast. Too long = a false positive locks someone out for ages.
BLOCK_SECONDS = 180   # 3 minutes: long enough to stop the attack, short enough that a false positive heals itself


def should_block(alert: dict) -> bool:
    """Decide if one alert is worth an automatic block."""
    sid = alert["signature_id"]   # our rules are 1000001-1000099, ET rules are 2000000+
    severity = alert["severity"]  # 1 = high, 2 = medium, 3 = low
    # TODO(you) 3: replace the next line with ONE line: return <condition>
    #   Only our own tuned rules? Also severity-1 ET rules? Think about false positives:
    #   the ET rule we saw 7,779 times ("Ethertype unknown") must never block anyone.
    return 1000001 <= sid <= 1000099   # only our own tuned rules can block
# ---------------------------------------------------------------------------------


def log(msg: str) -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    print(line, flush=True)
    with open(LOG, "a") as f:
        f.write(line + "\n")


def run(*cmd: str, check: bool = True) -> bool:
    return subprocess.run(cmd, check=check, capture_output=True).returncode == 0


def setup_firewall() -> None:
    run("ipset", "create", SET, "hash:ip", "timeout", str(BLOCK_SECONDS), "-exist")
    # Lab traffic is container->container across a bridge: make it pass through iptables.
    run("modprobe", "br_netfilter")
    run("sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=1")
    for chain in ("INPUT", "DOCKER-USER"):        # traffic to this host / to containers
        rule = [chain, "-m", "set", "--match-set", SET, "src", "-j", "DROP"]
        if not run("iptables", "-C", *rule, check=False):
            run("iptables", "-I", *rule)


def cleanup() -> None:
    for chain in ("INPUT", "DOCKER-USER"):
        run("iptables", "-D", chain, "-m", "set", "--match-set", SET, "src", "-j", "DROP", check=False)
    run("ipset", "destroy", SET, check=False)
    print("firewall rules and ipset removed")


def follow(path: str):
    """Yield new lines appended to path, like `tail -F` (survives log rotation)."""
    f = open(path)
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.5)
        try:
            if os.stat(path).st_ino != inode:      # file was rotated: reopen
                f.close()
                f = open(path)
                inode = os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            pass


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="log decisions, change nothing")
    p.add_argument("--cleanup", action="store_true", help="remove firewall rules and exit")
    args = p.parse_args()

    if os.geteuid() != 0:
        sys.exit("run with sudo (iptables needs root)")
    if args.cleanup:
        return cleanup()
    if not ALLOWLIST or not BLOCK_SECONDS:
        sys.exit("fill ALLOWLIST and BLOCK_SECONDS at the top of the script first")
    allow = [ipaddress.ip_network(n, strict=False) for n in ALLOWLIST]

    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    if not args.dry_run:
        setup_firewall()
    log(f"started ({'DRY-RUN' if args.dry_run else 'ENFORCING'}), block time {BLOCK_SECONDS}s, "
        f"allowlist {ALLOWLIST}")

    for line in follow(EVE):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue                                # half-written line, skip
        if ev.get("event_type") != "alert" or not should_block(ev["alert"]):
            continue
        src, sig = ev["src_ip"], ev["alert"]["signature"]
        if any(ipaddress.ip_address(src) in n for n in allow):
            log(f"ALLOWLISTED {src} - not blocking ({sig})")
            continue
        if args.dry_run:
            log(f"WOULD BLOCK {src} for {BLOCK_SECONDS}s ({sig})")
        elif run("ipset", "add", SET, src, "timeout", str(BLOCK_SECONDS), "-exist"):
            log(f"BLOCKED {src} for {BLOCK_SECONDS}s ({sig})")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped (blocks stay until they expire; --cleanup removes them now)")
