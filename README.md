# CodeAlpha – Network Intrusion Detection System (Suricata)

**CodeAlpha Cyber Security Internship, Task 4.** A working NIDS lab built on **Suricata 8**. It has custom detection rules mapped to **MITRE ATT&CK**, a Docker attack lab to prove that they fire, an **automated response** that blocks attackers with `ipset`/`iptables`, and a **dashboard** built from Suricata's `eve.json`.

![dashboard](dashboard.png)

## Architecture
```
 ┌───────── Docker lab: br-idslab 172.30.0.0/24 ─────────┐
 │  attacker 172.30.0.66 ───── attacks ─────► victim .10 │      Wi-Fi wlo1
 │  (nmap, hydra, ping)                   (SSH + HTTP)   │   192.168.18.0/24
 └────────────────────────┬──────────────────────────────┘          │
                          │ AF_PACKET capture (both interfaces)     │
                          ▼                                         ▼
              ┌──────────────────────────────────────────────────────────┐
              │ Suricata 8.0.8  ·  53,670 ET Open rules + 5 custom rules │
              └──────────────────────────────┬───────────────────────────┘
                                             │ eve.json (JSON events)
                 ┌───────────────────────────┴─────────────────────┐
                 ▼                                                 ▼
     scripts/ids_response.py                             scripts/dashboard.py
     alert from our rules → not allowlisted?             timeline · rules ·
     → ipset add <ip> timeout 180                        attackers · ATT&CK
     → iptables DROP (INPUT + DOCKER-USER)               → dashboard.png
```

## Custom detection rules ([`rules/local.rules`](rules/local.rules))
| SID | Detects | Logic | ATT&CK |
|---|---|---|---|
| 1000001 | TCP SYN port scan | ≥ 20 SYN-only packets from one source in 5 s | T1046 Network Service Discovery |
| 1000002 | SSH brute force (rate) | ≥ 8 new connections to port 22 in 60 s | T1110 Brute Force |
| 1000003 | ICMP echo flood | ≥ 50 echo requests (type 8) in 5 s | T1498 Network Denial of Service |
| 1000004 | Nmap XMAS scan | FIN + PSH + URG set together (never seen in normal traffic) | T1046 Network Service Discovery |
| 1000005 | SSH brute-force *tool* | SSH client banner contains `libssh` (hydra) | T1110 Brute Force |

Each rule carries `metadata: mitre_tactic_id …, mitre_technique_id …`, so every alert in `eve.json` can be read as an ATT&CK technique, and the dashboard groups alerts that way.

### Detection gap found and fixed
The first hydra run was **missed** by rule 1000002. In `eve.json` it showed up as only about 2 connections per minute. Hydra tries several passwords on each TCP connection, and sshd slows every failed login down, so the attack stayed below the rate threshold. SSH is encrypted, so the failed logins themselves can't be seen on the wire. The SSH **version banner** is sent in cleartext before encryption starts, though, and hydra's says `libssh_0.10.6`. Rule 1000005 fingerprints that banner, so the **behaviour** rule and the **signature** rule now cover each other's blind spots.

## Validation: attack → detection
| Attack (from `attacker`) | Command | Fired |
|---|---|---|
| SYN port scan | `nmap -sS -p 1-1000 172.30.0.10` | 1000001 ✅ |
| XMAS scan | `nmap -sX -p 1-1000 172.30.0.10` | 1000004 ✅ |
| SSH brute force (cracked `admin:Summer2024!`) | `hydra -l admin -P wordlist.txt -t 4 ssh://172.30.0.10` | 1000002 ✅ 1000005 ✅ |
| Ping flood | `ping -f -c 500 172.30.0.10` | 1000003 ✅ |
| Known-bad response (`uid=0(root)`) | `curl "http://example.com/?q=uid=0(root)"` | ET 2100498 ✅ |

## Automated response ([`scripts/ids_response.py`](scripts/ids_response.py))
It follows `eve.json` like `tail -F` (and survives log rotation). For each alert:
1. **Decide:** only our own tuned rules (SID 1000001–1000099) can trigger a block. Generic ET rules are noisy (one of them fired 7,779 times in the lab), and an automated block on a false positive is a self-inflicted outage.
2. **Allowlist:** never block localhost, the router, this machine or the Docker gateway.
3. **Contain:** `ipset add ids_block <ip> timeout 180`. A single iptables rule in `INPUT` and `DOCKER-USER` drops everything from the set. ipset is a hash table, so lookups stay fast however many IPs are blocked, and the kernel **removes each IP itself** when its timeout expires.
4. **Log:** every decision goes to `logs/response.log`.

`--dry-run` logs what it *would* block without changing anything, and `--cleanup` removes the rules and the set. `br_netfilter` is enabled so that container-to-container traffic across the bridge passes through iptables.

## Repository layout
```
rules/local.rules                5 custom ATT&CK-mapped Suricata rules
lab/docker-compose.yml           isolated attack lab (attacker + victim)
scripts/01_install_suricata.sh   install, set HOME_NET + interface, suricata-update, test alert
scripts/02_load_rules.sh         syntax-check our rules, load them, watch the lab bridge, restart
scripts/ids_response.py          automated blocking (ipset/iptables, allowlist, auto-expiry)
scripts/dashboard.py             eve.json → dashboard.png
screenshots/                     evidence for every step
```

## How to run
```bash
sudo bash scripts/01_install_suricata.sh           # install + configure + verify (Ubuntu 24.04 / Zorin 18)
docker compose -f lab/docker-compose.yml up -d --build
sudo bash scripts/02_load_rules.sh                 # load custom rules, sniff br-idslab

sudo tail -f /var/log/suricata/fast.log | grep --line-buffered LOCAL    # live alerts
docker exec -it attacker nmap -sS -p 1-1000 172.30.0.10                 # attack

sudo apt install -y ipset
sudo python3 scripts/ids_response.py --dry-run     # then without --dry-run to enforce

python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
sg suricata -c ".venv/bin/python scripts/dashboard.py"    # → dashboard.png
```
Adjust `IFACE` and `HOME_NET` at the top of `01_install_suricata.sh`, and `ALLOWLIST` in `ids_response.py`, to match your network.

## Screenshots
| Suricata installed & configured | First alert (ET 2100498) |
|---|---|
| ![setup](screenshots/01-suricata-setup.png) | ![first alert](screenshots/02-first-alert.png) |

| Config test passes | Custom rules loaded (53,674 rules, 2 interfaces) |
|---|---|
| ![config test](screenshots/03-config-test.png) | ![rules loaded](screenshots/04-rules-loaded.png) |

| SYN scan detected | XMAS scan detected |
|---|---|
| ![nmap](screenshots/06-attack-nmap.png) | ![xmas](screenshots/07-attack-xmas.png) |

| Hydra cracks SSH, both T1110 rules fire | ICMP flood detected |
|---|---|
| ![hydra](screenshots/08-attack-hydra.png) | ![ping flood](screenshots/09-attack-ping-flood.png) |

| Rule 5: libssh fingerprint | Response in dry-run |
|---|---|
| ![rule 5](screenshots/05-rule5-libssh.png) | ![dry run](screenshots/10-dry-run.png) |

| Attacker blocked: curl times out, ipset countdown |
|---|
| ![blocked](screenshots/11-blocked.png) |

## Limitations and next steps
- A low-and-slow brute force that stays under the thresholds and uses a normal SSH client would need **host logs** (`auth.log`) as well as network detection.
- Suricata runs in **IDS mode**: blocking happens a moment *after* detection. Inline IPS mode (NFQUEUE) would drop the first packet, at the cost of adding latency to all traffic.
- Planned: forward `eve.json` to **Microsoft Sentinel** (Azure Monitor Agent) for analytics rules, incidents and a workbook.

---
Built as part of the **CodeAlpha Cyber Security Internship**. Task 1 is the [Network Sniffer](https://github.com/1mujo1/CodeAlpha_NetworkSniffer).
