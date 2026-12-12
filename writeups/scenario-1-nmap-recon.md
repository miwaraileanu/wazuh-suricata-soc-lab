# Scenario 1 — Network reconnaissance (Nmap)

**Date:** 2026-12-12
**Attacker:** Kali (192.168.56.90) · **Target:** Ubuntu client (192.168.56.30)
**Detection source:** Suricata IDS on the Wazuh manager (agent `wazuh`, 000)
**Kill Chain:** Reconnaissance · **MITRE ATT&CK:** T1046 — Network Service Discovery

![Kali Nmap scan](../docs/images/11-kali-nmap-scan.png)

---

## Objective

Confirm that the network sensor sees an attacker enumerating a target, and
understand exactly which parts of a port scan raise alerts and which do not.

## Attack

```bash
# from Kali
sudo nmap -sS 192.168.56.30                              # full SYN scan
sudo nmap -sS -p 1433,1521,3306,5432,5810 192.168.56.30  # targeted DB/VNC ports
```

The full scan reported one open port: `22/tcp ssh`. The targeted scan showed
all five probed ports closed — the host runs none of those services — but the
connection attempts themselves are what the IDS reacts to.

## Detection

Suricata raised ET SCAN alerts, forwarded to Wazuh as rule **86601**:

| Signature | dest port |
|---|---|
| ET SCAN Suspicious inbound to mySQL | 3306 |
| ET SCAN Suspicious inbound to MSSQL | 1433 |
| ET SCAN Suspicious inbound to Oracle SQL | 1521 |
| ET SCAN Suspicious inbound to PostgreSQL | 5432 |
| ET SCAN Potential VNC Scan 5800-5820 | 5811 |

![Suricata alerts in the Wazuh dashboard](../docs/images/12-suricata-alerts-dashboard.png)

All alerts show `src_ip 192.168.56.90` → `dest_ip 192.168.56.30`, so the
attacker is unambiguous. (See `docs/logs/events-suricata-scan.csv`.)

## What worked, and the gap

Suricata saw **every** connection in the full scan — roughly a thousand flow
records — but only raised alerts on *suspicious* ports (databases and VNC). It
did **not** raise a single "a port scan is happening" alert for the sweep as a
whole. That is a real detection gap: a scan of only non-flagged ports would
pass quietly.

**Planned fix:** a custom Wazuh rule that correlates many distinct destination
ports from one source IP in a short window, mapped to T1046. Draft lives in
`rules/local_rules.xml` (rule 100100).

## Bonus finding — the attacker gave itself away before scanning

Earlier in the capture, two alerts fired at boot:

```
ET INFO Possible Kali Linux hostname in DHCP Request Packet   (src 0.0.0.0)
```

When the Kali VM requested a DHCP lease, it advertised its hostname `kali`.
In a monitored network an analyst can flag an attacker's machine from a single
DHCP request, before any scan or exploit. This is why host-only DHCP should be
disabled in the lab — see the lessons in the main README.

## Lesson learned (operational)

The first run of this scan was accidentally aimed at `192.68.56.30` (a typo,
missing the `1`) — a real public address, not the lab. With Kali's NAT adapter
connected, that packet left the lab. **Fix adopted:** disconnect Kali's NAT
adapter during every attack run, so a typo cannot reach the internet.
