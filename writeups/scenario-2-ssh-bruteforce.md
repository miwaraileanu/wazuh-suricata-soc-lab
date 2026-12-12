# Scenario 2 — SSH brute force (Hydra)

**Date:** 2026-12-12
**Attacker:** Kali (192.168.56.90) · **Target:** Ubuntu client (192.168.56.30)
**Detection sources:** Suricata (network) + Wazuh agent reading `/var/log/auth.log` (host)
**Kill Chain:** Exploitation · **MITRE ATT&CK:** T1110.001 (Password Guessing), T1078 (Valid Accounts)

---

## Objective

Run a credential brute force against SSH and confirm the attack is caught at
**two independent layers** — on the network by Suricata, and on the host by
Wazuh — and that a successful login (account compromise) is flagged.

## Target preparation

A deliberately weak account was created on the Ubuntu client so one guess would
succeed and the "successful login after brute force" case could be observed:

```bash
sudo useradd -m victim
echo 'victim:password123' | sudo chpasswd
```

## Attack

```bash
# from Kali
echo -e "admin\nroot\ntest\nvictim\nuser" > users.txt
echo -e "123456\npassword\nadmin\npassword123\nletmein" > pass.txt
hydra -L users.txt -P pass.txt ssh://192.168.56.30 -t 4 -V
```

Result — the weak account was cracked:

```
[22][ssh] host: 192.168.56.30   login: victim   password: password123
1 of 1 target successfully completed, 1 valid password found
```

![Hydra cracks the victim account](../docs/images/13-hydra-success.png)

## Detection — three independent layers

| Layer | Agent | Rule | Level | Description |
|---|---|---|---|---|
| Network | wazuh | 86601 | 3 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce |
| Host | ubuntu_client | 5710 | 5 | sshd: attempt to login using a non-existent user |
| Host | ubuntu_client | 5760 | 5 | sshd: authentication failed |
| Host | ubuntu_client | 5551 / 5712 | 10 | PAM multiple failed logins / sshd brute force |
| Host | ubuntu_client | 40112 | 12 | **Multiple authentication failures followed by a success** |

The network layer (Suricata) saw the burst of SSH connections:

![Suricata SSH brute-force alerts](../docs/images/14-suricata-ssh-scan.png)

The host layer (Wazuh, from auth.log) produced the graded detections,
culminating in rule **5712** (brute force) at level 10 and rule **40112** —
the account compromise — at level 12. Full export in
`docs/logs/events-ssh-bruteforce-full.csv`.

![Host brute-force alerts in the dashboard](../docs/images/16-host-bruteforce-alerts.png)

## Issue found and fixed — the key troubleshooting

At first the brute force produced **only** network alerts. No host alert (5712)
appeared, even though `/var/log/auth.log` on the client clearly showed
`Failed password ... from 192.168.56.90`. Two causes:

**1. The agent collected from journald, not auth.log.**
The Ubuntu agent's default `ossec.conf` had a single `journald` input. The
built-in SSH rules are written for syslog-format log lines and did not match
the journald events, so nothing fired. Fix — add an explicit file input:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
```
```bash
sudo systemctl restart wazuh-agent
```

![Agent config with auth.log added](../docs/images/15-agent-authlog-config.png)

After this, rules 5710 / 5760 / 5551 / 5712 / 40112 all fired on the next run.

**2. A pinned agent hid the Suricata alerts.**
Suricata runs on the server, so its alerts belong to the manager (agent `000`,
name `wazuh`). With the `ubuntu_client` agent pinned in the dashboard, those
alerts were filtered out of view. Unpinning the agent and searching
`rule.groups: suricata` revealed all 30 of them.

## Takeaway

One brute force, seen three ways: the network sensor flags the connection
pattern, the host flags the failed logins and the brute-force threshold, and a
correlation rule flags the moment failures turn into a success. That overlap —
and knowing where to look when one layer is silent — is the point of a SIEM.
