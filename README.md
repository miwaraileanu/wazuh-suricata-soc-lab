# Wazuh + Suricata SOC Home Lab

A detection lab built in VirtualBox to practise host and network detection, alert triage and detection tuning. Wazuh is the SIEM/XDR, Suricata is the network IDS, and Kali Linux is the attacker.

## Lab architecture

| VM | Role | OS | IP address |
|---|---|---|---|
| wazuh | Wazuh server (manager, indexer, dashboard) + Suricata IDS | Ubuntu Server | 192.168.56.5/24 |
| windows_client | Monitored endpoint | Windows | 192.168.56.10/24 |
| ubuntu_client | Monitored endpoint (with GUI for demonstrations) | Ubuntu Desktop | 192.168.56.30/24 |
| kali | Attacker | Kali Linux | 192.168.56.90/24 |
| Host PC | Admin workstation (dashboard access) | Windows | 192.168.56.1 |

**Network design**

- A dedicated VirtualBox host-only network, `192.168.56.0/24`, isolates lab traffic from the home network.
- Each VM has two adapters:
    - **Host-only** (`enp0s8` on Ubuntu) — all lab and attack traffic.
    - **NAT** (`enp0s3`) — used only for updates and the Wazuh installation, then switched off.
- All attacks run strictly over the host-only network.

---

## 1. VM preparation

### 1.1 Guest Additions prerequisites (Linux VMs)

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install build-essential dkms linux-headers-$(uname -r)
```

VirtualBox Guest Additions were then installed on all Linux VMs. A GUI was installed on the Ubuntu client only, to make each step of the lab easier to demonstrate. The Wazuh server stays headless; its dashboard is reached from the host browser, which saves RAM.

### 1.2 Static IP addresses

Every VM uses a static IP so that agents always reach the manager at a known address and alerts can be attributed to a fixed host.

**Ubuntu (server and client) — netplan**

The default netplan file `/etc/netplan/50-cloud-init.yaml` was edited to turn off DHCP on the host-only adapter and assign a static address:

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: true          # NAT adapter (updates only)
    enp0s8:
      dhcp4: false         # host-only lab adapter
      addresses:
        - 192.168.56.5/24  # 192.168.56.30/24 on the client
```

```bash
sudo chmod 600 /etc/netplan/50-cloud-init.yaml
sudo netplan try
ip a
```

No gateway is set on the host-only adapter; internet access, when needed, goes through NAT.

To stop cloud-init overwriting this file on reboot, network management by cloud-init was disabled:

```bash
sudo nano /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
```

```yaml
network: {config: disabled}
```

**Verification with netstat**

`net-tools` was installed to inspect listening services:

```bash
sudo apt install net-tools
netstat -tulnp
```

| Flag | Meaning |
|---|---|
| `-t` | TCP |
| `-u` | UDP |
| `-l` | listening ports only |
| `-n` | numeric addresses, no DNS lookups |
| `-p` | owning process |

> Note: netstat does not configure the IP address — netplan does. netstat is used to check which services are listening.

### 1.3 Windows endpoint

- Static IP `192.168.56.10/24` on the host-only adapter.
- Windows Defender Firewall: the inbound rule **File and Printer Sharing (Echo Request – ICMPv4-In)** was enabled, with its scope limited to the lab subnet, so connectivity can be tested with `ping` without opening ICMP to every network.
- Time zone set to match the other VMs, so events from all hosts line up correctly when building an attack timeline.

Connectivity between all VMs was confirmed with `ping`.

---

## 2. Wazuh server installation

```bash
sudo apt update && sudo apt install -y curl
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

The `-a` option installs the all-in-one deployment: Wazuh manager, indexer and dashboard on a single node.

**Issue:** the Ubuntu client VM crashed during the Wazuh installation, most likely because of host RAM pressure while both VMs were running. The client was reinstalled while the server installation finished.

### 2.1 Host firewall (UFW)

```bash
sudo ufw allow 443/tcp    # Wazuh dashboard
sudo ufw allow 1514/tcp   # agent event traffic
sudo ufw allow 1515/tcp   # agent enrollment
```

### 2.2 Snapshots

Snapshots of all VMs were taken after the Wazuh installation, so the lab can be rolled back if a later step or an attack breaks something.

---

## 3. Suricata network IDS

Suricata was installed on the Wazuh server, so its alerts are read locally by the manager without an extra VM.

### 3.1 VirtualBox: promiscuous mode

On the Wazuh server's host-only adapter: **Settings → Network → Adapter → Advanced → Promiscuous Mode: Allow All**. Without this, Suricata only sees traffic addressed to the server itself and misses traffic between other VMs (for example Kali → Ubuntu client).

### 3.2 Installation

```bash
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt update
sudo apt install suricata -y
sudo suricata-update     # downloads the ET Open ruleset
```

### 3.3 Configuration — `/etc/suricata/suricata.yaml`

```yaml
vars:
  address-groups:
    HOME_NET: "[192.168.56.0/24]"
    EXTERNAL_NET: "any"

af-packet:
  - interface: enp0s8

community-id: true
```

**Why `EXTERNAL_NET: "any"`**

Many ET rules match traffic from `$EXTERNAL_NET` to `$HOME_NET`. In a real network `EXTERNAL_NET` is `!$HOME_NET`, but in this lab the attacker (Kali) sits inside `HOME_NET`, so those rules would never fire. Setting `EXTERNAL_NET` to `any` lets the lab detect attacks from inside the network, which also reflects lateral movement.

**Issue found and fixed**

The first config test failed:

```
Info: conf-yaml-loader: Configuration node 'HOME_NET' redefined.
Error: detect: address var - "EXTERNAL_NET" has the complete IP space negated with its value "!$HOME_NET".
```

Cause: the default file still had an active `HOME_NET: "any"` line below the new one, so Suricata used `any`. With `EXTERNAL_NET: "!$HOME_NET"`, that negated the whole IP space. Found with:

```bash
sudo grep -n "HOME_NET:\|EXTERNAL_NET:" /etc/suricata/suricata.yaml
```

Fix: comment out `HOME_NET: "any"` and `EXTERNAL_NET: "!$HOME_NET"`, keep only `HOME_NET: "[192.168.56.0/24]"` and `EXTERNAL_NET: "any"`.

### 3.4 Test and start

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl enable --now suricata
sudo systemctl status suricata
```

Result: 53,740 rules loaded, 0 failed, 0 kernel packet drops.

### 3.5 Forwarding Suricata alerts to Wazuh

Added to `/var/ossec/etc/ossec.conf` on the manager, before `</ossec_config>`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

```bash
sudo systemctl restart wazuh-manager
```

### 3.6 Validation test

A TCP SYN scan was run from the host PC (192.168.56.1) against the Wazuh server (192.168.56.5):

```bash
nmap -sS 192.168.56.5
```

Suricata raised 5 alerts (plus 16 suppressed by rule thresholds), for example:

| Signature | Category |
|---|---|
| ET SCAN Suspicious inbound to mySQL port 3306 | Potentially Bad Traffic |
| ET SCAN Suspicious inbound to MSSQL port 1433 | Potentially Bad Traffic |
| ET SCAN Suspicious inbound to Oracle SQL port 1521 | Potentially Bad Traffic |
| ET SCAN Suspicious inbound to PostgreSQL port 5432 | Potentially Bad Traffic |
| ET SCAN Potential VNC Scan 5800-5820 | Attempted Information Leak |

Readable alert view:

```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert") | {time: .timestamp, src: .src_ip, dst: .dest_ip, port: .dest_port, sig: .alert.signature}'
```

> This was a pipeline test from the admin host. Attack scenarios are run from Kali (192.168.56.90) only, so the attacker is clear in the logs. If alerts from the admin host become noise later, the fix is to exclude that trusted address, not to disable the rule.

---

## 4. Wazuh agents

Agents were deployed from the dashboard: **Agents → Deploy new agent**, with server address `192.168.56.5`. Kali has no agent because it is the attacker.

**Ubuntu client** — package DEB amd64, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

**Windows client** — package MSI 32/64 bits, install command run in PowerShell as Administrator, then:

```powershell
NET START Wazuh
```

Both agents are enrolled and reporting to the manager.

### 4.1 Sysmon on the Windows endpoint

Standard Windows event logs are sparse, so Sysmon was installed to capture richer endpoint telemetry: full process creation with command lines, network connections, file creation and registry changes. Wazuh parses Sysmon events and maps them to MITRE ATT&CK.

Sysmon was installed with the SwiftOnSecurity configuration, then forwarded to Wazuh by adding to the agent's `ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

---

## 5. Attack scenarios

The attacker is Kali (192.168.56.90). Before each run, Kali's NAT adapter is disconnected so a typo can never send a scan to a real host on the internet. The clocks on all VMs are synchronised so the events line up into a single timeline.

Full write-ups with evidence and screenshots:
- [`writeups/scenario-1-nmap-recon.md`](writeups/scenario-1-nmap-recon.md)
- [`writeups/scenario-2-ssh-bruteforce.md`](writeups/scenario-2-ssh-bruteforce.md)

### Scenario 1 — Network reconnaissance (Nmap)

**Attack (from Kali):**

```bash
sudo nmap -sS 192.168.56.30
sudo nmap -sS -p 1433,1521,3306,5432,5810 192.168.56.30
```

**Detection (Suricata → Wazuh, agent `wazuh`, rule 86601):**

| Signature | dest port |
|---|---|
| ET SCAN Suspicious inbound to mySQL | 3306 |
| ET SCAN Suspicious inbound to MSSQL | 1433 |
| ET SCAN Suspicious inbound to Oracle SQL | 1521 |
| ET SCAN Suspicious inbound to PostgreSQL | 5432 |
| ET SCAN Potential VNC Scan 5800-5820 | 5811 |

**Kill Chain:** Reconnaissance · **MITRE ATT&CK:** T1046 (Network Service Discovery)

**Observations**

- Suricata saw every connection of the scan (≈1000 flow records), but only raised alerts on *suspicious* ports (database and VNC), not on the scan as a whole. A dedicated "port scan" detection is a gap to close with a custom rule (many distinct ports from one source in a short window).
- An early `ET INFO Possible Kali Linux hostname in DHCP Request Packet` alert fired from `0.0.0.0` on boot: the attacker can be spotted from a single DHCP request, before any scan.

### Scenario 2 — SSH brute force (Hydra)

**Target prep (on the Ubuntu client) — a deliberately weak test account:**

```bash
sudo useradd -m victim
echo 'victim:password123' | sudo chpasswd
```

**Attack (from Kali):**

```bash
echo -e "admin\nroot\ntest\nvictim\nuser" > users.txt
echo -e "123456\npassword\nadmin\npassword123\nletmein" > pass.txt
hydra -L users.txt -P pass.txt ssh://192.168.56.30 -t 4 -V
```

Result: `[22][ssh] host: 192.168.56.30  login: victim  password: password123` — the weak account was cracked.

**Detection — three independent layers:**

| Layer | Agent | Rule | Description |
|---|---|---|---|
| Network | wazuh | 86601 | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce |
| Host | ubuntu_client | 5710 | sshd: attempt to login using a non-existent user |
| Host | ubuntu_client | 5551 / 5712 (level 10) | PAM multiple failed logins / sshd brute force |

**Kill Chain:** Exploitation · **MITRE ATT&CK:** T1110.001 (Password Guessing), T1078 (Valid Accounts) on the successful login

**Issue found and fixed — the key troubleshooting of the day**

At first the brute force produced *only* network alerts; no host alert (5712) appeared. Two causes were found and fixed:

1. **The agent read journald, not auth.log.** The Ubuntu agent's default `ossec.conf` collected from `journald`, where the built-in SSH rules (written for syslog format) did not match. Adding an explicit file input fixed it:

   ```xml
   <localfile>
     <log_format>syslog</log_format>
     <location>/var/log/auth.log</location>
   </localfile>
   ```
   followed by `sudo systemctl restart wazuh-agent`. After this, rules 5710 / 5551 / 5712 fired correctly.

2. **A pinned agent hid the alerts.** Suricata alerts belong to the manager (agent `000`, name `wazuh`), because Suricata runs on the server. With the `ubuntu_client` agent pinned in the dashboard, those alerts were filtered out. Unpinning the agent and searching `rule.groups: suricata` showed them.

---

## Lessons learned

- Disconnect Kali's NAT adapter during attacks — a single typo (`192.68.56.30`) once sent a scan to a real internet address instead of the lab.
- A host-only network can still hand out DHCP leases; an unexpected `192.168.56.117` appeared in the logs. DHCP on the host-only network should be disabled so only the static lab hosts exist.
- `SURICATA Ethertype unknown` is VirtualBox housekeeping traffic, not an attack — a candidate for a tuning rule to reduce noise.

