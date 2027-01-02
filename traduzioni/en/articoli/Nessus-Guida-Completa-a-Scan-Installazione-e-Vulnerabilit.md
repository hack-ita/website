---
title: "Nessus: What It Is, How to Use It and Install It Free"
description: "Nessus, the practical guide: download, install on Kali and Windows, limits of the free version, credentialed scans, reports, and confirming findings by hand."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
slug: nessus
keyword: nessus
ai_label: translated
---
**Nessus is Tenable's program that looks for known flaws on computers, servers and network devices.** The free version, Nessus Essentials, now covers 5 IP addresses. Here you install it, run your first scan, and learn which findings matter, how to confirm them, and how to keep someone from stealing the account you use to scan.

## What is Nessus used for?

Nessus finds known security flaws on computers, servers and network devices. It is a **vulnerability scanner** (a program that looks for known flaws) made by **Tenable**. You point it at the machines you choose, it recognizes ports, services and versions, and checks them against thousands of ready-made checks called **plugins**. At the end you get a list sorted by severity, with an explanation and the fix.

Defenders use it to know what to update first. People doing vulnerability assessment or penetration testing use it so they don't miss anything on a large network. Nessus finds the flaws; it doesn't exploit them: getting in is still your job.

## How a Nessus scan works

![From a Nessus scan to the final check](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBUYXJnZXQgbWFjaGluZSB8IFlvdSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBMb29rcyBmb3Igb3BlbiBwb3J0cyBhbmQgc2VydmljZXMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmVwbGllcyB3aXRoIG5hbWVzIGFuZCB2ZXJzaW9ucyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBSdW5zIHRoZSBwbHVnaW5zIHRoYXQgZml0IHRob3NlIHNlcnZpY2VzJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IFJlcG9ydCBzb3J0ZWQgYnkgc2V2ZXJpdHkmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgWW91IGNvbmZpcm0gdGhlIGZsYXcgYnkgaGFuZCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1NjAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTQ4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTQ4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTEuNTUwNyIgeT0iMTE0IiB3aWR0aD0iMjc4LjIzMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIExvb2tzIGZvciBvcGVuIHBvcnRzIGFuZDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNlcnZpY2VzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1OS4wNjIxIiB5PSIyMTAiIHdpZHRoPSIyNjMuMjA5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUmVwbGllcyB3aXRoIG5hbWVzIGFuZDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnZlcnNpb25zPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzMy44MzE1IiB5PSIzMDYiIHdpZHRoPSIzMTMuNjciIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSdW5zIHRoZSBwbHVnaW5zIHRoYXQgZml0IHRob3NlPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c2VydmljZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNzgiIHgyPSIyNzYiIHkyPSIzNzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEzNy45OTUiIHk9IjQwMiIgd2lkdGg9IjI4NC4wMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmVwb3J0IHNvcnRlZCBieSBzZXZlcml0eTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ1MSIgeDI9IjQ1NC42NjciIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxMi44ODMiIHk9IjQ3NSIgd2lkdGg9IjMxMi45IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ5NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gWW91IGNvbmZpcm0gdGhlIGZsYXcgYnkgaGFuZDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjUyNCIgeDI9IjI4NCIgeTI9IjUyNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5lc3N1czwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VGFyZ2V0PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+bWFjaGluZTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Zb3U8L3RleHQ+Cjwvc3ZnPgo=)

Plugins are written in **NASL**, Nessus's own language. Each finding shows the plugin number. Keep it, because you need it to look up the official page and to rerun just that check.

## Is Nessus free, and how much does it cost?

Yes, **Nessus Essentials is free**, but it now covers only **5 IP addresses**. Many guides still say 16: that was the old limit. Its plugins arrive 30 days late, so it won't see flaws that were just published.

| Edition | IP addresses | Price | Who it's for |
| --- | --- | --- | --- |
| Essentials | 5 | Free | Study and home networks |
| Nessus Essentials Plus | 20 | $199 a year, free for verified students and teachers | Labs, real-time plugins |
| Professional | Unlimited | $4,790 a year | Consultants and penetration testers |
| Expert | Unlimited | On the Tenable website | Those who also scan websites, cloud and exposed domains |

The 5 addresses count in total, not per scan. An address drops out of the count if you don't scan it for 90 days. Scans that only look for live hosts don't use up the license: use them to pick the five that matter.

## Nessus download: where to get it

Download it only from the official page `tenable.com/downloads/nessus`. The right package depends on the system:

| System | File to choose |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Avoid cracked copies and sites that promise Nessus Professional for free: Nessus runs as administrator and knows all your flaws.

## How to install Nessus on Kali Linux, Debian, and Ubuntu

The examples use version 10.12.7: swap the number for the one you downloaded. First check the SHA256 hash against the one on the download page.

```bash
# Install the downloaded package
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Start Nessus and check that it's running
sudo systemctl start nessusd
systemctl status nessusd

# Also start it at every boot
sudo systemctl enable nessusd
```

1. Open `localhost:8834` in your browser, with https in front. **8834** is Nessus's default port.
2. Accept the certificate warning: the program creates the certificate itself.
3. Choose Nessus Essentials and register to get the **activation code** by email.
4. Create a user and password, then wait for the plugins to finish preparing. Until then you can't launch scans.

If you want to enter the code from the terminal or check the license:

```bash
# Activation code and license status
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus on Windows and macOS

Open the installer, accept the license and keep the suggested folder. At the end the browser opens on the Nessus page. On Windows the service is called **Tenable Nessus**: if the page doesn't respond, restart it from Services.

### Nessus with Docker

The official image is meant for Nessus Professional or for a scanner linked to the other Tenable platforms:

```bash
# Official image for Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

The container doesn't keep data: if you replace it, you lose scans and settings. For learning, the normal install is easier.

## How to run your first Nessus scan

1. **Find the hosts that are up.** Click **New Scan**, choose **Host Discovery**, then type the network, for example `192.168.56.0/24`.
2. **Pick the targets.** Open the result and mark the addresses you care about.
3. **Create the real scan.** Choose **Basic Network Scan** and enter those addresses.
4. **Check the ports.** In Discovery you can switch from common ports to all ports.
5. **Launch and read.** Press **Launch** and open the Vulnerabilities tab.

By default Nessus tries about 4,790 common TCP ports. UDP port scanning is off: if you're looking for SNMP or DNS, turn it on. Before you start, you can also look at the network with [Nmap](/en/articles/nmap/).

### Which scan template to choose

| Template | When to use it |
| --- | --- |
| Host Discovery | Finding out who is up |
| Basic Network Scan | First pass on any machine |
| Advanced Scan | When you want to choose ports, speed and plugins yourself |
| Advanced Dynamic Scan | Looking for one specific flaw, filtering by CVE |
| Credential Validation | Testing credentials before a long scan |
| Credentialed Patch Audit | Listing missing updates |
| Active Directory Starter Scan | Looking for Kerberoasting, empty passwords and dangerous delegations |

For a flaw that was just published, create an **Advanced Dynamic Scan** and filter by the CVE number: you check the whole network for that one problem.

## Credentialed scans: why they find much more

Without credentials Nessus sees what an outsider sees: ports and versions. With an account it logs into the machine and reads the updates actually installed. It finds more and gets it wrong less often.

| Scan | What it sees | When it helps |
| --- | --- | --- |
| Without credentials | Services reachable from the network | Understanding what an attacker sees |
| With credentials | Updates, programs and configurations | Knowing what to fix |

On an internal engagement, run both: the difference shows what is exposed right away and what helps someone who is already inside.

### Linux: SSH key access

Create a user just for Nessus, with no usable password, that logs in with a key. Repeat the second part on each server:

```bash
# Keys dedicated to Nessus
ssh-keygen -t ed25519 -f nessus_key

# On the Linux server to check
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

In Nessus open **Credentials**, choose **SSH** and upload the private key `nessus_key`. Full checks need root rights: these are granted with `sudo`, selected as the elevation method. If you aren't comfortable with keys, start with the guide to [SSH](/en/articles/ssh/).

### Windows: what must be open

- A local administrator account on the machine, ideally a domain one used only for scans.
- Ports **139** and **445** reachable from Nessus.
- The **Remote Registry** service running: Nessus can start it by itself during the scan.

If the account is local, Windows strips administrator privileges from anyone connecting from outside. Tenable recommends this registry key:

```bash
:: Only for local accounts, not domain accounts
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: When you're done, put everything back the way it was
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

As long as it stays on, though, it also helps an attacker: with a stolen hash they can use local accounts over SMB. Remove it as soon as you're done, or use a domain account.

### How to tell whether the credentials worked

This is the most common mistake: the scan finishes, the report looks clean, but Nessus never got in. Look for these plugins in the results:

| Plugin | What it tells you |
| --- | --- |
| 19506 | Scan summary: ports tried, and whether credentialed checks ran |
| 141118 | The credentials are valid |
| 110095 | Login succeeded, no permission problems |
| 104410 | Login failed |
| 117887 | It read the system updates |

## Reading the results and discarding false positives

Don't start from the number of red rows. Four questions sort out almost everything:

- **Is there a public exploit?** The report says so for each flaw.
- **How likely is it to be used?** Check the **VPR**, Tenable's score that accounts for real attacks, as well as the CVSS, which only measures severity.
- **What can reach it?** An Internet-facing service comes before an internal one.
- **What is on that machine?** A domain controller matters more than a printer.

A false positive often comes from a version read from the banner: the Linux distribution fixed the flaw without changing the version number. Read **Plugin Output**, the evidence collected, and then confirm. If you want to hide a wrong result, use **Plugin Rules**: they only change the report, and the check still runs.

### Nessus plugin IDs you'll see most: 51192, 57608, 41028 and 15901

Every Nessus check has a number, the **plugin ID**. These show up in almost every internal network:

| Plugin ID | What it flags | What you do |
| --- | --- | --- |
| 51192 | Untrusted SSL certificate, often self-signed | Use a certificate from an authority your computers trust |
| 15901 | Expired SSL certificate | Renew it |
| 57608 | SMB signing not required | Make it required: without it, someone else's login can be relayed |
| 41028 | SNMP answers to the default community `public` | Turn SNMP off if you don't need it, otherwise change the community and restrict who can use it |

## From the Nessus report to penetration test targets

From **Export**, choose the format `.nessus`: it's an XML file with all the details. This script keeps only the high and critical flaws and puts the ones with a public exploit at the top:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = high, 4 = critical
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# Flaws with a public exploit first
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Build a sorted table from the report
python3 report.py scan.nessus > findings.csv
```

Save it as `report.py`. If the file `.nessus` came from someone else, treat it as untrusted, because you're opening XML written by others.

### Confirming flaws by hand

In the final report, write down only what you've confirmed. Some common findings take seconds to check:

```bash
# Confirm the SMB flaws
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Confirm the weak ciphers
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Nessus finding | What it allows |
| --- | --- |
| MS17-010 (plugin 97833) | Running commands on Windows without any credentials (the EternalBlue flaw) |
| SMB Signing not required (57608) | Relaying someone else's login to that machine, that is, NTLM relay |
| SWEET32 (42873) | Weak encryption: hard to exploit, usually at the bottom of the list |

The second one is marked only as medium, yet on a Windows network it often opens the way to administrator. Color isn't enough: what matters is what you can chain. The full walkthrough is in the guide to SMB.

### Bringing results into Metasploit

```bash
# Import the report into Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

After `msfconsole`, enter the commands in Metasploit, with its database running. `vulns` lists the imported flaws, and `services -p 445 -R` sets the hosts with that port open as targets for the next module.

## Nessus as a target: stealing the scan credentials

Nessus logs into every machine with a powerful account. For an attacker that's a gift, and there are two ways in.

**A compromised machine waits for the scan.** If Nessus logs in over SSH with a password, an attacker-controlled server can record it. On Windows it can capture the login attempt, as Responder does. That same account then opens all the others.

**The Nessus server itself.** It holds credentials, reports and the list of flaws not yet fixed. A weak password on port 8834 is as good as handing out a map of your network.

| Risk | Defense |
| --- | --- |
| SSH password recorded by a compromised server | SSH keys protected by a passphrase, never passwords |
| Windows account reused elsewhere | Dedicated account, active only during the scan, with Kerberos instead of NTLM |
| One account for everything | Separate accounts for servers, PCs and domain controllers |
| Interface reachable by everyone | Listen only locally and access through an SSH tunnel |
| Reports copied to shared folders | Encrypted files and access only for the people fixing the issues |

```bash
# Nessus only answers locally
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# From your computer, open a tunnel to the server
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

The last two steps leave the page reachable only from the server: you open it from your computer, through the tunnel, at `localhost:8834`.

### Spotting a Nessus scan on your own network

A scan makes noise: one address probes thousands of ports across many machines and leaves a series of login attempts. Record the address and times of your own scanner. If you see the same behavior from another address or outside working hours, treat it as an attack.

## Nessus Agent: what it is and when it's worth it

**Nessus Agent** (now called Tenable Agent) is a small program installed on the computer you want to check. It runs the checks from the inside and sends the results to the manager when the network is back.

| Situation | What to use |
| --- | --- |
| Laptops often off the network | Nessus Agent |
| Servers always on, with an account available | Credentialed scan |
| Routers, printers, cameras | Network scan: the agent can't be installed there |
| Seeing what an outside attacker sees | Uncredentialed scan |

The agent doesn't work alone: it connects to **Nessus Manager** or Tenable Vulnerability Management, so not to Nessus Essentials. Get the linking key from the manager:

```bash
# Connect the agent to the manager
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# Check that it is connected
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

On Windows the same command is in `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`. Keep the key private, like a password.

## OpenVAS vs Nessus, Nmap and Nuclei

| Tool | Where it's strong | Limit |
| --- | --- | --- |
| Nessus | Lots of known flaws, credentialed checks, ready-made report | 5 IPs in the free version |
| Nmap | Ports, services and targeted probes | Not a complete flaw database |
| OpenVAS (Greenbone) | Open source alternative, built from the Nessus 2 code | More work to install and maintain |
| Nuclei | Web flaws and recent exposures, very fast | Sees little inside the system |

To study, Nessus Essentials and Nmap are enough. For a website add Nuclei; for a large network on a tight budget, try OpenVAS. Nessus was open source until 2005: OpenVAS carries on from that version.

## Common Nessus problems

| Problem | Fix |
| --- | --- |
| The page on port 8834 won't open | Check the service `nessusd` and use `https`, not `http` |
| New Scan isn't available | Plugins are still preparing: wait |
| Live hosts marked as down | Turn off **Ping the remote host** in Host Discovery |
| Host limit reached | You've already scanned 5 addresses: wait 90 days or change license |
| Very slow Linux scan | The user's prompt `PS1` needs at least four characters |

Forgot the password? You can change it from the terminal, without reinstalling:

```bash
# Find your user and change the password
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus updates plugins by itself every day. To do it right now:

```bash
# Update the plugins only
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Frequently asked questions about Nessus

### Nessus vs Tenable: what is the difference?

Tenable is the company, Nessus is its scanner. Tenable Vulnerability Management is the cloud platform that collects results from many scanners.

### Can Nessus crash a server?

It's rare, but it can happen with old or industrial devices. Keep the safe checks on, don't raise the speed, and agree on a time window.

### Does Nessus work without Internet?

Yes, with Professional and Expert, which support offline registration. Nessus Essentials doesn't support it.

### Can I scan any address?

No. Only machines you own, or ones whose owner has authorized you in writing: a scan nobody asked for can knock a service offline and get you into legal trouble.

### What does the name Nessus mean?

It's the name of the centaur that Hercules killed in Greek mythology.

## Sources

- [Tenable Nessus: editions, limits, scan templates](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Installing Tenable Nessus: Linux, Windows, Docker, offline](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: creating a scan, discovery, plugins, severity](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
