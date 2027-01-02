---
title: "Nmap Tutorial: What It Is, Commands and How to Scan Ports"
description: "Nmap explained simply: download, ready-to-copy commands and full port scans. Then NSE scripts, UDP, firewalls and how to tell when someone is scanning you."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
slug: nmap
keyword: nmap
ai_label: translated
---
**Nmap is the free program that tells you which computers are on a network and which ports they have open.** Here you install it, run your first scan and find ready-to-copy commands. Then you get the full workflow for a penetration test, the most useful scripts, and the traces a scan leaves behind.

## What is Nmap used for?

It maps networks. Nmap, short for Network Mapper, is a free, open-source program that sends packets to a computer and watches how it answers. From those replies it works out four things:

- which machines are switched on;
- which **ports** are open, meaning which services accept connections;
- which program answers on each port, and often its version;
- which operating system is probably behind it.

Attackers use it to choose where to get in. Defenders use it to find out what they have left open. The command is the same; what changes is who gave you permission.

## Nmap download for Windows, Linux, Mac, and Android

| System | How to install |
| --- | --- |
| Windows | Download the `setup.exe` file from **nmap.org**. It also includes Zenmap and Npcap |
| Kali Linux | Already installed |
| Ubuntu and Debian | `sudo apt install nmap` |
| Mac | `.dmg` package from nmap.org |
| Android | In the Termux app: `pkg install nmap`. Without root, some scans won't work |

On Linux, update the package list and install it like this, then check the version:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

On Windows, run the installer from nmap.org, then open Command Prompt or PowerShell. The Nmap commands in this guide are the same, without `sudo`. Advanced scans need a window opened as administrator.

### Zenmap and online Nmap scanners

**Zenmap** is the official graphical interface: pick a profile, type the address and see the command it runs. It's a good way to start.

**Nmap online** tools are websites that run the scan from their own servers. They're fine for checking the open ports on your public address. They can't see your internal network, and they know both the target and the result, so don't use them on a client's systems.

## How to use Nmap: your first network scan

For the examples, the target is `192.168.56.20`, a lab machine. Start with this:

```bash
nmap 192.168.56.20
```

Without other options, Nmap checks the 1,000 most common TCP ports. If you don't know which machines are up, look for live hosts first:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` is a ping sweep: it finds devices without looking at their ports. The second command saves only the live addresses, and the third scans all of them. On the local network, Nmap uses ARP, which works even when ping is blocked.

## Nmap command and flags cheat sheet

| Option | What it does | When to use it |
| --- | --- | --- |
| `-p 22,80` | Checks only those ports | You already know what you're looking for |
| `-p-` | Checks all 65535 TCP ports | Always, on a serious test |
| `-F` | Only the 100 most common ports | You're in a hurry |
| `-sS` | SYN scan, fast; needs `sudo` | The default choice as root |
| `-sT` | Full connection, no privileges needed | You're not root or you're going through a proxy |
| `-sU` | UDP ports | DNS, SNMP, TFTP |
| `-sV` | Program and version detection | Port open, you don't know what's answering |
| `-sC` | Basic scripts | A first look, with little risk |
| `-O` | Operating system detection | You need to know whether it's Windows, Linux, or something else |
| `-A` | `-O`, `-sV`, `-sC` and traceroute together | Lab only: it's very noisy |
| `-Pn` | Skips the “is it up?” check | Ping is blocked |
| `-n` | Doesn't look up DNS names | You want it faster |
| `-T4` | Speeds things up | Stable network |
| `--open` | Shows only open ports | Too many results |
| `--reason` | Tells you why a port has that state | You doubt a result |
| `-oA scan` | Saves in three formats | Always |

## Nmap port scan: checking which ports are open

Here are the most common cases: one port, several ports, a range, or all of them.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

To look for the same port across the whole network, for example SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed, and filtered: what they mean

| State | What happened |
| --- | --- |
| `open` | A program accepted the connection |
| `closed` | The machine responds, but no program is listening there |
| `filtered` | No reply: usually a firewall is in the way |
| `open / filtered` | Nmap can't tell. It happens often with UDP |
| `unfiltered` | The port can be reached, but this scan doesn't say whether it's open |

With `--reason` you see the proof. In this lab scan, port 8888 was deliberately blocked by a firewall:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

The name in the **SERVICE** column without `-sV` is just the usual name for that port: here `sun-answerbook` has nothing to do with it.

### SYN scan and connect scan: the difference

![In a SYN scan, the connection is never completed](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgVGFyZ2V0JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNZTjogY2FuIEkgY29ubmVjdD8mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgU1lOIEFDSzogcG9ydCBvcGVuJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJTVDogbGVhdmUgaXQgYWxvbmUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzIwIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjE0NiIgeTE9Ijc1IiB4Mj0iMTQ2IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQxNCIgeTE9Ijc1IiB4Mj0iNDE0IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTY0Ljc2NiIgeT0iODkiIHdpZHRoPSIyMzAuNDY3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTWU46IGNhbiBJIGNvbm5lY3Q/PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE2My4wMzMiIHk9IjE2MiIgd2lkdGg9IjIzMy45MzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFNZTiBBQ0s6IHBvcnQgb3BlbjwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNjkuNzc0IiB5PSIyMzUiIHdpZHRoPSIyMjAuNDUyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSU1Q6IGxlYXZlIGl0IGFsb25lPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIyODQiIHgyPSI0MTAiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTQ2IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5ObWFwPC90ZXh0PgogIDxyZWN0IHg9IjI4OCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQxNCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VGFyZ2V0PC90ZXh0Pgo8L3N2Zz4K)

`-sS` stops halfway: it's faster, and many programs don't log the connection. `-sT` completes it, so it shows up in logs more easily. In both cases a firewall or an IDS sees the packets: “stealth” is a name, not a guarantee.

## Nmap scan all ports for a penetration test

Scanning everything straight away with scripts and versions is slow. It's better to do it in two stages: first find all the open TCP ports, then dig deeper into only those.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

The second line puts the open ports into a variable. Here's part of the result on a test machine:

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

Read it like this: the site lists the files in the folder, so it's worth opening. On SMB, signing isn't required, so that machine could be a target for NTLM relay.

> `--min-rate 1000` is fine for a lab. On a slow network it can miss ports: if the result looks odd, run it again without it.

### Nmap UDP scan

Many people stop at TCP and miss SNMP, DNS, and TFTP. UDP is slow, because open ports often don't reply. Start with the useful ones:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Adding `-sV` helps you tell whether a doubtful port is really open.

## Nmap scripting engine (NSE) for every service

The Nmap scripting engine, or **NSE**, asks precise questions of a service: whether FTP accepts anonymous users, which files are on a website, which Windows domain is behind it. This is the map from port to next step:

| Port | Command | Then |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Port 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/en/articles/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Port 25 |
| 80 and 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf and [Burp Suite](/en/articles/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB and NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Port 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Mount the shared folder |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Port 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Port 3389](/en/articles/rdp/) |

Three more useful checks: DNS zone transfer, weak TLS ciphers, and SNMP information.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

To find a script and read what it does before you run it:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Nmap vulnerability scan

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` checks for old SMB problems, including MS17-010, the one behind EternalBlue. The `vuln` category actually tests some weaknesses and can crash a fragile service, so get approval before running it in production. `vulners` instead compares the version against an online CVE database. Watch out for false positives: many distributions fix the bug without changing the version number. Keep in mind too that the script sends program names and versions to an external service.

### Finding domain controllers

On a Windows network, look for machines with these ports open together: Kerberos, LDAP, SMB, and Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap through a tunnel

If you can reach the internal network only by going through a machine you've already compromised, use proxychains. You need `-sT`, because the proxy carries full connections, not hand-built packets. Ping doesn't go through, so add `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall and IDS: what really works

Before trying tricks, find out whether there's a filter at all. The ACK scan doesn't look for open ports: it tells you which ports the firewall lets through.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Technique | Command | How much it helps |
| --- | --- | --- |
| Slowing down | `nmap -T2 --max-rate 10 192.168.56.20` | The most useful: it stays under the thresholds of many alarms |
| Source port | `sudo nmap --source-port 53 192.168.56.20` | Only against badly configured firewalls |
| Fragmenting | `sudo nmap -f 192.168.56.20` | Little: modern firewalls reassemble packets |
| Decoys | `sudo nmap -D RND:5 192.168.56.20` | Confuses the logs, but your address is on the list |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Hides your IP, but you need an intermediate machine with characteristics that are now rare |

There's one detail that gives almost everyone away: web scripts identify themselves with Nmap's name. In the lab, a single scan with `-sV`, `http-title` and `http-enum` left **2,212 requests signed “Nmap”** in the server log. You change the name like this:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

The number of requests stays the same, though, and it still gets noticed.

## Saving results and comparing them

Nmap doesn't save anything on its own. With `-oA` you get three files: plain text, XML, and a version convenient for `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` resumes an interrupted scan. `xsltproc` turns the XML into a page you can open in the browser. `ndiff` compares two scans and shows what changed: it's the simplest way to spot a new open port.

### myNmap: the whole workflow in one command

For CTFs and labs we wrote **myNmap**, an open-source script that runs a full sequence: complete scan, versions, scripts, operating system, and UDP. The engine is still Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## How to spot an Nmap scan

Here's what the other side sees:

- **On the firewall**: a single address hitting dozens of ports or machines in a short time.
- **On the web server**: a burst of 404 errors and the text `Nmap Scripting Engine`.
- **In Wireshark**: lots of SYN packets with no completed connection.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

To defend yourself:

- **Close what you don't need.** A closed port can't be attacked.
- **Put a firewall in place** that blocks everything and opens only what's necessary, including between internal networks.
- **Scan yourself** once a week and compare the results with `ndiff`.
- **Don't rely on moving a port**: moving SSH to another port cuts the noise, but `-p-` will find it anyway.

## Is Nmap illegal?

No, the tool itself is legal. You can use it on your own machines, in labs, and wherever you have written permission. Scanning other people's systems without permission is a gray area: laws vary from country to country, your provider may block you, and getting into a system after scanning it is a crime in most countries.

Even the Nmap authors advise always having written authorization. To practice safely there's **scanme.nmap.org**, a machine the project makes available for some test scans.

## Common errors

| Problem | Probable cause | Solution |
| --- | --- | --- |
| `Host seems down` | Ping is blocked | Add `-Pn` |
| All ports `filtered` | Firewall, or VPN disconnected | Check the network, then try `--reason` |
| The scan never finishes | `-p-` with scripts and versions together | Split it into two stages |
| A service you know is there is missing | It's on a high port or on UDP | `-p-`, then `-sU` |
| Permission error | `-sS`, `-sU` and `-O` need privileges | Use `sudo`, or `-sT` |

## Frequently asked questions

**Is Nmap a security risk?** Just having it on your PC isn't. It can cause trouble with old and industrial devices, which sometimes crash even during a simple scan.

**Nmap or Masscan?** Masscan is faster on huge networks. Nmap is more precise and recognizes services. People often use one after the other.

**How long does a scan take?** From a few seconds to hours: it depends on how many ports you check, how many machines, and the firewall. Press Enter during the scan to see how far along it is.

**Does Nmap replace a vulnerability scanner?** No. It finds services and some known flaws; for a full check you need a dedicated program.

## Sources

- [Nmap Reference Guide: all the options](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: port states, host discovery, and techniques](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: download and Zenmap](https://nmap.org/download.html)
