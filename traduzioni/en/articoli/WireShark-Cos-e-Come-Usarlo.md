---
title: "Wireshark: what it is, download, filters and how to use it"
description: "Wireshark explained simply: download, first capture, and filters by IP, port and protocol. Then plaintext passwords, NTLM hashes, HTTPS and signs of an attack."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wireshark is the free program that shows everything passing over your network, packet by packet.** Here you install it, take your first capture and learn the filters you actually need. Then you see how it's used in a penetration test to find passwords, files and hashes, and how to spot an attack in progress.

## What is Wireshark used for?

Wireshark is a **sniffer**, meaning a program that records the packets passing through your network card and shows them to you in readable form, one by one. It's free, open source, and the version you download has everything. It used to be called Ethereal.

It's good for three things:

- **Diagnosing a fault**: you see which packet gets lost and who isn't answering.
- **Attacking in an authorized test**: you find plaintext passwords, hashes and files crossing the network.
- **Defending**: you spot scans, ARP spoofing and malware calling home.

Hackers use it for the second one: on a network they've already gotten into, they listen and collect credentials without making noise.

One thing Wireshark doesn't do: it doesn't break into anything on its own. It only reads what reaches your network card.

## Wireshark download: Windows, Mac, Linux and Portable

Download it only from the official site, **wireshark.org**. The current stable version is 5.0.1.

| System | What to download |
| --- | --- |
| Windows | Windows x64 Installer, or Arm64 if you have an ARM processor |
| Mac | macOS Universal Disk Image |
| Linux | The package for your distribution |
| USB stick | Windows x64 PortableApps |

On Windows, the installer also offers **Npcap** during setup: it's the component that captures packets. Without it, you can open files you've already saved but you can't record live.

### Installing Wireshark on Ubuntu, Debian and Kali Linux

Kali usually has it already. On Ubuntu and Debian, these commands are enough:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

The second command asks whether regular users can capture too: answer **Yes**. The third adds you to the right group. Then log out and back in, or you won't see the interfaces.

### Wireshark Portable, Android, iPhone and online

| What you're looking for | How to do it |
| --- | --- |
| Wireshark Portable | It's the PortableApps version for Windows. For live capture you still need Npcap |
| Wireshark for Android | There's no official app. PCAPdroid captures the phone's traffic without root and saves a file to open on your PC |
| Wireshark for iPhone | You need a Mac: connect the phone via USB and create the interface `rvi0` with `rvictl` |
| Wireshark online | There are sites that analyze an uploaded file. Avoid them with real traffic: they may contain passwords |

On a Mac, with the iPhone connected:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Be wary of APKs called “Wireshark”: they don't come from the project.

## How to use Wireshark: a tutorial for your first capture

1. Open Wireshark and double-click the interface showing traffic: Wi-Fi, `eth0` or `tun0` if you're using a lab VPN.
2. Open a site or run the command you want to observe.
3. Click the red square to stop the capture.
4. Type a filter at the top, for example `dns`, and press Enter.
5. Save via **File**, **Save As**: you get a `.pcapng` file you can reopen whenever you want.

The window has three parts. At the top is the packet list. Below it you'll find the selected packet, split into layers: Ethernet, IP, TCP, application. The last pane shows the raw bytes.

Before reading single packets, look at the big picture in the **Statistics** menu:

- **Protocol Hierarchy** shows which protocols are there. If you see FTP or Telnet, start there.
- **Conversations** shows who talks to whom and how much.
- **Endpoints** lists every machine seen.

## Why do I only see my own traffic?

Because the switch delivers to each port only the packets addressed to that machine. From an ordinary computer you see your own traffic plus messages sent to everyone, like ARP and LLMNR. **Promiscuous mode**, which also accepts packets addressed to others, isn't enough: those packets never reach you.

To see the rest you have three options:

| Option | When to use it |
| --- | --- |
| Switch mirror port | You manage the network: the switch copies traffic to one port |
| Capture on the right machine | You already have access to the server or PC you care about |
| ARP spoofing | In an authorized test: you convince the victim that you're the router |

![With ARP spoofing, the traffic passes through you first](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW0gfCBZb3Ugd2l0aCBXaXJlc2hhcmsgfCBSb3V0ZXImcXVvdDssICZxdW90OzIgJmd0OyAxIHwgWW91IGNsYWltIHRvIGJlIHRoZSByb3V0ZXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU2VuZHMgeW91IGl0cyB0cmFmZmljJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFlvdSBmb3J3YXJkIGl0JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFNlcnZlciByZXNwb25zZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBZb3UgZGVsaXZlciBpdCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDcuODkxMyIgeT0iMTE0IiB3aWR0aD0iMjg1LjU1MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFlvdSBjbGFpbSB0byBiZSB0aGUgcm91dGVyPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxNjMiIHgyPSIxMDUuMzMzIiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3NS4yNDA1IiB5PSIxODciIHdpZHRoPSIyMzAuODUyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gU2VuZHMgeW91IGl0cyB0cmFmZmljPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjM2IiB4Mj0iMjc2IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzguNzUzIiB5PSIyNjAiIHdpZHRoPSIxODEuMTYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gWW91IGZvcndhcmQgaXQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjMwOSIgeDI9IjQ1NC42NjciIHkyPSIzMDkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI2Ni4yMzQiIHk9IjMzMyIgd2lkdGg9IjIwNi4yIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gU2VydmVyIHJlc3BvbnNlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzgyIiB4Mj0iMjg0IiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDUuNDc5IiB5PSI0MDYiIHdpZHRoPSIxNzAuMzc2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gWW91IGRlbGl2ZXIgaXQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1NSIgeDI9IjEwNS4zMzMiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5WaWN0aW08L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPllvdSB3aXRoPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2lyZXNoYXJrPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlJvdXRlcjwvdGV4dD4KPC9zdmc+Cg==)

The first command forwards packets to the router, so the victim doesn't lose network access. The second starts the deception: here `192.168.56.20` is the victim and `192.168.56.1` is the router.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

The other techniques are in the guide to network sniffing.

## Wireshark filters: capture and display

Wireshark has two kinds of filter, with two different syntaxes. Mixing them up is the most common mistake.

| Type | When it acts | Example |
| --- | --- | --- |
| Capture filter | Before: what you exclude isn't saved | `host 192.168.56.20 and port 80` |
| Display filter | After: it hides packets, but they stay in the file | `ip.addr == 192.168.56.20 && tcp.port == 80` |

When in doubt, capture everything and filter afterward. A capture filter helps when the network is very busy, or when you want to leave out your own [SSH](/en/articles/ssh/) session with `not port 22`.

### Wireshark filter by IP address

| What you want to see | Filter |
| --- | --- |
| All traffic from an IP | `ip.addr == 192.168.56.20` |
| Source IP only | `ip.src == 192.168.56.20` |
| Destination IP only | `ip.dst == 192.168.56.20` |
| An entire subnet | `ip.addr == 192.168.56.0/24` |
| The conversation between two machines | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Wireshark filter by port and protocol

| What you want to see | Filter |
| --- | --- |
| A TCP port | `tcp.port == 443` |
| Source port | `tcp.srcport == 443` |
| Destination port | `tcp.dstport == 80` |
| A UDP port | `udp.port == 53` |
| Several ports together | `tcp.port in {80, 443, 8080}` |
| A protocol | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

To find HTTPS, the filter name is `tls`. Some sites, however, use HTTP/3, which runs over UDP: add `quic` or you won't see it.

### Filtering by MAC address, text, and with AND, OR, NOT

| What you want to see | Filter |
| --- | --- |
| A MAC address | `eth.addr == 02:00:00:00:00:01` |
| A network card maker | `eth.addr[0:3] == 02:00:00` |
| A word in the packet | `frame contains "password"` |
| A word, upper or lower case | `frame matches "(?i)passw"` |
| Two conditions together (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Either one (OR) | `tcp.port == 80 or tcp.port == 443` |
| Everything except the noise (NOT) | `!(arp or dns)` |

The first three bytes of a MAC address are called the **OUI**, and they tell you who made the card. Wireshark already shows the manufacturer's name; for a single address, there's the OUI Lookup tool on wireshark.org. A MAC can be spoofed, so treat it as a clue.

> **Watch out for `!=`**: since version 3.6, `ip.addr != 192.168.56.20` really excludes that address. Old guides say the opposite.

## Wireshark OUI Lookup: from MAC address to manufacturer

Wireshark's OUI Lookup tool on its website tells you who made a network card. You only need the first three bytes of the MAC address, the **OUI**.

1. Open **wireshark.org/tools/oui-lookup.html**.
2. Paste the MAC address or its first three bytes.
3. Read the manufacturer's name.

During a test, it helps you figure out what you're looking at: a printer, a camera or a virtual machine. Recent phones and PCs often use a random MAC on Wi-Fi, in which case no manufacturer shows up.

## Finding plaintext passwords with Wireshark

Some protocols send usernames and passwords without encrypting them. These filters take you straight to the right packet:

| Protocol | Filter | What you find |
| --- | --- | --- |
| HTTP, login form | `http.request.method == "POST"` | The form fields |
| HTTP Basic | `http.authbasic` | Username and password, already decoded |
| Cookie | `http.cookie or http.set_cookie` | The session to reuse |
| FTP | `ftp.request.command in {"USER", "PASS"}` | The credentials |
| Telnet | `telnet` | Everything that's typed |
| POP3 | `pop.request.command == "PASS"` | The email password |
| IMAP | `imap.request contains "LOGIN"` | Username and password |
| SMTP | `smtp.req.command == "AUTH"` | Credentials in Base64 |
| SNMP | `snmp.community` | The community string, which works as a password |
| LDAP | `ldap.simple` | Simple-bind password |

Once you've found the packet, right-click, **Follow**, **TCP Stream**: Wireshark reassembles the whole conversation. Here's a lab FTP session:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

With a large file, it's better to use TShark, the terminal version. The first command lists the credentials it finds, the second extracts the login forms:

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

The first column is the packet number: open it in Wireshark and read the password.

## Extracting files from a capture

If a file crossed the network unencrypted, Wireshark can rebuild it. Go to **File**, **Export Objects** and choose HTTP, SMB, FTP-DATA or TFTP. From the terminal:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Look for scripts, configuration files and backups: they often contain other passwords. The filter `smb2.filename` shows the names of files opened on SMB shares. Open what you extract in a virtual machine: it could be malware.

## Pulling an NTLMv2 hash out of Wireshark

When Windows authenticates with NTLM, the password doesn't cross the wire in clear text. What crosses is a response calculated from the password, and that can be attacked offline. You need two packets: the server's challenge and the client's response, which you find with `ntlmssp.messagetype == 0x00000003`.

These commands pull out the pieces and format them for [Hashcat](/en/articles/hashcat/). They work for a file with **one** authentication only; if there are more, isolate the conversation first.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

In a lab, with TShark 4.2.2, Hashcat cracked the hash obtained this way and recovered the password used for the test. If the password is long and random, though, it won't crack.

Two similar filters, useful in Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` shows service tickets encrypted with RC4, the kind targeted in Kerberoasting. The rest is in the guide to Kerberos.
- `llmnr or nbns or mdns` shows PCs asking the whole network for a name: that's where Responder can answer in place of the real server.

## What can Wireshark see in HTTPS traffic?

It shows which sites you talk to, not the pages you open or what you type. Even without keys you learn quite a lot:

| Filter | What it tells you |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | The requested site name, unless it's hidden by ECH |
| `tls.handshake.ja4` | The fingerprint of the program connecting: useful for spotting malware |
| `dns.qry.name contains "example"` | The name looked up just before, if DNS isn't encrypted |

To read the content you need the session keys. Firefox, Chrome and curl save them to a file when the variable `SSLKEYLOGFILE` exists. Close the browser, then:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Start the capture and visit the site from the freshly opened browser.
2. Go to **Edit**, **Preferences**, **Protocols**, **TLS**.
3. In **(Pre)-Master-Secret log filename**, choose the file `keys.log`.
4. Filter with `http or http2`: now you can read requests and responses.

This works on your own browser or on a machine you control. Keys from another computer can't be guessed by capturing traffic. Delete the file when you're done: anyone who has it can decrypt everything.

## Wireshark and Wi-Fi: what you need to capture

On Wi-Fi you normally see only your own traffic. To capture other people's traffic, you need a card in **monitor mode**, which receives everything passing on the channel. On Linux many cards support it; on Windows, few do.

A WPA2 network stays encrypted anyway. Wireshark decrypts it only if you have the password and captured the four initial packets, the **handshake**, which you find with `eapol`. You enter the key in **Preferences**, **Protocols**, **IEEE 802.11**: type the password, a colon, and the network name. With WPA3, having the password isn't enough to read other people's traffic.

The filter `wlan.fc.type_subtype == 0x0c` shows deauthentication packets: if there are a lot of them, someone may be kicking clients off.

## Capturing on a remote computer

In a test you often have a shell on a server with no graphical interface. With SSH, you capture there and watch in real time on your PC:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` matters: without it, you'd also capture the connection carrying the capture. If you want to leave it running for a long time, `dumpcap` keeps only the last ten files of about 100 MB each and doesn't fill the disk:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Spotting an attack with Wireshark

Here are the same tools from the defender's side. Each filter gives a clue, which then needs checking.

| Suspicion | Filter | What to look at |
| --- | --- | --- |
| Port scan | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | One IP hitting a huge number of ports |
| ARP spoofing | `arp.duplicate-address-detected` | Two MACs for the same IP, often the router's |
| DNS tunneling | `dns.qry.name.len > 50` | Long, random names under the same domain |
| Malware calling home | `tls.handshake.type == 1` | Connections to the same site at regular intervals |
| Web brute force | `http.response.code >= 400` | A burst of errors on the login page |
| Network trouble | `tcp.analysis.retransmission` | Retransmitted packets: usually a fault, not an attack |

For malware, open **Statistics**, **I/O Graph**: a spike exactly every 60 seconds jumps out right away, while in a packet list it wouldn't. For more, see our guide to DNS tunneling.

## How to defend against people using Wireshark

- **Encrypt everything**: HTTPS, SSH, SFTP and LDAPS instead of HTTP, Telnet, FTP and plain LDAP.
- **Use SNMPv3** with encryption instead of SNMP v1 and v2c.
- **Turn on Dynamic ARP Inspection and DHCP Snooping** on your switches: they block ARP spoofing.
- **Disable LLMNR and NetBIOS** and require SMB signing.
- **Use WPA3** on Wi-Fi, and a VPN on public networks.

Someone who only listens sends no packets, so they're almost impossible to detect. [Nmap](/en/articles/nmap/) can try to work out whether a card on the same network is in promiscuous mode, but the result is a clue, not proof:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wireshark or tcpdump: which to choose?

| Program | Use it when |
| --- | --- |
| Wireshark | You need to understand and follow a conversation with the mouse |
| TShark | You want the same filters inside a script |
| tcpdump | You're on a remote server and just want to record |
| dumpcap | You need to capture for hours with little memory |

The most convenient combination: record with tcpdump on the server, then open the file in Wireshark on your PC.

## Is it legal to use Wireshark?

Yes, the program itself is legal, and you can use it on your own network and on machines you manage. Things change if you intercept other people's communications without permission: in the United States, the federal wiretap law (**18 U.S.C. § 2511**) carries up to five years in prison.

The same goes for a café's or hotel's Wi-Fi: an open network doesn't authorize you to read customers' traffic. In a company, you need written authorization that says which networks you can capture and how long you keep the files.

## Common mistakes

| Problem | Likely cause | Fix |
| --- | --- | --- |
| No interfaces on Windows | Npcap is missing | Reinstall Wireshark and keep the Npcap box checked |
| No interfaces on Linux | You're not in the `wireshark` group | Repeat the install commands, then log out and back in |
| Filter bar turns red | You typed a capture filter where a display filter belongs | Use `tcp.port == 80`, not `port 80` |
| No HTTP packets | The site uses HTTPS | Filter with `tls` or `quic` |
| You only see your own PC | There's a switch in the middle | Mirror port, or capture on the right machine |

## Where to practice

Start with your own network: capture while you open a site and look for the DNS request, the TCP handshake and the TLS handshake. Then move on to ready-made files: the **SampleCaptures** page of the Wireshark wiki has them for almost every protocol, while **malware-traffic-analysis.net** offers real infection cases with exercises. The files on the second site can contain malware: use an isolated virtual machine.

## Frequently asked questions

**Is Wireshark free?** Yes, including for business use. There's no paid version with more features.

**Is it hard to learn?** The basics aren't: with five filters (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) you can already solve many cases. The time goes into learning the protocols.

**Can ChatGPT analyze a Wireshark capture?** It can help you read an exported part as text or write a filter, but it can get field names wrong: Wireshark turns a badly written filter red. Don't upload real traffic, since it may contain passwords and personal data.

**Can someone tell I'm using Wireshark?** Capturing alone leaves no trace on the network. ARP spoofing does, and so does the program installed on a monitored company computer.

## Sources

- [Wireshark User Guide: installation, capture and display filters](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, download and stable version](https://www.wireshark.org/faq.html)
- [Wireshark Wiki: TLS and Wi-Fi, how to decrypt](https://wiki.wireshark.org/TLS)
