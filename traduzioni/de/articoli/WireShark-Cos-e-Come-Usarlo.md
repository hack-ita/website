---
title: "Wireshark: Was es ist, Download, Filter und Anleitung"
description: "Wireshark einfach erklärt: Download, erste Aufnahme, Filter nach IP, Port und Protokoll. Dazu Klartext-Passwörter, NTLM-Hashes, HTTPS und Angriffsspuren."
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
**Wireshark ist das kostenlose Programm, das alles zeigt, was durch dein Netzwerk läuft, Paket für Paket.** Hier installierst du es, machst die erste Aufnahme und lernst die Filter, die du wirklich brauchst. Danach siehst du, wie man es bei einem Penetrationstest einsetzt, um Passwörter, Dateien und Hashes zu finden, und wie du einen laufenden Angriff erkennst.

## Was macht man mit Wireshark?

Wireshark ist ein **Sniffer**, also ein Programm, das die Pakete mitschreibt, die über die Netzwerkkarte laufen, und sie dir Stück für Stück im Klartext zeigt. Es ist kostenlos, Open Source, und in der Version, die du herunterlädst, fehlt nichts. Früher hieß es Ethereal.

Man nutzt es für drei Dinge:

- **Fehler finden**: Du siehst, welches Paket verloren geht und wer nicht antwortet.
- **Angreifen bei einem autorisierten Test**: Du findest Passwörter im Klartext, Hashes und Dateien, die über das Netz laufen.
- **Verteidigen**: Du erkennst Scans, ARP-Spoofing und Malware, die nach Hause telefoniert.

Hacker nutzen es für den zweiten Punkt: In einem Netz, in dem sie schon drin sind, hören sie mit und sammeln Zugangsdaten, ohne Lärm zu machen.

Eins kann Wireshark nicht: Es knackt von allein nichts. Es liest nur, was auf deiner Netzwerkkarte ankommt.

## Wireshark-Download: Windows, Mac, Linux und Portable

Lade es nur von der offiziellen Seite **wireshark.org** herunter. Derzeit ist die stabile Version 5.0.1.

| System | Was du herunterlädst |
| --- | --- |
| Windows | Windows x64 Installer, oder Arm64, wenn du einen ARM-Prozessor hast |
| Mac | macOS Universal Disk Image |
| Linux | Das Paket deiner Distribution |
| USB-Stick | Windows x64 PortableApps |

Unter Windows akzeptierst du bei der Installation außerdem **Npcap**: Das ist die Komponente, die die Pakete mitschneidet. Ohne sie kannst du bereits gespeicherte Dateien öffnen, aber nichts live aufnehmen.

### Wireshark unter Linux installieren: Ubuntu, Debian und Kali

Auf [Kali Linux](/de/artikel/kali-linux/) ist es meist schon drauf. Auf Ubuntu und Debian reichen diese Befehle:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

Der zweite Befehl fragt, ob auch normale Benutzer aufnehmen dürfen: Antworte mit **Ja**. Der dritte nimmt dich in die richtige Gruppe auf. Danach abmelden und wieder anmelden, sonst siehst du die Schnittstellen nicht.

### Wireshark Portable, Android, iPhone und online

| Was du suchst | So geht's |
| --- | --- |
| Wireshark Portable | Die PortableApps-Version für Windows. Für Live-Aufnahmen brauchst du trotzdem Npcap |
| Wireshark für Android | Es gibt keine offizielle App. PCAPdroid zeichnet den Datenverkehr des Handys ohne Root auf und speichert eine Datei, die du am PC öffnest |
| Wireshark für iPhone | Du brauchst einen Mac: Verbinde das Handy per USB und erstelle die Schnittstelle `rvi0` mit `rvictl` |
| Wireshark online | Es gibt Seiten, die eine hochgeladene Datei analysieren. Meide sie bei echtem Datenverkehr: Darin können Passwörter stecken |

Auf dem Mac, mit angeschlossenem iPhone:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Misstraue APKs, die „Wireshark“ heißen: Die kommen nicht vom Projekt.

## Wireshark-Tutorial: die erste Aufnahme

1. Öffne Wireshark und doppelklicke auf die Schnittstelle, die Verkehr zeigt: WLAN, `eth0` oder `tun0`, wenn du ein Lab-VPN nutzt.
2. Öffne eine Seite oder starte den Befehl, den du beobachten willst.
3. Drück auf das rote Quadrat, um die Aufnahme zu stoppen.
4. Schreib oben einen Filter, zum Beispiel `dns`, und drück Enter.
5. Speichere über **File**, **Save As**: Du bekommst eine `.pcapng`-Datei, die du jederzeit wieder öffnen kannst.

Das Fenster hat drei Teile. Oben steht die Liste der Pakete. Darunter siehst du das gewählte Paket, aufgeteilt in Schichten: Ethernet, IP, TCP, Anwendung. Ganz unten stehen die echten Bytes.

Bevor du einzelne Pakete liest, verschaffe dir den Überblick im Menü **Statistics**:

- **Protocol Hierarchy** zeigt, welche Protokolle vorkommen. Wenn FTP oder Telnet auftauchen, fang dort an.
- **Conversations** zeigt, wer mit wem spricht und wie viel.
- **Endpoints** listet alle gesehenen Rechner auf.

## Warum sehe ich nur meinen eigenen Verkehr?

Weil der Switch jedem Port nur die Pakete schickt, die für genau diese Maschine bestimmt sind. Von einem beliebigen Computer siehst du also deinen Verkehr plus die Nachrichten an alle, wie ARP und LLMNR. Der **Promiscuous-Modus**, der auch Pakete für andere annimmt, reicht nicht: Diese Pakete kommen gar nicht erst bei dir an.

Um den Rest zu sehen, gibt es drei Wege:

| Weg | Wann man ihn nutzt |
| --- | --- |
| Port-Spiegelung am Switch | Du verwaltest das Netz: Der Switch kopiert den Verkehr auf einen Port |
| Aufnahme auf der richtigen Maschine | Du hast schon Zugriff auf den Server oder den PC, der dich interessiert |
| ARP-Spoofing | Bei einem autorisierten Test: Du überzeugst das Opfer, dass du der Router bist |

![Bei ARP-Spoofing läuft der Verkehr zuerst über dich](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUxNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPcGZlciB8IER1IG1pdCBXaXJlc2hhcmsgfCBSb3V0ZXImcXVvdDssICZxdW90OzIgJmd0OyAxIHwgRHUgZ2lic3QgZGljaCBhbHMgUm91dGVyIGF1cyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBFciBzY2hpY2t0IGRpciBzZWluZW4gRGF0ZW52ZXJrZWhyJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IER1IGxlaXRlc3QgaWhuIHdlaXRlciZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBBbnR3b3J0IGRlcyBTZXJ2ZXJzJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IER1IMO8YmVyZ2lic3Qgc2llJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjUxNCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1MDIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1MDIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzOC40NTM5IiB5PSIxMTQiIHdpZHRoPSIzMDQuNDI2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRHUgZ2lic3QgZGljaCBhbHMgUm91dGVyIGF1czwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTYzIiB4Mj0iMTA1LjMzMyIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNzAuMjMyOSIgeT0iMTg3IiB3aWR0aD0iMjQwLjg2OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEVyIHNjaGlja3QgZGlyIHNlaW5lbjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPkRhdGVudmVya2VocjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjI1OSIgeDI9IjI3NiIgeTI9IjI1OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUzLjUyMiIgeT0iMjgzIiB3aWR0aD0iMjMxLjYyMyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIER1IGxlaXRlc3QgaWhuIHdlaXRlcjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzMyIiB4Mj0iNDU0LjY2NyIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ3Ljc0NCIgeT0iMzU2IiB3aWR0aD0iMjQzLjE3OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEFudHdvcnQgZGVzIFNlcnZlcnM8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MDUiIHgyPSIyODQiIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjkyLjE4OTMiIHk9IjQyOSIgd2lkdGg9IjE5Ni45NTUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBEdSDDvGJlcmdpYnN0IHNpZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDc4IiB4Mj0iMTA1LjMzMyIgeTI9IjQ3OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk9wZmVyPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EdSBtaXQ8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5XaXJlc2hhcms8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Um91dGVyPC90ZXh0Pgo8L3N2Zz4K)

Der erste Befehl leitet die Pakete an den Router weiter, damit das Opfer nicht ohne Netz dasteht. Der zweite startet die Täuschung: Hier ist `192.168.56.20` das Opfer und `192.168.56.1` der Router.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

Die anderen Techniken stehen im Leitfaden zum Netzwerk-Sniffing.

## Wireshark mit FRITZ!Box: den Router-Verkehr mitschneiden

Eine FRITZ!Box (oft Fritzbox geschrieben) kann den Verkehr direkt am Router aufzeichnen. So siehst du alle Geräte im Haus und nicht nur deinen PC.

1. Verbinde dich mit dem Netz der FRITZ!Box und öffne `http://fritz.box/html/capture.html`.
2. Melde dich mit dem Router-Passwort an.
3. Wähle die Schnittstelle, zum Beispiel die zum Internet, und starte die Aufzeichnung.
4. Öffne ein paar Seiten und stoppe dann die Aufzeichnung.
5. Öffne die heruntergeladene Datei mit Wireshark.

Die verfügbaren Optionen hängen vom Modell und der Version von FRITZ!OS ab; bei manchen Routern, die der Internetanbieter stellt, fehlt die Seite. Die Datei kann Passwörter und Daten der Leute enthalten, die mit dir wohnen: Informiere alle, bevor du aufzeichnest, und lösche die Datei, wenn du fertig bist.

## Wireshark-Filter: Aufnahme und Anzeige

Wireshark hat zwei Filtertypen mit zwei verschiedenen Schreibweisen. Sie zu verwechseln ist der häufigste Fehler.

| Typ | Wann er wirkt | Beispiel |
| --- | --- | --- |
| Aufnahmefilter | Vorher: Was du ausschließt, wird nicht gespeichert | `host 192.168.56.20 and port 80` |
| Anzeigefilter | Danach: Er blendet aus, aber die Pakete bleiben in der Datei | `ip.addr == 192.168.56.20 && tcp.port == 80` |

Im Zweifel nimm alles auf und filtere danach. Der Aufnahmefilter lohnt sich, wenn das Netz stark ausgelastet ist oder wenn du deine SSH-Sitzung mit `not port 22` herausnehmen willst.

### Wie filtere ich mit Wireshark nach IP-Adresse?

Trag die Adresse in den Filter ein; die Tabelle zeigt dir die passende Schreibweise für jeden Fall.

| Was du sehen willst | Filter |
| --- | --- |
| Der gesamte Verkehr einer IP | `ip.addr == 192.168.56.20` |
| Nur Quell-IP | `ip.src == 192.168.56.20` |
| Nur Ziel-IP | `ip.dst == 192.168.56.20` |
| Ein ganzes Subnetz | `ip.addr == 192.168.56.0/24` |
| Der Dialog zwischen zwei Rechnern | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Wireshark-Filter nach Port und Protokoll

| Was du sehen willst | Filter |
| --- | --- |
| Ein TCP-Port | `tcp.port == 443` |
| Quell-Port | `tcp.srcport == 443` |
| Ziel-Port | `tcp.dstport == 80` |
| Ein UDP-Port | `udp.port == 53` |
| Mehrere Ports zusammen | `tcp.port in {80, 443, 8080}` |
| Ein Protokoll | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Wenn du HTTPS suchst, lautet der Filtername `tls`. Ein Teil der Seiten nutzt aber HTTP/3, das über UDP läuft: Füg `quic` hinzu, sonst siehst du sie nicht.

### Filtern nach MAC-Adresse, Text und mit AND, OR, NOT

| Was du sehen willst | Filter |
| --- | --- |
| Eine MAC-Adresse | `eth.addr == 02:00:00:00:00:01` |
| Ein Kartenhersteller | `eth.addr[0:3] == 02:00:00` |
| Ein Wort im Paket | `frame contains "password"` |
| Ein Wort, egal ob Groß- oder Kleinschreibung | `frame matches "(?i)passw"` |
| Zwei Bedingungen zugleich (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Eine von beiden (OR) | `tcp.port == 80 or tcp.port == 443` |
| Alles außer dem Rauschen (NOT) | `!(arp or dns)` |

Die ersten drei Bytes der MAC heißen **OUI** und verraten, wer die Karte hergestellt hat. Wireshark zeigt den Herstellernamen schon an; für eine einzelne Adresse gibt es das Tool OUI Lookup auf wireshark.org. Eine MAC lässt sich fälschen, also betrachte sie als Hinweis.

> **Achtung bei `!=`**: Ab Version 3.6 schließt `ip.addr != 192.168.56.20` diese Adresse wirklich aus. In alten Anleitungen steht das Gegenteil.

## Passwörter im Klartext mit Wireshark finden

Einige Protokolle schicken Benutzername und Passwort unverschlüsselt. Diese Filter bringen dich direkt zum richtigen Paket:

| Protokoll | Filter | Was du findest |
| --- | --- | --- |
| HTTP, Login-Formular | `http.request.method == "POST"` | Die Felder des Formulars |
| HTTP Basic | `http.authbasic` | Benutzer und Passwort, schon dekodiert |
| Cookie | `http.cookie or http.set_cookie` | Die Sitzung, die du wiederverwenden kannst |
| FTP | `ftp.request.command in {"USER", "PASS"}` | Die Zugangsdaten |
| Telnet | `telnet` | Alles, was getippt wird |
| POP3 | `pop.request.command == "PASS"` | Das Passwort des Postfachs |
| IMAP | `imap.request contains "LOGIN"` | Benutzer und Passwort |
| SMTP | `smtp.req.command == "AUTH"` | Zugangsdaten in Base64 |
| SNMP | `snmp.community` | Der Community-String, der als Passwort dient |
| LDAP | `ldap.simple` | Passwort beim Simple Bind |

Hast du das Paket, dann Rechtsklick, **Follow**, **TCP Stream**: Wireshark setzt die ganze Unterhaltung wieder zusammen. Hier eine FTP-Sitzung aus dem Labor:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Bei einer großen Datei lohnt sich TShark, die Version fürs Terminal. Der erste Befehl listet die gefundenen Zugangsdaten auf, der zweite holt die Login-Formulare heraus:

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

Die erste Spalte ist die Paketnummer: Öffne sie in Wireshark und lies das Passwort.

## Dateien aus einer Aufnahme extrahieren

Wurde eine Datei unverschlüsselt übertragen, setzt Wireshark sie wieder zusammen. Geh zu **File**, **Export Objects** und wähle HTTP, SMB, FTP-DATA oder TFTP. Im Terminal:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Such nach Skripten, Konfigurationen und Backups: Darin stehen oft weitere Passwörter. Der Filter `smb2.filename` zeigt die Dateinamen, die über die SMB-Freigaben geöffnet werden. Öffne, was du extrahierst, in einer virtuellen Maschine: Es kann Malware sein.

## NTLMv2-Hash aus Wireshark gewinnen

Wenn sich Windows mit NTLM anmeldet, geht das Passwort nicht im Klartext über die Leitung. Übertragen wird aber eine Antwort, die aus dem Passwort berechnet ist, und die lässt sich offline angreifen. Du brauchst zwei Pakete: die Challenge des Servers und die Antwort des Clients, die du mit `ntlmssp.messagetype == 0x00000003` findest.

Diese Befehle holen die Teile heraus und bringen sie ins Format von [Hashcat](/de/artikel/hashcat/). Sie taugen für eine Datei mit **einer einzigen** Authentifizierung; gibt es mehrere, isoliere zuerst die Verbindung.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

Im Labor wurde der so gewonnene Hash mit Hashcat geknackt; er ergab das Passwort, das für den Test benutzt wurde (TShark 4.2.2). Ist das Passwort dagegen lang und zufällig, knackt Hashcat es nicht.

Zwei ähnliche Filter, nützlich in Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` zeigt die Service-Tickets mit RC4-Verschlüsselung, also die, die beim Kerberoasting gesucht werden. Der Rest steht im Leitfaden zu Kerberos.
- `llmnr or nbns or mdns` zeigt die Rechner, die einen Namen im ganzen Netz erfragen: Dort kann Responder an Stelle des echten Servers antworten.

## Kann Wireshark HTTPS-Verkehr sehen?

Es sieht, mit welchen Websites du kommunizierst, aber nicht die einzelnen Seiten, die du öffnest, und nicht, was du schreibst. Auch ohne Schlüssel holst du schon einiges heraus:

| Filter | Was er zeigt |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | Den Namen der angefragten Website, wenn er nicht durch ECH verborgen ist |
| `tls.handshake.ja4` | Den Fingerabdruck des Programms, das sich verbindet: nützlich, um Malware zu erkennen |
| `dns.qry.name contains "example"` | Den Namen, der kurz vorher abgefragt wurde, wenn das DNS nicht verschlüsselt ist |

Um den Inhalt zu lesen, brauchst du die Sitzungsschlüssel. Firefox, Chrome und curl speichern sie in eine Datei, wenn die Umgebungsvariable `SSLKEYLOGFILE` gesetzt ist. Schließ den Browser, dann:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Starte die Aufnahme und besuche die Seite im frisch geöffneten Browser.
2. Geh auf **Edit**, **Preferences**, **Protocols**, **TLS**.
3. Wähle bei **(Pre)-Master-Secret log filename** die Datei `keys.log`.
4. Filtere mit `http or http2`: Jetzt siehst du Anfragen und Antworten im Klartext.

Das funktioniert mit deinem eigenen Browser oder auf einem Rechner, den du kontrollierst. Die Schlüssel eines fremden Computers errätst du nicht durch Mitschneiden. Lösch die Datei, wenn du fertig bist: Wer sie hat, kann alles entschlüsseln.

## WLAN und Wireshark: was du zum Mitschneiden brauchst

Im WLAN siehst du normalerweise nur deinen eigenen Verkehr. Um den der anderen mitzulesen, brauchst du eine Karte im **Monitor-Modus**, die alles empfängt, was auf dem Kanal läuft. Unter Linux unterstützen viele Karten das, unter Windows wenige.

Ein WPA2-Netz bleibt trotzdem verschlüsselt. Wireshark entschlüsselt es nur, wenn du das Passwort hast und die ersten vier Pakete mitgeschnitten hast, den **Handshake**, den du mit `eapol` findest. Den Schlüssel trägst du unter **Preferences**, **Protocols**, **IEEE 802.11** ein: Schreib das Passwort, einen Doppelpunkt und den Netznamen. Bei WPA3 reicht das Passwort allein nicht, um den Verkehr der anderen zu lesen.

Der Filter `wlan.fc.type_subtype == 0x0c` zeigt die Deauthentication-Pakete: Gibt es davon sehr viele, wirft vielleicht gerade jemand Clients raus.

## Auf einem entfernten Rechner mitschneiden

Bei einem Test hast du oft eine Shell auf einem Server ohne grafische Oberfläche. Mit [SSH](/de/artikel/ssh/) nimmst du dort auf und schaust dir das live auf deinem PC an:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` ist wichtig: Ohne diesen Filter würdest du auch die Verbindung mitschneiden, über die die Aufnahme läuft. Willst du sie lange laufen lassen, behält `dumpcap` nur die letzten zehn Dateien zu etwa 100 MB und füllt die Festplatte nicht:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Angriffe mit Wireshark erkennen

Hier dieselben Werkzeuge aus Sicht derer, die verteidigen. Jeder Filter gibt einen Hinweis, der dann geprüft werden muss.

| Verdacht | Filter | Worauf du achtest |
| --- | --- | --- |
| Portscan | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Eine IP auf sehr vielen Ports |
| ARP-Spoofing | `arp.duplicate-address-detected` | Zwei MACs für dieselbe IP, oft die des Routers |
| DNS-Tunneling | `dns.qry.name.len > 50` | Lange, zufällige Namen unter derselben Domain |
| Malware, die nach Hause telefoniert | `tls.handshake.type == 1` | Verbindungen zur selben Seite in regelmäßigen Abständen |
| Brute Force im Web | `http.response.code >= 400` | Eine Flut von Fehlern auf der Login-Seite |
| Netz mit Problemen | `tcp.analysis.retransmission` | Wiederholt gesendete Pakete: meist ein Defekt, kein Angriff |

Für Malware öffne **Statistics**, **I/O Graph**: Eine Spitze genau alle 60 Sekunden fällt sofort auf, in einer Paketliste nicht. Zu verdächtigen DNS-Namen findest du mehr im Leitfaden zum DNS-Tunneling.

## Wie du dich gegen Wireshark-Angreifer schützt

- **Verschlüssel alles**: HTTPS, SSH, SFTP und LDAPS statt HTTP, Telnet, FTP und einfachem LDAP.
- **Nutze SNMPv3** mit Verschlüsselung statt SNMP v1 und v2c.
- **Aktiviere Dynamic ARP Inspection und DHCP Snooping** an den Switches: Sie blockieren ARP-Spoofing.
- **Schalte LLMNR und NetBIOS ab** und mach die SMB-Signierung zur Pflicht.
- **Nutze WPA3** im WLAN und eine VPN-Verbindung in öffentlichen Netzen.

Wer nur mithört, verschickt keine Pakete, deshalb ist er kaum zu entdecken. [Nmap](/de/artikel/nmap/) kann versuchen herauszufinden, ob eine Karte im selben Netz im Promiscuous-Modus läuft, aber das Ergebnis ist ein Hinweis und kein Beweis:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wireshark oder tcpdump: was wählen?

| Programm | Nutze es, wenn |
| --- | --- |
| Wireshark | Du eine Unterhaltung mit der Maus verstehen und verfolgen musst |
| TShark | Du dieselben Filter in einem Skript willst |
| tcpdump | Du auf einem entfernten Server bist und nur aufzeichnen willst |
| dumpcap | Du stundenlang mit wenig Speicher aufnehmen musst |

Am bequemsten ist diese Kombination: Du zeichnest mit tcpdump auf dem Server auf und öffnest die Datei dann mit Wireshark auf deinem PC.

## Ist Wireshark erlaubt?

Ja, das Programm selbst ist legal, und du darfst es in deinem eigenen Netz und auf Rechnern benutzen, die du verwaltest. Anders wird es, wenn du die Kommunikation anderer ohne Erlaubnis abfängst: In Deutschland drohen dafür nach **§ 202b StGB** (Abfangen von Daten) Freiheitsstrafe oder eine Geldstrafe.

Das gilt auch im WLAN eines Cafés oder Hotels: Dass das Netz offen ist, erlaubt dir nicht, den Verkehr der Gäste zu lesen. In einem Unternehmen brauchst du einen schriftlichen Auftrag, der sagt, welche Netze du mitschneiden darfst und wie lange du die Dateien aufbewahrst.

## Häufige Fehler

| Problem | Wahrscheinliche Ursache | Lösung |
| --- | --- | --- |
| Keine Schnittstelle unter Windows | Npcap fehlt | Installiere Wireshark neu und lass das Häkchen bei Npcap gesetzt |
| Keine Schnittstelle unter Linux | Du bist nicht in der Gruppe `wireshark` | Wiederhole die Installationsbefehle, dann abmelden und wieder anmelden |
| Filterleiste rot | Du hast einen Aufnahmefilter statt eines Anzeigefilters geschrieben | Nimm `tcp.port == 80`, nicht `port 80` |
| Kein HTTP-Paket zu sehen | Die Seite nutzt HTTPS | Filtere mit `tls` oder `quic` |
| Du siehst nur deinen PC | Dazwischen sitzt ein Switch | Port-Spiegelung oder Aufnahme auf der richtigen Maschine |

## Wo du üben kannst

Fang mit deinem eigenen Netz an: Nimm auf, während du eine Seite öffnest, und such die DNS-Anfrage, den TCP-Handshake und den TLS-Handshake. Dann geh zu vorbereiteten Dateien über: Die Seite **SampleCaptures** im Wireshark-Wiki hat welche für fast jedes Protokoll, während **malware-traffic-analysis.net** echte Infektionen mit Übungen anbietet. Die Dateien der zweiten Seite können Malware enthalten: Nutze eine isolierte virtuelle Maschine.

## Häufige Fragen

**Ist Wireshark Freeware?** Ja, auch für den Einsatz im Unternehmen. Eine kostenpflichtige Version mit mehr Funktionen gibt es nicht.

**Ist es schwer zu lernen?** Die Grundlagen nicht: Mit fünf Filtern (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) löst du schon viele Fälle. Die Zeit braucht man, um die Protokolle zu verstehen.

**Kann ChatGPT eine Wireshark-Aufnahme analysieren?** Es kann dir helfen, einen als Text exportierten Teil zu lesen oder einen Filter zu schreiben, aber es kann sich bei Feldnamen vertun: Wireshark färbt einen falsch geschriebenen Filter rot. Lad keinen echten Verkehr hoch, denn darin können Passwörter und persönliche Daten stecken.

**Kann jemand merken, dass ich Wireshark benutze?** Das reine Mitschneiden hinterlässt keine Spuren im Netz. Spuren hinterlassen ARP-Spoofing und ein Programm, das auf einem überwachten Firmenrechner installiert ist.

## Quellen

- [Wireshark User Guide: Installation, Aufnahmefilter und Anzeigefilter](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, Download und stabile Version](https://www.wireshark.org/faq.html)
- [Wireshark Wiki: TLS und WLAN, wie man entschlüsselt](https://wiki.wireshark.org/TLS)
