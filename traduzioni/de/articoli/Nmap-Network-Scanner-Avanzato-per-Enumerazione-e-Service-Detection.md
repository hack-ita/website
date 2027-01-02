---
title: "Nmap einfach erklärt: Download, Befehle und Port-Scan"
description: "Nmap einfach erklärt: Download für Windows, Linux und Mac, Befehle zum Kopieren, alle Ports scannen, NSE-Skripte, UDP und die Spuren, die ein Scan hinterlässt."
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
**Nmap ist das kostenlose Programm, das dir zeigt, welche Rechner in einem Netzwerk laufen und welche Ports offen sind.** Hier installierst du es, startest den ersten Scan und findest Befehle zum direkten Kopieren. Danach siehst du den vollständigen Ablauf für einen Penetrationstest, die nützlichsten Skripte und die Spuren, die ein Scan hinterlässt.

## Was ist Nmap und wozu dient es?

Nmap, kurz für **Network Mapper**, ist ein kostenloses Open-Source-Programm. Es schickt Pakete an einen Rechner und schaut, wie er antwortet. Aus diesen Antworten erkennt es vier Dinge:

- welche Maschinen eingeschaltet sind;
- welche **Ports** offen sind, also welche Dienste Verbindungen annehmen;
- welches Programm auf jedem Port antwortet, oft mit Version;
- welches Betriebssystem vermutlich dahintersteckt.

Angreifer nutzen es, um sich einen Einstiegspunkt auszusuchen. Verteidiger nutzen es, um herauszufinden, was sie offen gelassen haben. Der Befehl ist derselbe, entscheidend ist, wer die Erlaubnis dazu gegeben hat.

## Nmap-Download: Windows, Linux, Mac und Android

| System | So installierst du es |
| --- | --- |
| Windows | Lade die Datei `setup.exe` von **nmap.org** herunter. Darin sind auch Zenmap und Npcap enthalten |
| Kali Linux | Ist bereits installiert |
| Ubuntu und Debian | `sudo apt install nmap` |
| Mac | Paket `.dmg` von nmap.org |
| Android | In der App Termux: `pkg install nmap`. Ohne Root funktionieren einige Scans nicht |

Unter Linux aktualisierst du die Paketliste und installierst so, danach prüfst du die Version:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

Unter Windows führst du zuerst das Installationsprogramm von nmap.org aus und öffnest dann die Eingabeaufforderung oder PowerShell. Die Nmap-Befehle in dieser Anleitung sind dieselben, nur ohne `sudo`. Die erweiterten Scans brauchen ein Fenster, das als Administrator geöffnet ist.

### Zenmap und Nmap online

**Zenmap** ist die offizielle grafische Oberfläche: Du wählst ein Profil, gibst die Adresse ein und siehst den Befehl, den es gerade benutzt. So fängst du gut an.

**Nmap online** sind Webseiten, die den Scan von ihren Servern aus starten. Sie eignen sich, um offene Ports deiner öffentlichen Adresse zu sehen. Dein internes Netz sehen sie nicht, und sie kennen sowohl das Ziel als auch das Ergebnis. Nutze sie deshalb nicht für Systeme eines Kunden.

## Wie scanne ich ein Netzwerk mit Nmap?

In den Beispielen ist das Ziel `192.168.56.20`, eine Testmaschine im Labor. Fang so an:

```bash
nmap 192.168.56.20
```

Ohne weitere Optionen prüft Nmap die 1.000 meistgenutzten TCP-Ports. Wenn du aber nicht weißt, welche Maschinen es gibt, suche zuerst die eingeschalteten:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` findet Geräte, ohne sich die Ports anzusehen. Der zweite Befehl speichert nur die aktiven Adressen, der dritte scannt sie alle. Im lokalen Netz nutzt Nmap ARP, das auch dann funktioniert, wenn Ping blockiert ist.

## Nmap-Befehle: das Cheat Sheet für jeden Tag

| Option | Was sie macht | Wann du sie brauchst |
| --- | --- | --- |
| `-p 22,80` | Prüft nur diese Ports | Du weißt schon, was du suchst |
| `-p-` | Prüft alle 65535 TCP-Ports | Immer, bei einem ernsthaften Test |
| `-F` | Nur die 100 häufigsten Ports | Du hast es eilig |
| `-sS` | SYN-Scan, schnell; braucht `sudo` | Ist als root die Standardwahl |
| `-sT` | Vollständiger Verbindungsaufbau, ohne Rechte | Du bist nicht root oder gehst über einen Proxy |
| `-sU` | UDP-Ports | DNS, SNMP, TFTP |
| `-sV` | Programm und Version | Port offen, du weißt aber nicht, wer antwortet |
| `-sC` | Grundlegende Skripte | Erste Infos ohne besonderes Risiko |
| `-O` | Betriebssystem | Du musst wissen, ob es Windows, Linux oder etwas anderes ist |
| `-A` | `-O`, `-sV`, `-sC` und traceroute zusammen | Labor: macht viel Lärm |
| `-Pn` | Überspringt die Prüfung „ist es an?“ | Ping ist blockiert |
| `-n` | Sucht keine DNS-Namen | Du willst schneller sein |
| `-T4` | Beschleunigt | Stabiles Netz |
| `--open` | Zeigt nur offene Ports | Zu viele Ergebnisse |
| `--reason` | Sagt, warum ein Port diesen Status hat | Ein Ergebnis überzeugt dich nicht |
| `-oA scan` | Speichert in drei Formaten | Immer |

## Offene Ports mit Nmap finden

Hier die häufigsten Fälle: ein Port, mehrere Ports, ein Bereich, alle.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Um denselben Port im ganzen Netz zu suchen, zum Beispiel SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed und filtered: was sie bedeuten

| Status | Was passiert ist |
| --- | --- |
| `open` | Ein Programm hat die Verbindung angenommen |
| `closed` | Die Maschine antwortet, aber dort läuft kein Programm |
| `filtered` | Keine Antwort: meist steckt eine Firewall dahinter |
| `open / filtered` | Nmap kann es nicht unterscheiden. Passiert oft bei UDP |
| `unfiltered` | Der Port ist erreichbar, aber dieser Scan sagt nicht, ob er offen ist |

Mit `--reason` siehst du den Beweis. Bei diesem Labor-Scan war Port 8888 absichtlich von einer Firewall blockiert:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

Der Name in der Spalte **SERVICE** ohne `-sV` ist nur der übliche Name für diesen Port: Hier hat `sun-answerbook` damit nichts zu tun.

### SYN-Scan und Connect-Scan: der Unterschied

![Beim SYN-Scan wird die Verbindung nie vollständig aufgebaut](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgWmllbCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTWU46IERhcmYgaWNoIG1pY2ggdmVyYmluZGVuPyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBTWU4gQUNLOiBQb3J0IG9mZmVuJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJTVDogTGFzcyBlcyBzZWluJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjMyMCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjExMy45MiIgeT0iODkiIHdpZHRoPSIzMzIuMTYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNZTjogRGFyZiBpY2ggbWljaCB2ZXJiaW5kZW4/PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE2MS4xMDciIHk9IjE2MiIgd2lkdGg9IjIzNy43ODYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFNZTiBBQ0s6IFBvcnQgb2ZmZW48L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIxMSIgeDI9IjE1MCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTcxLjUwNyIgeT0iMjM1IiB3aWR0aD0iMjE2Ljk4NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUlNUOiBMYXNzIGVzIHNlaW48L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjI4NCIgeDI9IjQxMCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5tYXA8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5aaWVsPC90ZXh0Pgo8L3N2Zz4K)

`-sS` hält auf halber Strecke an: Das ist schneller, und viele Programme protokollieren die Verbindung nicht. `-sT` baut sie vollständig auf und landet daher leichter in den Logs. In beiden Fällen sehen eine Firewall oder ein IDS die Pakete: „Stealth“ ist nur ein Name, keine Garantie.

## Der vollständige Scan für einen Penetrationstest

Sofort alles mit Skripten und Versionen zu scannen dauert lange. Besser ist es, in zwei Schritten vorzugehen: Zuerst findest du alle TCP-Ports, dann vertiefst du nur die offenen.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

Die zweite Zeile speichert die offenen Ports in einer Variablen. Hier ein Teil des Ergebnisses von einer Testmaschine:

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

So liest du das: Die Webseite listet die Dateien im Verzeichnis auf, es lohnt sich also, sie zu öffnen. Bei SMB ist die Signierung nicht verpflichtend, daher kann diese Maschine ein Ziel für NTLM-Relay sein.

> `--min-rate 1000` eignet sich für ein Labor. In einem langsamen Netz können Ports fehlen: Wenn dir das Ergebnis komisch vorkommt, wiederhole den Scan ohne diese Option.

### UDP-Scan mit Nmap

Viele bleiben bei TCP hängen und verpassen SNMP, DNS und TFTP. UDP ist langsam, weil offene Ports oft gar nicht antworten. Fang bei den nützlichen Ports an:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Mit `-sV` erkennst du besser, ob ein unklarer Port wirklich offen ist.

## Nmap-Skripte (NSE) für jeden Dienst

Die Skripte, **NSE** genannt, stellen einem Dienst gezielte Fragen: ob FTP anonyme Benutzer akzeptiert, welche Dateien auf einer Webseite liegen, welche Windows-Domäne dahintersteckt. Diese Übersicht führt vom Port zum nächsten Schritt:

| Port | Befehl | Danach |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Port 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/de/artikel/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Port 25 |
| 80 und 443 Web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf und [Burp Suite](/de/artikel/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB und NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Port 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Den freigegebenen Ordner mounten |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Port 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Port 3389](/de/artikel/rdp/) |

Drei weitere nützliche Prüfungen: der Zonentransfer bei DNS, schwache TLS-Chiffren und die SNMP-Informationen.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Um ein Skript zu finden und vor dem Einsatz zu lesen, was es macht:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Schwachstellen mit Nmap finden

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` prüft alte SMB-Probleme, darunter MS17-010, die Lücke hinter EternalBlue. Die Kategorie `vuln` testet einige Schwächen wirklich und kann einen fragilen Dienst zum Absturz bringen: Im Produktivbetrieb sprichst du das vorher ab.

`vulners` dagegen vergleicht die Version mit einem Online-Archiv von CVEs. Achtung vor Fehlalarmen: Viele Distributionen beheben den Fehler, ohne die Versionsnummer zu ändern. Bedenke außerdem, dass das Skript Namen und Versionen der Programme an einen externen Dienst schickt.

### Domain-Controller finden

In einem Windows-Netz suchst du nach Maschinen, auf denen diese Ports gleichzeitig offen sind: Kerberos, LDAP, SMB und Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap durch einen Tunnel

Wenn du das interne Netz nur über eine bereits kompromittierte Maschine erreichst, nutze proxychains. Dafür brauchst du `-sT`, weil der Proxy vollständige Verbindungen transportiert und keine selbst gebauten Pakete. Ping kommt nicht durch, also ergänzt du `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall und IDS: was wirklich funktioniert

Bevor du Tricks ausprobierst, finde heraus, ob ein Filter überhaupt existiert. Der ACK-Scan sucht keine offenen Ports: Er zeigt, welche Ports die Firewall durchlässt.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Technik | Befehl | Wie viel es hilft |
| --- | --- | --- |
| Verlangsamen | `nmap -T2 --max-rate 10 192.168.56.20` | Am nützlichsten: bleibt unter den Schwellen vieler Alarme |
| Quellport | `sudo nmap --source-port 53 192.168.56.20` | Nur gegen schlecht konfigurierte Firewalls |
| Fragmentieren | `sudo nmap -f 192.168.56.20` | Wenig: moderne Firewalls setzen Pakete wieder zusammen |
| Köder | `sudo nmap -D RND:5 192.168.56.20` | Verwirrt die Logs, aber deine Adresse steht trotzdem drin |
| Idle-Scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Verbirgt deine IP, braucht aber eine Zwischenmaschine mit heute seltenen Eigenschaften |

Dann gibt es noch ein Detail, das fast alle verrät: Webskripte melden sich mit dem Namen Nmap. Im Labor hat ein einziger Scan mit `-sV`, `http-title` und `http-enum` **2.212 Anfragen mit dem Namen Nmap** im Server-Log hinterlassen. So änderst du den Namen:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

Die Anzahl der Anfragen bleibt aber gleich, und das fällt trotzdem auf.

## Ergebnisse speichern und vergleichen

Nmap speichert nichts von allein. Mit `-oA` bekommst du drei Dateien: Text, XML und eine Version, die sich gut für `grep` eignet.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` setzt einen unterbrochenen Scan fort. `xsltproc` macht aus dem XML eine Seite, die du im Browser öffnest. `ndiff` vergleicht zwei Scans und zeigt, was sich geändert hat: Das ist der einfachste Weg, einen neuen Port zu bemerken.

### myNmap: der ganze Ablauf in einem Befehl

Für CTFs und Labore haben wir **myNmap** geschrieben, ein Open-Source-Skript, das nacheinander vollständigen Scan, Versionen, Skripte, Betriebssystem und UDP startet. Die Engine bleibt Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Wie du merkst, dass dich jemand mit Nmap scannt

Das sieht die Gegenseite:

- **In der Firewall**: eine einzige Adresse, die in kurzer Zeit Dutzende Ports oder Maschinen anfasst.
- **Auf dem Webserver**: eine Flut von 404-Fehlern und den Eintrag `Nmap Scripting Engine`.
- **In Wireshark**: viele SYN-Pakete ohne vollständige Verbindung.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Zur Verteidigung:

- **Schalte ab, was du nicht brauchst.** Ein geschlossener Port kann nicht angegriffen werden.
- **Setze eine Firewall ein**, die alles blockt und nur das Nötige öffnet, auch zwischen internen Netzen.
- **Scanne dich selbst** einmal pro Woche und vergleiche die Ergebnisse mit `ndiff`.
- **Verlass dich nicht auf einen verschobenen Port**: SSH auf einen anderen Port zu verlegen reduziert das Rauschen, aber `-p-` findet ihn trotzdem.

## Ist Nmap legal?

Das Programm schon. Du darfst es auf deinen eigenen Maschinen, in Laboren und überall dort einsetzen, wo du eine schriftliche Erlaubnis hast. Fremde Systeme ohne Erlaubnis zu scannen, ist ein heikles Terrain: Die Gesetze unterscheiden sich je nach Land, der Provider kann dich sperren, und wenn du nach dem Scan in ein System eindringst, ist die Straftat eindeutig.

Auch die Autoren von Nmap raten, immer eine schriftliche Genehmigung zu haben. Zum gefahrlosen Ausprobieren gibt es **scanme.nmap.org**, eine Maschine, die das Projekt für ein paar Testscans bereitstellt.

## Häufige Fehler

| Problem | Wahrscheinliche Ursache | Lösung |
| --- | --- | --- |
| `Host seems down` | Ping ist blockiert | Füge `-Pn` hinzu |
| Alle Ports `filtered` | Firewall oder VPN getrennt | Prüfe das Netz, probiere dann `--reason` |
| Der Scan endet nie | `-p-` mit Skripten und Versionen zusammen | Auf zwei Schritte aufteilen |
| Ein Dienst fehlt, von dem du weißt, dass er läuft | Er läuft auf einem hohen Port oder über UDP | `-p-`, danach `-sU` |
| Berechtigungsfehler | `-sS`, `-sU` und `-O` brauchen Rechte | Nutze `sudo`, oder `-sT` |

## Häufige Fragen

**Ist Nmap ein Sicherheitsrisiko?** Nein, auf deinem PC nicht. Alte und industrielle Geräte können aber Probleme bekommen und sich sogar schon bei einem einfachen Scan aufhängen.

**Nmap oder Masscan?** Masscan ist auf riesigen Netzen schneller, Nmap ist genauer und erkennt die Dienste. Oft nutzt man beide nacheinander.

**Wie lange dauert ein Scan?** Von wenigen Sekunden bis zu Stunden: Das hängt davon ab, wie viele Ports du prüfst, wie viele Maschinen es sind und wie die Firewall arbeitet. Drück während des Scans die Eingabetaste, um zu sehen, wo er gerade steht.

**Ersetzt Nmap einen Schwachstellenscanner?** Nein. Es findet Dienste und einige bekannte Fehler; für eine vollständige Prüfung brauchst du ein eigenes Programm.

## Quellen

- [Nmap Reference Guide: alle Optionen](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: Port-Status, Host-Erkennung und Techniken](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: Download und Zenmap](https://nmap.org/download.html)
