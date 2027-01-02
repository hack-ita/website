---
title: "RDP und Port 3389: Funktion, Nutzung, Angriff und Schutz"
description: RDP ist das Remote-Desktop-Protokoll von Windows auf Port 3389. Du erfährst, wie du es aktivierst, von PC, Mac und Linux zugreifst und Angriffe abwehrst.
image: /porta-3389-rdp.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - rdp
  - bluekeep
slug: rdp
keyword: rdp
ai_label: translated
---
RDP (Remote Desktop Protocol) ist das Protokoll, mit dem du einen Windows-Rechner aus der Ferne bedienst, über Port 3389. Hier aktivierst du es, verbindest dich von jedem System aus, siehst, wie ein Penetrationstest es angreift, und erfährst, wie du es sauber absicherst.

## Was ist eine RDP-Verbindung?

Eine RDP-Verbindung heißt: Du siehst den Bildschirm eines anderen Computers und steuerst ihn mit Maus und Tastatur, als säßest du direkt davor. Unter Windows heißt die Funktion **Remotedesktop**.

Das nutzen Techniker, um Server zu verwalten, und Leute im Homeoffice, um auf den PC im Büro zuzugreifen. Genau deshalb interessiert es auch Angreifer: Mit einem gültigen Passwort bekommen sie einen vollständigen Desktop.

![Eine RDP-Verbindung läuft über Port 3389](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEZWluIFBDIHwgRW50ZmVybnRlciBQQyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBbmZyYWdlIGF1ZiBQb3J0IDMzODkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgRnJhZ3QgbmFjaCBCZW51dHplcm5hbWUgdW5kIFBhc3N3b3J0JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFRhc3RhdHVyIHVuZCBNYXVzJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEJpbGQgZGVzIEJpbGRzY2hpcm1zJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjE1NS41MjIiIHk9Ijg5IiB3aWR0aD0iMjQ4Ljk1NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQW5mcmFnZSBhdWYgUG9ydCAzMzg5PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjY5LjgxNDYiIHk9IjE2MiIgd2lkdGg9IjQyMC4zNzEiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEZyYWd0IG5hY2ggQmVudXR6ZXJuYW1lIHVuZCBQYXNzd29ydDwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzAuNzM3IiB5PSIyMzUiIHdpZHRoPSIyMTguNTI2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUYXN0YXR1ciB1bmQgTWF1czwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMjg0IiB4Mj0iNDEwIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNjAuNTI5IiB5PSIzMDgiIHdpZHRoPSIyMzguOTQyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBCaWxkIGRlcyBCaWxkc2NoaXJtczwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMzU3IiB4Mj0iMTUwIiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RGVpbiBQQzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkVudGZlcm50ZXIgUEM8L3RleHQ+Cjwvc3ZnPgo=)

## Auf welchem Port läuft RDP?

RDP läuft standardmäßig auf Port **3389**, über TCP. TCP baut die Verbindung auf und reicht allein aus. UDP kommt dazu, wenn es verfügbar ist, und macht das Bild flüssiger.

Im Internet verlegen viele den Port auf eine andere Nummer, zum Beispiel die 33389. Das reduziert den Lärm durch Bots, aber ein Scan findet ihn trotzdem.

## RDP unter Windows 11 und 10 aktivieren

Der PC, mit dem du dich verbinden willst, braucht **Windows Pro** oder eine Version für Unternehmen. Der Rechner, von dem aus du dich verbindest, darf jede Edition haben, auch Home.

1. Öffne **Einstellungen → System → Remotedesktop**.
2. Aktiviere die Option und klick auf **Bestätigen**.
3. Notier dir den Namen des PCs, der auf der Seite steht.
4. Wähle aus, welche Benutzer sich anmelden dürfen. Administratoren dürfen das schon.

> Öffne den Port 3389 nicht am Heimrouter, um den PC von außen zu erreichen. Nimm zuerst ein VPN, dann Remotedesktop.

### RDP Wrapper auf Windows Home: lohnt sich das?

**RDP Wrapper** ist ein inoffizielles Programm, das Remotedesktop auf den Home-Editionen aktivieren will. Ich empfehle es dir nicht: Die letzte Version stammt von 2017, sie kann nach einem Windows-Update aufhören zu funktionieren, und manche Antivirenprogramme entfernen sie. Besser: auf Windows Pro wechseln oder ein anderes Fernsteuerungsprogramm nehmen.

## Wie öffne ich RDP?

Du öffnest RDP mit dem Programm, das zu deinem System passt:

| Von wo du dich verbindest | Was du nutzt |
| --- | --- |
| Windows | **Remotedesktopverbindung**, schon installiert: suche nach `mstsc` |
| Mac, iPhone und iPad | **Windows App** von Microsoft |
| Android | **Remote Desktop** von Microsoft |
| Linux | FreeRDP oder Remmina |

Unter Windows kannst du es auch aus dem Terminal starten. Wenn der Port anders ist, schreib ihn nach dem Doppelpunkt dran:

```bash
# Windows-Rechner (Windows Pro nötig)
mstsc /v:192.168.56.20
# Anderer Port als 3389
mstsc /v:192.168.56.20:3390
```

Unter Linux mit FreeRDP:

```bash
# Kali und Ubuntu
sudo apt install freerdp2-x11
xfreerdp /v:192.168.56.20 /u:alice /p:'Spring2027!' /cert:tofu
```

`/cert:tofu` akzeptiert das Zertifikat beim ersten Mal und warnt dich, wenn es sich später ändert. In Anleitungen findest du oft `/cert:ignore`. Das entfernt jede Warnung, also nur im Labor verwenden.

### Kostenlose Programme für RDP

| Programm | Wofür es gut ist |
| --- | --- |
| **Remote Desktop Connection Manager** | Von Microsoft, für Windows: hält viele Server übersichtlich |
| **Remmina** | Unter Linux: öffnet RDP, VNC und SSH in einem Fenster |
| **Apache Guacamole** | Öffnet RDP im Browser, über einen eigenen Server |
| **Chrome Remote Desktop** | Von Google, nutzt **kein RDP** und nicht Port 3389. Praktisch auch am Handy und unter Windows Home |

**Strg+Alt+Entf** wirkt auf deinen eigenen Rechner, nicht auf den entfernten. In der Sitzung drückst du unter Windows **Strg+Alt+Ende**.

### RDP auf Ubuntu: mit einem Linux-PC verbinden

Es geht auch andersherum: Du kannst per RDP in einen Linux-Rechner. Installiere den Server **xrdp** mit `sudo apt install xrdp`; eine grafische Oberfläche muss schon vorhanden sein. Dann verbindest du dich von Windows aus wie mit jedem anderen PC.

### Wie übertrage ich Dateien per RDP?

Am schnellsten per Copy & Paste. Für große Dateien bindest du einen Ordner deines PCs ein: In der Sitzung erscheint er wie ein Laufwerk.

```bash
# Bindet den lokalen Ordner tools ein: In der Sitzung erscheint er als Laufwerk
xfreerdp /v:192.168.56.20 /u:alice /p:'Spring2027!' /drive:tools,/home/kali/tools +clipboard
```

Unter Windows findest du dasselbe unter **Optionen einblenden → Lokale Ressourcen → Weitere → Laufwerke**. Mach das nur mit Rechnern, denen du traust: Wer den entfernten Rechner kontrolliert, kann den Ordner lesen, den du eingebunden hast.

## Den RDP-Port ändern

Lies zuerst den Port ab, der gerade verwendet wird, in PowerShell als Administrator:

```bash
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber'
```

Dann wähle den neuen aus und öffne ihn in der Firewall:

```bash
$port = 3390
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber' -Value $port
New-NetFirewallRule -DisplayName 'RDP TCP 3390' -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow
New-NetFirewallRule -DisplayName 'RDP UDP 3390' -Direction Inbound -Protocol UDP -LocalPort $port -Action Allow
```

Starte den Rechner neu und verbinde dich mit angehängtem Port. Den Port zu ändern **ist keine Abwehr**: Es sorgt nur dafür, dass weniger automatische Versuche ankommen.

## RDP-Datei: was sie ist und wann sie gefährlich ist

Eine Datei `.rdp` enthält die Einstellungen einer Verbindung: Adresse, Benutzer, Bildschirm und freizugebende Laufwerke. Mit einem Doppelklick verbindest du dich.

Beim Phishing ist sie ein beliebter Trick. Du bekommst per E-Mail eine Datei `.rdp`, öffnest sie, und dein PC verbindet sich mit dem Server des Angreifers und **teilt Laufwerke und Zwischenablage**. Seit April 2026 zeigt Windows eine Warnung an und lässt die Freigaben ausgeschaltet: Schalte nur die ein, die du brauchst.

Wenn du die Dateien selbst verteilst, signiere sie. Der erste Befehl testet nur, ob sich die RDP-Datei signieren lässt, der zweite schreibt die Signatur hinein:

```bash
rdpsign /sha256 CERTIFICATE_THUMBPRINT /l office.rdp
rdpsign /sha256 CERTIFICATE_THUMBPRINT office.rdp
```

Die Signatur sagt, wer die Datei erstellt hat. Sie sagt nicht, dass der Server sicher ist.

## Was ist der Unterschied zwischen RDP und RDS?

RDP ist das Protokoll, RDS sind die Funktionen von Windows Server, die es für viele Nutzer bereitstellen. Die Tabelle zeigt auch VNC und VPN.

| Name | Was es ist | Wann du es brauchst |
| --- | --- | --- |
| **RDP** | Das Microsoft-Protokoll, um einen PC aus der Ferne zu nutzen | Arbeiten unter Windows |
| **RDS** | Die Funktionen von Windows Server, die vielen Personen Desktops und Programme bereitstellen. Nutzt RDP | Unternehmen mit vielen Nutzern |
| VNC | Zeigt den Bildschirm fast jedes Systems | Support für jemanden, der vor dem PC sitzt |
| **VPN** | Verbindet deinen PC mit einem Netzwerk, nicht mit einem Bildschirm | Das Büro erreichen, bevor du RDP nutzt |

## RDP funktioniert nicht: was du prüfen solltest

Auf dem entfernten Rechner, in einer Eingabeaufforderung als Administrator:

```bash
# 0 = Remotedesktop aktiv, 1 = aus
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections
# Die Zeile rdp-tcp muss lauschen
qwinsta
# Welcher Prozess den Port nutzt
netstat -ano | findstr ":3389"
```

| Problem | Wahrscheinliche Ursache | Was du tun kannst |
| --- | --- | --- |
| Zeitüberschreitung bei der Verbindung | Firewall, PC aus oder falsche Adresse | Prüfe, ob der Port aus demselben Netz antwortet |
| Fehler `0x204` auf dem Mac oder Handy | Der entfernte PC antwortet nicht | Prüfe, ob Remotedesktop aktiv ist und die Firewall es durchlässt |
| `fDenyTSConnections` springt auf 1 zurück | Eine Gruppenrichtlinie überschreibt es | Ändere die Richtlinie, nicht die Registry |
| `rdp-tcp` lauscht nicht | Der Dienst TermService ist gestoppt | Starte ihn neu |
| Passwort abgelehnt | Benutzer nicht berechtigt oder Passwort leer | Nimm ihn in die Gruppe Remotedesktopbenutzer auf |

## RDP im Penetrationstest: Port 3389

Als Erstes musst du herausfinden, was hinter dem Port steckt und welche Anmeldemethoden er annimmt:

```bash
nmap -Pn -sV -p 3389 --script rdp-enum-encryption,rdp-ntlm-info 192.168.56.20
```

```text
PORT     STATE SERVICE       VERSION
3389/tcp open  ms-wbt-server xrdp
| rdp-enum-encryption: 
|   Security layer
|     CredSSP (NLA): SUCCESS
|     CredSSP with Early User Auth: SUCCESS
|     Native RDP: SUCCESS
|     RDSTLS: SUCCESS
|     SSL: SUCCESS
|   RDP Encryption level: High
|     128-bit RC4: SUCCESS
|_  RDP Protocol Version:  RDP 5.x, 6.x, 7.x, or 8.x server
```

Das ist das Ergebnis eines unserer Linux-Testserver. **NLA** (Authentifizierung vor dem Desktop) ist aktiv, aber auch **Native RDP** ist da, die alte Methode: Dieser Server akzeptiert beide. Wenn du nur CredSSP siehst, ist NLA Pflicht. Unter Windows kann das Skript `rdp-ntlm-info` Computername, Domäne und Version ausgeben, ganz ohne Passwort.

### Passwörter testen, ohne sich täuschen zu lassen

Im Labor haben wir Hydra drei Passwörter für den Benutzer `prova` gegeben. Nur das dritte war richtig.

```bash
hydra -t 1 -l prova -P passwords.txt rdp://192.168.56.20
```

```text
[WARNING] the rdp module is experimental. Please test, report - and if possible, fix.
[3389][rdp] host: 127.0.0.1   login: prova   password: sbagliata1
1 of 1 target successfully completed, 1 valid password found
```

Hydra hat `sbagliata1` als gültig gemeldet, es war aber **falsch**. Das RDP-Modul ist experimentell und kommt bei diesem Server durcheinander. Einfache Regel: Ein Ergebnis zählt erst nach einem echten Login.

In einer Windows-Domäne solltest du **ein Passwort gegen viele Benutzer** testen, so sperrst du keine Konten:

```bash
# Ein Passwort für viele Benutzer
nxc rdp 192.168.56.0/24 -u users.txt -p 'Spring2027!' --continue-on-success
# Bekannte Paare: erste Zeile mit erster Zeile
nxc rdp 192.168.56.0/24 -u users.txt -p passwords.txt --no-bruteforce
```

Frag vorher nach der Sperrregel der Konten: nach wie vielen Fehlern sie greift und wie lange sie gilt. Hast du gültige Zugangsdaten gefunden, kann NetExec einen Bildschirmabzug als Beweis speichern:

```bash
# Bildschirm nach dem Login
nxc rdp 192.168.56.20 -u alice -p 'Spring2027!' --screenshot --screentime 5
```

### Einloggen mit dem Hash: Restricted Admin

Normalerweise verlangt RDP das echte Passwort. Ist auf dem Rechner der Modus **Restricted Admin** aktiv, reicht der NTLM-Hash eines Administrators. Es ist ein Pass-the-Hash mit Desktop:

```bash
xfreerdp /v:192.168.56.20 /u:administrator /pth:8846f7eaee8fb117ad06bdd830b7586c
```

Ist der Modus aus und du hast schon einen anderen Administratorzugang, musst du diesen Wert ändern. Dokumentier es im Bericht und setz ihn am Ende zurück:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /d 0 /t REG_DWORD
```

### RDP-Hijacking: die Sitzung eines anderen übernehmen

Wer das Fenster schließt, ohne sich abzumelden, lässt die Sitzung offen. Mit den Rechten von **SYSTEM** kannst du sie **ohne sein Passwort** übernehmen:

```bash
# Wer verbunden ist und mit welcher ID
query session
# Als SYSTEM: holt Sitzung 2 in deine
tscon 2 /dest:rdp-tcp#5
```

Steht in dieser Liste ein Domänen-Administrator, hast du einen Weg ins ganze Netz gefunden. Seine Zugangsdaten können noch im Arbeitsspeicher liegen, wo Mimikatz sie liest.

### Gespeicherte Zugangsdaten und vergessene Dateien

Schau nach einem Login, was der Benutzer gespeichert hat:

```bash
# Vom Benutzer gespeicherte Zugangsdaten
cmdkey /list
# Verbindungsdateien in den Benutzerordnern
dir C:\Users\*.rdp /s /b
```

`cmdkey` zeigt die Namen der Server und der Benutzer, nicht die Passwörter. Es zeigt dir aber, wo du als Nächstes suchen musst.

### BlueKeep: CVE-2019-0708 prüfen

**BlueKeep** erlaubt, Code ohne Passwort auszuführen. Betroffen sind nicht aktualisierte Windows XP, Vista, 7, Server 2003, 2008 und 2008 R2. Windows 8, Server 2012 und neuere Versionen sind nicht betroffen. Dieses Modul prüft nur:

```bash
msfconsole -q
use auxiliary/scanner/rdp/cve_2019_0708_bluekeep
set RHOSTS 192.168.56.20
run
```

Belass es bei der Prüfung. Der Exploit kann den Server mit einem Bluescreen lahmlegen: Probier ihn nur aus, wenn der Kunde es schriftlich verlangt hat.

### RDP innerhalb eines Netzes erreichen

Oft ist die 3389 von außen zu, innen aber offen. Hast du einen SSH-Zugang zu einem Rechner in der Mitte, bau einen Tunnel:

```bash
ssh -L 13389:10.10.20.5:3389 alice@192.168.56.10
xfreerdp /v:127.0.0.1:13389 /u:bob
```

Von dort aus startet das Lateral Movement: Du wechselst mit gültigen Zugangsdaten von einem Rechner zum nächsten. Hast du ein Administrator-Terminal, aber RDP ist aus, schalten diese Befehle es ein:

```bash
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f
netsh advfirewall firewall set rule group="@FirewallAPI.dll,-28752" new enable=Yes
```

Das ist eine gut sichtbare Änderung. Reicht dir ein Terminal, macht WinRM weniger Lärm.

### Sticky Keys: die Hintertür am Anmeldebildschirm

Drückt man fünfmal Umschalt, öffnet Windows `sethc.exe`. Wer schon Administrator ist, kann stattdessen die Eingabeaufforderung mit SYSTEM-Rechten vor dem Login starten lassen. Das ist eine bekannte Methode, um **später wieder reinzukommen**. Prüfe, ob jemand das gemacht hat:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe"
```

Wenn ein Wert `Debugger` auftaucht, hat jemand dieses Programm umgeleitet. Prüfe außerdem, ob `sethc.exe` noch die von Microsoft signierte Datei ist.

## Einen RDP-Angriff in den Logs erkennen

| Ereignis | Was es bedeutet | Wann du dir Sorgen machen solltest |
| --- | --- | --- |
| **4624** Typ 10 | Anmeldung mit Remotedesktop erfolgreich | Ungewöhnliche Uhrzeit oder Adresse |
| **4625** | Anmeldung fehlgeschlagen | Viele Fehler in wenigen Minuten. Mit NLA kann Typ 3 auftauchen |
| **4778** | Sitzung wieder aufgenommen | Wiederverbindung ohne neue Anmeldung |
| **4779** | Sitzung getrennt | Hilft, die Zeitabläufe zu rekonstruieren |

```bash
# Erfolgreiche RDP-Anmeldungen: Zeit, Benutzer, Adresse des Anmeldenden
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 2000 |
  Where-Object { $_.Properties[8].Value -eq 10 } |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[5].Value}}, @{n='IP';e={$_.Properties[18].Value}}
# Fehlgeschlagene Anmeldungen pro Adresse gezählt
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 2000 |
  Group-Object { $_.Properties[19].Value } | Sort-Object Count -Descending
```

Das deutlichste Signal ist die Abfolge: viele **4625** von derselben Adresse und danach ein erfolgreiches **4624**. Das Protokoll von Terminal Services speichert außerdem Verbindungen und Trennungen:

```bash
Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 20 |
  Select-Object TimeCreated, Id, Message
```

## Wie du dich schützt: RDP absichern

- **Die 3389 nie ins Internet.** Geh über ein VPN oder ein Remotedesktop-Gateway.
- **Zweiter Faktor** (MFA) für jeden Zugriff von außen.
- **NLA Pflicht**, damit sich der Desktop erst nach dem Login öffnet.
- **Wenige Benutzer** in der Gruppe Remotedesktopbenutzer. Prüfe das jeden Monat.
- **Kontosperre** nach einigen Fehlern, und unterschiedliche Passwörter für jeden lokalen Administrator.
- **Getrennte Sitzungen** werden nach kurzer Zeit automatisch beendet: Das stoppt den Sitzungsdiebstahl.
- **Firewall**: Der Port antwortet nur den Adressen der Administratoren.
- **Updates** installieren und RDP abschalten, wo du es nicht brauchst.

Wer Server verwaltet, sollte sich mit **Remote Credential Guard** verbinden: `mstsc /remoteGuard`. Die Zugangsdaten bleiben auf deinem PC, daher kann ein kompromittierter Server sie nicht stehlen. Es funktioniert mit Kerberos, also innerhalb einer Domäne.

## Häufige Fragen

**Ist RDP sicher?** Ja, in einem geschützten und aktuellen Netz, mit NLA und zweitem Faktor. Offen im Internet mit nur einem Passwort ist es eines der Lieblingsziele.

**Ist RDP wie ein VPN?** Nein. RDP lässt dich einen einzelnen Computer nutzen, ein VPN verbindet dich mit einem Netz. Oft nutzt man beides zusammen.

**Nutzt RDP TCP oder UDP?** Beides, auf Port 3389. TCP ist unverzichtbar, UDP verbessert die Flüssigkeit.

**Sieht jemand vor dem PC, was ich mache?** In der Regel nicht: Bei Windows-Rechnern für den Privatgebrauch wird der lokale Bildschirm gesperrt, solange du verbunden bist.

**Gibt es RDP gratis?** Remotedesktop ist in Windows Pro enthalten. Trau Seiten nicht, die „kostenloses RDP“ anbieten: Das sind fremde Server, und wer sie betreibt, kann Passwörter und Dateien sehen.

## Quellen

- [Microsoft: Remotedesktop verwenden](https://support.microsoft.com/en-us/windows/how-to-use-remote-desktop-5fe128d5-8fb1-7a23-3b8a-41e636865e8c)
- [Microsoft: Port des Remotedesktops ändern](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/change-listening-port)
- [Microsoft: Probleme mit dem Remotedesktop beheben](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting)
