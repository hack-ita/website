---
title: "SSH: Befehle, Schlüssel, Angriffe auf Port 22 und Schutz"
description: "SSH erklärt: Verbindung, Schlüssel und Tunnel, dann Enumeration, Brute Force und Schlüsseldiebstahl auf Port 22 und die passenden Schutzmaßnahmen dagegen."
image: /ssh.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - openssh
  - ssh-tunneling
featured: true
slug: ssh
keyword: ssh
ai_label: translated
---
**SSH ist das Protokoll, mit dem du einen Rechner aus der Ferne über eine verschlüsselte Verbindung steuerst, meist auf TCP-Port 22.** Hier findest du die Befehle für Linux, macOS und Windows, dann die Techniken, mit denen man es im Labor, bei CTFs und in autorisierten Tests angreift, und die Konfigurationen, die das stoppen.

## Was ist SSH und wie funktioniert es?

**Was ist SSH?** SSH steht für **Secure Shell**, „sichere Shell“. Du bekommst das Terminal einer anderen Maschine, als säßest du direkt davor. Es hat Telnet ersetzt, das alles im Klartext schickt, Passwort inklusive. Heute dient es auch dazu, Dateien zu kopieren, Code auf GitHub hochzuladen und andere Dienste durch einen verschlüsselten Kanal zu leiten.

Auf der anderen Seite läuft ein Programm, das lauscht: `sshd`, meist auf TCP-Port 22. Bei jeder Verbindung passiert immer dasselbe, in dieser Reihenfolge:

![Die SSH-Verbindung: zuerst der verschlüsselte Kanal, dann der Nachweis, wer du bist](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4NSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEZWluIFBDIHwgU1NILVNlcnZlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCDDlmZmbmV0IGRpZSBWZXJiaW5kdW5nIGF1ZiBQb3J0IDIyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IE5lbm50IHNlaW5lIFZlcnNpb24sIGltIEtsYXJ0ZXh0JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFplaWd0IHNlaW5lbiDDtmZmZW50bGljaGVuIFNjaGzDvHNzZWwmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRWluaWd0IHNpY2ggYXVmIGRpZSBTY2hsw7xzc2VsIHVuZCB2ZXJzY2hsw7xzc2VsdCBkZW4gS2FuYWwmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUHLDvGZ0LCB3ZXIgZHUgYmlzdCwgbWl0IFBhc3N3b3J0IG9kZXIgU2NobMO8c3NlbCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCDDlmZmbmV0IGRhcyBUZXJtaW5hbCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1ODUiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSI1NzMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSI1NzMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMDQuMjkiIHk9Ijg5IiB3aWR0aD0iMzUxLjQyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDDlmZmbmV0IGRpZSBWZXJiaW5kdW5nIGF1ZiBQb3J0IDIyPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEwNi43OTQiIHk9IjE2MiIgd2lkdGg9IjM0Ni40MTIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIE5lbm50IHNlaW5lIFZlcnNpb24sIGltIEtsYXJ0ZXh0PC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijk3LjU0OSIgeT0iMjM1IiB3aWR0aD0iMzY0LjkwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gWmVpZ3Qgc2VpbmVuIMO2ZmZlbnRsaWNoZW4gU2NobMO8c3NlbDwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjg0IiB4Mj0iMTUwIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDguMzM1IiB5PSIzMDgiIHdpZHRoPSIzNDMuMzMxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBFaW5pZ3Qgc2ljaCBhdWYgZGllIFNjaGzDvHNzZWwgdW5kPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj52ZXJzY2hsw7xzc2VsdCBkZW4gS2FuYWw8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjM4MCIgeDI9IjQxMCIgeTI9IjM4MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODMuMTA0IiB5PSI0MDQiIHdpZHRoPSIzOTMuNzkyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQcsO8ZnQsIHdlciBkdSBiaXN0LCBtaXQgUGFzc3dvcnQgb2RlcjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjQ0OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+U2NobMO8c3NlbDwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNDc2IiB4Mj0iNDEwIiB5Mj0iNDc2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNjUuOTIyIiB5PSI1MDAiIHdpZHRoPSIyMjguMTU2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTIyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiDDlmZmbmV0IGRhcyBUZXJtaW5hbDwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iNTQ5IiB4Mj0iMTUwIiB5Mj0iNTQ5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RGVpbiBQQzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNTSC1TZXJ2ZXI8L3RleHQ+Cjwvc3ZnPgo=)

Zwei Schritte interessieren den Angreifer. Die Version geht vor der Verschlüsselung raus, also kann sie jeder mitlesen. Und die Verschlüsselung hilft nicht, wenn das Passwort schwach ist oder der Schlüssel in falsche Hände geraten ist: Fast alle Angriffe unten setzen genau dort an.

### Was ist der Unterschied zwischen SSH und Telnet?

Telnet schickt alles im Klartext, SSH verschlüsselt den ganzen Kanal. Die anderen Begriffe tauchen oft zusammen auf, erfüllen aber andere Aufgaben:

| Name | Wofür | Unterschied zu SSH |
| --- | --- | --- |
| Telnet | Terminal aus der Ferne, Port 23 | Schickt alles im Klartext. Wenn du es noch findest, schalte es ab |
| SFTP | Dateien kopieren | Läuft durch SSH: gleicher Port und gleiche Zugangsdaten |
| TLS (das alte SSL) und HTTPS | Websites und Anwendungen verschlüsseln, meist über Port 443 | Schützt den Verkehr eines Programms, gibt dir aber kein Terminal |
| VPN | Dein Gerät mit einem ganzen Netz verbinden | SSH bringt dich auf eine einzelne Maschine oder durch einen Tunnel zu einem einzelnen Port |
| RDP | Windows-Remotedesktop, Port 3389 | Zeigt den Bildschirm, SSH nur den Text |

## SSH-Verbindung herstellen unter Linux, macOS und Windows

Der Befehl ist überall derselbe. Öffne das Terminal (unter Windows gehen die Eingabeaufforderung oder PowerShell) und schreib Benutzer, @, Adresse:

```bash
ssh user@server

# Server auf einem anderen Port
ssh -p 2222 user@server

# Führt einen Befehl aus und beendet sich
ssh user@server id
```

Beim ersten Mal sagt der Client, dass er den Server nicht kennt, und zeigt dir seinen Fingerabdruck (einen Code, der den Schlüssel der Maschine identifiziert). Vergleiche ihn mit dem, den dir die Person gibt, die den Server betreut, und tippe dann `yes` ein. Wenn eines Tages `REMOTE HOST IDENTIFICATION HAS CHANGED` erscheint, ist der Schlüssel ein anderer: Entweder wurde der Server neu aufgesetzt, oder jemand hat sich dazwischengeschaltet. Prüfe das, bevor du den alten mit `ssh-keygen -R <host>` entfernst.

### Ubuntu SSH aktivieren

Damit du dich mit einer Ubuntu-Maschine verbinden kannst, musst du dort zuerst den SSH-Server aktivieren:

```bash
sudo apt install openssh-server

# Prüft die Konfiguration vor jedem Neustart
sudo sshd -t
sudo systemctl restart ssh.service
```

`sshd -t` prüft die Konfiguration: Wenn nichts ausgegeben wird, ist sie in Ordnung. Mach das immer vor einem Neustart, denn bei einem Fehler startet der Server vielleicht nicht wieder, und wenn SSH dein einziger Zugang ist, bist du draußen. Die Konfiguration steht in `/etc/ssh/sshd_config` und in den Dateien unter `/etc/ssh/sshd_config.d/`.

### SSH unter Windows aktivieren

Windows hat bereits Client und Server von OpenSSH. Unter Windows Server 2025 ist der Server installiert und muss nur gestartet werden; bei den anderen Versionen fügst du vorher das Feature **OpenSSH Server** hinzu. Aus PowerShell als Administrator:

```powershell
Start-Service sshd
Set-Service -Name sshd -StartupType 'Automatic'
```

Die zweite Zeile sorgt dafür, dass er bei jedem Start läuft. Um Windows ohne SSH zu verwalten, gibt es außerdem WinRM auf Port 5985.

### SSH auf dem Raspberry Pi

Auf Raspberry Pi OS muss der SSH-Server eingeschaltet werden. Am bequemsten geht das schon vor dem ersten Start: Im **Raspberry Pi Imager** aktivierst du SSH im Bereich für den Fernzugriff, zusammen mit Benutzername und Passwort. Läuft das System schon, nutze `sudo raspi-config` und such unter den Schnittstellen nach SSH, oder erstelle eine leere Datei und starte neu:

```bash
sudo touch /boot/firmware/ssh
sudo reboot
```

Von einem anderen Rechner im selben Netz aus:

```bash
ssh <USER>@raspberrypi.local
```

Antwortet dieser Name nicht, nimm die IP-Adresse, die du im Router findest. Verwende nie das alte Paar `pi` und `raspberry`: Das probieren Bots als Erstes, und in einem Test prüfst du es auch als Erstes.

### SSH auf Mac, iPhone und iPad

Auf dem Mac ist der Client schon da: Öffne das **Terminal** und schreib `ssh user@server`. Um *in* den Mac hineinzukommen, musst du den Server einschalten: **Systemeinstellungen**, **Allgemein**, **Teilen**, dann **Entfernte Anmeldung**. Im selben Fenster wählst du, welche Benutzer sich anmelden dürfen, und liest den fertigen Befehl ab. Lass nur die stehen, die du brauchst.

Auf iPhone und iPad brauchst du eine App mit einem SSH-Client. Nimm eine, die die Schlüssel auf dem Gerät speichert und mit Code oder Gesichtserkennung schützt, denn dort liegen die Zugänge zu deinen Servern.

## SSH-Key erstellen mit ssh-keygen und verwenden

Einen SSH-Key erstellen heißt, ein Schlüsselpaar anzulegen: Der **private** Teil bleibt auf deinem Rechner, der **öffentliche** (der in `.pub` landet) wird auf den Server kopiert. Wer den privaten Schlüssel hat, kommt in der Regel ohne das Passwort des Kontos hinein.

```bash
# Erstellt das Paar
ssh-keygen -t ed25519

# Kopiert den öffentlichen Schlüssel auf den Server
ssh-copy-id user@server
```

Wähle `ed25519`: Er ist kurz und schnell. RSA mit 4096 Bit brauchst du nur für alte Systeme, die Ed25519 nicht kennen. Wenn `ssh-keygen` nach der Passphrase fragt (einem Passwort, das die Datei schützt), vergib eine: Falls jemand die Datei stiehlt, muss er sie erst noch erraten. `ssh-copy-id` fügt den öffentlichen Schlüssel zur Datei `~/.ssh/authorized_keys` auf dem Server hinzu, der Liste der Schlüssel, die hereinkommen dürfen.

Für GitHub ist das Paar dasselbe: Füge den Inhalt von `id_ed25519.pub` in die Einstellungen deines Kontos ein und teste dann:

```bash
ssh -T git@github.com
```

Begrüßt dich GitHub mit deinem Benutzernamen, funktioniert es. Es meldet auch, dass es keine Shell anbietet, das ist normal.

### SSH-Keys unter Windows: ssh-keygen, PuTTY und PuTTYgen

Unter Windows ist der kurze Weg PowerShell: `ssh-keygen` ist schon da. Es fehlt nur `ssh-copy-id`, also kopierst du den öffentlichen Schlüssel so:

```powershell
ssh-keygen -t ed25519
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh user@server "cat >> .ssh/authorized_keys"
```

Ist der Server ebenfalls ein Windows-Rechner und der Benutzer ein Administrator, gehört der Schlüssel stattdessen in `C:\ProgramData\ssh\administrators_authorized_keys`. Das ist ein häufiger Grund dafür, dass „der Schlüssel stimmt, aber der Login klappt nicht“.

**PuTTY** ist der Client mit Fenstern. **PuTTYgen** ist das Programm, das die Schlüssel für PuTTY erzeugt, in einem eigenen Format mit der Endung `.ppk`. OpenSSH kann das nicht lesen, deshalb musst du manchmal umwandeln. Lade in PuTTYgen die Datei und exportiere sie im OpenSSH-Format über das Menü **Conversions**. Unter Linux reicht ein Befehl:

```bash
# Von PuTTY zu OpenSSH
puttygen key.ppk -O private-openssh -o id_key

# Von OpenSSH zu PuTTY
puttygen id_key -o key.ppk
```

Das braucht man auch bei Tests: Eine Datei `.ppk`, die in einem freigegebenen Ordner liegt, ist ein privater Schlüssel wie jeder andere.

### Die SSH-Config, damit du nicht alles neu eintippst

Bei vielen Servern lohnt sich die SSH-Config, also die Datei `~/.ssh/config`. Mit diesen Zeilen reicht es, `ssh web` zu schreiben:

```text
Host web
    HostName 10.10.10.10
    User admin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
```

Bei einem autorisierten Test gehört das zu den ersten Dateien, die du auf einer kompromittierten Maschine liest: Sie zeigt, wohin der Benutzer sich verbinden kann und mit welchem Schlüssel.

### SSH-Key für GitHub und GitLab

Mit einem SSH-Key lädst du Code herunter und hoch, ohne jedes Mal das Passwort einzutippen. Erstell das Paar, lass den Agenten (das Programm, das entsperrte Schlüssel merkt) es aufnehmen, und zeig den öffentlichen Teil:

```bash
ssh-keygen -t ed25519 -C "you@example.com"

eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

cat ~/.ssh/id_ed25519.pub
```

Kopiere die ganze Zeile und füg sie in dein Konto ein:

- **GitHub**: Profilbild, **Settings**, **SSH and GPG keys**, **New SSH key**.
- **GitLab**: Avatar, **Edit profile**, **Access**, **SSH keys**, **Add new key**.

Dann teste die Verbindung:

```bash
ssh -T git@github.com
ssh -T git@gitlab.com
```

Blockiert das Netz, in dem du gerade bist, Port 22, antwortet GitHub auch auf 443. Füge diese Zeilen zu `~/.ssh/config` hinzu:

```text
Host github.com
    Hostname ssh.github.com
    Port 443
    User git
```

Bei einem Penetrationstest gilt das Gegenteil: Ein Schlüssel, den du auf einem Server findest, kann die Repositories der Firma öffnen. `ssh -T` mit diesem Schlüssel zeigt dir, zu welchem Konto er gehört, noch bevor du etwas herunterlädst.

## Enumeration: was Port 22 verrät

Die Enumeration (Informationen sammeln, bevor man angreift) beginnt beim Banner, der Zeile, mit der sich der Server vorstellt. Die Tests mit `127.0.0.1` auf dieser Seite stammen von unserem Laborserver: OpenSSH 9.6p1 auf Ubuntu, lauscht auf Port 2222.

```bash
nc -vn 127.0.0.1 2222
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

Hier liest du Programm, Version und System ab. Achte auf den letzten Teil: Ubuntu und Debian schließen Lücken, ohne die OpenSSH-Nummer zu ändern. Ein „9.6p1“ kann also schon gepatcht sein. Vergleiche daher die vollständige Paketversion mit den Sicherheitshinweisen der Distribution, bevor du „verwundbar“ in einen Bericht schreibst.

Dann fragst du den Server, was er akzeptiert. Dieselben Prüfungen machst du mit [Nmap](/de/artikel/nmap/) und mit ssh-audit:

```bash
# Version und Schlüssel des Servers
nmap -sV -sC -p 22 <IP>

# Ist SSH auf einem anderen Port versteckt?
nmap -p- --open <IP>

# Anmeldemethoden für einen Benutzer
nmap -p 22 --script ssh-auth-methods --script-args="ssh.user=root" <IP>

# Algorithmen: zuerst die einfache Liste, dann die bewertete
nmap -p 22 --script ssh2-enum-algos <IP>
ssh-audit <IP>

# Öffentlicher Schlüssel des Servers
ssh-keyscan -t ed25519 <IP>
```

Die Antwort, die über den nächsten Schritt entscheidet, steht bei `ssh-auth-methods`:

```text
| ssh-auth-methods:
|   Supported authentication methods:
|     publickey
|     password
|_    keyboard-interactive
```

- **`password` ist dabei**: Dann lohnt es sich, Zugangsdaten zu probieren.
- **Nur `publickey` wird angeboten**: Brute Force bringt nichts, du musst einen Schlüssel finden.
- **`keyboard-interactive` ist dabei**: Das kann ein normales Passwort sein oder ein zweiter Faktor; das zeigt sich erst beim Einloggen.

Liefert `ssh-keyscan` denselben Schlüssel für zwei Adressen, schaust du auf dieselbe Maschine oder auf zwei Kopien derselben Festplatte. Die alten Algorithmen, die `ssh-audit` meldet, gehören in den Bericht, allein bringen sie aber niemanden hinein.

### Gültige Benutzer finden (CVE-2018-15473)

Bis einschließlich Version 7.7 antwortet OpenSSH auf eine fehlerhafte Anfrage unterschiedlich, je nachdem ob der Benutzer existiert. Mit einer Namensliste bekommst du die echten, ohne ein Passwort zu kennen. Metasploit hat dafür das fertige Modul:

```text
msfconsole -q
use auxiliary/scanner/ssh/ssh_enumusers
set RHOSTS 10.10.10.10
set USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
run
```

Nimm vorher einen erfundenen Namen in die Liste: Wenn das Modul sagt, dass auch der existiert, ist das Ergebnis nicht aussagekräftig. Auf korrigierten Versionen sucht man die Namen woanders: Website, E-Mail, Metadaten von Dokumenten.

## Standard-Zugangsdaten und Brute Force bei Passwörtern

Du brauchst einen Server, der `password` akzeptiert. Bevor du Brute Force (Passwörter nacheinander ausprobieren) startest, probiere die Werkseinstellungen: Wenige Versuche reichen, und sie hinterlassen kaum Spuren in den Fehlerprotokollen.

| System | Benutzer | Passwort |
| --- | --- | --- |
| Raspberry Pi (alte Images) | `pi` | `raspberry` |
| Cisco | `cisco` | `cisco` |
| Linux-Testmaschinen | `root` | `root`, `toor` |

Wenn das nicht klappt, nimm eine Liste. Hydra ist die übliche Wahl, Medusa macht dieselbe Arbeit:

```bash
# Ein Benutzer, viele Passwörter
hydra -l admin -P passwords.txt -t 4 ssh://<IP>

# Dasselbe mit Medusa
medusa -h <IP> -u admin -P passwords.txt -M ssh -t 4

# Alternativen
ncrack -p 22 --user root -P passwords.txt <IP>
legba ssh --username admin --password passwords.txt --target <IP>:22
```

Gegen das Labor mit einer Liste aus drei Passwörtern antwortet Hydra so:

```text
[2222][ssh] host: 127.0.0.1   login: lab   password: sunshine
1 of 1 target successfully completed, 1 valid password found
```

Bleib bei `-t 4`: Mit zu vielen parallelen Versuchen schließen viele Server die Verbindungen, und du verlierst gute Passwörter, ohne es zu merken. Mit einem einzigen Passwort und vielen Benutzern (`-L users.txt -p`) spricht man von Password Spraying, das einzelne Konten nicht sperrt.

Neuere OpenSSH-Versionen haben außerdem eine automatische Bremse, **PerSourcePenalties**: Sie lehnen für eine Weile die Adresse ab, die zu oft falsch liegt, ohne dass du etwas konfigurieren musst. Die 9.6 unseres Labors hat sie noch nicht. Wenn der Server plötzlich nur dir nicht mehr antwortet, liegt das oft daran, oder an fail2ban.

### Dasselbe Passwort auf anderen Maschinen

Gefundene Zugangsdaten probierst du im restlichen Netz aus, soweit der Test es umfasst: Wer Systeme administriert, verwendet oft dasselbe Passwort.

```bash
crackmapexec ssh <SUBNET> -u admin -p <PASSWORD> --continue-on-success
```

Das Zeichen `[+]` zeigt, wo es funktioniert. CrackMapExec wird nicht mehr entwickelt: Der Nachfolger ist NetExec, und der Befehl beginnt mit `netexec`. Alte Unix-Maschinen können einander sogar ohne Passwort vertrauen, mit rlogin auf Port 513.

## Gestohlene private Schlüssel: finden, öffnen, benutzen

Wenn der Server nur Schlüssel akzeptiert, sucht man einen Schlüssel. Man findet sie in persönlichen Ordnern, Backups, Git-Repositories und offenen Freigaben, zum Beispiel bei einem FTP mit anonymem Zugang. Wenn du schon eine Shell auf der Maschine hast:

```bash
find / -name authorized_keys 2>/dev/null
find / -name "id_*" 2>/dev/null

# Dateien mit beliebigem Namen, die einen privaten Schlüssel enthalten
grep -lr "PRIVATE KEY" /home /root /opt /var 2>/dev/null
```

SSH-KeyHunter automatisiert diese Suche. Hast du den Schlüssel, prüfst du, ob er geschützt ist, und benutzt ihn dann:

```bash
chmod 600 id_rsa

# Gibt den öffentlichen Schlüssel nur aus, wenn keine Passphrase gesetzt ist
ssh-keygen -y -P '' -f id_rsa

ssh -i id_rsa user@server
```

`ssh-keygen -y` gibt den öffentlichen Schlüssel aus, wenn der private frei ist; sonst antwortet es `incorrect passphrase supplied`. Am Ende des öffentlichen Schlüssels steht oft ein Kommentar mit Name und Maschine: Das ist ein guter Hinweis auf den Benutzernamen, den du probieren solltest. Ohne `chmod 600` ignoriert der Client den Schlüssel, weil andere Benutzer ihn lesen könnten:

```text
Permissions 0644 for 'id_lab' are too open.
This private key will be ignored.
```

Gibt es eine Passphrase, versuchst du sie auf deinem eigenen Rechner zu erraten, ohne den Server anzufassen:

```bash
ssh2john id_rsa > id_rsa.hash
john --wordlist=/usr/share/wordlists/rockyou.txt id_rsa.hash
```

`ssh2john` macht aus dem Schlüssel einen Hash (einen Fingerabdruck, von dem man nur versuchen kann, das Passwort zu rekonstruieren), und John vergleicht ihn mit der Liste. Bei einer langen, zufälligen Passphrase wirst du damit nie fertig, und in keinem Serverprotokoll tauchst du auf.

### Vom Schlüssel bis root: eine vollständige Kette

Bei CTFs ist Port 22 fast immer der zweite Schritt, nicht der erste:

![Eine typische CTF-Kette: Der Schlüssel liegt woanders, SSH öffnet die Tür, sudo führt zu root](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDY0OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7ZmxvdyZxdW90OywgWyZxdW90OyEgQW5vbnltZXMgRlRQIHwgSW4gZGVuIEJhY2t1cHMgbGllZ3QgZWluIHByaXZhdGVyIFNjaGzDvHNzZWwmcXVvdDssICZxdW90OyEgUGFzc3BocmFzZSB8IEpvaG4gZmluZGV0IHNpZSBtaXQgZWluZXIgV29ydGxpc3RlJnF1b3Q7LCAmcXVvdDshIFNTSC1adWdhbmcgfCBEZXIgU2NobMO8c3NlbCDDtmZmbmV0IGRpZSBTaXR6dW5nIGVpbmVzIG5vcm1hbGVuIEJlbnV0emVycyZxdW90OywgJnF1b3Q7ISBGYWxzY2gga29uZmlndXJpZXJ0ZXMgc3VkbyB8IEVpbiBoYXJtbG9zZXMgUHJvZ3JhbW0gbMOkdWZ0IGFscyByb290JnF1b3Q7LCAmcXVvdDshIFJvb3QgfCBEaWVzZXMgUHJvZ3JhbW0gw7ZmZm5ldCBlaW5lIFNoZWxsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjY0OCIgZmlsbD0iIzZiMDAwMSIvPgogIDxyZWN0IHg9IjI0IiB5PSIyNCIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQW5vbnltZXMgRlRQPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkluIGRlbiBCYWNrdXBzIGxpZWd0IGVpbiBwcml2YXRlciBTY2hsw7xzc2VsPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDciIHgyPSIyODAiIHkyPSIxNDUiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0IiB5PSIxNDciIHdpZHRoPSI1MTIiIGhlaWdodD0iODMiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBQYXNzcGhyYXNlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMjExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5Kb2huIGZpbmRldCBzaWUgbWl0IGVpbmVyIFdvcnRsaXN0ZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjMwIiB4Mj0iMjgwIiB5Mj0iMjY4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMjcwIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjEwOCIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjQiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjMuIFNTSC1adWdhbmc8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkRlciBTY2hsw7xzc2VsIMO2ZmZuZXQgZGllIFNpdHp1bmcgZWluZXMgbm9ybWFsZW48L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkJlbnV0emVyczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzc4IiB4Mj0iMjgwIiB5Mj0iNDE2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iNDE4IiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ1NiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gRmFsc2NoIGtvbmZpZ3VyaWVydGVzIHN1ZG88L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0ODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkVpbiBoYXJtbG9zZXMgUHJvZ3JhbW0gbMOkdWZ0IGFscyByb290PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1MDEiIHgyPSIyODAiIHkyPSI1MzkiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0IiB5PSI1NDEiIHdpZHRoPSI1MTIiIGhlaWdodD0iODMiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTc5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj41LiBSb290PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNjA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5EaWVzZXMgUHJvZ3JhbW0gw7ZmZm5ldCBlaW5lIFNoZWxsPC90ZXh0Pgo8L3N2Zz4K)

Sobald du drin bist, fragst du sudo, was du ausführen darfst:

```bash
sudo -l

# Wenn vim ohne Passwort erlaubt ist
sudo vim -c ':!/bin/bash'

# Wenn find ohne Passwort erlaubt ist
sudo find /etc/passwd -exec /bin/bash \;
```

Sowohl `vim` als auch `find` können andere Programme starten. Führt sudo sie als root aus, ist auch die Shell, die sie öffnen, eine root-Shell: `id` muss `uid=0(root)` antworten.

### Schwache Schlüssel und Zertifikate

Ein Fehler von OpenSSL auf Debian (CVE-2008-0166) erzeugte vorhersagbare Schlüssel: Es sind wenige, und sie liegen in öffentlichen Archiven. Findest du in einem alten `authorized_keys` einen davon, ist der passende private Schlüssel schon fertig zum Download. Das betrifft sehr alte Systeme und nie aktualisierte Geräte.

Einige Unternehmen setzen dagegen auf **SSH-Zertifikate**: Schlüssel, die eine interne Zertifizierungsstelle signiert und die für bestimmte Benutzer gelten. Findest du eines, schau nach, für wen es gilt:

```bash
ssh-keygen -L -f user_key-cert.pub
ssh -o CertificateFile=user_key-cert.pub -i user_key user@server
```

Die Angabe `Principals` listet die Benutzer auf, mit denen du dich anmelden kannst, `Valid` das Ablaufdatum. Wer den Schlüssel der Zertifizierungsstelle stiehlt, kann damit selbst ein Zertifikat für beliebige Personen signieren.

## Die SSH-Schwachstellen, die du prüfen solltest

Lücken, die ohne Zugangsdaten hineinlassen, sind selten. Erkenne sie an der Version und am Programm, denn „SSH“ ist nicht nur OpenSSH:

| Lücke | Betroffen | Was sie ermöglicht |
| --- | --- | --- |
| CVE-2024-6387 (regreSSHion) | OpenSSH von 8.5p1 bis 9.7p1, nicht auf OpenBSD | Codeausführung als root ohne Login; hängt vom Timing ab und braucht sehr viele Versuche |
| CVE-2024-3094 (xz) | xz 5.6.0 und 5.6.1, die veröffentlichten Archive | Eine versteckte Hintertür, eingebaut in die Bibliothek `liblzma` |
| CVE-2025-32433 | SSH-Server von Erlang/OTP vor `27.3.3`, `26.2.5.11` und `25.3.2.20` | Befehle ohne Zugangsdaten |
| CVE-2018-10933 | `libssh` vor 0.7.6 und 0.8.4 | Zugang ohne Authentifizierung |
| CVE-2023-48795 (Terrapin) | OpenSSH vor 9.6 und andere | Wer dazwischensitzt, entfernt Nachrichten am Anfang; praktische Auswirkung gering |
| CVE-2023-38408 | `ssh-agent` vor 9.3p2 | Code auf dem PC dessen, der den Agenten an einen feindlichen Server weiterleitet |

`libssh` und Erlang sind nicht OpenSSH: Du erkennst sie am Banner. In einem echten Test meldet man regreSSHion anhand der Paketversion; es auf einem Produktivserver zu prüfen, belegt die Verbindungen und kann Administratoren aussperren.

## SSH-Tunnel und SSH-Port-Forwarding: interne Dienste erreichen

Eine SSH-Sitzung kann auch anderen Datenverkehr transportieren: Das ist das **Port Forwarding**, die Weiterleitung eines Ports. Für Administratoren ist das praktisch, für Angreifer ist es Pivoting (eine kompromittierte Maschine nutzen, um die anderen zu erreichen).

| Option | Wo sich der Port öffnet | Wann man sie braucht |
| --- | --- | --- |
| `-L` | Auf deinem PC | Ein bestimmter Dienst, den nur der Server sieht |
| `-R` | Auf dem Server | Damit Verbindungen, die den Server erreichen, bei deinem PC ankommen |
| `-D` | Auf deinem PC, als SOCKS-Proxy | Das ganze interne Netz |
| `-J` | Nirgends | Über einen Jump-Host zu einem anderen Server gelangen |

```bash
# Lokal: Das Webpanel auf Port 8080 des Servers öffnet sich auf deinem PC
ssh -N -L 8080:localhost:8080 user@server

# Remote: Port 9000 des Servers erreicht Port 22 deines PCs
ssh -N -R 9000:localhost:22 user@server

# Dynamisch: SOCKS-Proxy auf Port 1080
ssh -N -D 1080 user@server
proxychains nmap -sT -Pn <INTERNAL_IP>

# Sprung: über den ersten Server bis zum zweiten
ssh -J user@bastion user@internal
```

`-N` öffnet kein Terminal, `-f` schickt alles in den Hintergrund. Mit `-L` wird `localhost` aus Sicht des Servers aufgelöst, nicht aus deiner: Das ist der häufigste Fehler. Über den SOCKS-Proxy laufen nur vollständige TCP-Verbindungen, deshalb brauchst du mit Nmap `-sT` und `-Pn`, und der Scan ist langsam. Der mit `-R` geöffnete Port nimmt nur Verbindungen vom Server selbst an, es sei denn, der Betreiber hat `GatewayPorts` aktiviert.

Ein echtes VPN gibt es auch mit `-w`, aber dafür braucht man `PermitTunnel` auf dem Server, eine Option, die standardmäßig ausgeschaltet ist.

### SSHFS: einen entfernten Ordner öffnen, als wäre er deiner

**SSHFS** verbindet einen Ordner des Servers mit einem Ordner deines Computers über SSH. Auf dem Server installierst du nichts: Es genügt, dass SFTP erlaubt ist.

```bash
sudo apt install sshfs
mkdir -p ~/mnt

sshfs user@server:/remote/dir ~/mnt

# Wenn du fertig bist
fusermount3 -u ~/mnt
```

Bei einem autorisierten Test ist das praktisch, um mit den Werkzeugen deines PCs nach Passwörtern und Schlüsseln zu suchen. Wenn du verteidigst: Denk daran, dass ein Benutzer, der nur auf SFTP beschränkt ist, trotzdem alles lesen kann, was ihm seine Rechte erlauben.

### Ein „nur SFTP“-Benutzer kann Tunnel öffnen

Viele Server geben Kunden einen Benutzer, der nur Dateien übertragen kann, mit `ForceCommand internal-sftp`. In unserem Labor wird ein normaler Befehl abgelehnt:

```text
This service allows sftp connections only.
```

Trotzdem hat derselbe Benutzer mit `ssh -N -L 9000:localhost:8080 user@server` das interne Panel geöffnet. `ForceCommand` sperrt Befehle, nicht Tunnel. Wenn du in einem Test Zugangsdaten findest, die „nutzlos“ scheinen, weil es nur SFTP gibt, probier das, bevor du sie verwirfst.

### Aus einer eingeschränkten Shell ausbrechen

Manchmal kommst du rein und kannst nur wenige Befehle nutzen, weil der Benutzer eine eingeschränkte Shell hat. Fordere beim Verbinden eine andere an:

```bash
ssh user@server -t /bin/sh
ssh user@server -t "bash --noprofile"
```

Die zweite Variante umgeht die Startdateien, in denen die Sperre oft steht. Sie funktioniert nicht, wenn der Server die Beschränkung mit `ForceCommand` erzwingt.

## Sitzung übernehmen: Agent, hinzugefügte Schlüssel und Kerberos

Der SSH-Agent hält die bereits geöffneten Schlüssel im Speicher. Mit `ssh -A` nimmt ein Administrator ihn mit auf den Server, um zum nächsten weiterzuspringen. Wer auf diesem Server root ist, kann ihn benutzen, solange die Sitzung offen bleibt, ohne den Schlüssel je zu sehen:

```bash
# Als root auf dem kompromittierten Server
ls -l /tmp/ssh-*/agent.*
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh-add -l
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh user@server
```

`ssh-add -l` listet die geladenen Schlüssel auf. Die letzte Zeile meldet dich auf einer anderen Maschine mit der Identität des Administrators an. Neuere Versionen können die Agent-Datei unter `~/.ssh/agent` ablegen. Nutzt der Administrator `-J` statt `-A`, bleibt auf dem Zwischenserver nichts mehr zu stehlen.

Um später wieder hineinzukommen, reicht eine Zeile mehr in `~/.ssh/authorized_keys`: dein öffentlicher Schlüssel. Das Ändern des Benutzerpassworts entfernt ihn nicht. In einem Test macht man das nur, wenn die Vereinbarungen es vorsehen, man dokumentiert es und entfernt es am Ende.

In Windows-Netzen mit Linux-Maschinen im Domänenverbund kann SSH Kerberos akzeptieren (das Ticketsystem von Active Directory). Mit einem gültigen Ticket wird das Passwort nicht mehr gebraucht:

```bash
kinit <user>
ssh -o GSSAPIAuthentication=yes <user>@<host.fqdn>
```

Nötig ist der vollständige Name der Maschine, nicht die IP-Adresse, und eine Uhr, die mit dem Domänencontroller synchron läuft.

## SSH absichern: Konfiguration, Kontrollen und Logs

Die Maßnahme, die am meisten bringt, ist, den Zugang mit Passwort abzuschalten: Damit fallen Brute Force, Spraying und Standard-Zugangsdaten auf einen Schlag weg. Prüfe vorher, dass du dich mit dem Schlüssel anmelden kannst, und lass die aktuelle Sitzung offen, während du testest. Dann, in einer Datei in `/etc/ssh/sshd_config.d/`:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers admin deploy
MaxAuthTries 3
LogLevel VERBOSE
```

Ersetze `admin deploy` durch deine Benutzer: Wer nicht auf der Liste steht, bleibt draußen. Verwendest du einen zweiten Faktor per Code, lass `KbdInteractiveAuthentication` eingeschaltet und verlang beides über `AuthenticationMethods publickey,keyboard-interactive`.

> **Die Falle bei Ubuntu.** Bei den meisten OpenSSH-Optionen nimmt OpenSSH den **ersten** Wert, den es liest, und die Dateien in `sshd_config.d` werden vor `sshd_config` gelesen. Steht dort `PasswordAuthentication yes` (auf vielen Cloud-Servern setzt `50-cloud-init.conf` das), zählt dein `no` in der Hauptdatei nicht. Genau so war es in unserem Labor.

Vertraue deshalb der Datei nicht: Frag den Server, was er wirklich verwendet.

```bash
sudo sshd -t
sudo sshd -T | grep -i passwordauthentication
sudo systemctl restart ssh.service
```

Antwortet die zweite Zeile mit `passwordauthentication yes`, suche die Datei, die davor kommt.

### Tunnel schließen und zu mächtige Schlüssel einschränken

- **SFTP-Benutzer**: Füge `DisableForwarding yes` neben `ForceCommand internal-sftp` hinzu, dann verschwinden auch die Tunnel.
- **Schlüssel für Skripte**: Vor dem Schlüssel schreibst du in `authorized_keys` `restrict` und den erlaubten Befehl, zum Beispiel `command="/usr/local/bin/backup.sh",restrict`. Wer ihn stiehlt, kann nur diesen Befehl starten; im Labor wurde sogar der Tunnel abgelehnt.
- **Agent**: Nutze `-J` statt `-A`, und setze `AllowAgentForwarding no` dort ein, wo er nicht nötig ist.
- **Tunnel für alle anderen**: `AllowTcpForwarding no` hilft wenig, wenn der Benutzer eine Shell hat, weil er sich ein eigenes Programm mitbringen kann.

### Was du in den Logs beobachten solltest

Unter Ubuntu landen die Meldungen im Systemprotokoll:

```bash
sudo journalctl -fu ssh.service
```

```text
Failed password for lab from 127.0.0.1 port 54758 ssh2
Accepted password for lab from 127.0.0.1 port 54774 ssh2
Accepted publickey for lab from 127.0.0.1 port 38164 ssh2: ED25519 SHA256:kT0WRqwAiV/Uasw+RD3ADV2NlVl9kRPIRwsqbMU7+mg
```

- **Viele `Failed password` und dann ein `Accepted`** von derselben Adresse: Das kann ein erfolgreicher Brute Force sein oder ein Benutzer, der sich vertippt hat. Schau dir Adresse, Uhrzeit und Anzahl an, und solange du es nicht ausschließen kannst, behandle das Konto als kompromittiert.
- **`Accepted publickey` mit einem Fingerabdruck, den du nicht kennst**: Vergleiche ihn mit `ssh-keygen -l -f` in den autorisierten Schlüsseln. Jeder zusätzliche ist eine offen gelassene Tür.
- **Eine Adresse gegen viele Benutzer**: Das ist Spraying, und Sperren pro Konto halten es nicht auf.

Fail2ban liest diese Meldungen und sperrt jeden, der hartnäckig weitermacht. Es ist nützlich auf Servern, die Passwörter behalten müssen oder ein OpenSSH ohne PerSourcePenalties haben. SSH auf einen anderen Port zu verlegen verringert den Bot-Lärm, aber ein vollständiger Scan findet ihn trotzdem: Das sorgt für Ordnung, ist aber kein Schutz. Besser ist es, Port 22 nur über das VPN oder von bekannten Adressen erreichbar zu machen.

## Häufige Fragen zu SSH

### Was ist der Standardport von SSH?

Port 22, in TCP. Port 2222 ist die häufigste Wahl, wenn man ihn verlegt: `ssh -p 2222 user@server`. Antwortet ein anderer Port mit `SSH-2.0`, ist dort auch SSH.

### Welcher SSH-Client für Windows ist gut?

Der, der schon dabei ist: Öffne PowerShell und schreib `ssh`. PuTTY und Bitvise brauchst du, wenn du lieber mit Fenstern arbeitest oder Verbindungen mit einem Klick speichern willst. PuTTY nutzt ein eigenes Schlüsselformat mit der Endung `.ppk`.

### Wie kopiere ich eine Datei mit SSH?

Mit `scp`: zuerst die Datei, dann das Ziel, wie in `scp report.txt user@TARGET_IP:/tmp/`. Für einen Ordner kommt `-r` dazu. SFTP macht dieselbe Arbeit interaktiv und nutzt denselben Port und dieselben Zugangsdaten.

### Kann man SSH vom Handy aus nutzen?

Ja, mit einer App, die als Client dient. Auf Android gibt es Termux: Du installierst das Paket `openssh` und schreibst `ssh user@server`, wie auf dem Computer. Auf iPhone und iPad braucht man eine App mit SSH-Client. Der umgekehrte Fall, also sich per SSH auf einem iPhone anzumelden, ist von Apple nicht vorgesehen: Das klappt nur bei Telefonen mit Jailbreak (also ohne die iOS-Schutzmechanismen).

### Warum bekomme ich „Permission denied (publickey)“?

Der Server akzeptiert nur Schlüssel, und keiner deiner Schlüssel passt. Prüfe Benutzernamen, den mit `-i` angegebenen Schlüssel und die Rechte von `authorized_keys`. Mit `ssh -v user@server` siehst du, welche Schlüssel der Client gerade probiert.

### Warum bekomme ich „Connection refused“?

Der Server ist erreichbar, aber auf diesem Port antwortet niemand: SSH ist aus, lauscht auf einem anderen Port, oder eine Firewall lehnt ab. Prüfe auf dem Server mit `sudo systemctl status ssh.service`, dann versuch es mit dem richtigen Port und `-p`. Bleibt der Befehl dagegen hängen und läuft dann in einen Timeout, verwirft meist eine Firewall die Pakete oder die Adresse stimmt nicht.

### Ist SSH sicher, wenn Port 22 im Internet erreichbar ist?

Das Risiko sinkt stark, wenn nur Schlüssel akzeptiert werden, der Server aktuell ist und root sich nicht anmelden kann. Trotzdem bleibt ein öffentlich erreichbarer Dienst ein Ziel. Wenn möglich, mach ihn nur über ein VPN erreichbar. Sind Passwörter aktiv, bekommt er ständig automatische Versuche, und ein schwaches Konto reicht, um den Server zu verlieren.

## Quellen

- [OpenSSH: Security](https://www.openssh.com/security.html)
- [OpenSSH server - Ubuntu Server documentation](https://documentation.ubuntu.com/server/how-to/security/openssh-server/)
- [Get started with OpenSSH Server for Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
