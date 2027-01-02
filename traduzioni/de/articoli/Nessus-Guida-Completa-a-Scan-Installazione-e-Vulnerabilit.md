---
title: "Nessus: Was es ist, wie du scannst und gratis installierst"
description: "Nessus erklärt: Download, Installation auf Kali Linux und Windows, Grenzen der Gratisversion, Scans mit Zugangsdaten, Berichte und Bestätigung echter Lücken."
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
**Nessus ist das Programm von Tenable, das auf Computern, Servern und Netzwerkgeräten nach bekannten Lücken sucht.** Die Gratisversion, Nessus Essentials, deckt heute 5 IP-Adressen ab. Hier installierst du Nessus, machst deinen ersten Scan und lernst, welche Ergebnisse zählen, wie du sie bestätigst und wie du verhinderst, dass jemand das Konto stiehlt, mit dem gescannt wird.

## Was Nessus ist und wofür du es brauchst

Nessus ist ein **Vulnerability Scanner** (ein Programm, das bekannte Lücken aufspürt), entwickelt von **Tenable**. Es verbindet sich mit den Rechnern, die du ihm vorgibst, erkennt Ports, Dienste und Versionen und gleicht sie mit Tausenden fertigen Prüfungen ab, den **Plugins**. Am Ende bekommst du eine Liste, sortiert nach Schwere, mit Erklärung und Abhilfe.

Wer verteidigt, nutzt es, um zu wissen, was zuerst aktualisiert werden muss. Wer ein Vulnerability Assessment oder einen Penetrationstest macht, nutzt es, um in einem großen Netz nichts zu vergessen. Nessus findet die Lücken, es nutzt sie nicht aus: Eindringen bleibt deine Aufgabe.

## Was ist ein Nessus-Scan und wie läuft er ab?

Ein Nessus-Scan läuft in dieser Reihenfolge ab, wie das Schaubild zeigt:

![Vom Nessus-Scan bis zur abschließenden Kontrolle](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBSZWNobmVyIHwgRHUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU3VjaHQgb2ZmZW5lIFBvcnRzIHVuZCBEaWVuc3RlJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEFudHdvcnRldCBtaXQgTmFtZW4gdW5kIFZlcnNpb25lbiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQcsO8ZnQgbWl0IGRlbiBwYXNzZW5kZW4gUGx1Z2lucyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBCZXJpY2h0IG5hY2ggU2Nod2VyZSBzb3J0aWVydCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBEdSBiZXN0w6R0aWdzdCBkaWUgTMO8Y2tlIHZvbiBIYW5kJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU1OCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2My4yOTkzIiB5PSI4OSIgd2lkdGg9IjI1NC43MzUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTdWNodCBvZmZlbmUgUG9ydHMgdW5kPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+RGllbnN0ZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MSIgeDI9IjI3NiIgeTI9IjE2MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTEuNzQzMyIgeT0iMTg1IiB3aWR0aD0iMjc3Ljg0NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEFudHdvcnRldCBtaXQgTmFtZW4gdW5kPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+VmVyc2lvbmVuPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Ni41NTgzIiB5PSIyODEiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHLDvGZ0IG1pdCBkZW4gcGFzc2VuZGVuPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+UGx1Z2luczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1MyIgeDI9IjI3NiIgeTI9IjM1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTE0LjQ5OCIgeT0iMzc3IiB3aWR0aD0iMzMxLjAwNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gQmVyaWNodCBuYWNoIFNjaHdlcmUgc29ydGllcnQ8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0MjYiIHgyPSI0NTQuNjY3IiB5Mj0iNDI2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjAuMDEiIHk9IjQ1MCIgd2lkdGg9IjI5OC42NDgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDcyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBEdSBiZXN0w6R0aWdzdCBkaWUgTMO8Y2tlIHZvbjwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0OTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPkhhbmQ8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1MjIiIHgyPSIyODQiIHkyPSI1MjIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5lc3N1czwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UmVjaG5lcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkR1PC90ZXh0Pgo8L3N2Zz4K)

Die Plugins sind in **NASL** geschrieben, der Sprache von Nessus. Jedes Ergebnis nennt seine Nummer: Merk sie dir, denn damit findest du die offizielle Beschreibung und wiederholst nur diese eine Prüfung.

## Ist Nessus kostenlos? Essentials, Professional, Expert und Preise

Ja, **Nessus Essentials ist kostenlos**, deckt aber heute nur **5 IP-Adressen** ab. Viele Anleitungen nennen noch 16: Das war die alte Grenze. Seine Plugins kommen mit 30 Tagen Verzögerung, deshalb sieht es die gerade veröffentlichten Lücken nicht.

| Version | IP-Adressen | Preis | Für wen |
| --- | --- | --- | --- |
| Essentials | 5 | Gratis | Lernen und Heimnetz |
| Essentials Plus | 20 | 199 Dollar pro Jahr, gratis für verifizierte Studierende und Lehrende | Labor, Plugins in Echtzeit |
| Professional | Unbegrenzt | 4.790 Dollar pro Jahr | Berater und Penetrationstester |
| Expert | Unbegrenzt | Auf der Tenable-Website | Wer auch Webseiten, Cloud und exponierte Domains prüft |

Die 5 Adressen zählen insgesamt, nicht pro Scan. Eine Adresse verschwindet aus der Zählung, wenn du sie 90 Tage lang nicht scannst. Scans, die nur aktive Hosts suchen, verbrauchen die Lizenz nicht: Nutze sie, um die fünf auszuwählen, die zählen.

## Nessus-Download: wo du es herunterlädst

Lade es nur von der offiziellen Seite `tenable.com/downloads/nessus` herunter. Das richtige Paket hängt vom System ab:

| System | Datei zum Herunterladen |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Finger weg von Crack-Versionen und Seiten, die Nessus Professional gratis versprechen: Das Programm läuft als Administrator und kennt alle deine Lücken.

## Nessus installieren auf Kali Linux, Debian und Ubuntu

Die Beispiele nutzen Version 10.12.7: Ersetze die Nummer durch die, die du heruntergeladen hast. Vergleiche vorher die SHA256-Prüfsumme mit der auf der Download-Seite.

```bash
# Installiere das heruntergeladene Paket
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Starte Nessus und prüfe, ob es läuft
sudo systemctl start nessusd
systemctl status nessusd

# Starte es auch automatisch bei jedem Systemstart
sudo systemctl enable nessusd
```

1. Öffne `localhost:8834` im Browser, mit https davor. **8834** ist der Standardport von Nessus.
2. Bestätige die Warnung zum Zertifikat: Es wird vom Programm selbst erstellt.
3. Wähle Nessus Essentials und registriere dich, um den **Aktivierungscode** per E-Mail zu bekommen.
4. Lege Benutzer und Passwort fest, dann warte, bis die Plugins fertig vorbereitet sind. Bis dahin kannst du keine Scans starten.

Wenn du den Code im Terminal eingeben oder die Lizenz prüfen willst:

```bash
# Aktivierungscode und Lizenzstatus
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus unter Windows und macOS

Starte das Installationsprogramm, akzeptiere die Lizenz und übernimm den vorgeschlagenen Ordner. Am Ende öffnet sich der Browser mit der Nessus-Seite. Unter Windows heißt der Dienst **Tenable Nessus**: Antwortet die Seite nicht, starte ihn über „Dienste“ neu.

### Nessus mit Docker

Das offizielle Image ist für Nessus Professional gedacht oder für einen Scanner, der an die anderen Tenable-Plattformen angebunden ist:

```bash
# Offizielles Image für Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

Der Container speichert keine Daten: Wenn du ihn ersetzt, verlierst du Scans und Einstellungen. Zum Lernen ist die normale Installation bequemer.

## Nessus benutzen: der erste Scan

1. **Finde die aktiven Hosts.** Klicke auf **New Scan** und wähle **Host Discovery**, und trage dann das Netz ein, zum Beispiel `192.168.56.0/24`.
2. **Wähle die Ziele.** Öffne das Ergebnis und markiere die Adressen, die dich interessieren.
3. **Erstelle den eigentlichen Scan.** Wähle **Basic Network Scan** und trage diese Adressen ein.
4. **Prüfe die Ports.** Unter Discovery kannst du von den üblichen Ports auf alle umstellen.
5. **Starte und lies.** Drücke **Launch** und öffne den Reiter Vulnerabilities.

Standardmäßig prüft Nessus etwa 4.790 gängige TCP-Ports. Das Scannen der UDP-Ports ist ausgeschaltet: Suchst du nach SNMP oder DNS, schalte es ein. Vorher kannst du das Netz auch mit [Nmap](/de/artikel/nmap/) erkunden.

### Welche Scan-Vorlage du wählen solltest

| Vorlage | Wann du sie nutzt |
| --- | --- |
| Host Discovery | Sehen, welche Hosts aktiv sind |
| Basic Network Scan | Erster Durchlauf auf jeder Maschine |
| Advanced Scan | Ports, Geschwindigkeit und Plugins selbst festlegen |
| Advanced Dynamic Scan | Eine bestimmte Lücke suchen, nach CVE filtern |
| Credential Validation | Zugangsdaten vor dem langen Scan testen |
| Credentialed Patch Audit | Fehlende Updates auflisten |
| Active Directory Starter Scan | Kerberoasting, leere Passwörter und gefährliche Delegierungen suchen |

Für eine gerade veröffentlichte Lücke erstellst du einen **Advanced Dynamic Scan** und filterst nach der CVE-Nummer: So prüfst du das ganze Netz auf genau dieses eine Problem.

## Scan mit Zugangsdaten: warum er viel mehr findet

Ohne Zugangsdaten sieht Nessus, was ein Fremder sieht: Ports und Versionen. Mit einem Konto meldet es sich an der Maschine an und liest die tatsächlich installierten Updates. Es findet mehr und macht weniger Fehler.

| Scan | Was er sieht | Wann er nötig ist |
| --- | --- | --- |
| Ohne Zugangsdaten | Dienste, die aus dem Netz erreichbar sind | Verstehen, was ein Angreifer sieht |
| Mit Zugangsdaten | Updates, Programme und Konfigurationen | Wissen, was behoben werden muss |

Bei einem internen Auftrag machst du beides: Der Unterschied zeigt, was sofort offen liegt und was jemandem hilft, der schon drin ist.

### Linux: Zugang mit SSH-Schlüssel

Lege einen Benutzer nur für Nessus an, ohne nutzbares Passwort, der sich mit einem Schlüssel anmeldet. Den zweiten Teil wiederholst du auf jedem Server:

```bash
# Schlüssel nur für Nessus
ssh-keygen -t ed25519 -f nessus_key

# Auf dem zu prüfenden Linux-Server
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

In Nessus öffnest du **Credentials**, wählst **SSH** und lädst den privaten Schlüssel `nessus_key` hoch. Für vollständige Prüfungen braucht es Root-Rechte: Du erhältst sie über `sudo`, das du als Methode zur Rechteerhöhung auswählst. Wenn du dich mit Schlüsseln nicht gut auskennst, starte mit der Anleitung zu [SSH](/de/artikel/ssh/).

### Windows: was offen sein muss

- Ein Konto mit Administratorrechten auf der Maschine, am besten ein Domänenkonto, das nur für Scans verwendet wird.
- Ports **139** und **445** für Nessus erreichbar.
- Der Dienst **Remoteregistrierung** aktiv: Nessus kann ihn während des Scans selbst starten.

Bei einem lokalen Konto entzieht Windows Verbindungen von außen die Administratorrechte. Tenable empfiehlt diesen Registrierungsschlüssel:

```bash
:: Nur für lokale Konten, nicht für Domänenkonten
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: Nach der Arbeit alles wieder zurücksetzen
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Solange der Schlüssel aktiv ist, hilft er aber auch dem Angreifer: Mit einem gestohlenen Hash kann er die lokalen Konten über SMB nutzen. Entferne ihn, sobald du fertig bist, oder nimm ein Domänenkonto.

### Wie du erkennst, ob die Zugangsdaten funktioniert haben

Das ist der häufigste Fehler: Der Scan ist durch, der Bericht sieht sauber aus, aber Nessus hat sich nie angemeldet. Suche diese Plugins in den Ergebnissen:

| Plugin | Was es dir sagt |
| --- | --- |
| 19506 | Zusammenfassung des Scans: geprüfte Ports und ob mit Zugangsdaten geprüft wurde, ja oder nein |
| 141118 | Die Zugangsdaten sind gültig |
| 110095 | Anmeldung erfolgreich, keine Berechtigungsprobleme |
| 104410 | Anmeldung fehlgeschlagen |
| 117887 | Hat die Systemupdates gelesen |

## Ergebnisse lesen und Fehlalarme aussortieren

Fang nicht bei der Zahl der roten Zeilen an. Mit vier Fragen priorisierst du fast alles:

- **Gibt es einen öffentlichen Exploit?** Der Bericht sagt es für jede Lücke.
- **Wie wahrscheinlich ist ein Angriff?** Schau auf den **VPR**, die Bewertung von Tenable, die echte Angriffe berücksichtigt, zusätzlich zum CVSS, der nur die Schwere misst.
- **Von wo ist es erreichbar?** Ein Dienst im Internet kommt vor einem internen.
- **Was steckt auf dieser Maschine?** Ein Domänencontroller wiegt mehr als ein Drucker.

Fehlalarme entstehen oft, weil die Version nur aus dem Banner gelesen wird: Die Linux-Distribution hat die Lücke geschlossen, ohne die Versionsnummer zu ändern. Lies **Plugin Output**, also den gesammelten Beleg, und bestätige dann. Wenn du ein falsches Ergebnis ausblenden willst, nutze die **Plugin Rules**: Sie ändern nur den Bericht, die Prüfung läuft trotzdem.

### Plugin-IDs, die du am häufigsten findest: 51192, 57608, 41028 und 15901

Jede Prüfung in Nessus hat eine Nummer, die **Plugin-ID**. Diese tauchen in fast jedem internen Netz auf:

| Plugin-ID | Was gemeldet wird | Was du tust |
| --- | --- | --- |
| 51192 | Nicht vertrauenswürdiges SSL-Zertifikat, oft selbstsigniert | Nutze ein Zertifikat einer Zertifizierungsstelle, der deine Rechner vertrauen |
| 15901 | Abgelaufenes SSL-Zertifikat | Erneuere es |
| 57608 | SMB-Signierung nicht vorgeschrieben | Mach sie verpflichtend: Ohne sie kann eine fremde Anmeldung weitergeleitet werden |
| 41028 | SNMP antwortet auf die Standard-Community `public` | Schalte SNMP aus, wenn du es nicht brauchst, sonst ändere die Community und beschränke, wer darauf zugreifen darf |

## Vom Nessus-Bericht zu den Zielen eines Penetrationstests

Exportiere unter **Export** das Format `.nessus`: Es ist eine XML-Datei mit allen Details. Dieses Skript behält nur die hohen und kritischen Lücken und setzt die mit öffentlichem Exploit nach oben:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = hoch, 4 = kritisch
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

# Zuerst die Lücken mit öffentlichem Exploit
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Erstelle aus dem Bericht eine sortierte Tabelle
python3 report.py scan.nessus > findings.csv
```

Speichere es als `report.py`. Stammt die Datei `.nessus` von jemand anderem, behandle sie als nicht vertrauenswürdig, denn du öffnest eine XML-Datei, die andere geschrieben haben.

### Lücken von Hand bestätigen

Im Abschlussbericht schreibst du nur, was du bestätigt hast. Einige häufige Ergebnisse lassen sich in wenigen Sekunden prüfen:

```bash
# Bestätige die SMB-Lücken
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Bestätige die schwachen Chiffren
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Befund von Nessus | Was damit möglich ist |
| --- | --- |
| MS17-010 (Plugin 97833) | Befehle auf Windows ausführen, ohne Zugangsdaten zu kennen (die Lücke EternalBlue) |
| SMB Signing not required (57608) | Eine fremde Anmeldung an diese Maschine weiterleiten, also ein NTLM-Relay-Angriff |
| SWEET32 (42873) | Schwache Verschlüsselung: schwer auszunutzen, meist ganz unten in der Liste |

Der zweite ist nur als mittel eingestuft, doch in einem Windows-Netz öffnet er oft den Weg zum Administrator. Die Farbe reicht nicht: Entscheidend ist, was du verknüpfen kannst. Den vollständigen Ablauf findest du in der Anleitung zu SMB.

### Ergebnisse in Metasploit übernehmen

```bash
# Importiere den Bericht in Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Nach `msfconsole` gibst du die Befehle direkt in Metasploit ein; dessen Datenbank muss aktiv sein. `vulns` listet die importierten Lücken auf, `services -p 445 -R` setzt die Hosts mit diesem offenen Port als Ziele für das nächste Modul.

## Nessus als Ziel: die Zugangsdaten des Scans stehlen

Nessus meldet sich mit einem mächtigen Konto bei allen Maschinen an. Für einen Angreifer ist das ein Geschenk, und es gibt zwei Wege.

**Eine kompromittierte Maschine wartet auf den Scan.** Meldet sich Nessus per SSH mit einem Passwort an, kann ein vom Angreifer kontrollierter Server es mitschreiben. Unter Windows kann er den Anmeldeversuch abfangen, wie es Responder tut. Mit demselben Konto stehen ihm dann auch alle anderen Maschinen offen.

**Der Nessus-Server.** Er speichert Zugangsdaten, Berichte und die Liste der noch nicht behobenen Lücken. Ein schwaches Passwort auf Port 8834 ist so viel wert wie eine Karte des Netzes.

| Risiko | Abwehr |
| --- | --- |
| SSH-Passwort, auf einem kompromittierten Server mitgeschrieben | SSH-Schlüssel, geschützt mit Passphrase, nie Passwörter |
| Windows-Konto an anderer Stelle wiederverwendet | Eigenes Konto, nur während des Scans aktiv, mit Kerberos statt NTLM |
| Ein einziges Konto für alles | Verschiedene Konten für Server, PCs und Domänencontroller |
| Oberfläche für alle erreichbar | Nur lokal lauschen und Zugriff über SSH-Tunnel |
| Berichte in freigegebene Ordner kopiert | Verschlüsselte Dateien und Zugriff nur für alle, die die Lücken beheben |

```bash
# Nessus antwortet nur lokal
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# Öffne von deinem Rechner einen Tunnel zum Server
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Die letzten zwei Schritte machen die Seite nur vom Server aus erreichbar: Du öffnest sie von deinem Computer aus über den Tunnel auf `localhost:8834`.

### Einen Nessus-Scan im eigenen Netz erkennen

Ein Scan fällt auf: Eine einzige Adresse prüft Tausende Ports auf vielen Maschinen und hinterlässt Anmeldeversuche am Fließband. Notiere Adresse und Zeiten deines Scanners. Siehst du dasselbe Verhalten von einer anderen Adresse oder außerhalb der Zeiten, behandle es wie einen Angriff.

## Nessus Agent: was er ist und wann er sich lohnt

**Nessus Agent** (heute Tenable Agent) ist ein kleines Programm, das auf dem zu prüfenden Computer installiert wird. Er führt die Prüfungen von innen aus und schickt die Ergebnisse an den Manager, sobald das Netz wieder da ist.

| Situation | Was du nutzt |
| --- | --- |
| Laptops, die oft außerhalb des Netzes sind | Nessus Agent |
| Immer eingeschaltete Server, mit einem verfügbaren Konto | Scan mit Zugangsdaten |
| Router, Drucker, Kameras | Netzwerkscan: dort lässt sich der Agent nicht installieren |
| Sehen, was ein Angreifer von außen sieht | Scan ohne Zugangsdaten |

Der Agent arbeitet nicht allein: Er verbindet sich mit **Nessus Manager** oder mit Tenable Vulnerability Management, also nicht mit Nessus Essentials. Den Verbindungsschlüssel holst du aus dem Manager:

```bash
# Verbinde den Agent mit dem Manager
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# Prüfe, ob er verbunden ist
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

Unter Windows gibst du denselben Befehl mit `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe` ein. Behandle den Schlüssel vertraulich, wie ein Passwort.

## Nessus vs. OpenVAS, Nmap und Nuclei

| Werkzeug | Stark bei | Grenze |
| --- | --- | --- |
| Nessus | Viele bekannte Lücken, Prüfungen mit Zugangsdaten, fertiger Bericht | 5 IP-Adressen in der Gratisversion |
| Nmap | Ports, Dienste und gezielte Tests | Kein vollständiges Archiv von Lücken |
| OpenVAS (Greenbone) | Freie Alternative, entstanden aus dem Code von Nessus 2 | Mehr Aufwand bei Installation und Pflege |
| Nuclei | Web-Lücken und neue Exposures, sehr schnell | Sieht wenig im Inneren des Systems |

Zum Lernen reichen Nessus Essentials und Nmap. Für eine Webseite ergänzt du Nuclei, für ein großes Netz ohne Budget probiere OpenVAS. Nessus war bis 2005 freie Software: OpenVAS macht mit dieser Version weiter.

## Häufige Probleme mit Nessus

| Problem | Lösung |
| --- | --- |
| Die Seite auf Port 8834 öffnet sich nicht | Prüfe den Dienst `nessusd` und nutze `https`, nicht `http` |
| New Scan ist nicht verfügbar | Die Plugins werden noch vorbereitet: warte |
| Aktive Hosts als ausgeschaltet markiert | Deaktiviere **Ping the remote host** unter Host Discovery |
| Hostlimit erreicht | Du hast bereits 5 Adressen gescannt: warte 90 Tage oder wechsle die Lizenz |
| Linux-Scan sehr langsam | Der Prompt `PS1` des Benutzers muss mindestens vier Zeichen haben |

Passwort vergessen? Du änderst es im Terminal, ohne neu zu installieren:

```bash
# Finde deinen Benutzer und ändere das Passwort
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus aktualisiert die Plugins jeden Tag von selbst. Um sie sofort zu holen:

```bash
# Aktualisiere nur die Plugins
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Häufige Fragen zu Nessus

### Was ist der Unterschied zwischen Nessus und Tenable?

Tenable ist das Unternehmen, Nessus ist sein Scanner. Tenable Vulnerability Management dagegen ist die Cloud-Plattform, die die Ergebnisse vieler Scanner sammelt.

### Kann Nessus einen Server lahmlegen?

Selten, aber bei alten oder industriellen Geräten kann es passieren. Lass die sicheren Prüfungen aktiv, erhöhe nicht die Geschwindigkeit und stimme einen Zeitpunkt ab.

### Funktioniert Nessus ohne Internet?

Ja, mit Professional und Expert, die eine Offline-Registrierung bieten. Nessus Essentials unterstützt sie nicht.

### Darf ich jede beliebige Adresse scannen?

Nein. Nur Maschinen, die dir gehören, oder solche, deren Eigentümer es dir schriftlich erlaubt hat: Ein nicht autorisierter Scan kann einen Dienst lahmlegen und dir rechtliche Probleme bringen.

### Was bedeutet Nessus?

Nessus ist die lateinische Form von Nessos, dem Kentauren, den Herakles in der griechischen Mythologie tötet.

## Quellen

- [Tenable Nessus: Ausgaben, Grenzen, Scan-Vorlagen](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Tenable Nessus installieren: Linux, Windows, Docker, offline](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: Scan erstellen, Discovery, Plugins, Schweregrad](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
