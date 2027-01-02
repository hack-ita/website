---
title: "SpiderFoot: was es ist, Installation und Einsatz für OSINT"
description: SpiderFoot sammelt öffentliche Informationen zu Domains, E-Mails und IP-Adressen. Installation, Befehle, passiver Scan und das Lesen der OSINT-Ergebnisse.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
slug: spiderfoot
keyword: spiderfoot
ai_label: translated
---
SpiderFoot ist ein kostenloses Open-Source-Programm, das OSINT automatisiert (das Sammeln öffentlich zugänglicher Informationen): Du gibst ihm eine Domain, eine E-Mail-Adresse oder eine IP, und es fragt Dutzende Quellen ab und verknüpft, was es findet. Es läuft auf deinem Rechner, entweder mit einer lokalen Weboberfläche oder im Terminal. Die Befehle unten gelten für Version 4.0, auf Kali oder aus dem Quellcode mit Python 3. Nutze sie im Labor oder nur bei Zielen, für die du eine schriftliche Genehmigung hast.

## SpiderFoot für OSINT: was es findet und wie es arbeitet

SpiderFoot leitet aus einer einzigen Angabe weitere ab: **jedes Ergebnis eines Moduls wird zum Ausgangspunkt für die folgenden Module**. Ein Modul ist ein Baustein, der eine Quelle abfragt oder einen Arbeitsschritt ausführt. Die Information, die er liefert, heißt Event.

![Von einer Domain zu den Ports](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYxMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IFNwaWRlckZvb3QgfCDDlmZmZW50bGljaGUgUXVlbGxlbiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBEb21haW4gZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgWmVydGlmaWthdGUgdW5kIEROUyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTdWJkb21haW4gZGV2LmV4YW1wbGUuY29tJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IElQLUFkcmVzc2UgZGVyIFN1YmRvbWFpbiZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQb3J0cywgZGllIFNob2RhbiBiZWthbm50IHNpbmQmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgRXJnZWJuaXNzZSB1bmQgS29ycmVsYXRpb25lbiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI2MTAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1OTgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTk4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTk4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNzAuMjMyOSIgeT0iMTE0IiB3aWR0aD0iMjQwLjg2OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIERvbWFpbiBleGFtcGxlLmNvbTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjU1LjA2MyIgeT0iMTg3IiB3aWR0aD0iMjI4LjU0MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFplcnRpZmlrYXRlIHVuZCBETlM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNiIgeDI9IjQ1NC42NjciIHkyPSIyMzYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxMy42NTQiIHk9IjI2MCIgd2lkdGg9IjMxMS4zNTkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBTdWJkb21haW4gZGV2LmV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzA5IiB4Mj0iMjg0IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjEuNzQzIiB5PSIzMzMiIHdpZHRoPSIyOTUuMTgxIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSVAtQWRyZXNzZSBkZXIgU3ViZG9tYWluPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODIiIHgyPSI0NTQuNjY3IiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjUuNzg4IiB5PSI0MDYiIHdpZHRoPSIyODcuMDkyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUG9ydHMsIGRpZSBTaG9kYW4gYmVrYW5udDwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNpbmQ8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0NzgiIHgyPSIyODQiIHkyPSI0NzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijk1LjQ2MzUiIHk9IjUwMiIgd2lkdGg9IjE5MC40MDYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNTI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBFcmdlYm5pc3NlIHVuZDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1NDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPktvcnJlbGF0aW9uZW48L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjU3NCIgeDI9IjEwNS4zMzMiIHkyPSI1NzQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNwaWRlckZvb3Q8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7DlmZmZW50bGljaGU8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UXVlbGxlbjwvdGV4dD4KPC9zdmc+Cg==)

- **Wonach du suchen kannst:** Domain oder Subdomain, Hostname, IP-Adresse, Netz im CIDR-Format (ein Adressblock), ASN (die Nummer, die das Netz eines Betreibers kennzeichnet), E-Mail, Telefonnummer, Nutzername, Personenname, Bitcoin-Adresse.
- **Was es finden kann:** Subdomains, E-Mails, Social-Media-Profile, Cloud-Buckets (Online-Speicherbereiche), Datenlecks, Ports, Metadaten von Dokumenten und Ergebnisse im Dark Web über TOR.
- **Für wen es gedacht ist:** für alle, die einen Penetrationstest (einen simulierten, autorisierten Angriff) durchführen und Informationen über das Ziel sammeln müssen, und für Leute, die ein Unternehmen verteidigen und wissen wollen, was es öffentlich preisgibt.

In unserem Labortest führt Version 4.0.0 insgesamt 232 Module auf. Davon brauchen 85 einen API-Schlüssel (einen persönlichen Code für einen externen Dienst). Du kannst ohne anfangen: Die meisten Module funktionieren trotzdem, und viele Dienste, die einen Schlüssel verlangen, haben einen kostenlosen Tarif.

SpiderFoot nutzt keine Schwachstellen aus. Es liefert eine Liste von Hinweisen, die du selbst überprüfen musst.

## SpiderFoot herunterladen und installieren

Auf Kali nimmst du das Paket: Das ist der kürzeste Weg. Auf einem anderen System mit Python 3 nimmst du den Quellcode. Der Befehlsname ist jeweils anders: `spiderfoot` auf Kali und `python3 ./sf.py` aus dem Quellcode, die Optionen sind aber dieselben.

### Kali Linux

```bash
# Installation auf Kali
sudo apt install spiderfoot

# Weboberfläche, nur von deinem Rechner aus erreichbar
spiderfoot -l 127.0.0.1:5001
```

Lass das Terminal offen und öffne im Browser `http://127.0.0.1:5001`. Das Paket installiert außerdem `spiderfoot-cli`; damit verbindest du dich mit einer bereits laufenden SpiderFoot-Instanz. Für Scans im Terminal reicht `spiderfoot`.

### Aus dem Quellcode

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

Der Befehl `pip3` installiert die benötigten Bibliotheken. Wenn beim Start ein Modul nicht lädt, prüfe zuerst, ob dieser Schritt ohne Fehler durchgelaufen ist.

### Docker

Auf Docker Hub gibt es kein offizielles Image des Projekts: Die Anleitungen, die `docker pull spiderfoot/spiderfoot` nennen, verweisen auf einen Namen, den es heute nicht mehr gibt. Das Image (das Paket, aus dem der Container startet) baust du aus dem Quellcode, mit der Datei, die schon im Ordner liegt:

```bash
# Im Ordner spiderfoot-4.0
docker build -t spiderfoot .

# Port nur auf deinem Rechner offen, Ergebnisse in einem Volume gespeichert
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Entferne `127.0.0.1` aus `-p` nicht: Mit dem bloßen `5001:5001` öffnet Docker den Port auf allen Schnittstellen, und wer in deinem Netz ist, kann eine Seite erreichen, die ohne Passwort startet.

### Windows und Android

Unter Windows führt der einfachste Weg über Kali in einer virtuellen Maschine oder über den Docker-Container. Fürs Handy bietet das Projekt weder eine App noch eine APK-Datei an: Wenn du eine mit diesem Namen findest, stammt sie nicht von dort. Du kannst aber im Browser deines Handys SpiderFoot öffnen, das auf deinem Rechner läuft, sobald du dafür ein Passwort gesetzt hast.

## Offizielle Seite, Online-Version und SpiderFoot HX

Das offizielle Projekt liegt auf [GitHub, auf der Seite von smicallef](https://github.com/smicallef/spiderfoot), und das sicherste und bequemste Paket ist das von Kali. Bei Google ist das erste Ergebnis oft eine andere Seite, also prüfe, wo du landest:

| Adresse | Was es ist |
| --- | --- |
| github.com/smicallef/spiderfoot | Der originale Code zum Herunterladen |
| spiderfoot.net | Die alte Seite: heute führt sie zu Intel 471, dem Unternehmen, das SpiderFoot übernommen hat |
| spiderfoot.tools | Ein Online-Dienst, der erklärt, nicht mit dem Projekt verbunden zu sein |
| spiderfoot.xyz | Eine unabhängige Anleitung |

**SpiderFoot HX** war die von der Firma betriebene Online-Version: Ihre Seiten gibt es nicht mehr. Heute installierst du das originale kostenlose Programm, statt es über eine Seite zu nutzen. Bevor du die Domain eines Kunden oder eine E-Mail-Adresse in einen Online-Dienst mit gleichem Namen eingibst, denk daran: Die Suche bleibt auf dessen Systemen.

## Erster Scan über die GUI: welchen Modus wählen

Für den ersten Scan wählst du **Passive**: Dieser Modus sammelt Daten, ohne das Ziel oder seine verbundenen Unternehmen zu berühren.

1. Öffne `New Scan` und gib dem Scan einen Namen.
2. Trag das Ziel ein, zum Beispiel `example.com`.
3. Wähle den Modus oder markiere einzelne Module.
4. Drücke `Run Scan Now`.
5. Öffne `Browse`, um die Ergebnisse nach Datentyp geordnet zu lesen.

| Modus | Was er tut | Berührt das Ziel? | Wann du ihn nutzt |
| --- | --- | --- | --- |
| Passive | Schaltet nur Module ein, die es nicht kontaktieren | Nein | Erster Durchlauf oder Regeln, die direkten Kontakt verbieten |
| Footprint | Sucht, was das Ziel im Internet zeigt | Ja, er besucht seine Webseiten ausgiebig | Kartierung eines Unternehmens, das du kontaktieren darfst |
| Investigate | Sammelt etwas und fragt Blacklists und Quellen zu bösartigen Seiten ab | Möglich: prüfe die Module | Verdächtige Domain oder IP |
| All | Schaltet alle Module ein | Ja | Vollständige Sammlung, wenn du warten kannst |

Footprint klingt harmlos, erzeugt aber Besuche, die das Ziel in seinen Logs sehen kann. Auch mit Passive bleibt eine Spur anderswo: Die externen Dienste erhalten deine Anfragen und können sie deinem API-Schlüssel zuordnen. Bei einem Auftrag verwende Schlüssel, die nur für diesen Kunden bestimmt sind, und widerrufe sie am Ende.

Die Dauer hängt von den eingeschalteten Modulen, der Größe des Ziels und den Limits der APIs ab.

## SpiderFoot-Login: wie du ein Passwort setzt

SpiderFoot hat keine Standardzugangsdaten: **die Weboberfläche öffnet sich standardmäßig ohne Passwort**. Um die Anmeldung zu aktivieren, erstelle im Datenordner von SpiderFoot eine Datei namens `passwd` mit einer Zeile in diesem Format:

`user:password`

Sobald die Datei existiert, fragt SpiderFoot nach Benutzer und Passwort. Das Passwort steht im Klartext in der Datei, also wähle eins, das du nirgendwo sonst verwendest. Wenn du allein arbeitest, lass das Programm auf `127.0.0.1` lauschen: Wer eine Seite ohne Passwort erreicht, kann die Ergebnisse lesen.

## SpiderFoot-Befehle im Terminal und Ergebnisse speichern

Um einen Scan zu speichern, nutze `>` gefolgt vom Dateinamen. **Die Option `-f` bezeichnet keine Datei**: Sie zeigt nur die Datentypen, die mit `-t` angefordert wurden.

```bash
# Passiver Scan im Terminal, Ergebnis als CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Nur die gewählten Module: Zertifikate, WHOIS und E-Mails
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Liste der Module und Datentypen
spiderfoot -M
spiderfoot -T
```

| Option | Wirkung |
| --- | --- |
| `-s` | Das Ziel |
| `-u` | Wählt Module nach Zweck: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Nutzt nur die Module, die du aufzählst |
| `-t` | Fordert bestimmte Datentypen an, die Module werden automatisch gewählt |
| `-f` | Zeigt nur die mit `-t` angeforderten Typen |
| `-x` | Nutzt nur Module, die das Ziel direkt akzeptieren |
| `-o` | Format: `tab`, `csv` oder `json` |
| `-q` | Unterdrückt die Meldungen, **auch Fehler** |
| `-max-threads` | Wie viele Module gleichzeitig arbeiten |

Eine leere Datei beweist nicht, dass das Ziel sauber ist. Wiederhole den Befehl ohne `-q`: Wenn es einen Fehler gab, siehst du ihn jetzt.

## Subdomains finden: vom passiven Durchlauf zum DNS-Brute-Force

Subdomains zeigen einem Angreifer, welche Systeme existieren. Namen wie `dev`, `staging`, `admin` oder `vpn` solltest du zuerst prüfen, weil sie auf Testumgebungen oder Zugangspunkte hindeuten können.

Von den drei Befehlen unten ist **nur der erste passiv**. Der zweite kann auch Module einschalten, die das Ziel kontaktieren, der dritte kontaktiert es ganz sicher.

```bash
# Erster Durchlauf: nur Module, die das Ziel nicht berühren
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Nur Subdomains, aus den Modulen, die direkt von der Domain ausgehen: das kann das Ziel berühren
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Gängige Namen testen: dieses Modul berührt das Ziel
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

Der erste Befehl speichert alle Datentypen. Beim zweiten zeigt `-f` nur die Namen, während `-t` die Module nach Datentyp auswählt, ohne darauf zu achten, ob sie das Ziel berühren. Die Option `-x` reduziert das Rauschen, stoppt aber auch die Kette: Sie nutzt nicht die Module, die nur mit unterwegs entdeckten Daten arbeiten. Wenn Kontakt verboten ist, bleib beim ersten.

Jede Zeile der CSV hat vier Teile: Modul, Datentyp, Ausgangswert und gefundener Wert. Mit diesem Befehl behältst du nur die Subdomains, ohne Duplikate:

```bash
# Aus der CSV eine saubere Liste von Subdomains machen
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Modul | Was du bekommst | Berührt das Ziel? |
| --- | --- | --- |
| `sfp_crt` | Namen aus alten Zertifikaten bei crt.sh | Nein |
| `sfp_certspotter` | Namen aus Zertifikaten von CertSpotter | Nein |
| `sfp_dnsbrute` | Subdomains mit gängigen Namen | Ja |
| `sfp_dnszonexfer` | Die vollständige DNS-Liste, wenn der Server den Zonentransfer erlaubt | Ja |
| `sfp_spider` | Daten in den Webseiten | Ja |
| `sfp_subdomain_takeover` | Subdomains, die sich jemand anderes schnappen könnte | Ja |
| `sfp_s3bucket` | Amazon-S3-Speicher mit dem Namen des Ziels, und Versuch, die Liste zu lesen | Nein, es kontaktiert Amazon |
| `sfp_archiveorg` | Alte Dateiversionen und interessante Seiten aus der Wayback Machine | Nein |

Ein Name aus einem alten Zertifikat existiert vielleicht nicht mehr. Um die Suche zu erweitern, vergleiche die Liste mit der von Amass, einem Werkzeug speziell für die Subdomain-Enumeration.

## E-Mail-Suche mit SpiderFoot: Adressen, Nutzernamen und Datenlecks

Um eine E-Mail mit SpiderFoot zu suchen, gib sie als Ziel ein, auf der Webseite oder hinter `-s` im Befehl. Wenn du von einer Domain ausgehst, suchst du stattdessen die Adressen des Unternehmens.

- `sfp_email` sammelt E-Mail-Adressen.
- `sfp_hunter` fragt bei hunter.io die E-Mails einer Domain ab.
- `sfp_accounts` sucht denselben Nutzernamen auf fast 200 Seiten.
- `sfp_github` sucht verbundene öffentliche Repositories.
- Die Anbindung an [Have I Been Pwned](/de/artikel/have-i-been-pwned/) zeigt an, ob eine E-Mail in bekannten Datenlecks vorkommt.

Angreifer nutzen diese Daten, um das Format der Firmenadressen nachzubauen und die Personen auszuwählen, die sie ins Visier nehmen. MITRE ATT&CK, der öffentliche Katalog der Angriffstechniken, nennt diese Sammlung von Identitäten T1589.

Eine E-Mail in einem Datenleck **heißt nicht, dass das Passwort noch funktioniert**. Prüfe das Datum und ob die Daten im Klartext vorliegen oder als Hash (eine Art Fingerabdruck des Passworts). Ein Hash lässt sich nicht entschlüsseln: Das Passwort ermittelst du durch Knacken, also indem du mögliche Passwörter ausprobierst, bis eines denselben Fingerabdruck ergibt. Wiederverwendung testest du nur, wenn der Auftrag es vorsieht. Auch ein gleicher Nutzername auf zwei Seiten kann zwei verschiedenen Personen gehören.

## Ergebnisse lesen: eine Korrelation ist kein Beweis

Beginne mit den Korrelationen und geh dann zurück zu den Daten, die sie erzeugt haben. Seit Version 4.0 lesen 37 vorgefertigte Regeln die Ergebnisse und melden, was Aufmerksamkeit verdient. Jede Meldung ist ein Hinweis, den du von Hand bestätigen musst.

| Regel | Was sie nahelegt | Was du prüfen solltest |
| --- | --- | --- |
| `database_exposed` | Datenbank offen im Internet | Ob sie noch antwortet und wem sie gehört |
| `remote_desktop_exposed` | Remote-Desktop erreichbar | Ob der Port heute offen ist |
| `cloud_bucket_open` | Cloud-Speicher offen | Ob er wirklich dem Ziel gehört |
| `dns_zone_transfer_possible` | Das DNS liefert die Namensliste | Ob der Server die Anfrage annimmt |
| `dev_or_test_system` | Testsystem | Ob es aktiv ist und echte Daten enthält |
| `outlier_webserver` | Server, der anders ist als die anderen | Ob es ein vergessenes System ist |
| `open_port_version` | Der Port verrät die Version | Ob die angegebene Version stimmt |
| `email_in_multiple_breaches` | E-Mail in mehreren Datenlecks | Datum und Art der abgeflossenen Daten |

Die Risikostufe legt die jeweilige Korrelationsregel fest, sie wird nicht am Ziel gemessen. INFO weist auf keine Schwachstelle hin.

Zwei Datentypen täuschen oft:

- `WEBSERVER_BANNER` ist der Text, mit dem sich der Server vorstellt. „Apache 2.4“ zu lesen zeigt, was du prüfen solltest, nicht dass der Server verwundbar ist.
- `CO_HOSTED_SITE` verweist auf eine andere Seite auf derselben IP. Sie kann einem anderen Kunden desselben Hosters gehören: Ohne Bestätigung bleibt sie außerhalb des Tests.

## SpiderFoot im Pentest: Hosts und Ports prüfen

Nach SpiderFoot prüfst du, welche Subdomains antworten, dann welche Ports und Dienste offen sind. Ab hier trittst du mit dem Ziel in Kontakt: Das ist aktives Scannen (T1595) und kann in dessen Logs auftauchen.

Geh von `subdomains.txt` aus, das du oben angelegt hast, und entferne Namen außerhalb der Autorisierung.

```bash
# Welche Subdomains antworten, mit Titel und Technologien
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Ports und Versionen auf einem autorisierten Host
nmap -sV -Pn 192.168.56.20 -oA host
```

In `live.txt` findest du die Hosts, die über das Web antworten, mit Statuscode, Titel und Technologien. Ein fehlender Name kann trotzdem andere aktive Dienste haben. Für lange Listen gibt es die Anleitung zu httpx für das HTTP-Probing.

Schau im Nmap-Ergebnis auf die Ports mit Status `open` und die Spalte mit der Version. Mit `-Pn` startet der Scan auch dann, wenn der Host aus zu sein scheint, er kann also länger dauern. Die übrigen Optionen stehen auf der Seite zu den [Nmap-Befehlen zum Scannen von Ports](/de/artikel/nmap/).

## Den Scan täglich wiederholen

Ein geplanter Scan findet neue Subdomains und neue Angriffsflächen. Dieses Skript legt für jeden Tag einen Ordner an und speichert dort die CSV:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Speichere es als `/opt/scripts/daily_osint_scan.sh`, mach es ausführbar und füge diese Zeile mit `crontab -e` hinzu, damit es jede Nacht um 2 Uhr startet:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

Der Benutzer, der es ausführt, muss in `/var/scans` schreiben dürfen. Vergleiche die Dateien von zwei Tagen: Ein neuer Name muss geprüft werden, ein verschwundener kann an einer Quelle liegen, die nicht geantwortet hat.

## Eigene Module und Regeln erstellen

Schreib ein Modul, um eine Quelle abzufragen, die SpiderFoot nicht kennt. Schreib eine Regel, um eine Kombination bereits gesammelter Daten zu melden.

### Eigenes Modul in Python

Speichere diesen Code im Ordner `modules` von SpiderFoot, in einer Python-Datei mit dem gleichen Namen wie die Klasse: `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` legt fest, welche Daten das Modul aktivieren.
- `producedEvents` legt fest, welche Daten es zurückgeben kann.
- `handleEvent` erledigt die Arbeit und überspringt bereits gesehene Werte.
- `notifyListeners` gibt das Ergebnis an die anderen Module weiter.

Der Code ist ein Gerüst: Wenn die Quelle antwortet, erzeugt er immer den Namen `subdomain` gefolgt von der Domain. Ersetze diesen Teil durch das Auslesen der echten Antwort, sonst erzeugst du falsche Daten, die die anderen Module weiterverwenden. Dann starte SpiderFoot neu und suche `sfp_custom_example` in der Liste von `-M`. Wenn es fehlt, prüfe noch einmal Ordner und Dateinamen.

### Korrelationsregeln in YAML

Eine Regel ist eine Abfrage an die Ergebnisdatenbank, geschrieben in YAML (einem Textformat mit Feldern). Sie hat vier Hauptabschnitte:

| Abschnitt | Wozu er dient | Beispiel in Worten |
| --- | --- | --- |
| `collections` | Wählt die Daten aus | Nimm die offenen Ports |
| `aggregation` | Gruppiert sie | Fasse sie nach Host zusammen |
| `analysis` | Bewertet sie | Behalte nur die relevanten Gruppen |
| `headline` | Schreibt den angezeigten Satz | Dienst auf diesem Host prüfen |

Am sichersten startest du, indem du eine ähnliche fertige Regel kopierst und jeweils einen Teil änderst. Einige Beispiele im Umlauf verwenden dagegen die Schlüssel `trigger` und `action`: Sie folgen nicht dieser Struktur und funktionieren nicht, fang also nicht damit an.

Mit `-C` wendest du die Regeln auf einen bereits erstellten Scan an, ohne die Daten erneut zu sammeln. Wenn die Regel etwas findet, lies den Satz von `headline` und geh zu den Daten zurück, die ihn ausgelöst haben. Die Grenze ist die Sammlung: Wenn kein Modul nach Ports gesucht hat, meldet eine Portregel nichts, auch wenn Ports offen sind.

## Alternativen zu SpiderFoot: welches Werkzeug wählen

Wähle SpiderFoot, wenn du viele Quellen mit wenig Konfiguration abdecken willst. Andere Werkzeuge lohnen sich, wenn du mehr Kontrolle oder eine engere Suche brauchst.

| Werkzeug | Arbeitsweise | Wann du es vorziehst |
| --- | --- | --- |
| SpiderFoot | Automatische Sammlung und Korrelation | Breite Kartierung und wiederholte Kontrollen |
| Maltego | Von Hand gesteuerter Graph | Verbindungen zwischen Personen, Domains und Firmen verfolgen |
| Recon-ng | Module im Terminal, geeignet für Skripte | Jeden einzelnen Schritt kontrollieren |
| theHarvester | Schnelle, gezielte Sammlung | Ein erster Durchlauf zu E-Mails und Subdomains |

Du kannst sie auch kombinieren: Sammle mit SpiderFoot und verfolge dann eine bestimmte Beziehung im [Graphen von Maltego](/de/artikel/maltego/). Wenn du einen wiederholbaren Ablauf im Terminal willst, schau dir Recon-ng an, und für eine schnelle Liste von Adressen reicht theHarvester.

## Häufige Probleme

- **Der Scan bleibt bei 0 %:** Die gewählten Module akzeptieren diesen Zieltyp vielleicht nicht. Ein Modul für Domains startet nicht von einer IP.
- **Keine Ergebnisse:** Prüfe, ob du die Domain richtig geschrieben hast, entferne `-q` und lies die Fehler.
- **Anfragelimit überschritten:** Die Quelle hat die Abfragen blockiert. Trag den API-Schlüssel in den Einstellungen ein oder prüfe deinen Tarif.
- **Ein Modul lädt nicht:** Möglicherweise fehlt eine Python-Bibliothek. Wiederhole die Installation von `requirements.txt`.
- **Ergebnisse werden nicht gespeichert:** Prüfe den Speicherplatz und die Rechte des Datenordners.

## SpiderFoot erkennen und reduzieren, was es findet

Ein passiver Scan ist schwer zu erkennen, weil er außerhalb deines Netzes stattfindet. Die nützlichste Verteidigung ist, die öffentlichen Daten zu verringern: Lass SpiderFoot über deine eigene Domain laufen und korrigiere, was auftaucht, in dieser Reihenfolge.

1. **Schließe exponierte Dienste.** Nimm Datenbanken und Remote-Desktop aus dem Internet und setze den Fernzugriff hinter ein VPN. Mach Cloud-Buckets privat.
2. **Schalte vergessene Systeme ab.** Baue Testumgebungen zurück und lösche ihre DNS-Einträge. Ein Eintrag, der auf einen verlassenen Dienst zeigt, kann ein Subdomain-Takeover ermöglichen (jemand anderes übernimmt die Kontrolle über die Subdomain).
3. **Blockiere den Zonentransfer.** Erlaube ihn nur deinen sekundären DNS-Servern.
4. **Mach geleakte Passwörter wertlos.** Aktiviere die Mehr-Faktor-Authentifizierung, ändere Passwörter, die in einem Datenleck aufgetaucht sind, und verhindere, dass sie wiederverwendet werden.
5. **Kontrolliere neue Zertifikate.** Die Zertifikatsprotokolle sind öffentlich: Ein interner Name, der in einem Zertifikat steht, wird für alle sichtbar.
6. **Bereinige Dokumente.** Entferne die Metadaten, bevor du sie veröffentlichst, und begrenze technische Details in Stellenanzeigen.

Aktive Module hinterlassen dagegen Spuren. Suche in den DNS-Logs nach vielen Anfragen für nicht existierende Namen in kurzer Zeit und nach Versuchen eines Zonentransfers. Suche in den Web-Logs nach einer einzelnen Adresse, die nacheinander viele Seiten besucht. Begrenze die Häufigkeit der Anfragen und richte eine Warnung für diese Signale ein: Sie zeigen, dass jemand scannt, nicht welches Programm es tut.

Manche Daten lassen sich nicht zurückholen: historisches WHOIS, alte Zertifikate und bereits veröffentlichte Datenlecks. Behandle sie so, als wären sie dem Angreifer bekannt.

Schütze auch dein eigenes SpiderFoot. Seine Datenbank sammelt E-Mails, Schwachstellen und Kundendaten: Halte die Weboberfläche lokal, setze ein Passwort und lösche Scans, die du nicht mehr brauchst.

## Häufige Fragen zu SpiderFoot

### Ist SpiderFoot kostenlos?

Ja, SpiderFoot 4.0 ist freie Software unter MIT-Lizenz. Einige externe Dienste, die es abfragt, können Geld kosten: Viele bieten einen kostenlosen Tarif mit Begrenzung der Anfragen.

### Ist die Nutzung von SpiderFoot legal?

Das kommt darauf an, was du suchst, bei wem und mit welchen Modulen. Öffentliche Quellen zu nutzen ist etwas anderes, als die Systeme anderer zu kontaktieren, und auch öffentliche personenbezogene Daten haben eigene Regeln. Für einen Test brauchst du eine schriftliche Genehmigung, die die Ziele und erlaubten Tätigkeiten nennt. In Deutschland ist das Ausspähen geschützter Daten ohne Erlaubnis nach § 202a StGB strafbar.

### Ist SpiderFoot sicher zu installieren?

Grundsätzlich ja: Der Code ist offen, und Kali verteilt ihn als Paket. Lade ihn von dort oder vom offiziellen Projekt herunter. Das praktische Risiko liegt in der Konfiguration, denn die Weboberfläche startet ohne Passwort. Lass sie nur von deinem eigenen Rechner aus erreichbar.

### Gibt es SpiderFoot online?

Nicht in der Originalversion: Du bedienst es zwar im Browser, aber das Programm läuft auf deinem eigenen Rechner. Seiten, die SpiderFoot online anbieten, gehören nicht zum Projekt. Wenn du von unterwegs darauf zugreifen willst, stell es auf deinem eigenen Server mit Passwort bereit und begrenze, wer hineinkommt.

## Quellen

- [SpiderFoot auf Kali Linux: Paket und Optionen](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: Sammlung von Informationen über das Ziel](https://attack.mitre.org/tactics/TA0043/)
