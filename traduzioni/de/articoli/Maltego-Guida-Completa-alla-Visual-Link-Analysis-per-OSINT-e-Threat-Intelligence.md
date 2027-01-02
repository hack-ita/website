---
title: "Maltego: Was es ist, Download und erste Schritte für OSINT"
description: "Maltego einfach erklärt: was es ist, ob es kostenlos ist, wie Download und erste Suche funktionieren. Dazu Transforms, Machines und Beispiele für den Pentest."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**Maltego ist ein Programm, das öffentliche Informationen zu Domains, E-Mail-Adressen, Personen und Netzen sucht und als Karte der Verbindungen zeigt.** Es gibt eine kostenlose Version. Hier siehst du, wie du sie installierst, wie du die erste Suche machst und wie du sie in einem Sicherheitstest nutzt, ohne einen Hinweis für einen Beweis zu halten.

## Was macht Maltego?

Maltego sammelt öffentlich verfügbare Informationen zu einem Ausgangspunkt und zeichnet sie als Karte der Verbindungen. Es ist ein OSINT-Programm, also ein Werkzeug für die Suche in öffentlichen Quellen. Du startest mit einem Datenpunkt, zum Beispiel einer Domain, einer E-Mail-Adresse oder einer IP-Adresse. Maltego fragt verschiedene Quellen ab und zeichnet eine **Karte** mit allem, was damit verbunden ist.

Es lohnt sich, wenn viele Daten anfallen und die Verbindungen zählen: zwei Websites auf demselben Server, dieselbe Person hinter zwei Firmen, eine vergessene alte Subdomain. Pentester nutzen es, um einen autorisierten Test vorzubereiten. Verteidiger nutzen es, um zu sehen, was im Netz über das eigene Unternehmen zu finden ist.

Fünf Begriffe reichen, um das Programm zu verstehen:

| Begriff | Bedeutung | Beispiel |
| --- | --- | --- |
| **Entity** | Ein Punkt auf der Karte | `example.com`, eine IP, eine E-Mail |
| **Transform** | Die Suche, die von einem Punkt ausgeht und weitere findet | Von der Domain zu ihren IPs |
| **Link** | Die Linie zwischen zwei Punkten | Diese Domain nutzt diese IP |
| **Pivot** | Neu ansetzen bei einem gerade gefundenen Punkt | Von der IP zu den anderen Websites dort |
| **Machine** | Mehrere Transforms hintereinander | Footprint L1 auf einer Domain |

![Maltego fragt die Quellen ab und zeichnet die Verbindungen](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IE1hbHRlZ28gfCDDlmZmZW50bGljaGUgUXVlbGxlbiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBHaWIgZWluZSBEb21haW4gZWluJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFRyYW5zZm9ybTogV2FzIHdlacOfdCBkdT8mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgSVAsIEUtTWFpbCwgU3ViZG9tYWlucyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBWZXJiaW5kdW5nc2thcnRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBpdm90IGF1ZiBlaW5lbiBuZXVlbiBQdW5rdCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNzYuNTg4NyIgeT0iMTE0IiB3aWR0aD0iMjI4LjE1NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEdpYiBlaW5lIERvbWFpbiBlaW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIyNC4wNTQiIHk9IjE4NyIgd2lkdGg9IjI5MC41NTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm06IFdhcyB3ZWnDn3QgZHU/PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzkuNjU1IiB5PSIyNjAiIHdpZHRoPSIyNTkuMzU3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gSVAsIEUtTWFpbCwgU3ViZG9tYWluczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwOSIgeDI9IjI4NCIgeTI9IjMwOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODQuNjc3OSIgeT0iMzMzIiB3aWR0aD0iMjExLjk3OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFZlcmJpbmR1bmdza2FydGU8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM4MiIgeDI9IjEwNS4zMzMiIHkyPSIzODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQxLjM0MjkiIHk9IjQwNiIgd2lkdGg9IjI5OC42NDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQaXZvdCBhdWYgZWluZW4gbmV1ZW4gUHVua3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0NTUiIHgyPSIyNzYiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk1hbHRlZ288L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7DlmZmZW50bGljaGU8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UXVlbGxlbjwvdGV4dD4KPC9zdmc+Cg==)

## Ist Maltego kostenlos? Pläne und Preise

Ja, es gibt einen kostenlosen Plan ohne Ablaufdatum. Er heißt **Basic** und umfasst die Community Edition, oft als Maltego CE abgekürzt. Das sind die Preise, wie sie am 1. Januar 2027 auf der offiziellen Website standen:

| Plan | Preis | Credits pro Monat |
| --- | --- | --- |
| Basic | 0 Euro | 200 |
| Basic+ | 0 Euro, mit der E-Mail-Adresse einer Behörde oder Organisation | 1.000 |
| Entry | 3.000 Euro pro Jahr | 10.000 |
| Professional | 7.500 Euro pro Jahr | 20.000 oder 40.000 |
| Enterprise | Auf Anfrage | Nach Absprache |

Die kostenlose Version hat zwei Grenzen, die du schnell merkst: **24 Ergebnisse pro Transform** und **10.000 Entities pro Graph**. Mit den Credits bezahlst du Daten, die Maltego verkauft; nicht genutzte Credits verfallen zum Monatsende.

In alten Anleitungen findest du noch die Namen Classic und XL: Sie stehen heute nicht mehr auf der Preisseite. Wenn du den kostenlosen Plan beruflich brauchst, prüfe vorher die Bedingungen auf der Website.

### Maltego Lizenzschlüssel, Keygen und Crack

Für den kostenlosen Plan brauchst du keinen Lizenzschlüssel: Du meldest dich mit einem Konto an, der **Maltego ID**. „Keygens“ und „Cracks“ sind Programme von Unbekannten, die du auf deinem PC ausführst, also der klassische Weg zu Malware. Außerdem laufen die Suchen über die Server von Maltego und anderen Anbietern. Ein verändertes Programm liefert dir daher keine kostenpflichtigen Daten.

## Maltego Download und Installation

Lade es nur von **maltego.com** herunter. Du brauchst Java in 64 Bit, Version 8, 11 oder 17, und mindestens 8 GB RAM.

| System | Was du wählst |
| --- | --- |
| Windows | Die EXE-Datei mit enthaltenem Java, falls du noch kein Java hast |
| Mac | Die DMG-Datei, in den Ordner Programme ziehen |
| Linux | Das Paket DEB, RPM oder ZIP |
| Kali Linux | Das Paket `maltego`, mit `apt` |

Auf Kali:

```bash
sudo apt update
sudo apt install maltego
```

Auf Ubuntu und Debian lädst du das DEB herunter und setzt im selben Ordner seinen Dateinamen anstelle des Beispielnamens ein:

```bash
sudo apt install ./Maltego.deb
```

Beim ersten Start wählst du **Maltego ID**, dann **Online Activation** und **Browser Login**. Melde dich im Browser an und kehre zum Programm zurück.

## Maltego benutzen: die erste Suche

1. Öffne einen neuen Graphen.
2. Zieh eine Entity **Domain** auf das Blatt und schreib die Domain hinein: deine eigene oder eine, für die du eine Erlaubnis hast.
3. Rechtsklick: Es erscheint die Liste der Transforms, die zu einer Domain passen.
4. Starte zuerst die Transforms zum DNS: Sie finden Namen, Mailserver und IP-Adressen.
5. Wähle ein interessantes Ergebnis und fang dort wieder an. Das ist der Pivot.

Starte immer nur eine Transform. Mit „alle auf einmal“ verbrauchst du Credits und füllst den Graphen mit Daten, die du nicht angefragt hast.

### Machines: eine fertige Suche

Eine Machine führt mehrere Schritte allein aus. Klick auf **Run Machine**, wähle eine aus, gib die Domain ein und klick auf **Finish**. Diese sind schon enthalten und kostenlos:

| Machine | Wann du sie nutzt |
| --- | --- |
| Footprint L1 | Erster Blick auf eine Domain |
| Footprint L2 und L3 | Breitere Suche, mit mehr Ergebnissen zum Aufräumen |
| Footprint XXL | Firmen mit vielen Domains |
| Company Stalker | E-Mails zu einer Domain |
| Person - Email Address | E-Mail-Adresse einer Person |

Fang mit L1 an. Die anderen erweitern die Suche und damit auch die Fehler.

## Maltego OSINT: drei nützliche Suchen in einem Penetrationstest

Die Beispiele nutzen `example.com`. Wende dieselben Schritte nur auf den Umfang an, der in deinem Auftrag steht.

### Von der Domain zu vergessenen Servern

Das ist die Suche, die am meisten bringt. Starte bei der Domain, finde die Subdomains und schau dir die Namen an: `old`, `dev`, `staging` und `vpn` deuten oft auf Rechner hin, die niemand mehr pflegt.

Eine ausgezeichnete Quelle sind die **HTTPS-Zertifikate**: Jedes öffentliche Zertifikat landet in einem für alle offenen Register, mit den Namen der Websites. Du kannst es auch ohne Maltego lesen:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

Von den gefundenen IP-Adressen geht es weiter zu [Shodan](/de/artikel/shodan/). Dort siehst du Ports und Dienste, die andere schon gesehen haben, ohne dass du den Server berührst.

### Von der E-Mail zur Person

Von einer Firmenadresse kommst du zum Namen, zu öffentlichen Profilen und zum E-Mail-Schema, zum Beispiel Vorname.Nachname. Das Schema hilft, die Benutzerliste für einen autorisierten Passwort-Test vorzubereiten.

Taucht die E-Mail in einem Datenleck auf, hast du einen **Hinweis, kein Passwort**. Du musst prüfen, was in diesem Leck steckt. Ist ein Hash dabei, testest du ihn offline mit [Hashcat](/de/artikel/hashcat/). Ist nur die E-Mail da, weißt du lediglich, dass dieses Konto existierte.

### Von der IP zu anderen Websites

Von der IP kommst du zum Netz und zu anderen dort gehosteten Websites. Achte auf **Shared Hosting**: Auf derselben Adresse können hunderte Websites anderer Leute liegen. Nahe beieinander zu sein heißt nicht, zur selben Firma zu gehören.

## Ein Ergebnis prüfen, bevor du ihm glaubst

Eine Linie im Graphen sagt: „Eine Quelle hat diese beiden Angaben verbunden“. Sie sagt nicht, dass es heute noch stimmt. Bevor du es in einen Bericht schreibst, stell dir drei Fragen: Aus welcher Quelle stammt es, wie alt ist es, und bestätigt es eine zweite Quelle?

Für eine Domain reichen drei Befehle. Die ersten beiden fragen öffentliche Dienste ab. Der dritte **kontaktiert den Server wirklich**, dafür brauchst du die Erlaubnis:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Daten von theHarvester in Maltego importieren

theHarvester sammelt E-Mails und Subdomains schneller, Maltego zeigt sie besser. Nutze beides zusammen. Sammle zuerst und speichere als JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Speichere dann dieses Skript als `harvest_to_csv.py`. Es erstellt eine Tabelle mit der Domain in der ersten Spalte und dem Gefundenen in der zweiten:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Mit einer Testdatei sieht das Ergebnis so aus:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

Öffne in Maltego den Reiter **Import | Export**, wähle **Import a 3rd Party Table** und gib an, was jede Spalte enthält. Das Programm zeichnet die Linien danach selbst.

## Eine Transform in Python erstellen

Wenn du eine eigene Quelle hast, etwa ein internes Inventar, kannst du sie anbinden. Viele Anleitungen nennen noch `maltego-trx`, aber dieses Projekt wurde im Juli 2026 archiviert. Das aktuelle heißt **maltego-transforms** und braucht Python 3.11 oder neuer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Dieses `project.py` nimmt eine Domain und gibt ihre IP-Adressen zurück:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Starte es und prüfe in einem zweiten Terminal, ob die Transform da ist:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

Im Labor hat die Funktion für die Domain `localhost` die Adresse `127.0.0.1` zurückgegeben. Um sie im Programm zu nutzen, trägst du in Maltego die Adresse des lokalen Servers ein, die mit `/seed` endet. Lass den Server nur auf deinem PC laufen: Wer ihn erreicht, kann deine Quelle nutzen.

## Hinterlässt Maltego Spuren?

Normalerweise bemerkt das Ziel nichts, weil Maltego externe Quellen abfragt. Es gibt aber zwei Ausnahmen:

- **Manche Transforms kontaktieren die Website**, zum Beispiel die, die eine Kopie oder einen Screenshot machen.
- **Der Datenanbieter weiß, wonach du gesucht hast**, mit welchem Konto und wann.

Bei einem Kunden nutzt du getrennte Konten und Schlüssel, liest vor dem Start die Beschreibung der Transform und löschst am Ende Graphen und Schlüssel. Denk auch daran, dass du Daten echter Menschen sammelst: In Europa gilt die DSGVO, auch wenn die Information öffentlich ist.

## So schützt du dich: weniger Treffer über dich

- **Mach die Suche für deine eigene Domain** ein paar Mal im Jahr und vergleiche die Karten.
- **Schalte alte Subdomains ab** und entferne auch den DNS-Eintrag.
- **Setze keine internen Namen in Zertifikate**: Sie landen in einem öffentlichen Register.
- **Prüfe Firmen-E-Mails in Datenlecks** und ändere die betroffenen Passwörter.
- **Entferne technische Details** aus Stellenanzeigen, Profilen und veröffentlichten Dokumenten. Angaben zu Autor und Software in Dateien findest du mit FOCA.

## Welche Alternativen gibt es zu Maltego?

Es gibt mehrere Alternativen, je nachdem, was du brauchst.

| Programm | Richtige Wahl, wenn |
| --- | --- |
| theHarvester | Du schnell E-Mails und Subdomains finden willst |
| [SpiderFoot](/de/artikel/spiderfoot/) | Du viele Prüfungen automatisch laufen lassen willst |
| Recon-ng | Du im Terminal arbeitest und dieselben Schritte wiederholen willst |
| Maltego | Du die Verbindungen verstehen und zeigen musst |

Alle sind kostenlos nutzbar, zumindest in einer Version. Ein praktischer Weg: mit einem der ersten drei sammeln, mit Maltego ordnen und von Hand prüfen.

## Häufige Probleme

| Problem | Wahrscheinliche Ursache | Lösung |
| --- | --- | --- |
| Maltego startet nicht | Java fehlt oder hat die falsche Version | Installiere Java 17 in 64 Bit oder das Windows-Paket mit enthaltenem Java |
| Null Ergebnisse | Ein Schlüssel fehlt oder die Credits sind aufgebraucht | Prüfe die Einstellungen der Transform und dein Konto |
| Immer 24 Ergebnisse | Das ist die Grenze der kostenlosen Version | Starte mit einem genaueren Datenpunkt |
| Graph unlesbar | Zu viele Punkte | Lösche die Punkte ohne Verbindungen und teile auf mehrere Dateien auf |

## Häufig gestellte Fragen

**Ist Maltego sicher und zuverlässig?** Das offizielle Programm ja, wenn du es von der Website lädst. Die Ergebnisse musst du dagegen prüfen, denn sie hängen von den Quellen ab.

**Ist Maltego legal?** Ja. Entscheidend ist, wie du es nutzt: Daten über eine Person ohne triftigen Grund zu sammeln kann die Privatsphäre verletzen, und der Versuch, sich ohne Erlaubnis in gefundene Systeme einzuloggen, ist eine Straftat.

**Kann man Maltego online nutzen?** Ja, es gibt eine Version von Maltego Graph für den Browser. In deinem Konto siehst du, ob dein Plan sie enthält.

**Scannt Maltego Ports?** Nein, das ist nicht seine Aufgabe. Es kann dir Daten zeigen, die andere schon gesammelt haben, etwa die von Shodan. Für einen Scan nutze Nmap.

## Quellen

- [Maltego Docs: Grenzen der Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: Installation, Anforderungen und Aktivierung](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machines und Import von Tabellen](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
