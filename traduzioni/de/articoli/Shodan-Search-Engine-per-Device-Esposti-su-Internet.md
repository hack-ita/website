---
title: "Shodan: Was es ist, wie es funktioniert und wie du es nutzt"
description: "Shodan findet Webcams, Server und Datenbanken im Internet. Praxisleitfaden: Gratis-Konto, Filter, Dorks, API-Suche per IP und wie du deine Daten entfernst."
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan ist die Suchmaschine für Geräte im Internet: Sie zeigt dir, welche Ports offen sind und was antwortet.** Hier lernst du, es von Grund auf zu nutzen: kostenloses Konto, Filter, fertige Dorks und Kommandozeile. Danach siehst du, wie man es bei einem Penetrationstest einsetzt und wie du deine eigenen Rechner aus der Sicht von Shodan entfernst.

## Was ist Shodan und wozu dient es?

Google sucht Webseiten. Shodan sucht **Geräte und Dienste**: Server, Router, Kameras, Drucker, Datenbanken, industrielle Steuerungssysteme. Es verbindet sich mit jeder Adresse im Internet, probiert die gängigsten Ports aus und speichert die Antwort. Diese Antwort heißt **Banner**: Meist enthält sie den Namen des Programms, die Version und einige Einstellungen.

Angreifer nutzen es, um ein schwaches Ziel zu finden, ohne ihm ein einziges Paket zu schicken. Verteidiger nutzen es, um herauszufinden, was sie offen gelassen haben, bevor andere es tun.

## Wie Shodan funktioniert

![Shodan sammelt vorab die Antworten, du suchst im Archiv](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtHZXLDpHQgfCBTaG9kYW4gfCBEdSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBUZXN0ZXQgZGllIGfDpG5naWdzdGVuIFBvcnRzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEFudHdvcnRldCBtaXQgZGVtIEJhbm5lciZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTdWNoc3QgbWl0IGVpbmVtIEZpbHRlciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBFcmjDpGx0c3QgZGllIGJlcmVpdHMgZ2VzYW1tZWx0ZW4gRGF0ZW4mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQxLjM0MjkiIHk9Ijg5IiB3aWR0aD0iMjk4LjY0OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFRlc3RldCBkaWUgZ8OkbmdpZ3N0ZW4gUG9ydHM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEzOCIgeDI9IjEwNS4zMzMiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ2LjM1MDUiIHk9IjE2MiIgd2lkdGg9IjI4OC42MzIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBBbnR3b3J0ZXQgbWl0IGRlbSBCYW5uZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyMTEiIHgyPSIyNzYiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzOC4zMDciIHk9IjIzNSIgd2lkdGg9IjI2Mi4wNTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBTdWNoc3QgbWl0IGVpbmVtIEZpbHRlcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjU2Ljc5NiIgeT0iMzA4IiB3aWR0aD0iMjI1LjA3NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEVyaMOkbHRzdCBkaWUgYmVyZWl0czwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmdlc2FtbWVsdGVuIERhdGVuPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODAiIHgyPSI0NTQuNjY3IiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5HZXLDpHQ8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNob2RhbjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkR1PC90ZXh0Pgo8L3N2Zz4K)

Wenn du suchst, liest du also ein Archiv: Das Gerät selbst sieht deine Adresse nicht. Das Archiv hat aber ein Datum. Shodan erfasst das Internet mindestens einmal pro Woche neu, und die Suche zeigt die letzten **30 Tage**: Ein Port kann inzwischen schon wieder geschlossen sein.

## Ist Shodan kostenlos? Was es kostet und wie die Credits funktionieren

Ja, für den Einstieg reicht ein kostenloses Konto. Begrenzt wird es durch die **Such-Credits**: Einen verbrauchst du, wenn du einen Filter benutzt oder die zweite Seite öffnest. Ein Credit entspricht 100 Ergebnissen und wird zu Monatsbeginn erneuert.

| Was du nutzt | Was du brauchst |
| --- | --- |
| Suche mit einem Wort, erste Seite | Kostenloses Konto, keine Credits |
| InternetDB (Ports und CVEs einer IP) | Nichts, nicht einmal ein Konto |
| Filter, weitere Seiten, Download | Such-Credits |
| Erneuter Scan einer IP | Scan-Credits, einer pro IP |
| Filter `vuln` | Tarif, der ihn enthält, oder Uni-Konto |

Die **Membership** zahlst du einmal, 49 Dollar, und bekommst 100 Credits im Monat: Zum Lernen ist das die vernünftigste Wahl. Früher wurde sie mehrmals für ein paar Dollar verkauft, auch zum Black Friday. Mit einer Uni-E-Mail kannst du das akademische Upgrade kostenlos beantragen. Die Preise ändern sich: Schau vor dem Bezahlen auf der offiziellen Seite nach.

## Shodan benutzen: die erste Suche

1. Registriere dich auf **shodan.io** und melde dich an.
2. Gib den Namen eines Produkts ein, zum Beispiel `nginx`, und schau dir die Ergebnisse an.
3. Füge einen Filter hinzu: `nginx country:DE` zeigt nur Deutschland.
4. Öffne eine IP: Du findest Ports, Banner, Zertifikat und das Datum der letzten Abfrage.
5. Nutze die Spalte links, um die häufigsten Länder, Ports und Organisationen zu sehen.

Vier Regeln reichen für fast alles:

- Ein Filter wird so geschrieben: `filter:wert`, **ohne Leerzeichen** nach dem Doppelpunkt.
- Enthält der Wert Leerzeichen, brauchst du Anführungszeichen: `org:"Acme Corporation"`.
- Bei mehreren Filtern müssen alle zutreffen.
- Das Minuszeichen davor schließt aus: `-country:US`.

Der Filter `country:DE` sucht nach Deutschland, `city:` nach einer Stadt. Der Standort wird aus der IP-Adresse geschätzt und kann deshalb falsch sein.

### Karten, Bilder und Browser-Erweiterung

Neben der Suche auf shodan.io gibt es drei weitere Wege:

- **Shodan Maps** (`maps.shodan.io`) zeigt die Ergebnisse auf der Karte: nützlich, um zu sehen, wo ein Problem gehäuft auftritt.
- **Shodan Images** (`images.shodan.io`) zeigt nur die gesammelten Screenshots.
- Die **offizielle Erweiterung** für Chrome und Firefox zeigt dir IP, Land und offene Ports der Seite, die du gerade besuchst.

Zum Start musst du kein Programm herunterladen: Die Website oder der Client für die Kommandozeile reichen. Misstrau Apps, die dich nach dem API-Key fragen.

### Shodan herunterladen: Apps, APK und Android

Zum Suchen musst du nichts herunterladen: shodan.io funktioniert auch im Browser des Handys. Auf dem Computer kannst du den offiziellen Client mit Python installieren, wie weiter unten erklärt.

Die **APKs**, die außerhalb der offiziellen Stores kursieren, sind ein Risiko: Eine App, die deinen API-Key verlangt, kann deine Credits verbrauchen, und du weißt nicht, was sie sonst noch macht. Wenn du schnell vom Handy aus zugreifen willst, lege shodan.io auf den Startbildschirm.

## Shodan-Filter: die Tabelle zum Nachschlagen

| Filter | Beispiel | Was er findet |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Alles, was in deinem Netz antwortet |
| `org` und `asn` | `org:"Acme Corporation"` | Adressen eines Unternehmens oder Providers |
| `hostname` | `hostname:example.com` | Rechner mit diesem DNS-Namen |
| `port` | `port:3389` | Ein bestimmter Port |
| `product` und `version` | `product:nginx version:1.18.0` | Programm und Version |
| `http.title` | `http.title:"Index of /"` | Titel der Seite |
| `http.html` | `http.html:"admin login"` | Text im Inneren der Seite |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Seiten mit demselben Icon |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Zertifikate, die für diesen Namen ausgestellt wurden |
| `has_screenshot` | `has_screenshot:true` | Dienste, von denen es ein Bild gibt |
| `after` und `before` | `after:01/12/2026` | Datum der Abfrage, Tag/Monat/Jahr |
| `hash` | `port:23 -hash:0` | Mit dem Minus entfernst du leere Antworten |

## Shodan-Dorks: die Suchen, die offene Dienste finden

Ein **Dork** ist eine fertige Suche für einen bestimmten Fall. Diese hier finden Dienste, die ohne Passwort antworten oder zu viel zeigen. Bei der Reconnaissance eines Penetrationstests hängst du immer `net:` oder `org:` an, mit dem in der Beauftragung festgelegten Scope.

| Was offen ist | Dork | Warum das schlimm ist |
| --- | --- | --- |
| VNC-Desktop ohne Passwort | `"authentication disabled" "RFB 003.008"` | Jeder sieht und bedient den Bildschirm |
| MongoDB ohne Passwort | `"MongoDB Server Information" port:27017 -authentication` | Daten lesbar und löschbar |
| Docker-API | `"Docker Containers:" port:2375` | Man kann den Server steuern |
| Windows-Freigaben | `"Authentication: disabled" port:445` | Dateien für alle offen |
| Anonymes FTP | `"220" "230 Login successful." port:21` | Dateien herunterladbar, manchmal veränderbar |
| Android-Debugging | `"Android Debug Bridge" "Device" port:5555` | Befehle auf dem Handy oder Fernseher |
| Jenkins ohne Login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Code und Zugangsdaten der Projekte |
| Siemens-Industriesteuerungen | `"Siemens, SIMATIC" port:161` | Eine Steuerung im Internet |

Ein Treffer beweist die Lücke noch nicht. Manche sind **Honeypots**, also Fallen, die eigens aufgestellt wurden, um Angreifer zu beobachten, und andere sind längst gepatcht. Für einzelne Dienste helfen dir die Anleitungen zu [RDP](/de/artikel/rdp/), MongoDB und Elasticsearch.

## Shodan Webcam und Kamera: offene Überwachungskameras finden

Kameras landen bei Shodan, weil der Router sie von außen erreichbar macht, oft mit dem Werkspasswort. Diese Suchen erkennen die Modelle am Banner:

| Was gesucht wird | Suche |
| --- | --- |
| RTSP-Videostreams mit gespeichertem Bild | `port:554 has_screenshot:true` |
| Handys, die als Kamera dienen | `"Server: IP Webcam Server" "200 OK"` |
| Das Programm Yawcam für PCs | `"Server: yawcam" "Mime-Type: text/html"` |

**Eine Kamera zu finden, erlaubt dir nicht, sie zu öffnen.** Ein Passwort an einer fremden Anlage auszuprobieren kann eine Straftat sein, auch wenn das Passwort „admin“ lautet. Um deine eigene Installation zu prüfen, suche nach deiner öffentlichen IP und schau, ob Port 554 oder die Anmeldeseite auftaucht. Wie dieses Protokoll funktioniert, erklärt der Leitfaden zu Port 554 RTSP.

## Eine IP kostenlos mit InternetDB suchen

InternetDB ist der Shodan-Dienst für schnelle Antworten. Du brauchst weder Konto noch Schlüssel:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` sind die Ports, die offen vorgefunden wurden, `vulns` die CVEs zur gefundenen Version. Praktisch, um eine lange Liste von IPs vor den echten Tests zu sortieren.

## Shodan über die Kommandozeile

Der **API-Key** (dein persönlicher Schlüssel, um Shodan aus einem Programm zu nutzen) steht auf der Seite deines Kontos. Trag ihn in die Variable `SHODAN_API_KEY` ein und speichere ihn nie in einem öffentlichen Repository.

```bash
# Separate Umgebung und offizieller Client
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Speichere den Schlüssel auf dem Computer
shodan init "$SHODAN_API_KEY"
# Verbleibende Credits
shodan info
```

> Wenn `No module named 'pkg_resources'` erscheint, fehlt setuptools: Der Client 1.31.0 braucht es, aber neuere Python-Versionen installieren es nicht mehr von allein. Deshalb ist es schon im Befehl oben enthalten.

Die Befehle, mit denen du anfangen solltest:

```bash
# Wie viele Ergebnisse es gibt, ohne sie herunterzuladen
shodan count port:3389 country:DE
# Alles, was Shodan über eine IP weiß
shodan host 203.0.113.10
# Auch die früheren Abfragen
shodan host --history 203.0.113.10
```

`count` verbraucht keine Credits: Fang damit an und grenze die Suche ein, bis die Zahl überschaubar ist. `--history` reicht bis 90 Tage zurück.

### Ergebnisse herunterladen, ohne Credits zu verschwenden

Lade einmal herunter und arbeite dann mit der Datei. `parse` und `convert` lesen von deiner Festplatte und kosten nichts.

```bash
# Einmal herunterladen (100 Ergebnisse = 1 Credit)
shodan download --limit 500 acme net:203.0.113.0/24
# Danach die Datei beliebig oft filtern, kostenlos
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Excel-Tabelle für den Bericht
shodan convert acme.json.gz xlsx
```

## Shodan bei einem Penetrationstest: vom Firmennamen zu den Zielen

Angenommen, du hast nur eine Domain und eine unterschriebene Beauftragung. Der Ablauf sieht so aus:

1. **Finde die Rechner.** Starte bei Domain, Zertifikaten und Netz des Unternehmens.
2. **Betrachte das Gesamtbild.** Ungewöhnliche Ports und Produkte tauchen in den Statistiken auf.
3. **Suche, was niemand mehr auf dem Schirm hat**: Testserver, Panels, alte VPNs.
4. **Bestätige** mit einem eigenen Scan: Shodan kann um Tage hinterherhinken.
5. **Prüfe die Lücke** nur an bestätigten Zielen, die im Auftrag enthalten sind.

```bash
# Subdomains und DNS-Einträge, mit den Details der IPs
shodan domain --details example.com
# Häufigste Ports, Produkte und CVEs im Netz
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Wenn `stats` nur wenige Rechner zeigt, erweitere die Suche mit Amass, das Subdomains in vielen anderen Quellen sucht.

### Den Server hinter einem CDN finden

Ein CDN, zum Beispiel Cloudflare, verbirgt die echte Adresse der Seite. Oft antwortet der Server aber trotzdem allen mit demselben Zertifikat oder demselben Icon. Im ersten Fall genügt `ssl.cert.subject.cn:example.com`. Im zweiten brauchst du die Zahl, die Shodan aus dem Icon berechnet:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Speichere das Skript als `favicon_hash.py` und verwende die Zahl im Filter `http.favicon.hash`. Eine IP, die nicht zum CDN gehört, ist ein Kandidat. Antwortet sie wirklich, kann ein Angreifer die Web-Firewall umgehen: Die Abwehr besteht darin, Verkehr nur von den Adressen des CDN anzunehmen.

### Bestätigen mit Nmap und Nuclei

```bash
# Gefundene Adressen mit Nmap bestätigen
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

Ab hier gehen die Pakete von dir aus und tauchen in den Logs auf. [Nmap](/de/artikel/nmap/) sagt dir, ob der Port noch offen ist, Nuclei prüft bekannte Lücken. Nmap kann auch nur das Archiv von Shodan abfragen, ohne das Ziel anzufassen:

```bash
# Shodan-Daten abfragen, ohne Pakete an das Ziel zu senden
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Achtung bei den **CVEs** (die Nummern, mit denen Lücken gekennzeichnet werden). Shodan leitet sie fast immer aus der Version ab und markiert sie als nicht geprüft. Eine Linux-Distribution kann den Fehler korrigiert haben, ohne die Versionsnummer zu ändern: Schreib im Bericht nur, was du bestätigt hast.

## Die Shodan-API mit Python nutzen

Dieses Skript listet die Dienste deines Netzes auf und stoppt nach den ersten 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` blättert selbstständig zur nächsten Seite und verbraucht einen Credit pro 100 Ergebnisse: Die Grenze im Code verhindert, dass du sie aus Versehen aufbrauchst. Bei vielen einzelnen Adressen lohnt sich InternetDB.

## Shodan-Alternativen

| Dienst | Wann du ihn wählst |
| --- | --- |
| Censys | Zertifikate und Hosts im Detail |
| ZoomEye | Zweite Meinung, mit guter Abdeckung in Asien |
| FOFA | Suche nach Panels und Webanwendungen |
| InternetDB | Schnelle, kostenlose Prüfung vieler IPs |

Jeder Dienst schaut zu anderen Zeitpunkten ins Internet. Bei einem wichtigen Auftrag nutze mindestens zwei: Was bei einem fehlt, findet sich oft beim anderen.

### Censys oder Shodan: welches nehmen?

Starte mit **Shodan**, wenn du nach Geräten, Kameras und Industrieanlagen suchst oder fertige Dorks willst: Es hat mehr öffentliche Beispiele und einen einfachen Client. Starte mit **Censys**, wenn du mit Zertifikaten arbeitest oder alle Rechner rekonstruieren willst, die zu einer Domain gehören.

## Deine Geräte aus Shodan entfernen

Die IP-Adressen von Shodan zu sperren reicht nicht: Die anderen sehen dich weiterhin. Wichtig ist, alles zu schließen, was du nicht brauchst.

| Was du findest | Was du tust |
| --- | --- |
| Remote-Desktop, SSH, Admin-Panels | Zugriff nur über VPN, mit zweitem Faktor |
| Datenbanken und Docker-API | Nur lokal oder im internen Netz lauschen, Zugriff mit Passwort |
| Kameras, NAS, Drucker | Portweiterleitung am Router entfernen und UPnP (automatische Freigaben) ausschalten |
| Seite hinter CDN | Die Firewall akzeptiert nur Adressen des CDN |
| Alte Version | Aktualisieren: Die Version im Banner zu verbergen schließt die Lücke nicht |

Nachdem du das behoben hast, beantragst du eine neue Abfrage, die einen Scan-Credit pro IP kostet:

```bash
# Neue Abfrage anfordern, nachdem du den Port geschlossen hast
shodan scan submit 203.0.113.10
```

Wenn du keine Credits hast, warte auf den nächsten Crawl. Ein geschlossener Dienst verschwindet spätestens nach 30 Tagen aus der Suche.

### Shodan Monitor: Benachrichtigung, wenn sich ein Port öffnet

Shodan Monitor beobachtet deine Netze und schreibt dir, wenn sich etwas ändert. Mit der Membership deckst du 16 IP-Adressen ab.

```bash
# Erstelle die Benachrichtigung für dein Netz und zeige ihre ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Nützliche Meldungen: neuer Dienst, offene Datenbank, Lücke, abgelaufenes Zertifikat
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Dasselbe, ausgehend von der Domain
shodan alert domain example.com
```

Statt `ALERT_ID` setzt du die ID ein, den `alert list` anzeigt. Die wichtigste Meldung ist `new_service`: Sie meldet jeden Port, der vorher nicht da war. Füg auch die Domain hinzu, denn ein Rechner, der in der Cloud läuft, kann außerhalb deines Netzes stehen.

## Ist Shodan legal?

**Ja: Auf Shodan zu suchen ist legal**, weil du bereits gesammelte Daten liest. Es ändert sich alles, wenn du dich mit dem Gerät verbindest.

| Was du tust | Ist das erlaubt? |
| --- | --- |
| Suchen und Ergebnisse lesen | Ja |
| Deine eigenen IPs prüfen oder die eines Kunden mit dessen Erlaubnis | Ja |
| Sich ohne Passwort bei einem fremden Dienst anmelden | Nicht ohne Erlaubnis: § 202a StGB (Strafgesetzbuch) bestraft den Zugang zu besonders gesicherten Daten, und ein offener Dienst ist trotzdem keine Einladung |
| Das Werkspasswort ausprobieren | Nein, dieselbe Regel gilt |

Wenn du zufällig einen gefährlichen offenen Dienst findest, öffne ihn nicht: Informiere den Betreiber oder das BSI mit IP, Port und Datum.

## Häufige Fragen zu Shodan

### Kann Shodan meinen Standort oder meinen Heim-PC finden?

Den genauen Standort nicht: Bei einer IP zeigt es Land und Stadt, also eine Schätzung. Von deinem Heim-PC sieht es nur den Router, also die öffentliche Adresse. Ein PC hinter dem Router taucht nur auf, wenn jemand einen Port zu ihm geöffnet hat.

### Wie oft aktualisiert sich Shodan?

Mindestens einmal pro Woche. Netze, die du mit Shodan Monitor beobachtest, werden mehrmals am Tag neu abgefragt.

### Warum liefert ein Filter keine Ergebnisse?

Meist steht ein Leerzeichen nach dem Doppelpunkt, die Anführungszeichen fehlen, oder der Filter ist in deinem Tarif nicht enthalten, wie `vuln`.

### Was bedeutet der Name Shodan?

Er kommt von SHODAN, der feindseligen künstlichen Intelligenz aus dem Videospiel System Shock. Im japanischen Kampfsport bezeichnet shodan den ersten Dan des schwarzen Gürtels, mit der Suchmaschine hat das aber nichts zu tun.

### Sind Shodan und Google dasselbe?

Nein. Google liest den Inhalt von Seiten, Shodan liest die Antwort von Diensten, auch solcher ohne eigene Webseite.

## Quellen

- [Shodan Help Center: Suchsyntax, Credits, Crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: Netzwerküberwachung, Zeiträume, Schwachstellen](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: Property-Hashes und Favicon](https://help.shodan.io/mastery/property-hashes)
