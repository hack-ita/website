---
title: "Deep Web: Zugang und Unterschied zum Darknet erklärt"
description: "Deep Web erklärt: was es ist, wie du reinkommst und welche Suchmaschinen taugen. Dazu der Unterschied zum Dark Web und Wege, um versteckte Seiten zu finden."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
Das **Deep Web** ist alles, was online steht, aber bei Google nicht auftaucht: dein Postfach, das Online-Banking, die Krankenakten, Archive mit eigener Suche. Du bist jeden Tag drin, meist mit einem ganz normalen Browser und nach dem Login. Das **Dark Web** (Darknet) ist etwas anderes: ein kleiner Teil, der absichtlich versteckt ist und sich nur mit Programmen wie Tor öffnen lässt. Hier erfährst du den Unterschied, wie du ins Deep Web kommst, welche Suchmaschinen sich lohnen und wie ein ethischer Hacker Seiten findet, von denen eine Firma dachte, sie seien unsichtbar.

## Deep Web: Was ist das und was steckt drin?

Eine Suchmaschine arbeitet in drei Schritten: Sie findet eine Seite, liest sie und nimmt sie in ihren Index auf, also in die Liste, aus der sie ihre Ergebnisse holt. Fehlt einer dieser Schritte, existiert die Seite zwar, taucht aber in keiner Suche auf. Dann ist sie im Deep Web.

Die Gründe sind ziemlich gewöhnlich:

| Warum die Seite draußen bleibt | Beispiel |
| --- | --- |
| Login nötig | E-Mail, Online-Banking, Kundenbereich, private Chats |
| Die Seite entsteht erst nach einer Suche | Fahrpläne, Katalog einer Bibliothek |
| Abo nötig | Bezahlartikel, wissenschaftliche Fachzeitschriften |
| Der Betreiber will sie nicht zeigen | Seiten mit der Regel `noindex` |
| Niemand hat sie verlinkt | Eine Datei, die hochgeladen und auf dem Server vergessen wurde |

Die ersten vier Zeilen sind Absicht. Die letzte ist oft ein Fehler, und genau die interessiert alle, die [OSINT](/de/artikel/maltego/) (Informationsbeschaffung aus offenen Quellen) oder Penetrationstests machen.

> „Bei Google nicht zu finden“ heißt nicht „geschützt“. Öffnet sich eine Seite ohne Login, kann jeder mit der Adresse sie lesen.

## Unterschied Deep Web, Darknet und Surface Web

| Merkmal | Surface Web | Deep Web | Dark Web |
| --- | --- | --- | --- |
| Was ist das? | Die Seiten, die du mit Google findest | Die Seiten außerhalb des Index | Ein kleiner, absichtlich versteckter Teil |
| Wie öffnest du es? | Normaler Browser | Normaler Browser, meist mit Login | Tor Browser oder ähnliche Programme |
| Adressen | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Beispiel | Eine Online-Zeitung | Dein Postfach | Ein Forum, das nur über Tor erreichbar ist |
| Legal? | Ja | Ja | Reingehen ja, Drogen oder gestohlene Daten kaufen nein |

Das ganze Dark Web liegt außerhalb von Google und gehört deshalb zum Deep Web. Umgekehrt stimmt es nicht: Dein Postfach ist Deep Web, hat aber mit dem Dark Web nichts zu tun. Zum versteckten Teil gibt es den Leitfaden zum [Dark Web](/de/artikel/darknet/).

### Stimmt es, dass das Deep Web 90 % des Internets ausmacht?

Das weiß niemand genau. Die Zahl taucht immer zusammen mit dem Eisbergbild auf, und fast alle Schätzungen gehen auf eine Studie von Michael Bergman aus dem Jahr 2001 zurück, als das Web noch ganz anders aussah. Dass der nicht indexierte Teil viel größer ist, ist plausibel. Eine genaue, aktuelle Zahl gibt es aber nicht.

## Deep-Web-Zugang: Wie komme ich rein?

Mit dem normalen Browser, meistens mit Login. Je nachdem, was du suchst, gehst du so vor:

1. Für deine eigenen Daten öffnest du die Seite und loggst dich ein: Postfach, Bank, die elektronische Patientenakte (ePA).
2. Für Dokumente und Forschung nimmst du die spezialisierten Suchmaschinen aus dem nächsten Abschnitt.
3. Für eine gelöschte Seite suchst du die Kopie in der Wayback Machine.
4. Für ein öffentliches Archiv gehst du auf die Seite und nutzt deren Suchfeld: Google sieht das Feld, aber nicht alle Treffer.

Für keinen dieser Schritte brauchst du ein Spezialprogramm.

### Brauche ich Tor?

Nein. Der Tor Browser ist für `.onion`-Seiten da, also fürs Dark Web. Er ist eine Firefox-Version, die den Datenverkehr über viele Rechner von Freiwilligen leitet. Wer damit seine Mails liest, kommt an keinen neuen Ort.

### Deep Web am Handy

Genauso: Browser oder App und Login. Im Store gibt es Apps mit „Deep Web“ im Namen, die geheime Zugänge versprechen. Das sind meist nur Browser mit einem reißerischen Etikett. Bevor du eine installierst, schau nach, wer sie veröffentlicht und welche Berechtigungen sie verlangt. Für `.onion`-Seiten unter Android gibt es den offiziellen Tor Browser.

### Gibt es eine Seite, über die man reinkommt?

Nein, und trau niemandem, der so etwas verkauft. Die Listen mit „Deep-Web-Links“ enthalten fast immer `.onion`-Adressen, also Dark Web, und viele sind tot oder betrügerische Kopien anderer Seiten.

## Deep-Web-Suchmaschinen

Diese Werkzeuge suchen dort, wo Google nur schlecht hinkommt. Sie sind legal, kostenlos nutzbar und laufen im Browser, den du ohnehin hast.

| Werkzeug | Was du dort findest |
| --- | --- |
| Wayback Machine | Alte Versionen von Websites, auch verschwundene |
| Google Scholar und BASE | Wissenschaftliche Artikel und Abschlussarbeiten |
| PubMed | Medizinische Studien |
| WorldCat und Karlsruher Virtueller Katalog (KVK) | Bibliothekskataloge weltweit und in Deutschland |
| crt.sh | Die Zertifikate von Websites und damit deren Subdomains |
| [Shodan](/de/artikel/shodan/) | Geräte und Dienste, die mit dem Internet verbunden sind |
| Ahmia | `.onion`-Seiten, also Dark Web |

## Wie Hacker versteckte Seiten finden

Für Angreifer ist der Teil des Deep Webs interessant, der aus Versehen entstanden ist: Backups, alte Admin-Panels, interne Dokumente. Bei Penetrationstests heißt diese Phase Reconnaissance, also Aufklärung (Informationssammlung vor dem Angriff). In den Beispielen ist `example.com` ein Platzhalter: Setz dort nur eine eigene Domain ein oder eine, für die du eine schriftliche Genehmigung hast.

![Von einer vergessenen Seite bis zu den Daten](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBbmdyZWlmZXIgfCDDlmZmZW50bGljaGUgUXVlbGxlbiB8IEZpcm1lbndlYnNpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU3VjaHQgYWx0ZSBBZHJlc3NlbiB1bmQgU3ViZG9tYWlucyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBFaW4gUGZhZCwgZGVuIEdvb2dsZSBuaWNodCB6ZWlndCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCDDlmZmbmV0IGRpZSBTZWl0ZSBvaG5lIExvZ2luJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgRGVyIFNlcnZlciBhbnR3b3J0ZXQgbWl0IGRlbiBEYXRlbiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0NjQiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTUuNDAyNyIgeT0iMTE0IiB3aWR0aD0iMjcwLjUyOCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFN1Y2h0IGFsdGUgQWRyZXNzZW4gdW5kPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+U3ViZG9tYWluczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDcuNjk4NyIgeT0iMjEwIiB3aWR0aD0iMjg1LjkzNiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEVpbiBQZmFkLCBkZW4gR29vZ2xlIG5pY2h0PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+emVpZ3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjEwNS4zMzMiIHkyPSIyODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEzNC4xNDMiIHk9IjMwNiIgd2lkdGg9IjI5MS43MTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIMOWZmZuZXQgZGllIFNlaXRlIG9obmUgTG9naW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTUiIHgyPSI0NTQuNjY3IiB5Mj0iMzU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5MC42MTU0IiB5PSIzNzkiIHdpZHRoPSIzNzguNzY5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBEZXIgU2VydmVyIGFudHdvcnRldCBtaXQgZGVuIERhdGVuPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDI4IiB4Mj0iMTA1LjMzMyIgeTI9IjQyOCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkFuZ3JlaWZlcjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+w5ZmZmVudGxpY2hlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UXVlbGxlbjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5GaXJtZW53ZWJzaXRlPC90ZXh0Pgo8L3N2Zz4K)

### Google-Dorks: was der Index schon erfasst hat

Ein Dork ist eine Suche mit Operatoren, die die Treffer eingrenzen. Damit findest du Dateien, die aus Versehen im Index gelandet sind.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

Die letzte Zeile zeigt Subdomains außer der Hauptdomain. Tausende fertige Suchen findest du in der [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), gepflegt von OffSec. Die gefundenen Dokumente verraten außerdem noch mehr: Mit FOCA liest du Benutzernamen und Programme aus den Metadaten aus (versteckte Informationen in einer Datei).

### robots.txt und Sitemap: die Liste, die die Seite selbst veröffentlicht

Die Datei `robots.txt` sagt Suchmaschinen, welche Ordner sie nicht besuchen sollen. Sie ist öffentlich, deshalb verrät sie manchmal genau das, was man verstecken wollte.

```bash
# Ordner, die die Seite nicht besucht haben will
curl -s https://example.com/robots.txt | grep -i disallow
# In der Sitemap angegebene Adressen
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: die Adressen von gestern

Ein Panel, das aus dem Menü entfernt wurde, kann trotzdem noch laufen. Das Archiv speichert die Adressen, die über die Jahre aufgetaucht sind:

```bash
# Alle archivierten Adressen der Domain, ohne Dubletten
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Nur die Dateien, die normalerweise nicht öffentlich sein sollten
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Zertifikate: die Subdomains, die niemand bekannt gemacht hat

Fast jedes HTTPS-Zertifikat landet in einem öffentlichen Register. Dort findest du Namen wie `dev`, `vpn` oder `staging`.

```bash
# Namen aus den Zertifikaten der Domain
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Für die Suche in weiteren Quellen gibt es Subfinder und Amass.

### JavaScript-Dateien: die Adressen im Code

Der Code, der im Browser läuft, enthält oft die Pfade der APIs (die Schnittstellen, über die Anwendungen Daten austauschen).

```bash
# In Anführungszeichen geschriebene Pfade in einer JavaScript-Datei
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: Namen einzeln ausprobieren

Wenn keine Quelle weiterhilft, probierst du eine Liste gängiger Namen durch und schaust, wie der Server antwortet.

```bash
# Probiert die Namen der Liste durch und zeigt nur die nützlichen Antworten
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Dasselbe für Backup-Dateien
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` legt fest, welche Codes angezeigt werden, `-rate` begrenzt die Anfragen pro Sekunde, damit der Server nicht in die Knie geht. Filter, Subdomains und Parameter stehen im Leitfaden zu ffuf; alternativ gibt es Gobuster.

### Von der gefundenen Seite zum Zugriff auf Daten

Eine Adresse zu finden ist erst die halbe Arbeit. Entscheidend ist, ob sie wirklich geschützt ist:

| Was du findest | Was du ausprobierst | Wenn es klappt |
| --- | --- | --- |
| Eine interne Seite | Ohne Login öffnen | Die Zugriffskontrolle fehlt |
| `/api/invoices?id=10` | Die 10 durch eine 11 ersetzen, mit deinem eigenen Testkonto | Das ist ein IDOR: Du siehst Daten anderer |
| Ein Ordner `/.git/` | `/.git/HEAD` lesen | Der Quellcode lässt sich rekonstruieren |
| Ein Cloud-Speicher | Dateien ohne Zugangsdaten auflisten | Der Bucket (der Ordner in der Cloud) ist öffentlich |
| Ein altes Panel | Nach Version und Standard-Zugangsdaten suchen | Einstiegspunkt ins Netzwerk |

```bash
# HTTP-Statuscode jeder gefundenen Adresse: 200 ohne Login verdient Aufmerksamkeit
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Offenes Git-Repository: Antwortet es mit „ref:“, ist das Problem da
curl -s https://example.com/.git/HEAD
# Für jeden lesbarer S3-Bucket
aws s3 ls s3://example-bucket --no-sign-request
```

Bei einem autorisierten Test hörst du beim kleinstmöglichen Nachweis auf: ein einziges Dokument, keine Massenkopien. Für Cloud-Speicher gibt es S3Scanner.

## Labor: Verstecke eine Seite und finde sie wieder

Fünf Minuten und dein Rechner reichen. Diese Testseite hat einen „geheimen“ Ordner, der nur in `robots.txt` erwähnt wird.

```bash
# Erstellt die Testseite
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Starte den Server, er ist nur von deinem Rechner aus erreichbar
python3 -m http.server 8080 --bind 127.0.0.1
```

Im zweiten Terminal spielst du den Angreifer:

```bash
# Die Seite selbst nennt den Ordner
curl -s http://127.0.0.1:8080/robots.txt
# Die Antwort ist 200: Die Datei öffnet sich ohne Login
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Eine Liste mit vier Namen reicht, um sie auch ohne robots.txt zu finden
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

Der erste Befehl zeigt `Disallow: /old-backup/`, der zweite `200`, der letzte `old-backup` und `js`. Keine dieser Seiten steht bei Google, und trotzdem sind alle offen.

## Wie du Seiten schützt, die nicht gefunden werden sollen

Es gilt nur eine Regel: **Verstecken ist kein Schutz**. Jede private Seite muss fragen, wer du bist, auch wenn niemand ihre Adresse kennt.

| Maßnahme | Was sie bewirkt | Reicht sie allein? |
| --- | --- | --- |
| Login und Rechte, vom Server geprüft | Sperrt alle aus, die nicht rein dürfen | Ja, das ist die Basis |
| `noindex` | Nimmt die Seite aus den Google-Ergebnissen | Nein, die Seite bleibt offen |
| `robots.txt` | Bittet Suchmaschinen, sie nicht zu besuchen | Nein, und die Datei ist öffentlich |
| Langer, zufälliger Pfad | Macht das Erraten schwer | Nein, er kann in einem Chat oder in Logs landen |

Ein Detail, das viele falsch machen: Wenn du eine Seite in `robots.txt` sperrst, kann Google ihr `noindex` nicht lesen, und die Adresse kann trotzdem auftauchen. Das erklärt die [Google-Dokumentation](https://developers.google.com/search/docs/crawling-indexing/block-indexing): Um eine Seite aus dem Index zu nehmen, braucht es `noindex` ohne Sperre oder ein Passwort.

In Nginx sperrst du einen Ordner so:

```nginx
# Passwortpflicht und kein Eintrag in den Suchmaschinen
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Versteckte Dateien wie .git und .env, die nie ausgeliefert werden
location ~ /\.(?!well-known) {
    deny all;
}
```

Wer versteckte Seiten sucht, hinterlässt Spuren: Hunderte 404-Fehler von derselben Adresse in wenigen Minuten. Um sie zu sehen:

```bash
# IP-Adressen mit vielen angefragten, nicht existierenden Seiten
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Dann wiederhol jeden Monat bei dir selbst die Suchen aus diesem Leitfaden: Dorks, Zertifikate und Archiv. Was du findest, findet auch jemand anderes.

## Ist das Deep Web legal? Und ist es gefährlich?

Ja, es ist legal: Du nutzt es jedes Mal, wenn du deine Mails liest. Strafbar wird es, wenn du ohne Erlaubnis in einen geschützten Bereich eindringst: In Deutschland gilt dafür Paragraf 202a des Strafgesetzbuchs (StGB). Eine erratene Adresse ist keine Einladung: Wenn du fremde Daten offen findest, hör auf und informiere den Betreiber der Seite.

Auch Viren haben nichts damit zu tun, ob eine Seite bei Google steht oder nicht. Es gibt zwei echte Risiken: Phishing, also gefälschte Login-Seiten, die dein Passwort abgreifen, und deine Daten, wenn ein undichter Dienst sie verliert. Im zweiten Fall liest du, was nach einem Data Breach zu tun ist.

## Die Ebenen des Deep Webs und die Legende von Mariana's Web

Im Netz kursiert das Bild mit fünf, sieben oder acht Ebenen, bis hin zu **Mariana's Web**, einem geheimen Bereich, der nur mit Quantencomputern erreichbar sein soll. Ein dokumentiertes Netz mit diesem Namen gibt es nicht, und auch keine technische Einteilung in Ebenen. Echte Unterschiede gibt es nur drei: indexiert, nicht indexiert und nur über Netze wie Tor erreichbar.

### Gruselvideos und Red Rooms

Die „Deep-Web-Videos“, die du auf YouTube findest, sind eben genau dort: auf YouTube. Meist sind es erfundene Filme oder Rätselspiele mit knalligem Titel. Die **Red Rooms**, angeblich bezahlte Live-Übertragungen von Gewalt, gelten als Ente: Keine einzige wurde je belegt. Die Seiten, die dir Tickets dafür verkaufen, wollen nur dein Geld.

Dasselbe gilt für die „menschlichen Experimente“ und die „menschlichen Puppen“: Gruselgeschichten, die so tun, als wären sie echt, und von Seite zu Seite kopiert werden, ohne überprüfbare Quelle.

### Falschgeld und andere Angebote

Angebote für Falschgeld gibt es im Dark Web, auf Telegram und auch in gewöhnlichen sozialen Netzwerken. Oft sind es Betrugsmaschen gegen Käufer, und falsches Geld zu kaufen, um es auszugeben, ist in jedem Fall strafbar.

## Deep Web und Telegram

Telegram ist nicht das Deep Web. Private Chats tauchen aber nicht bei Google auf, also fallen sie technisch darunter. Kanäle und Gruppen zum „Deep Web“ bieten oft Archive mit gestohlenen Passwörtern oder Links an: Darin stecken Malware, Betrug und Daten echter Menschen. Wer in der IT-Sicherheit arbeitet, beobachtet sie, um zu erfahren, ob das eigene Unternehmen genannt wird, ohne etwas zu kaufen oder herunterzuladen.

## Deep Web: der Dokumentarfilm und das Album

„Deep Web“ ist auch der Titel eines Dokumentarfilms von Alex Winter aus dem Jahr 2015. Er erzählt von Silk Road, dem versteckten Marktplatz, und dem Prozess gegen Ross Ulbricht. Trotz des Titels geht es also ums Dark Web. „No Love Deep Web“ dagegen ist ein Album der Band Death Grips, erschienen 2012.

## Häufige Fragen zum Deep Web

### Was ist der Unterschied zwischen Deep Web und Darknet?

Das Deep Web ist alles, was Suchmaschinen nicht anzeigen, zum Beispiel dein Postfach. Das Dark Web ist der kleine Teil, der sich nur über Netze wie Tor öffnen lässt.

### Wie kommt man ins Deep Web?

Mit einem normalen Browser: Du öffnest die Seite und loggst dich ein oder nutzt ihre interne Suche. Tor brauchst du nur für `.onion`-Adressen.

### Kann ich das Deep Web mit Google finden?

Per Definition nein, aber Google kann dich auf die richtige Seite bringen. Dort nutzt du dann Login oder das interne Suchfeld. Dorks finden dagegen Seiten, die im Index stehen und dort eigentlich nicht stehen sollten.

### Welche Deep-Web-Suchmaschine ist die beste?

Das hängt davon ab, was du suchst: Google Scholar oder BASE für Studien, WorldCat für Bücher, Wayback Machine für verschwundene Seiten, Ahmia für `.onion`-Seiten.

### Kann die Polizei sehen, was ich im Deep Web mache?

Dein Postfach oder dein Konto zu nutzen ist ganz normal. Bei Ermittlungen müssen Betreiber von Diensten unter Umständen die Daten herausgeben, die sie speichern, genau wie bei jeder anderen Seite.

## Quellen

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: Reconnaissance, Metadateien; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Lokales Labor, getestet am 1.1.2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
