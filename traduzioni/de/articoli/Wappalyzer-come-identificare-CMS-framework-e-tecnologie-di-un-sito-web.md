---
title: "Wappalyzer: Was es ist, wie du es nutzt und was dann kommt"
description: Wappalyzer zeigt, mit welchen Technologien eine Website läuft. Installation für Chrome und Firefox, Terminal-Nutzung und falsche Treffer erkennen. So geht's.
image: /wappalyzer.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
slug: wappalyzer
keyword: wappalyzer
ai_label: translated
---
Wappalyzer ist eine kostenlose Erweiterung, die dir zeigt, mit welchen Technologien eine Website gebaut ist: CMS, Server, Bibliotheken. Hier lernst du, sie im Browser und im Terminal zu nutzen, falsche Treffer zu erkennen und zu jeder gefundenen Technologie den passenden Check zu wählen.

## Was Wappalyzer ist und wofür du es brauchst

**Wappalyzer** ist eine kostenlose Browser-Erweiterung, die dir verrät, **woraus eine Website besteht**. Du öffnest eine Seite, klickst auf das Symbol und liest das CMS (das Programm, das die Inhalte verwaltet, etwa WordPress), den Webserver, die JavaScript-Bibliotheken und die Statistik-Tools.

Entwickler, Agenturen und Sicherheitsleute nutzen es. Bei einem Penetration-Test ist es einer der ersten Schritte: Wenn du weißt, was dahinter läuft, weißt du, welche Lücken du suchen musst. Diese Phase heißt **Fingerprinting**, also das Erstellen eines Fingerabdrucks der Seite.

## Wappalyzer-Extension für Chrome, Firefox und das Handy installieren

Die Wappalyzer-Extension für Chrome und Firefox gibt es in den Stores der Browser, auf dem Handy je nach System.

| Wo du es nutzt | So installierst du es |
| --- | --- |
| Chrome, Brave und Opera | Über den Chrome Web Store |
| Firefox | Über die Add-ons von Mozilla |
| Edge | Über den Edge-Store |
| Android | Mit Firefox über dessen Add-ons: Chrome für Android akzeptiert keine Erweiterungen |
| Safari, iPhone und iPad | Über den App Store, mit der App Wappalyzer |

Fang bei der [offiziellen Seite der Apps](https://www.wappalyzer.com/apps/) an: Dort landest du im richtigen Store und vermeidest Kopien. Eine Registrierung brauchst du nicht.

### So nutzt du Wappalyzer

1. Öffne die Seite, die du prüfen willst, und warte, bis sie fertig geladen ist.
2. Klicke auf das Symbol von Wappalyzer. Siehst du es nicht, suche es im Puzzle-Menü und hefte es an die Leiste.
3. Lies die Technologien, nach Kategorie sortiert. Bei einigen steht auch die Version.
4. Öffne weitere Seiten: Login, Warenkorb und Kundenbereich können andere Programme nutzen als die Startseite.

Der letzte Schritt wird fast immer übersprungen. Ein Blog mit WordPress und ein Shop mit einem anderen Programm können unter demselben Namen laufen.

## Ist Wappalyzer kostenlos? Pläne und Preise

Ja, die Erweiterung ist kostenlos und läuft nicht ab. Bezahlen musst du nur, wenn du Firmendaten oder große Mengen an Websites willst.

| Plan | Preis | Was dazukommt |
| --- | --- | --- |
| Gratis | 0 $ | Erweiterung und Einzelsuchen. Mit einem kostenlosen Konto siehst du zusätzlich den Verlauf von 12 Monaten |
| Plus | 15 $ pro Monat, jährliche Zahlung | Kontakte und Firmendaten |
| Pro | 200 $ pro Monat | Listen von Websites für Vertriebsteams |
| Business | 375 $ pro Monat | Mehr Volumen und mehr Personen |
| API | Ab 49 $ für 500 Credits | Suchen, die ein Programm ausführt |

Für einen Penetration-Test reicht die kostenlose Version zusammen mit den Terminal-Tools weiter unten.

## Ist Wappalyzer sicher? Welche Daten es sendet

Die Analyse läuft **im eigenen Browser**. Ist die Datenfreigabe aktiv, schickt die Erweiterung aber ab und zu den **Namen der Website** und die **gefundenen Technologien** an Wappalyzer. Den Inhalt der Seiten und die vollständige Adresse schickt sie nicht. Das steht in der [Datenschutzerklärung](https://www.wappalyzer.com/privacy/), die auch den Verkauf dieser Daten vorsieht.

> Arbeitest du auf der internen Seite eines Kunden? Schalte vorher die Datenfreigabe in den Einstellungen der Erweiterung aus. Sonst kann der Name eines internen Servers nach außen gelangen.

## Wie Wappalyzer die Technologien erkennt

Jedes Programm hinterlässt Spuren. Wappalyzer vergleicht sie mit einem Katalog von Fingerabdrücken: Server-Header, Cookies, Dateinamen, Texte im Seitencode.

![Von den Spuren auf der Seite zum nächsten Test](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IFdhcHBhbHl6ZXIgfCBXZWJzaXRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IFNlaXRlIMO2ZmZuZW4mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgSGVhZGVyLCBDb29raWVzLCBEYXRlaWVuJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFdvcmRQcmVzcywgbmdpbngsIFBIUCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBHZXppZWx0ZSBDaGVja3MmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzkzIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjIwMy4wOTQiIHk9Ijg5IiB3aWR0aD0iMTUzLjgxMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU2VpdGUgw7ZmZm5lbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjQ1NC42NjciIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIyOS42NCIgeT0iMTYyIiB3aWR0aD0iMjc5LjM4OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEhlYWRlciwgQ29va2llcywgRGF0ZWllbjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjIxMSIgeDI9IjI4NCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTcuNzEzOSIgeT0iMjM1IiB3aWR0aD0iMjY1LjkwNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFdvcmRQcmVzcywgbmdpbngsIFBIUDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjg0IiB4Mj0iMTA1LjMzMyIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTgyLjg3MSIgeT0iMzA4IiB3aWR0aD0iMTk0LjI1OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gR2V6aWVsdGUgQ2hlY2tzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzU3IiB4Mj0iNDU0LjY2NyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldhcHBhbHl6ZXI8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5XZWJzaXRlPC90ZXh0Pgo8L3N2Zz4K)

Viele davon erkennst du auch selbst:

| Spur | Was sie anzeigt |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, also Node.js |
| Pfad `/wp-json/` | WordPress |
| Pfad `/_next/static/` | Next.js |
| Pfad `/administrator/` | Joomla |

### Mit curl von Hand prüfen

Zwei Befehle reichen, um dieselben Belege zu sehen, die auch die Erweiterung liest:

```bash
# Header und Cookies
curl -sI http://192.168.56.20
```

```bash
# Spuren von WordPress im Seitencode
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

Auf unserer Testseite antworten sie so:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## Wie verlässlich ist das? Der Test mit vier Tools

Wir haben eine Seite vorbereitet, die WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 und jQuery 3.6.4 angibt, **ohne jede Datenbank**. Dann haben wir sie mit vier Tools geprüft.

| Tool | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer im Terminal | Ohne Version | Ohne Version | Angegeben, aber nicht vorhanden |
| httpx | 7.4.33 | Ohne Version | Angegeben, aber nicht vorhanden |
| WhatWeb | 7.4.33 | 3.6.4 | Nicht angegeben |
| curl von Hand | 7.4.33 | 3.6.4 | Nicht angegeben |

Das Programm hat **MySQL mit einer Konfidenz von 100** gemeldet, aber niemand hatte es gesehen: Es schließt darauf, weil WordPress es meist nutzt. Schreib im Bericht nur, was du geprüft hast.

Auch die Version solltest du vorsichtig behandeln. Ein Server kann eine falsche angeben, und manche Linux-Distributionen beheben Lücken, ohne die Nummer zu ändern.

## Wappalyzer im Terminal

In vielen Anleitungen sollst du das Paket `wappalyzer` über npm installieren: **Es wird nicht mehr gepflegt**. Heute gibt es [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), ein freies Projekt, das die Fingerabdrücke der Erweiterung nutzt:

```bash
# Installation auf Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Schnelle Analyse, ohne Browser zu öffnen
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Ohne `--scan-type` startet der Modus `full`: Er öffnet einen versteckten Browser, ist dadurch langsamer, sieht aber auch Seiten, die mit JavaScript gebaut sind. Für viele Websites nimmst du eine Datei:

```bash
# Viele Seiten: eine Adresse pro Zeile, Ergebnis als CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Viele Anwendungen zeigen das Interessanteste erst nach dem Login. Mit dem Cookie deiner Sitzung prüfst du auch diese Seiten:

```bash
# Seite hinter Login: nutze das Cookie deiner Sitzung
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer in einem Penetration-Test

Die Erweiterung reicht für eine Seite. Bei hundert Subdomains brauchst du httpx, das denselben Katalog wie Wappalyzer nutzt, mit der Option `-td`:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Zusammen mit Subfinder kommst du vom Namen einer Domain zur Karte aller aktiven Websites:

```bash
# Von der Domain zu den aktiven Seiten, mit den Technologien jeder Seite
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Jetzt fragst du die Datei ab. Der erste Befehl filtert die WordPress-Seiten, der zweite zählt die Technologien:

```bash
# Nur Seiten mit WordPress
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Liste der Technologien, die am häufigsten vorkommen
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Achte vor allem auf **die Einzelfälle**. Nutzen neunzig Seiten dasselbe Programm und eine nicht, ist das oft der vergessene Server, und damit meist der am wenigsten aktuelle.

### Von der Technologie zur Lücke: was du prüfen solltest

Der Name einer Technologie bringt wenig, wenn er nicht zu einem Test führt. Diese Tabelle gibt dir den ersten Schritt:

| Gefunden | Sofort prüfen | Was du erreichen kannst |
| --- | --- | --- |
| WordPress | WPScan auf Plugins und Benutzer | Plugins mit bekannten Lücken, Namen für den Login |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Benutzer und Passwort der Datenbank |
| Drupal vor 7.58 oder 8.5.1 | CVE-2018-7600 | Ausführung von Befehlen |
| Spring Boot | `/actuator/env` und `/actuator/heapdump` | Konfiguration und Abbild des Speichers |
| Laravel | `/.env` | Passwörter und Schlüssel der Anwendung |
| Next.js | CVE-2025-29927 | Geschützte Seiten ohne Login |
| GraphQL | Introspection | Liste der Typen und Felder |
| Twig, Jinja2 und ähnliche | SSTI | Ausführung von Code über das Seiten-Template |
| JavaScript mit `.map`-Dateien | `.map`-Dateien öffnen | Originalcode, versteckte Adressen |

Mit Nuclei kannst du die Checks passend zur gefundenen Technologie wählen lassen oder selbst eingrenzen:

```bash
# Nuclei wählt die Checks anhand der gefundenen Technologien
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Nur die Checks für WordPress, auf der Liste von vorhin
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` hält die Anzahl der Anfragen pro Sekunde niedrig: Das Risiko, die Seite zu verlangsamen, sinkt.

### Fertige Befehle für jede Technologie

**WordPress.** Suche nach verwundbaren Plugins (`vp`) und Benutzernamen (`u`):

```bash
# WordPress: verwundbare Plugins und Benutzernamen
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Enthält die Antwort `password`, ist die Lücke vorhanden:

```bash
# Joomla: Konfiguration ohne Passwort lesbar (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** Die erste Antwort listet die offenen Endpunkte, die zweite die Konfiguration:

```bash
# Spring Boot: Variablen und Kontrollseiten
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Eine `200` mit dem Datenbankpasswort ist schon ein schwerwiegender Fund:

```bash
# Laravel: Dateien mit Passwörtern und Schlüsseln
curl -s http://192.168.56.20/.env
```

**Next.js.** Bringt dich die erste Antwort zum Login und liefert die zweite `200`, lässt sich die Zugangskontrolle umgehen. Ältere Versionen verwenden einen anderen Wert, daher ist ein negatives Ergebnis noch nicht das letzte Wort.

```bash
# Next.js: vergleiche die beiden Antworten (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Erhältst du die Liste der Typen, hast du die Karte der API:

```bash
# GraphQL: fragt die Liste der Typen ab
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Nutze diese Befehle nur auf eigenen Systemen oder mit einer schriftlichen Genehmigung. Findest du echte Passwörter, hör auf, sichere nur den minimalen Nachweis und informiere den Kunden.

## Wappalyzer-Alternative: BuiltWith, WhatRuns und WhatWeb

Welche Wappalyzer-Alternative passt, hängt davon ab, was du brauchst. Die Tabelle zeigt, wie sich die Tools unterscheiden.

| Tool | Funktionsweise | Wann du es wählst |
| --- | --- | --- |
| **BuiltWith** | Website mit Suchen und Verlauf | Du willst sehen, was eine Website früher nutzte |
| **WhatRuns** | Browser-Erweiterung | Eine zweite Meinung beim Surfen |
| WhatWeb | Terminal, mit mehr oder weniger aufdringlichen Prüfungen | Versionen genau lesen |
| **httpx** | Terminal, nutzt den Katalog von Wappalyzer | Hunderte Websites prüfen |

Am besten kombinierst du **Wappalyzer beim Surfen und WhatWeb zur Bestätigung**: Sie lesen unterschiedliche Spuren und korrigieren sich gegenseitig.

## Wappalyzer findet nichts: warum das passiert

| Was du siehst | Wahrscheinliche Ursache | Was du tun kannst |
| --- | --- | --- |
| Nur Cloudflare oder ein anderes CDN | Ein Dienst steht vor dem Server | Schau dir die Subdomains an: Oft antwortet eine direkt |
| Keine Version | Die Seite verbirgt sie | Suche `ver=` im Seitencode oder vergleiche die öffentlichen Dateien |
| Weniger Treffer als im Browser | Die Seite entsteht mit JavaScript | Wechsle in den Modus `full` |
| Das Symbol bleibt leer | Die Seite war schon geöffnet | Lade sie neu |

## So versteckst du die Technologien deiner Website

Entferne zuerst die Versionsnummern, denn die sind für Angreifer am nützlichsten:

```bash
# nginx, im Block http
server_tokens off;
```

```bash
# PHP, in der Datei php.ini
expose_php = Off
```

```bash
# WordPress, in der Datei functions.php des Child-Themes
remove_action('wp_head', 'wp_generator');
```

Prüfe danach das Ergebnis mit den beiden `curl`-Befehlen von vorhin. Denk aber daran: **Verstecken ist nicht Reparieren**. Ein altes Plugin bleibt angreifbar, auch ohne Nummer.

- **Aktualisiere** Programm, Plugins und Bibliotheken und entferne alles, was du nicht nutzt.
- **Sperre** `/actuator`, `/.env` und die `.map`-Dateien auf dem Webserver.
- **Stoppe den Bot** von Wappalyzer mit einer Regel für `WappalyzerBot` in robots.txt. Wer die Seite mit der Erweiterung besucht, sieht die Technologien trotzdem.
- **Führe eine Liste** dessen, was du nutzt: Wenn eine Lücke erscheint, weißt du sofort, ob sie dich betrifft.

### Erkennen, wer die Seite untersucht

Wer nur die Erweiterung nutzt, wirkt wie ein normaler Besucher: **In den Logs erkennst du ihn nicht**. Den nächsten Schritt siehst du dagegen, wenn Prüfungen auf viele Adressen starten. Dieser Befehl zählt die nicht existierenden Seiten, die jede IP angefragt hat:

```bash
# Adressen, die viele nicht existierende Seiten anfragen
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Eine IP mit Hunderten 404-Fehlern in wenigen Minuten sucht gezielt etwas. Siehst du unter den Anfragen `/.env`, `/actuator/env` oder `/wp-json/` auf einer Seite, die diese nicht nutzt, ist es ein automatischer Scan.

## Häufige Fragen

**Ist die Nutzung von Wappalyzer legal?** Ja: Es liest nur, was die Seite jedem Besucher schickt. Die weiteren Prüfungen, etwa mit WPScan oder Nuclei, brauchen dagegen eine Genehmigung.

**Bemerkt die Website, dass ich Wappalyzer nutze?** Durch die Erweiterung nicht, weil sie im eigenen Browser arbeitet. Terminal-Tools dagegen schicken Anfragen, die in den Logs bleiben.

**Findet Wappalyzer Schwachstellen?** Nein. Es sagt dir nur, welche Programme vorhanden sind. Ob diese Version bekannte Lücken hat, musst du selbst prüfen.

**Kann ich sehen, welches WordPress-Theme eine Website nutzt?** Oft ja. Im Seitencode steht der Name nach `wp-content/themes/`.

## Quellen

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei und WPScan: von der Technologie zu den Checks](https://github.com/projectdiscovery/nuclei)
- [NVD: Lücken zur gefundenen Technologie](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
