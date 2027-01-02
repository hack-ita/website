---
title: "Burp Suite: Was ist das, Download und praktische Anleitung"
description: "Burp Suite einfach erklärt: was das Programm kann, ob es gratis ist, Download, Zertifikat und erste Anfrage. Dazu Repeater, Intruder, Payloads und Abwehr."
image: /burp-suite-web-application-penetration-testing.webp
draft: false
date: 2027-01-01
categories:
  - web-hacking
subcategories:
  - recon
tags:
  - burp suite
  - web fuzzing
  - web hacking
  - Web Application Security
  - Web Penetration Testing
featured: true
slug: burp-suite
keyword: burp suite
ai_label: translated
---
**Burp Suite ist das Programm, mit dem du sehen und ändern kannst, was der Browser an eine Website schickt.** Es ist das Basiswerkzeug für alle, die Lücken in Webanwendungen suchen. Hier installierst du es, hältst die erste Anfrage an und lernst, SQL-Injection, IDOR und andere Fehler mit getesteten Anfragen zu finden.

## Was macht Burp Suite?

Burp Suite ist ein Programm, mit dem du die Sicherheit von Websites, Webanwendungen und APIs prüfst. Es schaltet sich **zwischen Browser und Website**: Du siehst jede Anfrage, hältst sie an, änderst sie und schaust, wie der Server antwortet. Ein solches Programm heißt **[Proxy](/de/artikel/proxy/)**. Entwickelt wird Burp von PortSwigger.

![Burp Suite sitzt zwischen Browser und Website](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtCcm93c2VyIHwgQnVycCBTdWl0ZSB8IFdlYnNpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUHJlaXM6IDEwMCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBQcmVpcyBnZcOkbmRlcnQ6IDEmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgU2VydmVyYW50d29ydCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBBbnR3b3J0IGxlc2VuIG9kZXIgw6RuZGVybiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTE5LjUzOCIgeT0iODkiIHdpZHRoPSIxNDIuMjU2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gUHJlaXM6IDEwMDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjI3NiIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjY1LjQ2MyIgeT0iMTYyIiB3aWR0aD0iMjA3Ljc0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUHJlaXMgZ2XDpG5kZXJ0OiAxPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMTEiIHgyPSI0NTQuNjY3IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzYuNjM0IiB5PSIyMzUiIHdpZHRoPSIxODUuMzk5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU2VydmVyYW50d29ydDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDMuMjY4OSIgeT0iMzA4IiB3aWR0aD0iMjk0Ljc5NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEFudHdvcnQgbGVzZW4gb2RlciDDpG5kZXJuPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzNTciIHgyPSIxMDUuMzMzIiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ccm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5CdXJwIFN1aXRlPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2Vic2l0ZTwvdGV4dD4KPC9zdmc+Cg==)

Das ist nötig, weil eine Website oft dem vertraut, was vom Browser kommt. Ein im Formular gesperrtes Feld ist in der Anfrage nicht gesperrt: Mit Burp änderst du es und siehst, ob der Server wirklich prüft.

| Werkzeug | Was es macht |
| --- | --- |
| **Proxy** | Hält Anfragen an, zeigt und protokolliert sie |
| **Repeater** | Schickt eine von Hand geänderte Anfrage erneut |
| **Intruder** | Probiert eine Liste von Werten automatisch durch |
| **Decoder** | Übersetzt Base64, URL und andere Formate |
| **Comparer** | Zeigt die Unterschiede zwischen zwei Antworten |
| **Sequencer** | Prüft, ob Tokens vorhersagbar sind |
| **Scanner** | Sucht Schwachstellen selbstständig, in der kostenpflichtigen Version |

## Ist Burp Suite kostenlos? Community und Professional

Ja, die **Community Edition** ist kostenlos und reicht, um zu lernen und Tests von Hand zu machen. Die **Professional** kostet 499 Dollar (laut offizieller Website, Stand 1. Januar 2027). Das Abo ist personengebunden, und es gibt eine kostenlose Testphase.

| Funktion | Community | Professional |
| --- | --- | --- |
| Proxy, Repeater, Decoder, Comparer | Ja | Ja |
| Intruder | Demoversion | Vollständig |
| Projekt speichern | Nein | Ja |
| Automatischer Scanner | Nein | Ja |
| Collaborator für blinde Lücken | Nein | Ja |
| Suche im gesamten Projekt | Nein | Ja |
| Erweiterungen | Fast alle | Alle |

Nimm die Professional, wenn du für Kunden arbeitest: Projekte zu speichern und Collaborator zu nutzen, spart Stunden. Es gibt auch **Burp Suite DAST**, gedacht für Firmen, die viele Websites automatisch prüfen.

### Burp Suite Professional: License Key und Crack

Den Lizenzschlüssel bekommst du mit dem Abo oder der Testphase. Die „Crack“-Versionen auf GitHub und in Foren sind ein schlechtes Geschäft: Über Burp laufen Passwörter, Cookies und Kundendaten, und ein manipuliertes Programm kann sie kopieren.

## Burp Suite Download und Installation

Du installierst Burp Suite am einfachsten über **portswigger.net**, dort gibt es den Download. Du brauchst ein 64-Bit-System und mindestens 4 GB RAM, besser 16 für große Projekte.

| System | Was zu tun ist |
| --- | --- |
| Windows | Lade den Installer, öffne ihn und folge den Schritten |
| Mac | Wähle Intel oder Apple Silicon. Die JAR-Datei funktioniert auf Apple Silicon nicht |
| Linux | Lade den Installer für deinen Rechner, Intel oder ARM |
| Kali Linux | Installiere das Paket `burpsuite` |

Unter Kali:

```bash
sudo apt update
sudo apt install burpsuite
burpsuite
```

Beim ersten Start wählst du ein temporäres Projekt, übernimmst die vorgeschlagenen Einstellungen und klickst auf **Start Burp**.

## So nutzt du Burp Suite: die erste Anfrage

Zum Anfangen musst du nichts konfigurieren: Burp hat einen **fertig eingerichteten Browser**.

1. Öffne **Proxy → Intercept** und klicke auf **Open Browser**.
2. Gehe auf eine Testseite, die du prüfen darfst.
3. Aktiviere **Intercept on** und lade die Seite neu: Die Anfrage bleibt in Burp hängen.
4. Ändere einen Wert und klicke auf **Forward**, um sie zu schicken, oder auf **Drop**, um sie zu verwerfen.
5. Schalte zurück auf **Intercept off** und navigiere ganz normal.

Meistens arbeitest du mit ausgeschaltetem Intercept. Alles bleibt trotzdem unter **Proxy → HTTP history** erhalten: Nutze jede Funktion der Website wie ein normaler Nutzer und lies die Anfragen danach in Ruhe durch.

### Den Scope festlegen, bevor du testest

Der **Scope** ist die Liste der Websites, die du testen darfst. Klicke mit der rechten Maustaste auf eine Anfrage und wähle **Add to scope**. Danach filterst du die Historie, sodass nur diese Einträge erscheinen. So schickst du nicht aus Versehen einen Angriff an einen fremden Dienst, etwa den Zahlungsdienst.

## Burp Suite Zertifikat für Firefox und Android

Mit dem Browser von Burp entfällt dieser Schritt. Du brauchst ihn nur, wenn du einen anderen Browser oder ein Handy nutzt: Ohne das Zertifikat von Burp zeigen HTTPS-Seiten einen Fehler.

**Firefox:**

1. Trage in den Netzwerkeinstellungen den Proxy `127.0.0.1:8080` ein, auch für HTTPS.
2. Öffne bei laufendem Burp `http://burpsuite` und lade **CA Certificate** herunter.
3. Suche in den Einstellungen nach **Zertifikate**, öffne **Zertifikate anzeigen → Zertifizierungsstellen** und klicke auf **Importieren**.
4. Setze den Haken bei „Dieser CA vertrauen, um Websites zu identifizieren“ und starte Firefox neu.

**Android:** Lege in Burp einen Listener an, der aus dem Netzwerk erreichbar ist. Trage dann im WLAN des Telefons als Proxy die IP-Adresse des PCs ein. Exportiere das Zertifikat im DER-Format mit der Endung `.der` und installiere es. Ab Android 7 akzeptieren viele Apps vom Nutzer hinzugefügte Zertifikate nicht mehr, und für manche Schritte brauchst du ein Testgerät mit Root-Rechten.

> Nutze ein eigenes Browserprofil und entferne das Zertifikat, wenn du fertig bist. Wer den privaten Schlüssel deiner Burp-Installation hat, könnte deinen Datenverkehr mitlesen.

## Repeater: Lücken von Hand finden

Repeater nutzt du am meisten. In der Historie drückst du **Strg+R**, änderst nur eine Sache, klickst auf **Send** und vergleichst die Antwort. Die Beispiele stammen aus einer lokalen Testanwendung, die absichtlich verwundbar ist.

### SQL-Injection

Ein Apostroph hinter der Zahl macht die Query kaputt, also die Abfrage, die die Website an die Datenbank schickt:

```http
GET /product?id=1' HTTP/1.1
Host: 127.0.0.1:8099
```

```text
HTTP/1.0 500 Internal Server Error

OperationalError: unrecognized token: "'"
```

Der Fehler zeigt, dass der Text ungeprüft an die Datenbank geht. Mit `1 ORDER BY 4--` kommt ein anderer Fehler, also hat die Abfrage drei Spalten. Jetzt fragst du die Daten einer anderen Tabelle ab:

```http
GET /product?id=0%20UNION%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1
Host: 127.0.0.1:8099
```

```text
HTTP/1.0 200 OK

admin: 5f4dcc3b5aa765d61d8327deb882cf99
```

Zurück kam der Benutzer admin mit dem Hash des Passworts. Hör bei einem echten Test auf, sobald du den Beweis hast: Es ist nicht nötig, alle Nutzer herunterzuladen.

### IDOR: die Daten eines anderen sehen

Alice hat die Bestellung 101. Ändere die Nummer auf 102 und behalte ihre Sitzung bei:

```http
GET /api/orders/102 HTTP/1.1
Host: 127.0.0.1:8099
```

```text
{"id": 102, "owner": "bob", "total": 9}
```

Der Server zeigt die Bestellung von Bob. Diese Lücke heißt **IDOR**: Die Website prüft, wer du bist, aber nicht, ob das Objekt dir gehört. Teste immer mit zwei eigenen Accounts.

### Mass Assignment: mit einem zusätzlichen Feld Admin werden

Die Seite lässt dich nur den Namen ändern. Füge das Rollenfeld von Hand hinzu:

```http
POST /api/me HTTP/1.1
Host: 127.0.0.1:8099
Content-Type: application/json

{"name":"alice","role":"admin"}
```

```text
{"name": "alice", "role": "admin"}
```

Der Server hat alles gespeichert, was er bekommen hat. Um die Feldnamen zu finden, schau dir die anderen Antworten der API an: Oft stehen sie dort schon.

### Weitere Payloads zum Ausprobieren im Repeater

| Lücke | Was du schickst | Signal |
| --- | --- | --- |
| XSS | `<img src=x onerror=alert(1)>` | Kommt unverändert auf der Seite zurück und der Browser führt es aus |
| Path Traversal | `../../../../etc/hostname` | Du siehst den Inhalt der Datei |
| Command Injection | `127.0.0.1;id` | Der Benutzer des Servers erscheint |
| CSRF | Dieselbe Anfrage ohne Token | Wird trotzdem akzeptiert |
| Zugriffskontrolle | Dieselbe Anfrage ohne Cookie | Du bekommst die Daten trotzdem |

Denk daran, in der URL Leerzeichen und Sonderzeichen zu kodieren: Markiere den Text und drücke **Strg+U**.

## Burp Suite Intruder: eine Werteliste durchprobieren

Intruder wiederholt dieselbe Anfrage und ändert nur eine Stelle, die mit `§` markiert ist. Schick die Anfrage mit **Strg+I** an den Intruder.

| Angriffstyp | Arbeitsweise | Wann einsetzen |
| --- | --- | --- |
| **Sniper** | Eine Liste, eine Stelle nach der anderen | IDs, Dateien, Parameter suchen |
| **Battering ram** | Derselbe Wert an allen Stellen | Benutzername, der zweimal vorkommt |
| **Pitchfork** | Mehrere Listen laufen parallel | Bekannte Paare aus Benutzer und Passwort |
| **Cluster bomb** | Alle Kombinationen | Wenige Einträge pro Liste, sonst explodiert die Zahl der Anfragen |

Beispiel: herausfinden, welche Benutzer existieren. Die Stelle, die du änderst, ist der Name:

```http
POST /login HTTP/1.1
Host: 127.0.0.1:8099
Content-Type: application/x-www-form-urlencoded

username=§admin§&password=x
```

Im Labor kommt bei einem echten Benutzer `Wrong password` zurück, bei einem erfundenen `User not found`. Achtung: Hier sind Status und Länge **identisch**, 200 und 14. Wer nur nach Länge sortiert, sieht nichts. Nutze deshalb **Grep - Match** mit dem Fehlertext.

In der Community Edition ist Intruder gedrosselt. Für lange Listen nimm ffuf. Und bevor du Passwörter testest, prüfe die Kontosperre: Schon wenige Versuche können echte Nutzer aussperren.

## Burp Suite und sqlmap zusammen

Wenn Repeater dir einen Verdacht liefert, speichere die Anfrage mit **Copy to file** in eine Datei und gib sie an sqlmap weiter. Dabei nimmt sie Cookies und Header mit:

```bash
sqlmap -r request.txt -p id --batch --dump -T users
```

Im Labor hat sqlmap die Tabelle `users` ausgelesen, aber auch 39 Fehler auf dem Server verursacht. Auf einer Produktivseite fragst du vorher nach und beschränkst den Test auf den verdächtigen Parameter.

## Collaborator: die Lücken, die nicht antworten

Manchmal führt der Server deine Payload aus, zeigt aber nichts an. **Collaborator** gibt dir, nur in der Professional, eine eindeutige Adresse. Du fügst sie mit **Insert Collaborator payload** in die Anfrage ein: Kontaktiert der Server sie, hast du den Beweis.

Das hilft bei SSRF (der Server ruft eine Adresse auf, die du gewählt hast), bei XXE und bei blinder Command Injection. Ein einfacher DNS-Kontakt reicht aber nicht: Er kann auch von einem Virenscanner oder einem Filter kommen. Schau, wer sich gemeldet hat und über welches Protokoll.

## Burp Suite Erweiterungen zum Installieren

Du findest sie unter **Extensions → BApp Store**. Diese funktionieren auch in der Community Edition:

| Erweiterung | Wofür sie gut ist |
| --- | --- |
| **Autorize** | Wiederholt jede Anfrage mit einem Benutzer mit weniger Rechten |
| **Param Miner** | Sucht versteckte Parameter |
| **JWT Editor** | Liest und ändert JWT-Token |
| **Turbo Intruder** | Schickt sehr viele Anfragen, nützlich für Race Conditions |
| **Logger++** | Protokolliert und filtert die Anfragen aller Werkzeuge |

Fang mit Autorize an: Fehler bei den Berechtigungen sind häufig, und kein Scanner versteht sie wirklich gut.

## Der Scanner von Burp Suite Professional

Unter **Dashboard → New scan** gibst du die Adresse ein und wählst einen Modus. **Lightweight** läuft höchstens 15 Minuten und ist ein guter Anfang. Der Scanner schickt echte Daten in die Formulare: Er kann Bestellungen anlegen, E-Mails verschicken oder Inhalte löschen. Schließe diese Seiten aus und prüfe jedes Ergebnis von Hand.

## Wie du dich gegen diese Angriffe schützt

Burp zu blockieren bringt nichts: Angreifer wechseln dann nur das Werkzeug. Entscheidend ist, was der Server macht.

- **Prüfe alles auf dem Server**: Preis, Rolle und Besitzer liest du nie aus dem Browser.
- **Nutze Abfragen mit Parametern** gegen SQL-Injection und zeige Nutzern nur allgemeine Fehlermeldungen.
- **Akzeptiere nur die vorgesehenen Felder**: Ein zusätzliches Feld wird abgelehnt.
- **Gib dieselbe Antwort** für nicht existierende Benutzer und falsche Passwörter.
- **Begrenze die Anmeldeversuche** und aktiviere die Zwei-Faktor-Authentifizierung.

In den Logs suchst du nach vielen 500er-Fehlern von derselben Adresse, nach Bestellnummern, die nacheinander abgefragt werden, und nach Apostrophen oder HTML-Tags in den Parametern. Den Namen des Programms dagegen kann man leicht fälschen.

## Häufige Probleme mit Burp Suite

| Problem | Ursache | Lösung |
| --- | --- | --- |
| Die Seite lädt nicht | Intercept ist aktiv | Drücke Forward oder schalte es aus |
| Zertifikatsfehler | Das Zertifikat von Burp fehlt | Importiere es unter Zertifizierungsstellen |
| Keine Anfrage in der Historie | Der Browser nutzt den Proxy nicht | Prüfe Adresse und Port oder nutze den Browser von Burp |
| Port 8080 belegt | Ein anderes Programm nutzt ihn | Ändere den Port in den Proxy-Einstellungen |
| Eine Telefon-App funktioniert nicht | Akzeptiert nur das eigene Zertifikat | Nutze eine Testversion der App oder ein Laborgerät |
| Burp ist langsam | Zu wenig Speicher oder zu viel Traffic | Setze den Scope und schließe unnötige Tabs |

## Burp Suite Alternative: OWASP ZAP und Co.

| Programm | Nimm es, wenn |
| --- | --- |
| Burp Suite Community | Du willst manuelles Testen lernen, es gibt viele Anleitungen |
| Burp Suite Professional | Du testest beruflich |
| ZAP | Du willst einen kostenlosen Open-Source-Scanner |
| Caido | Du suchst einen neueren, schlankeren Proxy |

Wer anfängt, dem empfehle ich die Burp Community: Labore und Anleitungen setzen fast immer auf sie. ZAP ist die richtige Wahl, wenn du einen Scanner brauchst, ohne Geld auszugeben.

## Burp Suite lernen: Academy und Zertifizierung

Die **[Web Security Academy](https://portswigger.net/web-security)** von PortSwigger ist kostenlos und bietet praktische Labore direkt im Browser. Fang mit SQL-Injection, Zugriffskontrolle und XSS an: Dafür reichen Proxy und Repeater.

Die Zertifizierung heißt **Burp Suite Certified Practitioner (BSCP)**. Sie gilt fünf Jahre, und für die Prüfung brauchst du ein aktives Professional-Abo.

## Häufige Fragen

**Ist die Nutzung von Burp Suite legal?** Ja. Illegal ist es, sie gegen fremde Websites ohne schriftliche Erlaubnis einzusetzen. Zum Üben nimm die kostenlosen Labore.

**Ist Burp Suite ein Schwachstellenscanner?** Auch, aber nur in der Professional. In der Community findest du die Lücken von Hand.

**Wird Burp Suite noch genutzt?** Ja, es gehört zu den meistgenutzten Werkzeugen bei Tests von Webanwendungen und wird oft aktualisiert.

**Welche Grenzen hat Burp Suite?** Die Community speichert keine Projekte, die Professional kostet Geld, und keine der beiden versteht von allein die Logik deiner Website.

**Funktioniert Burp Suite online?** Nein, es ist ein Programm, das du auf dem Computer installierst.

## Quellen

- [PortSwigger: Ausgaben und Preis von Burp Suite](https://portswigger.net/burp/pro)
- [PortSwigger Docs: Burp Suite installieren](https://portswigger.net/burp/documentation/desktop/getting-started/system-requirements)
- [PortSwigger Docs: Zertifikat des Proxys](https://portswigger.net/burp/documentation/desktop/external-browser-config/certificate)
