---
title: "Proxy: Bedeutung, Einrichtung und Nutzung durch Hacker"
description: Was ein Proxy ist, wie du ihn unter Windows, Android und iPhone einrichtest und warum nur 34,5 % der kostenlosen funktionierten. Mit SOCKS5 und Pivoting.
image: /proxy.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - proxy
  - socks5
  - pivoting
  - tunneling
  - mitmproxy
slug: proxy
keyword: proxy
ai_label: translated
---
Ein **Proxy** steht zwischen dir und dem Internet: Du schickst ihm deine Anfrage, er leitet sie an die Seite weiter und gibt dir die Antwort zurück. Die Seite sieht dabei die IP-Adresse des Proxys, nicht deine. **Er ist kein VPN**: Meist gilt er nur für ein einziges Programm, er verschlüsselt den Datenverkehr nicht von selbst, und wer ihn betreibt, sieht zumindest, welche Seiten du aufrufst. Hier erfährst du, wie du ihn einrichtest, welche Risiken die kostenlosen mitbringen und wie Angreifer einen Proxy benutzen: Burp, SOCKS, Pivoting und das Stehlen von Sitzungen.

## Was genau ist ein Proxy?

Auf Englisch heißt „proxy“ Bevollmächtigter, also jemand, der an deiner Stelle handelt, und genau das tut ein Proxy-Server: Er spricht für dich mit der Seite. Das Wort gibt es auch außerhalb der Informatik: Ein Stellvertreterkrieg heißt auf Englisch proxy war, und in der Statistik ist ein Proxy-Indikator ein Wert, der eine schwer messbare Größe ersetzt.

![Eine Anfrage, die über einen Proxy läuft](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IFByb3h5IHwgU2VpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgSWNoIG3DtmNodGUgZGllIFNlaXRlIGF1ZnJ1ZmVuJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEVyIGZyYWd0IG1pdCBzZWluZXIgSVAtQWRyZXNzZSBhbiZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBBbnR3b3J0ZXQgZGVtIFByb3h5JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEdpYnQgZGlyIGRpZSBTZWl0ZSB6dXLDvGNrJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQxNiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzNC4yMTY3IiB5PSI4OSIgd2lkdGg9IjMxMi45IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gSWNoIG3DtmNodGUgZGllIFNlaXRlIGF1ZnJ1ZmVuPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iMjc2IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTkuMyIgeT0iMTYyIiB3aWR0aD0iMjIwLjA2NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEVyIGZyYWd0IG1pdCBzZWluZXI8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5JUC1BZHJlc3NlIGFuPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzQiIHgyPSI0NTQuNjY3IiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDcuMzU5IiB5PSIyNTgiIHdpZHRoPSIyNDMuOTQ5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQW50d29ydGV0IGRlbSBQcm94eTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwNyIgeDI9IjI4NCIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTQuNjMyMyIgeT0iMzMxIiB3aWR0aD0iMjcyLjA2OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEdpYnQgZGlyIGRpZSBTZWl0ZSB6dXLDvGNrPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODAiIHgyPSIxMDUuMzMzIiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHJveHk8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TZWl0ZTwvdGV4dD4KPC9zdmc+Cg==)

Man setzt ihn aus ganz verschiedenen Gründen ein:

- **Firma und Schule:** Seiten sperren, Surfverhalten protokollieren, heruntergeladene Dateien prüfen.
- **Standort:** eine Seite so sehen, wie sie aus einem anderen Land erscheint.
- **Tempo:** häufig angefragte Seiten zwischenspeichern (Cache).
- **Webseiten:** vor den Servern stehen, Besuche verteilen und HTTPS übernehmen.
- **Sicherheitstests:** eine Anfrage abfangen, ändern und beobachten, wie die Anwendung reagiert.
- **Angriff:** verbergen, woher man kommt, oder über einen schon kompromittierten Rechner in ein internes Netz gelangen.

### Was der Betreiber des Proxys sieht

| Datenverkehr | Was der Proxy sieht |
| --- | --- |
| Seite über HTTP | Alles: Seiten, Formulare, Cookies, Passwörter. Er kann die Antwort sogar verändern |
| Seite über HTTPS | Name der Seite, Zeitpunkte und Datenmenge. Nicht den Inhalt |
| HTTPS mit einem eigenen Zertifikat auf deinem Gerät | Wieder alles, wie im ersten Fall |

Die letzte Zeile ist die wichtigste. Verlangt ein Dienst, dass du ein **Zertifikat** installierst, um seinen Proxy zu nutzen, gibst du ihm die Macht, den verschlüsselten Verkehr zu öffnen. Auf einem verwalteten Firmenrechner oder in einem Labor ist das normal. Bei einem kostenlosen Dienst nicht.

## Arten von Proxy-Servern

| Typ | Wo er steht | Wofür er da ist |
| --- | --- | --- |
| **Forward-Proxy** | Vor den Surfenden | Der klassische Proxy: kommt im Auftrag der Nutzer ins Internet |
| **Reverse-Proxy** | Vor den Servern | Nimmt Besuche entgegen und verteilt sie an die dahinterliegenden Server |
| **Transparenter Proxy** | Im Netzwerk | Fängt den Verkehr ab, ohne dass du irgendetwas konfiguriert hast |
| **Web-Proxy** | Auf einer Webseite | Du tippst eine Adresse in ein Feld, und die Seite öffnet sich darin |
| **SOCKS5-Proxy** | In einem Programm oder auf einem Server | Transportiert Verbindungen aller Art, nicht nur Webseiten |
| **Residential-Proxy** | In Privathaushalten | Läuft über den Anschluss eines normalen Nutzers, wirkt also wie ein gewöhnlicher Besucher |
| **Datacenter-Proxy** | Auf einem gemieteten Server | Schnell und günstig, aber seine Adresse ist leicht zu erkennen |

Die Anbieter sprechen auch von „anonymen“ und „hochanonymen“ (Elite-)Proxys. Der Unterschied steckt in den Headern, den Zeilen, die eine Anfrage begleiten. Ein Proxy kann sich mit `Via` melden und deine Adresse in `X-Forwarded-For` eintragen. Ein anonymer schreibt deine Adresse nicht hinein, ein Elite-Proxy nicht einmal, dass er selbst ein Proxy ist. Er kennt dich trotzdem.

### HTTP oder SOCKS5: was du nehmen solltest

Ein **HTTP-Proxy** versteht das Web. Bei einer HTTPS-Seite bekommt er den Befehl `CONNECT` und öffnet einen Tunnel zum Server. Ein **SOCKS5-Proxy** schaut nicht darauf, was er transportiert: Er eignet sich für Browser, SSH, E-Mail und Scans. Keiner von beiden verschlüsselt die Strecke zwischen dir und dem Proxy, sofern das nicht schon das Programm macht, das du nutzt.

Bei SOCKS5 steckt ein Detail, über das viele stolpern: **wer den Namen der Seite in eine Adresse übersetzt**. Mit `curl` wird das gut sichtbar.

```bash
# Der Name wird von deinem Computer aufgelöst: Wer dein DNS betreibt, sieht ihn
curl --socks5 127.0.0.1:1080 http://intranet.example/
# Der Name wird vom Proxy aufgelöst: Von deinem Computer geht er nicht raus
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

Bei unserem Test mit einem nicht existierenden Namen hat der erste Befehl sofort abgebrochen, ohne den Proxy zu berühren. Beim zweiten tauchte der Fehler auf dem Server auf der anderen Seite auf. In Firefox steckt dieselbe Wahl im Kästchen **Bei Verwendung von SOCKS v5 den Proxy für DNS-Anfragen verwenden**.

## Proxy, VPN und Tor im Vergleich

| Frage | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| Was läuft darüber? | Meist ein Programm | Das ganze Gerät | Der Tor-Browser oder die eingerichteten Programme |
| Verschlüsselt er die Strecke bis zum Server? | Nicht von allein | Ja | Ja, in Schichten |
| Wer weiß, wer du bist und wohin du willst? | Der Betreiber des Proxys | Der Betreiber des VPN | Kein einzelner Knoten allein |
| Tempo | Hoch, wenn der Server gut ist | Hoch | Niedrig |
| Wann du ihn nimmst | Ein Test, eine App, ein Firmennetz | Öffentliches WLAN, Fernzugriff auf den Arbeitsplatz | Anonymität gegenüber der Seite |

Nimm einen **Proxy**, wenn nur ein einziges Programm von einer anderen Adresse aus ins Netz soll. Nimm ein VPN, wenn du den ganzen Verkehr in einem Netz schützen willst, dem du nicht traust. Nimm **Tor**, wenn niemand, auch nicht der Betreiber des Dienstes, dich mit der Seite in Verbindung bringen können soll. Wie das funktioniert, steht im Leitfaden zum [Darknet](/de/artikel/darknet/).

Keiner der drei verbirgt dich, wenn du dich mit deinem Konto anmeldest. Cookies, Logins und Eigenheiten des Browsers verraten dich auch dann, wenn sich die IP-Adresse geändert hat.

## Kostenlose Web-Proxys: So funktionieren sie und welche Risiken es gibt

Ein **Web-Proxy** (Proxy-Seite, Online-Proxy) ist eine Seite mit einem Eingabefeld: Du gibst eine Adresse ein, und die Seite öffnet sich darin. Du installierst nichts, und um eine öffentliche Seite aus einem anderen Land zu sehen, reicht das oft. Die Grenzen kommen schnell: Videos starten nicht, Logins scheitern, die Prüfung „Ich bin kein Roboter“ taucht ständig auf.

Das Risiko liegt in der Funktionsweise: Die Seite holt die Inhalte ab und schreibt sie **selbst** um, bevor sie dir geschickt werden. Deshalb kann sie auch mitlesen, was du in die Formulare einer HTTPS-Seite schreibst, denn die verschlüsselte Verbindung endet auf ihrem Server.

Die Listen mit **Free-Proxys** sind etwas anderes: Adressen und Ports, die du in die Einstellungen eintragst. Eine Forschergruppe hat sie 30 Monate lang täglich geprüft. Von über 640.600 kostenlosen Proxys aus 11 Listen:

- hat nur **34,5 %** mindestens einmal funktioniert;
- veränderten **16.923** den Inhalt der Seiten;
- schienen **42.206** auf MikroTik-Routern zu laufen, also auf Geräten, deren Besitzer vielleicht nicht weiß, dass er sie teilt.

**Welcher Proxy ist der beste kostenlose?** Einer, den du selbst betreibst, zum Beispiel auf einem eigenen Server mit `ssh -D`, oder der kostenlose Tarif eines Anbieters, der einen Namen, einen Firmensitz und eine klare Datenschutzerklärung hat. Niemals eine anonyme Adresse aus einer Liste. Wenn du doch einen nutzen musst, dann ohne dich in irgendein Konto einzuloggen, nur für HTTPS-Seiten, ohne Zertifikate oder Programme zu installieren. Warnt der Browser, dass das Zertifikat ungültig ist, brich ab.

### Residential-Proxys: Wenn der Ausgang im Wohnzimmer eines Fremden liegt

Ein **Residential-Proxy** verkauft den Zugang über Heimanschlüsse. Manche Leute lassen das gegen ein paar Euro zu. Viele wissen nichts davon: Der Code steckt in kostenlosen Apps, kostenlosen VPNs oder in TV-Boxen, die schon beim Kauf infiziert sind.

Im Januar 2026 ist Google gegen eines dieser Netze, **IPIDEA**, vorgegangen und hat mehr als 600 Android-Apps mit dem Code darin gezählt. Wer in so einem Netz landet, hat echte Probleme: Die Aktionen eines Unbekannten laufen über seine Adresse, und sein Gerät wird zur Tür ins Heimnetz.

Misstrau Apps, die dafür bezahlen, dass du „ungenutzte Bandbreite“ teilst, und Boxen, die dir gratis jeden Stream versprechen.

### Öffnet ein Proxy gesperrte Seiten?

Manchmal ja, wenn die Sperre nur die Adresse oder das DNS prüft. Oft nicht: Videoplattformen, Spiele und Streamingdienste erkennen Proxy-Adressen und lehnen sie ab. Im Schul- oder Firmennetz kann das Umgehen des Filters gegen die Regeln verstoßen. Und ein illegaler Inhalt bleibt illegal, auch wenn er über einen Proxy aufgerufen wird.

## Proxy einrichten

Du brauchst zwei Angaben: **Adresse** (oder Name) und **Port**, zum Beispiel `proxy.example` und `8080`. Beides bekommst du vom Netzwerkadministrator oder vom Dienst. Endet die Adresse dagegen mit `.pac`, ist das ein Skript, das den Proxy selbst auswählt: Dann gehört sie in die automatische Konfiguration.

### Proxy unter Windows

1. Öffne **Einstellungen**, **Netzwerk und Internet**, **Proxy**.
2. Unter **Manuelle Proxyeinrichtung** wählst du neben **Proxyserver verwenden** die Option **Einrichten**.
3. Schalte den Schalter ein, trage Adresse und Port ein und klicke auf **Speichern**.
4. Gibt es Seiten, die ohne Proxy aufgerufen werden sollen, trägst du sie bei den Ausnahmen durch Semikolon getrennt ein.

VPN-Verbindungen haben eine eigene Proxy-Einstellung, wie die [Microsoft-Anleitung](https://support.microsoft.com/de-de/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1) erklärt. Im Terminal prüfst du das so:

```powershell
# Proxy des Benutzers: ProxyEnable auf 0 bedeutet aus
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Adresse und Port, wie sie in den Einstellungen stehen
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy der Programme, die WinHTTP verwenden, einer anderen Einstellung
netsh winhttp show proxy
```

### Proxy unter Android

1. Öffne **Einstellungen**, **Netzwerk & Internet**, **Internet**.
2. Tippe auf das WLAN, mit dem du verbunden bist: Es öffnen sich die **Netzwerkdetails**. Wähle dann **Ändern**.
3. Öffne die **Erweiterten Optionen**, suche **Proxy** und wähle **Manuell**.
4. Fülle **Proxy-Hostname** und **Proxy-Port** aus und speichere.

Das sind die Namen bei Android ohne Anpassungen: Dein Hersteller kann sie geändert haben, dann suche in den Einstellungen nach „Proxy“. Android selbst warnt, dass der Proxy nur vom Browser genutzt wird und dass **andere Apps ihn ignorieren könnten**.

### Proxy auf dem iPhone

1. Öffne **Einstellungen**, **WLAN**.
2. Tippe auf das **(i)** neben dem Netzwerk, mit dem du verbunden bist.
3. Scrolle bis zur Option für die Proxy-Konfiguration und wechsle in den manuellen Modus.
4. Trage Server und Port ein und speichere.

Auch hier gilt das nur für dieses Netzwerk. Mit mobilen Daten wird der Proxy nicht benutzt.

### Proxy im Browser und auf dem Mac

**Chrome** übernimmt in der Regel den Proxy des Systems. **Firefox** kann einen eigenen haben: Unter **Allgemein** in den Einstellungen suchst du den Bereich zum Netzwerk und wählst **Manuelle Proxy-Konfiguration**. Das ist praktisch für Tests, weil der Rest des Rechners normal weiter ins Netz geht.

Auf dem **Mac** öffnest du **Systemeinstellungen**, **Netzwerk**, wählst den Dienst und dann **Details** und **Proxys**.

Chrome akzeptiert außerdem beim Start einen Proxy, nützlich für ein eigenes Profil:

```bash
# Ein eigenes Profil, das über einen lokalen SOCKS5-Proxy läuft
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy im Terminal unter Linux

```bash
# Nur für einen Befehl
curl -x http://proxy.example:8080 http://example.com/
# Alle Programme in diesem Fenster, die diese Variablen lesen
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Adressen, die ohne Proxy erreicht werden sollen
export no_proxy=localhost,127.0.0.1
# Schaltet alles aus
unset http_proxy https_proxy no_proxy
```

Ignoriert `curl` den Proxy, den du ihm gegeben hast, schau dir `no_proxy` an: Bei unserem Test ist eine Adresse aus dieser Liste direkt verbunden worden, obwohl der Proxy im Befehl stand. `curl --noproxy ''` hebt die Liste auf.

### Proxy wieder entfernen und wann du misstrauisch werden solltest

Geh zurück in dieselbe Ansicht und schalte den Schalter aus, oder wähle unter Android **Keine**. Auf dem iPhone schaltest du den Proxy in derselben Option aus, in der du ihn eingeschaltet hast; in Firefox wählst du **Kein Proxy**. Meldet der Browser, dass er sich nicht mit dem Proxy-Server verbinden kann, steckt meist eine alte Adresse in den Einstellungen.

Findest du zu Hause einen Proxy, den **du nicht selbst eingetragen hast**, nimm ihn ernst. Manche Schadprogramme setzen einen, damit der Datenverkehr über ihr Programm läuft. Schalte ihn aus, prüfe die Programme und Erweiterungen, die du zuletzt installiert hast, mach einen Scan und schau nach, ob ein Zertifikat aufgetaucht ist, das du nicht kennst. Schaltet er sich von selbst wieder ein, setzt ihn etwas immer wieder. Auf einem Firmenrechner ist das dagegen normal: Frag erst nach, bevor du daran drehst.

## Interception-Proxys: Burp Suite und mitmproxy

Ab hier arbeitest du nur an Systemen, die dir gehören, oder mit einer schriftlichen Erlaubnis. Die Ausgaben, die du siehst, stammen aus unserem isolierten Labor, mit den Versionen, wo es darauf ankommt.

Ein **Interception-Proxy** sitzt zwischen deinem Browser und der Anwendung, die du testest. Er hält jede Anfrage an, zeigt sie dir im Klartext und lässt dich sie ändern, bevor sie rausgeht. So siehst du am schnellsten, dass eine Prüfung, die nur in der Seite stattfindet, nichts schützt: Es reicht, den Preis, die Kennung oder die Rolle zu ändern, nachdem der Browser schon grünes Licht gegeben hat.

- [Burp Suite](/de/artikel/burp-suite/) lauscht auf `127.0.0.1:8080` und hat die vollständigste Oberfläche für Webanwendungen.
- OWASP ZAP ist kostenlos und frei.
- mitmproxy läuft im Terminal und wird mit Python-Skripten gesteuert.

```bash
# Normaler Proxy auf Port 8080, der die Anfragen ausgibt
mitmdump -p 8080
# Speichert den gesamten Verkehr in einer Datei zum späteren Öffnen
mitmdump -p 8080 -w traffic.mitm
# Steht vor einem einzigen Server, ohne den Client zu konfigurieren
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Fängt nur ein Programm auf demselben Computer ab
mitmproxy --mode local:curl
```

### Warum HTTPS Fehler wirft und wie du das löst

Um HTTPS zu lesen, erstellt der Proxy im Moment der Anfrage für jede Seite ein gefälschtes Zertifikat. Der Client lehnt es ab, bis er der Stelle vertraut, die es signiert hat. Mit `curl` und mitmproxy 12.3.2 haben wir das gesehen:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

Im Fenster des Proxys sieht man dasselbe von der anderen Seite:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

Gibst du das Zertifikat des Proxys an, geht die Anfrage durch, und die Stelle, die das Zertifikat der Seite ausstellt, ist jetzt mitmproxy:

```bash
# Vertraut dem Zertifikat von mitmproxy nur für diesen Befehl
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

Auf einem Testtelefon stellst du den Proxy im WLAN ein und öffnest `mitm.it`, um das Zertifikat herunterzuladen. Auf dem iPhone musst du zusätzlich unter **Einstellungen**, **Allgemein**, **Info**, **Zertifikatsvertrauenseinstellungen** volles Vertrauen aktivieren. Alle Schritte stehen in der [mitmproxy-Dokumentation](https://docs.mitmproxy.org/stable/concepts/certificates/).

Funktioniert der Browser, eine App aber nicht, gibt es drei typische Gründe: Die App ignoriert den Proxy, sie vertraut den vom Nutzer hinzugefügten Zertifikaten nicht, oder sie verwendet **Certificate Pinning** (sie akzeptiert nur ein vorab festgelegtes Zertifikat). Eine App, die sich weigert, mit deinem Proxy zu reden, ist an dieser Stelle gut gebaut.

> Entferne das Testzertifikat, wenn du fertig bist. Wer den privaten Schlüssel dieses Proxys stiehlt, kann sich vor deinem Gerät als jede beliebige Seite ausgeben.

## SOCKS-Proxy und Pivoting: in ein internes Netz einsteigen

**Pivoting** heißt, einen kompromittierten Rechner als Sprungbrett in ein Netz zu benutzen, das du von außen nicht erreichst. In unserem Labor gibt es drei Maschinen:

| Maschine | Adresse | Was sie erreicht |
| --- | --- | --- |
| Angreifer | `10.10.14.5` | Nur das Pivot |
| Pivot | `10.10.14.20` und `172.16.5.1` | Beide Netze |
| Interner Server | `172.16.5.10` | Nur das interne Netz |

Vom Angreifer aus antwortet der interne Server nicht. Jede Technik unten macht ihn erreichbar.

![Ein SOCKS-Proxy über das Pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBbmdyZWlmZXIgfCBQaXZvdCB8IEludGVybmVyIFNlcnZlciZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IMOWZmZuZXQgZGVuIFR1bm5lbCB1bmQgZWluZW4gbG9rYWxlbiBTT0NLUy1Qcm94eSZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEZyYWd0IGRpZSBTZWl0ZSBkZXMgaW50ZXJuZW4gU2VydmVycyBhbiZxdW90OywgJnF1b3Q7ISAyICZndDsgMyB8IFZlcmJpbmRldCBzaWNoIGF1cyBkZW0gaW50ZXJuZW4gTmV0eiZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBBbnR3b3J0ZXQgZGVtIFBpdm90JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IERpZSBBbnR3b3J0IGtvbW10IGR1cmNoIGRlbiBUdW5uZWwgenVyw7xjayZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1ODMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDEuMzQyOSIgeT0iMTE0IiB3aWR0aD0iMjk4LjY0OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIMOWZmZuZXQgZGVuIFR1bm5lbCB1bmQgZWluZW48L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5sb2thbGVuIFNPQ0tTLVByb3h5PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI3OS40Nzc3IiB5PSIyMTAiIHdpZHRoPSIyMjIuMzc4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gRnJhZ3QgZGllIFNlaXRlIGRlczwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmludGVybmVuIFNlcnZlcnMgYW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyODIiIHgyPSIyNzYiIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIzOC4xMTQiIHk9IjMwNiIgd2lkdGg9IjI2Mi40MzkiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBWZXJiaW5kZXQgc2ljaCBhdXMgZGVtPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+aW50ZXJuZW4gTmV0ejwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzc4IiB4Mj0iNDU0LjY2NyIgeTI9IjM3OCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjUyLjM2NiIgeT0iNDAyIiB3aWR0aD0iMjMzLjkzNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEFudHdvcnRldCBkZW0gUGl2b3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0NTEiIHgyPSIyODQiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ5LjIzOTUiIHk9IjQ3NSIgd2lkdGg9IjI4Mi44NTQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDk3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBEaWUgQW50d29ydCBrb21tdCBkdXJjaDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1MjAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRlbiBUdW5uZWwgenVyw7xjazwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTQ3IiB4Mj0iMTA1LjMzMyIgeTI9IjU0NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkFuZ3JlaWZlcjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBpdm90PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+SW50ZXJuZXI8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2VydmVyPC90ZXh0Pgo8L3N2Zz4K)

### ssh -D: ein SOCKS-Proxy mit dem, was schon da ist

Hast du Zugang per [SSH](/de/artikel/ssh/) zum Pivot, musst du nichts hochladen.

```bash
# SOCKS-Proxy auf Port 1080 deines Computers, ohne eine Shell zu öffnen
ssh -D 1080 -N -f james@10.10.14.20
# Test: Die interne Seite kommt über das Pivot an
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` richtet den Proxy ein, `-N` führt keine Befehle aus, `-f` schickt SSH in den Hintergrund. Findest du dagegen auf einem Rechner schon einen offenen SOCKS, starte mit dem Leitfaden zu Port 1080. Kann das Pivot nach außen, du aber nicht hinein, geht es andersherum:

```bash
# Vom Pivot aus: Der SOCKS-Proxy öffnet sich auf dem Rechner des Angreifers
ssh -R 1080 -N -f james@10.10.14.5
```

Mit nur dem Port nach `-R` macht SSH einen SOCKS-Proxy: Der Port öffnet sich bei dir, die Verbindungen starten vom Pivot aus. Nimm ein eigens dafür angelegtes Konto: Dieses Pivot hat einen Schlüssel, der bei dir hineinführt.

### proxychains: auch Programme durch den Proxy schicken, die davon nichts wissen

Proxychains fängt die Verbindungen eines Programms ab und schickt sie durch den Proxy. Am Ende von `/etc/proxychains4.conf` trägst du deinen eigenen ein und entfernst die Beispielzeile:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Vollständiger Scan von drei Ports über das Pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

In unserem Labor mit proxychains 4.17 und Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Was meist schiefgeht:

- **SYN-Scan (`-sS`)**: Er funktioniert nicht. Er baut die Pakete selbst und umgeht den Proxy. Bei uns hat er `failed to determine route` geantwortet. Nimm `-sT`.
- **Ping und UDP**: proxychains transportiert nur TCP. Du brauchst `-Pn`, sonst wirkt der Host ausgeschaltet.
- **Geschlossene oder gefilterte Ports**: Verlass dich nicht auf den Unterschied, über einen Proxy verwechseln sich die beiden Fälle.
- **Statisch kompilierte Programme**, wie viele in Go geschriebene: Sie ignorieren proxychains. Suche nach ihrer eigenen Proxy-Option.
- **Langsamkeit**: Wähle wenige Ports oder lade den Scanner direkt auf das Pivot.

### chisel: ein SOCKS-Proxy in HTTP

Chisel ist ein einziges Programm, das Client und Server zugleich ist. Der Tunnel läuft in einer Webverbindung, nützlich, wenn vom Pivot aus nur Ports erreichbar sind, die ein Browser benutzt.

```bash
# Angreifer: wartet auf das Pivot und akzeptiert umgekehrte Tunnel
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: verbindet sich nach außen und öffnet einen SOCKS auf dem Rechner des Angreifers
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

Der Server bestätigt mit einer Zeile, die auf `R:127.0.0.1:1080=>socks: Listening` endet. Ab da nutzt du curl und proxychains wie zuvor. Ohne `--auth` kann jeder, der deinen Port findet, den Server benutzen: Setz ihn immer ein. Ohne TLS ist die erste Anfrage im Netz lesbar, und darin steht `chisel-v3`.

### ligolo-ng: eine Route statt eines Proxys

Ligolo-ng verwendet kein SOCKS. Es legt eine virtuelle Netzwerkkarte auf deinem Rechner an: Das interne Netz wird zu einer Route, und Programme laufen ohne proxychains.

```bash
# Angreifer: startet den Server mit einem selbst erzeugten Zertifikat
sudo ./proxy -selfcert
# Pivot: verbindet sich, Administratorrechte sind nicht nötig
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

Den Fingerabdruck des Zertifikats zeigt der Befehl `certificate_fingerprint` in der Konsole des Servers. Danach, ebenfalls in der Konsole:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

Bei unserem Test hat `nmap -sS` dasselbe Ergebnis wie der Scan mit proxychains geliefert, nur schneller. Der Server muss allerdings die Netzwerkkarte anlegen, deshalb brauchst du auf **deinem** Rechner Administratorrechte. Beim Start warnt er außerdem, dass der Standardname `ligolo` im Zertifikat für Verteidiger ein Anhaltspunkt ist.

### Welches Werkzeug du nehmen solltest

| Werkzeug | Auf das Pivot hochzuladen | Geht `nmap -sS`? | Wann es sich lohnt |
| --- | --- | --- | --- |
| `ssh -D` | Nichts | Nein | Du hast schon einen SSH-Schlüssel oder ein Passwort |
| chisel | Eine Datei | Nein | Nur Webverkehr kommt hinaus |
| ligolo-ng | Eine Datei | Ja | Großes Netz, viele Werkzeuge, lange Tests |

Das vollständige Vorgehen mit mehreren Sprüngen hintereinander steht im Leitfaden zum Pivoting.

## Offene Proxys finden

Ein **offener Proxy** nimmt Anfragen von jedem an. Steht er auf einem Rechner mit einem Bein im internen Netz, ist er schon ein fertiges Pivot: kein Exploit nötig, du musst nur fragen. Die Ports, auf die du achten musst, sind `3128` (Squid), `8080`, `8888` und `1080` (SOCKS).

```bash
# Sucht Proxys im autorisierten Netz
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Prüft, ob der Proxy wirklich eine interne Adresse öffnet
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# Derselbe Test von Hand
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

Bei unserem Test hat Nmap `Potentially OPEN proxy` geantwortet, und `curl` hat die interne Seite gezeigt. Die Argumente sind wichtig: Ohne sie versucht das Skript, eine Seite im Internet zu erreichen, und bemerkt eventuell einen Proxy nicht, der nur im internen Netz erreichbar ist.

Im Bericht hältst du fest, was erreichbar ist: Verwaltungsoberflächen, Dienste, die auf `127.0.0.1` des Proxys lauschen, Cloud-Adressen. Das ist derselbe Schaden wie bei einer SSRF (ein Server, den man dazu bringt, Anfragen für dich zu stellen). Squid hat einen eigenen Leitfaden: Port 3128.

## Reverse-Proxy: wofür er da ist und wie man ihn missbraucht

Ein **Reverse-Proxy** steht vor den Servern einer Seite. Nginx, HAProxy, Traefik und Netze wie Cloudflare machen diese Arbeit: Sie nehmen den Besuch entgegen, übernehmen HTTPS und reichen die Anfrage an die Anwendung weiter. **Nginx Proxy Manager** ist ein Panel, mit dem du das im Browser einrichten kannst, in Heimservern sehr verbreitet.

Das Problem entsteht, wenn Proxy und Anwendung **nicht dasselbe verstehen**.

### X-Forwarded-For: eine fremde Adresse vortäuschen

Die Anwendung hinter dem Proxy sieht immer die Adresse des Proxys. Die echte steht in einem Header, den aber auch der Besucher selbst mitschicken kann.

```bash
# Der Besucher gibt eine erfundene Adresse an
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Mit der meistkopierten Nginx-Konfiguration, `$proxy_add_x_forwarded_for`, hat die Anwendung bei unserem Test Folgendes bekommen:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

Der falsche Wert steht **vorne**, der echte hinten. Eine Anwendung, die den ersten liest, lässt sich täuschen: So lassen sich Versuchslimits, Listen erlaubter Adressen und Protokolle aushebeln. Probier es mit `127.0.0.1` an einem Panel, das nur lokal antwortet.

So behebst du das: Der erste Proxy der Kette **überschreibt** den Header, und die Anwendung vertraut nur den Proxys, die sie kennt.

```nginx
# Wirft das weg, was der Besucher geschrieben hat
proxy_set_header X-Forwarded-For $remote_addr;
```

### Ein vergessener Schrägstrich in proxy_pass

```nginx
# Falsch: Der Schrägstrich nach /api fehlt
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

Bei unserem Test hat der Server dahinter, als wir `/api../admin` angefragt haben, `/v1/../admin` erhalten. Löst die Anwendung die beiden Punkte auf, verlässt man den veröffentlichten Ordner und landet bei `/admin`. Mit `location /api/` funktioniert der Trick nicht.

```bash
# --path-as-is verhindert, dass curl den Pfad selbst korrigiert
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Wenn sich Proxy und Server dagegen nicht einig sind, **wo eine Anfrage endet**, landet man beim HTTP-Request-Smuggling. Und findest du die echte Adresse des Servers, vielleicht über einen alten DNS-Eintrag, versuchst du, direkt mit ihm zu sprechen, ohne den Proxy und seine Schutzmaßnahmen. Deshalb sollte der Server nur Verbindungen von seinem Reverse-Proxy annehmen.

## Adversary-in-the-Middle: der Proxy, der die Sitzung stiehlt

Beim **Adversary-in-the-Middle** (AiTM) ist die falsche Seite keine Kopie, sondern ein Reverse-Proxy vor der **echten** Seite. Das Opfer sieht die authentische Seite, gibt das Passwort ein und meistert auch den zweiten Faktor. Der Proxy behält das Sitzungs-Cookie, also den Nachweis, dass die Anmeldung schon erfolgt ist.

![Der Diebstahl der Sitzung über einen Reverse-Proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDY1NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPcGZlciB8IFNlaXRlIGRlcyBBbmdyZWlmZXJzIHwgRWNodGUgU2VpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgw5ZmZm5ldCBkZW4gTGluayB1bmQgZ2lidCBkYXMgUGFzc3dvcnQgZWluJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgTGVpdGV0IGRhcyBQYXNzd29ydCBhbiBkaWUgZWNodGUgU2VpdGUgd2VpdGVyJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IEZyYWd0IG5hY2ggZGVtIHp3ZWl0ZW4gRmFrdG9yJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEdpYnQgZGVuIENvZGUgZWluJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgTGVpdGV0IGRlbiBDb2RlIHdlaXRlciZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IERhcyBTaXR6dW5ncy1Db29raWUgYmxlaWJ0IGJlaW0gQW5ncmVpZmVyJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjY1NiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjY0NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI2NDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI2NDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0MC45NTc3IiB5PSIxMTQiIHdpZHRoPSIyOTkuNDE4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gw5ZmZm5ldCBkZW4gTGluayB1bmQgZ2lidCBkYXM8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5QYXNzd29ydCBlaW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIyMi41MTMiIHk9IjIxMCIgd2lkdGg9IjI5My42NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIExlaXRldCBkYXMgUGFzc3dvcnQgYW4gZGllPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+ZWNodGUgU2VpdGUgd2VpdGVyPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSI0NTQuNjY3IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMzUuMjI1IiB5PSIzMDYiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gRnJhZ3QgbmFjaCBkZW0gendlaXRlbjwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPkZha3RvcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM3OCIgeDI9IjI4NCIgeTI9IjM3OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODcuNzU5NSIgeT0iNDAyIiB3aWR0aD0iMjA1LjgxNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEdpYnQgZGVuIENvZGUgZWluPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDUxIiB4Mj0iMjc2IiB5Mj0iNDUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDEuNTgxIiB5PSI0NzUiIHdpZHRoPSIyNTUuNTA1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ5NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gTGVpdGV0IGRlbiBDb2RlIHdlaXRlcjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTI0IiB4Mj0iNDU0LjY2NyIgeTI9IjUyNCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjIzLjg2MiIgeT0iNTQ4IiB3aWR0aD0iMjkwLjk0NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI1NzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjYuIERhcyBTaXR6dW5ncy1Db29raWUgYmxlaWJ0PC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU5MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+YmVpbSBBbmdyZWlmZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI2MjAiIHgyPSIyODQiIHkyPSI2MjAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PcGZlcjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2VpdGUgZGVzPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+QW5ncmVpZmVyczwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5FY2h0ZSBTZWl0ZTwvdGV4dD4KPC9zdmc+Cg==)

Microsoft hat eine solche Kampagne beschrieben, die sich gegen mehr als 10.000 Organisationen richtete und mit Evilginx2 umgesetzt wurde. Mit dem gestohlenen Cookie kamen die Angreifer ins Postfach, ohne sich erneut anzumelden, und schalteten sich in Zahlungsgespräche ein.

Der Schwachpunkt ist einer: **Die Adresse in der Leiste ist nicht die richtige.** Das Schloss hilft nicht, weil auch der Proxy ein gültiges Zertifikat hat. SMS-Codes und Code-Apps reichen nicht. Ein [Passkey](/de/artikel/passkey/) oder ein Sicherheitsschlüssel schon, denn er antwortet nur auf die Domain, für die er erstellt wurde.

Bei einem autorisierten Test werden vorab Empfänger, Dauer und das Ende der gesammelten Sitzungen vereinbart. Wie man sich darauf vorbereitet, steht im Leitfaden zu Evilginx.

## Einen Proxy oder Tunnel im Netz erkennen

| Signal | Was es sein kann | Wo du nachsiehst |
| --- | --- | --- |
| `sshd` öffnet Verbindungen zu vielen internen Hosts | `ssh -D` | Verbindungen des Servers, SSH-Log |
| Eine Webverbindung, die stundenlang offen bleibt | chisel oder ähnliche | Protokolle des Firmenproxys und der Firewall |
| `chisel-v3` in einer Anfrage mit `Upgrade: websocket` | chisel ohne TLS | IDS, Netzwerkmitschnitt |
| Zertifikat mit dem Namen `ligolo`, Port `11601` | ligolo-ng mit den Standardwerten | TLS-Logs |
| Ein einziger Server, der viele interne Ports ausprobiert | Scan über ein Pivot | Interne Firewall |
| Erfolgreicher Login von einem neuen Ort oder Anbieter, danach seltsame Regeln im Postfach | Gestohlenes Cookie per AiTM | Zugriffsprotokolle, Postfach |

Namen und Ports lassen sich in einer Minute ändern. Verlässlicher ist es, auf das **Verhalten** zu achten: ein Server, der keinen Grund hat, mit internen Rechnern zu sprechen, und genau das plötzlich tut.

### Einen SSH-Tunnel vom Pivot aus sehen

```bash
# Offene Verbindungen mit dem Programm, das sie nutzt
sudo ss -tnp state established
# Weiterleitungsversuche, die von SSH fehlschlugen oder abgelehnt wurden
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

Bei unserem Test sahen wir auf dem Pivot bei laufendem Proxy denselben Prozess `sshd` mit zwei Verbindungen: eine vom Angreifer und eine zum internen Server.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Nach dem Scan standen im Protokoll unseres Pivots auch die geschlossenen Ports:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Den Weg dichtmachen

1. Wo SSH-Weiterleitungen nicht gebraucht werden, setzt du `AllowTcpForwarding no` in `sshd_config`. Bei unserem Test öffnete sich der Proxy trotzdem noch auf dem Rechner des Angreifers, aber jede Anfrage wurde abgelehnt und protokolliert. Wer eine Shell hat, kann trotzdem weiteres hochladen: Das ist eine Hürde, keine Mauer.
2. **Begrenze die Verbindungen nach außen.** Ein Server soll nur die Adressen erreichen, die er braucht. Chisel und ligolo-ng bauen die Verbindung von innen nach außen auf.
3. **Trenne die Netze**, damit ein Pivot nicht alles sieht.
4. Verlange auf dem Firmenproxy eine Anmeldung und verbiete interne Ziele und `127.0.0.1`.
5. Gegen AiTM setzt du Passkeys oder Sicherheitsschlüssel ein und lässt Anmeldungen nur von verwalteten Geräten zu. Ist ein Konto kompromittiert, **widerrufe die Sitzungen**: Ein neues Passwort allein reicht möglicherweise nicht.

## Häufige Fragen zu Proxys

### Warum den Proxy ausschalten?

Zu Hause ist es besser, ihn ausgeschaltet zu lassen: Hast du keinen, den du nutzen müsstest, fehlt dir nichts. In der Firma lässt du den Proxy, den der Administrator eingestellt hat. Die Windows-Option, die die Einstellungen **automatisch erkennt**, ist etwas anderes und heißt nicht, dass du einen Proxy nutzt.

### Ist die Nutzung eines Proxys legal?

Ein Proxy ist ein ganz normales Netzwerkwerkzeug: Windows hat sogar eine eigene Einstellungsseite, um ihn einzurichten. Entscheidend ist, was du damit machst: Sich geschützte Daten ohne Erlaubnis zu verschaffen, bleibt in Deutschland nach § 202a StGB eine Straftat, auch wenn du dabei zehn Proxys hintereinander nutzt. Für einen konkreten Fall frag einen Anwalt. Der Betreiber kann Protokolle haben, die zu dir führen.

### Wie erkenne ich, ob ich einen Proxy nutze?

Schau in die Netzwerkeinstellungen des Geräts und in die von Firefox, die sich unterscheiden können. Vergleiche dann deine öffentliche IP-Adresse auf einer Seite, die sie anzeigt, im Browser und auf dem Handy über mobile Daten. Ein transparenter Proxy taucht in den Einstellungen nicht auf: Ein Hinweis ist das Zertifikat einer bekannten Seite, das von deiner Firma statt von einer öffentlichen Stelle ausgestellt wurde.

## Quellen

- [MDN: Proxy-Server und Tunnel](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: einen Proxyserver in Windows verwenden, mit den offiziellen Seiten der anderen Systeme](https://support.microsoft.com/de-de/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: Zertifikate, Modi und Optionen](https://docs.mitmproxy.org/stable/concepts/certificates/)
