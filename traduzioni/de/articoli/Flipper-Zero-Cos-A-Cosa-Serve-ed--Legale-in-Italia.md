---
title: "Flipper Zero: Was ist das und ist er in Deutschland legal?"
description: "Flipper Zero: was er kann, was er kostet, welche Alternativen und Firmware es gibt. Praxis zu NFC, RFID, Toren und BadUSB, mit den Grenzen in Deutschland."
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Flipper Zero
  - NFC
  - RFID
  - Sub-GHz
  - BadUSB
slug: flipper-zero
keyword: flipper zero
ai_label: translated
---
**Der Flipper Zero ist ein Taschengerät, das Badges, Fernbedienungen und andere Funksignale liest, speichert und in manchen Fällen kopiert.** In Deutschland ist der Kauf legal: Entscheidend ist, wofür du ihn einsetzt. Hier findest du Preis, Alternativen und Firmware, dann die praktischen Tests Schritt für Schritt und wie du dich schützen kannst.

## Was ist der Flipper Zero?

Der Flipper Zero ist ein kleines Gerät mit Display, Tasten und Akku, das Flipper Devices herstellt. Darin stecken Antennen und Chips, für die man sonst mehrere Geräte bräuchte. Er liest ein Signal, speichert es und spielt es, wenn die Technik das erlaubt, anstelle des Originals wieder ab.

Kein Zauberstab: Er funktioniert gut mit alten oder unverschlüsselten Technologien, mit modernen kaum. Ein Großteil der viralen Videos zeigt veraltete Anlagen oder inszenierte Szenen.

## Was kann man mit dem Flipper Zero machen?

Mit dem Flipper Zero kann man Geräte verstehen und testen, die auf wenige Meter funken. Sicherheitsprofis nutzen ihn, um einem Kunden zu zeigen, dass sich ein Badge kopieren lässt oder dass ein USB-Anschluss alles akzeptiert.

| Teil | Spricht mit | Was du damit machst |
| --- | --- | --- |
| Sub-GHz | Fernbedienungen von Toren und Garagen, Funksensoren | Mithören, speichern, wo erlaubt erneut senden |
| NFC (13,56 MHz) | Neuere Badges, ÖPNV-Karten, Tags | Lesen, speichern, emulieren |
| RFID (125 kHz) | Ältere Badges und Schlüsselanhänger | Lesen, emulieren, auf eine leere Karte kopieren |
| Infrarot | TV, Klimaanlagen, Beamer | Universalfernbedienung |
| iButton | Kontaktschlüssel für Haus- und Hoftore | Lesen, speichern, emulieren |
| USB und Bluetooth | Computer | Als Tastatur Befehle eintippen (BadUSB) |
| GPIO | Elektronikplatinen und externe Module | Wi-Fi- oder GPS-Module anschließen oder eine Schaltung untersuchen |

Außerdem kann er als U2F-Sicherheitsschlüssel dienen, also als zweiter Faktor bei der Anmeldung an einem Webkonto.

## Ist der Flipper Zero in Deutschland legal?

**Ja: Kauf und Besitz sind legal.** Es gibt kein Verbot für das Gerät. Problematisch ist die Nutzung.

| Was du tust | Erlaubt? |
| --- | --- |
| Du liest einen Badge, ein Tor oder eine Fernbedienung, die dir gehören | Ja |
| Du prüfst die Anlagen eines Kunden mit schriftlicher Genehmigung | Ja, im Rahmen dieser Genehmigung |
| Du kopierst den Badge deines Büros, ohne die Firma zu fragen | Nein, auch wenn der Badge in deiner Tasche steckt |
| Du öffnest ein Tor oder eine Tür, die dir nicht gehört | Nein, das kann eine Straftat sein |
| Du sendest auf nicht zugelassenen Frequenzen oder störst eine Funkverbindung | Nein |

Jedes Land legt fest, welche Frequenzen du nutzen darfst. Die offizielle Firmware sperrt in deiner Region die verbotenen Frequenzen von selbst. Eine Firmware, die diese Sperre aufhebt, ändert das Gesetz nicht: Verantwortlich ist, wer sendet. Prüfe vor einer Reise die Regeln des Ziellandes: In Brasilien wurde das Gerät zum Beispiel am Zoll beschlagnahmt.

#### Deutschland: wo die Grenze liegt

Kauf und Besitz sind legal. Die Grenze setzt das Strafgesetzbuch: § 202a StGB bestraft, wer sich ohne Erlaubnis Zugang zu geschützten Daten verschafft, und § 202c StGB, wer sich Programme oder Passwörter beschafft, um einen solchen Angriff vorzubereiten. Wer die eigenen Geräte testet oder mit schriftlichem Auftrag arbeitet, hat dieses Problem nicht. Pass nur bei der Garage im Hof auf: Die Fernbedienung gehört dir, die Anlage nicht.

## Flipper Zero kaufen: Preis und Bezugsquellen

Im offiziellen Shop kostet der Flipper Zero **169 Dollar plus Versand**. Der Preis kann je nach Land und Zeitpunkt abweichen. In Europa verkaufen ihn auch Händler wie Lab401. Kauf eine microSD dazu, denn in der Packung ist keine.

- **Amazon**: Hier verkaufen den Flipper Zero meist Drittanbieter, nicht Flipper Devices. Prüfe, wer versendet und wie viel mehr es kostet.
- **AliExpress und Temu**: Ein Flipper Zero zu einem sehr niedrigen Preis ist fast immer ein **Klon** oder nur eine Hülle beziehungsweise ein Zubehörteil.
- **Flipper Zero gebraucht**: Ein gebrauchter Flipper ist günstiger, aber lass dir das Lesen eines Tags und ein komplettes Update von Anfang bis Ende vorführen. Danach installierst du die offizielle Firmware selbst neu, denn du weißt nicht, was vorher darauf war.

## Alternativen zum Flipper Zero

Die Wahl hängt davon ab, was du tun willst, nicht davon, was am wenigsten kostet:

| Gerät | Besser als der Flipper bei | Schlechter bei |
| --- | --- | --- |
| LilyGO T-Embed CC1101 mit Bruce-Firmware | WLAN ist schon dabei, zusätzlich zu Sub-GHz und NFC | Nicht so schnell einsatzbereit: Die Firmware installierst und aktualisierst du selbst |
| Proxmark3 | Badges: geht bei RFID und NFC deutlich tiefer | Kann nur das und verlangt Einarbeitung |
| HackRF One | Funk: empfängt und sendet von 1 MHz bis 6 GHz und zeigt das Spektrum | Kosten, Platzbedarf und Vorkenntnisse |
| Smartphone mit NFC | Die gängigsten Tags lesen, kostenlos | Kein 125 kHz und kein Sub-GHz |

Wenn du von allem ein bisschen lernen willst, ist der Flipper nach wie vor am einfachsten. Wenn dich nur Badges interessieren, fang mit dem Proxmark3 an.

### Flipper Zero 2 und Flipper One: ist das dasselbe?

Nein. Ein **Flipper Zero 2** ist, soweit bekannt, nicht angekündigt. Der **Flipper One**, vorgestellt am 21. Mai 2026 und im November auf Kickstarter finanziert, ist ein tragbarer Linux-Computer. Er arbeitet mit Netzwerken, WLAN und 5G, nicht mit Badges und Fernbedienungen: ein anderes Produkt, nicht der Nachfolger. Wenn du NFC, RFID und Sub-GHz brauchst, lohnt es sich nicht, darauf zu warten.

### Einen Flipper Zero selbst bauen: lohnt sich das?

Ein vollständiger Klon macht viel Arbeit: Antennen, Akku und Display müssen zusammen entworfen werden. Sinnvoll ist es, **eine Funktion nach der anderen** zu bauen. Mit einer ESP32-Platine und einem CC1101-Funkmodul untersuchst du Fernbedienungen, mit einem PN532-Modul liest du NFC-Tags. Die freie Firmware **Bruce** kann beides und ist ein guter Ausgangspunkt. Auch ein selbst gebautes Gerät muss die in deinem Land zugelassenen Frequenzen einhalten.

## Erste Inbetriebnahme: microSD und Update

1. **Leg die microSD ein.** Ohne sie können viele Apps nichts speichern.
2. **Verbinde den Flipper** mit dem Handy über die Flipper Mobile App oder mit dem Computer über qFlipper.
3. **Installiere die Release-Version**, also die stabile. Die Versionen Dev und Release Candidate sind für Tester gedacht.
4. **Prüfe die Region.** Das Update erkennt das Land und schaltet die dort erlaubten Frequenzen frei.
5. **Probier es an etwas Eigenem aus**, zum Beispiel an deiner Busfahrkarte mit der NFC-App.

Wenn die Sub-GHz-App meldet, dass ein Update nötig ist, hast du Schritt drei übersprungen.

## So benutzt du den Flipper Zero: die praktischen Tests

Die folgenden Tests gelten für eigene Geräte oder für einen autorisierten Penetrationstest. Die Menünamen sind englisch, wie auf dem Display.

### RFID-Badge mit 125 kHz kopieren

Das sind die einfachsten Badges: Sie senden eine feste Nummer ohne Passwort an jeden, der sich nähert. Viele Büros und Fitnessstudios verwenden sie noch.

1. Öffne **125 kHz RFID**, wähle **Read** und leg den Badge auf die Rückseite.
2. Drück **More**, dann **Save**, und gib ihm einen Namen.
3. Wähl unter **Saved** den Punkt **Emulate**, damit der Flipper als Badge dient.
4. Für eine physische Kopie wähl **Write** und leg eine leere **T5577**-Karte auf.

Wenn nichts gelesen wird, ist der Badge wahrscheinlich NFC. Wenn `Successfully written` erscheint, aber die Tür sich nicht öffnet, prüfe die Karte: Die Meldung kann auch bei einer Nur-Lese-Karte kommen, die schon dieselben Daten enthält.

### NFC-Badge lesen und MIFARE-Classic-Schlüssel finden

Eine **MIFARE Classic** ist in Sektoren aufgeteilt, jeder davon mit zwei Schlüsseln gesichert. Der Flipper probiert zuerst eine Liste bekannter Schlüssel durch. Bleiben einige Sektoren verschlossen, nutzt er eine Schwäche der Crypto-1-Verschlüsselung aus: Er gibt sich als Badge aus, sammelt die Antworten des Lesers und berechnet daraus den Schlüssel. Der Angriff heißt **MFKey32**.

![So wird der Schlüssel eines MIFARE-Classic-Badges ausgelesen](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM2NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBUw7xybGVzZXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgR2lidCBzaWNoIGFscyBCYWRnZSBhdXMmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBBbnR3b3J0ZXQgbWl0IFphaGxlbiwgZGllIG1pdCBkZW0gU2NobMO8c3NlbCB6dXNhbW1lbmjDpG5nZW4mcXVvdDssICZxdW90OzEgJmd0OyAyIHwgS2VocnQgbWl0IGRlbSBiZXJlY2huZXRlbiBTY2hsw7xzc2VsIHVuZCBkZXIgS29waWUgZGVzIEJhZGdlcyB6dXLDvGNrJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM2NiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjM1NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjM1NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjE0OS43NDQiIHk9Ijg5IiB3aWR0aD0iMjYwLjUxMyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gR2lidCBzaWNoIGFscyBCYWRnZSBhdXM8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTAxLjc4NiIgeT0iMTYyIiB3aWR0aD0iMzU2LjQyOCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gQW50d29ydGV0IG1pdCBaYWhsZW4sIGRpZSBtaXQgZGVtPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TY2hsw7xzc2VsIHp1c2FtbWVuaMOkbmdlbjwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjM0IiB4Mj0iMTUwIiB5Mj0iMjM0IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI4NC4yNTk2IiB5PSIyNTgiIHdpZHRoPSIzOTEuNDgxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBLZWhydCBtaXQgZGVtIGJlcmVjaG5ldGVuIFNjaGzDvHNzZWw8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnVuZCBkZXIgS29waWUgZGVzIEJhZGdlcyB6dXLDvGNrPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIzMzAiIHgyPSI0MTAiIHkyPSIzMzAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTQ2IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5GbGlwcGVyIFplcm88L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5Uw7xybGVzZXI8L3RleHQ+Cjwvc3ZnPgo=)

1. Lies den Badge mit **NFC**, dann **Read**, und speichere ihn.
2. Öffne den gespeicherten Badge und wähle **Extract MF Keys**.
3. Halte den Flipper mehrmals an den Leser, bis er 10 Antworten gesammelt hat.
4. Berechne die Schlüssel mit **Mfkey32** in der App auf dem Handy oder mit der MFKey-App auf dem Flipper, die dafür einige Minuten braucht.
5. Lies den Badge erneut: Mit den neuen Schlüsseln öffnen sich weitere Sektoren.

Kein Zugriff auf den Leser? Bei manchen Karten funktioniert auch der Angriff nur über die Karte: Wähl nach **Read** erst **More** und dann **Crack nonces in MFKey32**. Für eine physische Kopie brauchst du eine **Magic Card**, eine spezielle Karte, deren Seriennummer sich ändern lässt, beschrieben mit der App NFC Magic.

**Wo Schluss ist.** Badges mit moderner Verschlüsselung, etwa gut konfiguriertes MIFARE DESFire, lassen sich so nicht öffnen. Von einer Kreditkarte liest der Flipper einige Daten, aber er erstellt keine Karte, mit der man bezahlen kann.

### Tore und Fernbedienungen: Sub-GHz

Erste Frage: Ist der Code fest oder wechselt er? Bei festem Code funktioniert das Kopieren. Beim **Rolling Code**, der sich bei jedem Druck ändert, funktioniert es nicht.

1. Öffne **Sub-GHz**, dann **Frequency Analyzer**, und halte die Fernbedienung nah an den Flipper, um die Frequenz abzulesen.
2. Geh zurück, wähl **Read** und drück die Fernbedienung erneut.
3. Sieh dir das Protokoll an. Wenn das Menü das Speichern erlaubt, ist der Code statisch: **Save** und dann **Send** vor dem Tor.
4. Ist das Protokoll unbekannt, nimm **Read RAW**: Es zeichnet das Signal unverändert auf, wie ein Aufnahmegerät.

In Europa sendet der Flipper nur in den Bereichen `433.05 - 434.79` MHz und `868.15 - 868.55` MHz. Erscheint `Transmission is blocked`, ist das kein Defekt: Diese Frequenz ist hier verboten.

> Zeichne die Fernbedienung deines Autos nicht mit Read RAW auf. Die Fernbedienung kann die Synchronisation verlieren und aufhören zu funktionieren. Die offizielle Dokumentation erklärt, wie du das behebst, manchmal braucht es die Vertragswerkstatt.

### BadUSB: der Flipper, der selbst am Computer tippt

Per USB angeschlossen meldet sich der Flipper als Tastatur. Der Computer vertraut Tastaturen und akzeptiert daher alles, was sie eintippen. Die Befehle stehen in einer Textdatei in **DuckyScript**. Diese Datei ist harmlos und zeigt einem Kunden das Problem:

```text
REM Harmloser Test: öffnet Notepad und schreibt eine Zeile
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` drückt Windows und R gleichzeitig, `DELAY` wartet die angegebene Zahl an Millisekunden, `STRINGLN` tippt und drückt Enter. Bei einem autorisierten Test ist der nächste Schritt, einen Nachweis zu sichern, zum Beispiel Benutzer und Rechte:

```text
REM Speichert auf dem PC, wer der Benutzer ist und welche Rechte er hat
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Speichere die Datei als `.txt` und kopiere sie mit qFlipper in den Ordner `badusb` der microSD.
2. Schließ qFlipper, sonst ist der Anschluss belegt.
3. Öffne auf dem Flipper **Bad USB**, wähle die Datei und stell mit der linken Taste das Tastaturlayout des Zielcomputers ein. Mit dem falschen erscheinen die Zeichen anders.
4. Schließ das Kabel an und drück **Run**.

Es funktioniert nur bei entsperrtem Bildschirm, und wer davorsteht, sieht die Fenster aufgehen. Die Technik ist einem Hardware-Keylogger verwandt: Die Verteidigung beginnt bei der Frage, wer an den Computer herankommt.

### WLAN mit ESP32-Platine und Marauder

Der Flipper **hat kein WLAN**. Dafür braucht es eine externe Platine mit ESP32-Chip, die an die oberen Pins angeschlossen wird, und die Firmware **Marauder**. Damit siehst du im eigenen Netz die Access Points, wählst einen aus und prüfst, ob er eine erzwungene Trennung übersteht:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` sucht die Netze, `list -a` listet sie mit einer Nummer auf, `select -a 0` wählt das erste. `attack -t deauth` trennt die Geräte vom Netz und stört jeden, der es nutzt: niemals fremde Netze. Für die Arbeit am Passwort eignet sich ein Computer mit [Kali Linux](/de/artikel/kali-linux/) und einer geeigneten WLAN-Karte.

### Kann der Flipper Zero als Störsender arbeiten?

Ein **Jammer** überlagert Funkverbindungen mit Rauschen. Die offizielle Firmware hat diese Funktion nicht. Es gibt Module und Apps von Drittanbietern, aber Bluetooth, Alarmanlagen oder Handys zu stören ist verboten, auch als Scherz. Wer eine funkgesteuerte Alarmanlage hat, kann sich mit einem Gerät schützen, das Funkstörungen selbst meldet.

### Den Flipper vom Computer aus steuern

Es gibt auch eine Kommandozeile. Am einfachsten geht es über die Seite `lab.flipper.net` mit Chrome, unter dem Punkt CLI. Unter Linux:

```bash
# Sucht den Flipper unter den seriellen Anschlüssen
ls /dev/serial/by-id/

# Stellt die Verbindung her
screen /dev/ttyACM0
```

Gib `help` ein, um die Befehlsliste zu sehen. Die Pins dienen auch dazu, mit einer Elektronikplatine zu sprechen: Der nächste Schritt ist JTAG, die Debug-Schnittstelle der Chips.

## Flipper Zero Firmware: offiziell, Momentum, Unleashed oder RogueMaster

Die **Firmware** ist das Betriebssystem des Flipper. Zum Einstieg bleib bei der offiziellen. Die anderen entstehen daraus und ergänzen Funktionen:

| Firmware | Was sie ergänzt | Für wen |
| --- | --- | --- |
| Offiziell | Stabilität und Funkgrenzen deines Landes | Einsteiger und wer für Kunden arbeitet |
| Momentum | Aussehen und Menüs zum Anpassen, viele Apps. Führt das alte Xtreme fort | Wer ihn täglich nutzt |
| Unleashed | Regionssperren aufgehoben, mehr Protokolle, Speichern vieler Rolling Codes | Wer weiß, welche Frequenzen er nutzen darf |
| RogueMaster | Die umfangreichste Sammlung an Apps und Animationen | Wer alles ausprobieren will |

Unleashed warnt, dass eine Erweiterung der Frequenzen die Hardware beschädigen kann. Um zurückzugehen, verbinde den Flipper mit qFlipper und installiere die offizielle Version neu: Die Daten auf der microSD bleiben erhalten.

### Flipper Zero Apps und fertige Dateien

Apps installierst du aus dem Katalog in der Flipper Mobile App oder von `lab.flipper.net`, wenn der Flipper angeschlossen ist. Infrarot-Fernbedienungen, BadUSB-Skripte und Animationen sind in öffentlichen Projekten auf GitHub gesammelt. Bevor du ein fremdes Skript startest, öffne es und lies es: Es ist eine Textdatei, und sie tippt auf deinem Computer alles ein, was darin steht.

### Zubehör und Module: was wirklich nötig ist

Unverzichtbar ist nur die microSD. Alles andere kommt dazu, wenn du einen konkreten Grund hast. Module steckst du auf die oberen Pins, die GPIO heißen:

| Zubehör | Wozu | Kauf es, wenn |
| --- | --- | --- |
| Wi-Fi Developer Board (offiziell) | Hat einen ESP32-S2-Chip. Gedacht zum Analysieren und Neuprogrammieren von Elektronikplatinen per WLAN oder USB | Du programmierst oder testest Marauder in deinem Netz |
| Video Game Module | Bringt das Display auf einen Fernseher und fügt einen Bewegungssensor hinzu | Du willst spielen oder das Display im Unterricht zeigen |
| T5577-Karten und Magic Cards | Physische Kopien von Badges | Du musst einem Kunden den Nachweis liefern, dass sich der Badge kopieren lässt |
| Silikonhülle | Schützt vor Stößen | Du trägst ihn in der Tasche |

## Was der Flipper Zero nicht kann

- **Moderne Autos öffnen.** Der Rolling Code macht das Kopieren eines bereits benutzten Signals nutzlos.
- **Kreditkarten klonen**, die im Laden funktionieren.
- **In ein Smartphone eindringen.** Dauerfeuer von Benachrichtigungen per Bluetooth nervt, öffnet das Handy aber nicht, und iOS und Android haben das größtenteils blockiert.
- **Das WLAN-Passwort von allein finden.**
- **Jede Tür öffnen.** Das hängt vom Badge ab, und bei moderner Verschlüsselung ist Schluss.

## Wie du dich gegen den Flipper Zero schützt

Der Flipper verursacht die Probleme nicht, er zeigt nur die, die schon da sind. Fang bei dem an, was du wirklich benutzt:

| Was du nutzt | Das Risiko | Was zu tun ist |
| --- | --- | --- |
| Badge mit 125 kHz | Ist in wenigen Sekunden kopiert | Austauschen; beheben lässt sich das nicht |
| MIFARE Classic | Die Schlüssel lassen sich ermitteln | Auf Badges mit moderner Verschlüsselung und eigenen Schlüsseln umsteigen, statt die Werksschlüssel zu behalten |
| Leser, der nur die Badge-Nummer prüft | Es reicht, die Nummer zu kopieren | Die verschlüsselte Prüfung am Leser aktivieren: Es genügt nicht, dass der Badge sie unterstützt |
| Tor mit festem Code | Wird aufgezeichnet und wiederholt | Empfänger und Fernbedienungen mit Rolling Code |
| Computer mit offenen USB-Anschlüssen | Befehle, die von einer falschen Tastatur eingetippt werden | Bildschirm sperren, wenn du aufstehst, und nur bekannte Geräte zulassen |

Im Unternehmen fügst du eine Kontrolle hinzu, die wenig kostet: Such in den Zugangsprotokollen nach demselben Badge, der an zwei zu weit entfernten Orten oder zu seltsamen Uhrzeiten benutzt wurde. Das ist das typische Zeichen einer Kopie.

## Häufige Fragen zum Flipper Zero

### Kann der Flipper Zero ein Tor öffnen?

Ja, wenn die Fernbedienung einen festen Code nutzt und die Frequenz erlaubt ist. Bei Rolling Code funktioniert das einfache Kopieren nicht.

### Kann der Flipper Zero eine Kreditkarte kopieren?

Nein. Er liest einige Daten, die sich kontaktlos auslesen lassen, aber die Kopie kann nicht bezahlen.

### Lohnt sich der Flipper Zero?

Ja, wenn du verstehen willst, wie Badges, Fernbedienungen und Funk mit einem einzigen Gerät funktionieren, oder wenn du Sicherheitstests vor Ort machst. Nein, wenn du hoffst, irgendeine Tür zu öffnen, oder vor allem am WLAN interessiert bist: Nach einer Woche liegt er in der Schublade.

### Kann man den Flipper Zero ins Flugzeug mitnehmen?

Meist ja, im Handgepäck, weil er einen Lithium-Akku hat. Keine Vorschrift der TSA, der US-Sicherheitsbehörde für Flughäfen, erwähnt ihn. Das Personal entscheidet aber von Fall zu Fall: Im September 2023 wurde einem Passagier am Flughafen Gatwick das Gerät abgenommen und der Polizei übergeben. Reise mit ausgeschaltetem Gerät und prüfe, ob es im Zielland erlaubt ist.

### Lässt sich ein Flipper Zero orten?

Allein verrät er nicht, wer du bist: Er hat keine SIM-Karte, und ein kopiertes Signal trägt nicht deinen Namen. Spuren bleiben aber in der Umgebung zurück: Das Zutrittsprotokoll zeigt Badge und Uhrzeit, Kameras zeigen, wer da war, und eine Funkübertragung lässt sich orten, während sie läuft.

### Muss man programmieren können?

Für das Lesen von Badges, Fernbedienungen und Infrarot nicht. Für BadUSB, Kommandozeile und externe Platinen braucht es etwas Übung.

### Welche Firmware ist die beste für den Flipper Zero?

Zum Einstieg die offizielle. Wenn du mehr Apps und Anpassungen willst, eignet sich Momentum.

### Welche microSD brauche ich?

Eine normale Markenkarte der Klasse 10. Kauf sie separat, denn in der Packung ist keine.

## Quellen

- [MIFARE-Classic-Schlüssel wiederherstellen - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Daten auf T5577-Karten schreiben - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Signale lesen, auch als RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
