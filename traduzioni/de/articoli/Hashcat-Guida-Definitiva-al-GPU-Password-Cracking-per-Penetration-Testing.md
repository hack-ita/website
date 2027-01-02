---
title: "Hashcat: Passwort-Hashes knacken, mit Beispielen und Regeln"
description: "Hashcat für Kali und Windows: Hash-Typen, Wörterbuch, Regeln und Masken, mit Beispielen für NTLM, Kerberos, WPA2, ZIP und Office sowie Schutzmaßnahmen."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
Hashcat errät ein Passwort aus seinem Hash: Es berechnet den Fingerabdruck von Millionen möglicher Passwörter und vergleicht ihn mit dem, den du erbeutet hast, bis der richtige Treffer kommt. Den Hash umzukehren geht nicht, denn der Hash ist der nicht umkehrbare Fingerabdruck, mit dem ein Passwort gespeichert wird. Stattdessen probiert Hashcat einfach aus. Es läuft unter Linux, Windows und macOS, mit Grafikkarte oder nur mit dem Prozessor. In einem autorisierten Test machst du damit aus einem Hash aus einer Datenbank, aus Windows oder aus dem WLAN ein Klartext-Passwort. Du brauchst vorher den Hash, den du knacken willst, und eine Wortliste wie rockyou.

## Hashcat Download: installieren und die Grafikkarte prüfen

Unter Kali, Debian und Ubuntu installierst du es über die Paketverwaltung. Unter Windows lädst du das Archiv mit den Programmdateien von der offiziellen Seite herunter, entpackst es und startest `hashcat.exe` in der Eingabeaufforderung im entpackten Ordner. Auf Apple-Computern brauchst du nichts weiter.

```bash
# Installation auf Kali, Debian und Ubuntu
sudo apt install hashcat
```

Für Tempo brauchst du den passenden Treiber für deine Karte: NVIDIA braucht den NVIDIA-Treiber und das CUDA Toolkit; AMD unter Linux ROCm, unter Windows Adrenalin Edition und HIP SDK; Intel die Compute Runtime; mit dem reinen Prozessor nutzt du Intel CPU Runtime oder PoCL. Ohne Treiber läuft Hashcat nur auf dem Prozessor, und dann viel langsamer.

```bash
# Version und erkannte Karten
hashcat --version
hashcat -I
```

`hashcat -I` listet die Karten auf, die Hashcat sieht. Taucht deine GPU auf, bist du startklar. Steht dort `No devices found`, fehlt der Treiber: Installier ihn neu und starte neu. Die aktuelle Version ist 8.1.0, vom 30. November 2026.

```bash
# Geschwindigkeit für einen einzigen Hash-Typ, hier NTLM
hashcat -b -m 1000
```

Der Benchmark (`-b`) misst, wie viele Hashes pro Sekunde deine Karte für einen bestimmten Typ durchprobiert. Das ist der Bestfall: In der Praxis hängt die Geschwindigkeit von der Anzahl der Hashes und von der Angriffsart ab. Wird die Karte heiß, wird sie langsamer; bei 90 Grad hält Hashcat von selbst an.

## Hashcat-Beispiele: So schreibst du einen Befehl: -m und -a

Jeder Befehl folgt immer derselben Reihenfolge: Mit `-m` wählst du den Hash-Typ, mit `-a` die Angriffsart, dann gibst du die Datei mit den Hashes an und zuletzt die Wortliste oder die Maske. Am häufigsten scheitert es an `-m`: Hashcat lädt dann den Hash nicht oder findet das Passwort nie.

- `-a 0` Wörterbuch: probiert eine Wortliste Wort für Wort
- `-a 1` Kombination: verbindet Wörter aus zwei Listen
- `-a 3` Maske oder Brute Force: probiert alle Kombinationen eines Musters
- `-a 6` Wort plus Maske: hängt Zeichen hinten an jedes Wort an
- `-a 7` Maske plus Wort: setzt Zeichen vor jedes Wort

Ein paar nützliche Optionen: `--show` zeigt die schon gefundenen Passwörter, `--left` die noch offenen Hashes, `-o` speichert das Ergebnis in einer Datei, `-O` nutzt die optimierten Kernel (schneller, aber auf kurze Passwörter beschränkt), `-w` regelt, wie stark die Karte ausgelastet wird. `--session` gibt dem Job einen Namen, damit du ihn anhalten und wieder aufnehmen kannst.

```bash
# Langer Lauf mit einem Namen, dann wieder aufgenommen
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Mit `q` hältst du an und speicherst den Stand, dann nimmt `--restore` genau dort wieder auf, wo der Lauf stehen geblieben war. Das ist praktisch bei langen Kampagnen.

## Welchen Hash-Typ hast du? Die häufigsten -m

Einen Hash erkennst du nicht sicher am Aussehen: Den Typ erfährst du über seine Herkunft. Ein MD5 und ein NTLM haben beide 32 hexadezimale Zeichen und sehen sich ähnlich. Hier ist die Liste der Typen, denen du in einem Test am häufigsten begegnest, mit ihrer Nummer für `-m`.

| Typ | -m | Wo du ihn findest |
| --- | --- | --- |
| MD5 | 0 | Alte Web-Datenbanken |
| SHA1 | 100 | Git, ältere Systeme |
| SHA2-256 | 1400 | Heruntergeladene Dateien, Web-Apps |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Netzwerk-Mitschnitt, Responder |
| sha512crypt ($6$) | 1800 | Shadow-Datei unter Linux |
| yescrypt ($y$) | 36100 | Shadow-Datei aktueller Debian-, Ubuntu- und Kali-Systeme, ab Hashcat 8 |
| bcrypt ($2) | 3200 | Neuere Web-Apps |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA und WPA2 | 22000 | WLAN-Handshake |
| 7-Zip | 11600 | Archive im 7z-Format |
| Office 2013 | 9600 | Geschützte Dokumente |
| ZIP (WinZip AES) | 13600 | Geschützte ZIP-Archive |
| PDF 1.4-1.6 | 10500 | PDF-Dokumente mit Passwort |
| KeePass | 13400 | Passwort-Tresor |
| DCC2 | 2100 | In Windows gespeicherte Domain-Anmeldungen |

Wenn du den Typ falsch wählst, gibt Hashcat `Token length exception` oder `No hashes loaded` aus. Ein NTLM-Hash muss zum Beispiel aus 32 hexadezimalen Zeichen bestehen, ohne Leerzeichen und ohne Präfix davor.

> Unser Test mit Hashcat 6.2.6: Bei einem Hash mit 32 Zeichen hat der Befehl `hashcat --identify hash.txt` 11 mögliche Typen aufgelistet, darunter MD4, MD5 und NTLM. `--identify` engt das Feld ein, die endgültige Wahl triffst du aber selbst, je nachdem, woher der Hash stammt.

## Wörterbuchangriff: das Erste, was du probierst

Der Wörterbuchangriff (`-a 0`) probiert jedes Wort einer Liste aus. Er ist schnell und erwischt schwache oder mehrfach verwendete Passwörter, deshalb fängt man immer damit an, bevor man zur Brute-Force-Methode greift. Die klassische Liste ist rockyou: 14,3 Millionen echte Passwörter, die in der Vergangenheit geleakt sind.

```bash
# Unter Kali ist rockyou komprimiert: einmal entpacken
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Suche das Passwort eines MD5-Hashes mit rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Bei einem Treffer markiert Hashcat den Status als geknackt und zeigt den Hash, gefolgt von dem Passwort nach dem Doppelpunkt. Erschöpft es die Liste, ohne alles zu finden, brauchst du eine größere Liste, eine Maske oder Regeln. Neben rockyou taugen auch die Sammlungen von SecLists und CrackStation.

Bei unserem Test (Hashcat 6.2.6, nur Prozessor) fiel mit einer Liste von acht Wörtern das Wort `password` sofort. Die anderen brauchten Regeln und Hybridangriffe, siehe unten. Wenn du lieber die CPU nutzt oder ein seltenes Format brauchst, gibt es die klassische Alternative John the Ripper, der das Format selbst erkennt.

```bash
# Schon gefundene Passwörter und noch offene Hashes
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat merkt sich die bereits gefundenen Passwörter in einer Datei namens potfile. Startest du denselben Befehl erneut, überspringt er die bekannten Hashes. Du kannst sie mit `--show` wieder anzeigen.

## Hashcat-Regeln: aus einem Wort werden Dutzende Varianten

Eine Regel verwandelt jedes Wort der Liste im Flug: `password` wird zu `Password`, `PASSWORD`, `password123`, `Password!`. So deckst du die Varianten ab, die Leute tatsächlich bauen, ohne die Liste aufzublasen. Das ist der richtige Schritt, wenn der reine Wörterbuchangriff scheitert.

- `c` erzwingt einen großen Anfangsbuchstaben, `u` wandelt alles in Großbuchstaben um
- `$1` hängt eine 1 hinten an das Wort, `^1` stellt sie voran
- `r` schreibt das Wort rückwärts, `d` verdoppelt es, `:` ändert es nicht

```bash
# Wortliste plus fertige Regeln
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Fertige Regeln liegen in `/usr/share/hashcat/rules`. Die kurze Sammlung heißt jetzt `best66.rule`; in der 6.2.6 hieß sie `best64.rule`. Eine kleine Sammlung macht die Liste einige Dutzend Mal so lang; große Sammlungen (`dive.rule`) mehrere Tausend Mal, bremsen dafür aber.

```bash
# Eine eigene Regel: großer Anfangsbuchstabe, Jahr und Ausrufezeichen
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Sieh nach, was eine Regel erzeugt, ohne etwas anzugreifen
hashcat --stdout -r year.rule words.txt
```

`--stdout` gibt die veränderten Wörter aus, statt anzugreifen: nützlich, um zu prüfen, dass die Regel tut, was du denkst, bevor du sie wirklich einsetzt.

> In unserem Test ist mit dem Regelsatz best64 (77 Transformationen) `admin123` gefallen; mit einer eigenen Regel (großer Anfangsbuchstabe, Jahreszahl und `!`) sind `Summer2026!` und `Juventus1` gefallen. Fünf von sechs Passwörtern mit gerade einmal acht Ausgangswörtern. Das sechste, `k9$Tz!q7Lw2`, ein zufälliges Passwort mit 11 Zeichen, blieb übrig: Keine Liste und keine Regel erzeugt es.

## Hashcat-Masken und Brute Force: Muster durchprobieren

Wenn Listen scheitern, probiert der Maskenangriff (`-a 3`) alle Kombinationen eines Musters, das du selbst beschreibst. Jede Position hat einen Platzhalter: `?l` Kleinbuchstaben, `?u` Großbuchstaben, `?d` Ziffern, `?s` Sonderzeichen, `?a` alles, `?h` hexadezimale Ziffern. Ein normaler Buchstabe bleibt fix.

```bash
# Ein Großbuchstabe, fünf Kleinbuchstaben und zwei Ziffern
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Ein gut beschriebenes Muster verkürzt die Zeit enorm. Das offizielle Beispiel zu einem Passwort `Julia1984`: Bei reiner Brute Force über Groß- und Kleinbuchstaben sowie Ziffern mit 9 Zeichen sind es 62 hoch 9 Kombinationen, also über 4 Jahre bei 100 Millionen pro Sekunde. Mit der passenden Maske (ein Buchstabe, vier Kleinbuchstaben, vier Ziffern) sind es nur noch 40 Minuten.

```bash
# 6 bis 8 Zeichen, Kleinbuchstaben und Ziffern
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Mit `-1` definierst du eine eigene Gruppe (hier Kleinbuchstaben plus Ziffern) und rufst sie mit `?1` auf. `--increment` probiert zuerst kurze Längen und wird dann länger: nützlich, wenn du nicht weißt, wie viele Zeichen das Passwort hat. Je mehr Zeichen und Sonderzeichen du hinzufügst, desto schneller wächst die Zeit: Ein langes zufälliges Passwort bleibt außer Reichweite.

## Hybridangriffe: Wort plus Zahlen

Viele Firmenpasswörter sind ein gängiges Wort mit ein paar Ziffern oder einem Sonderzeichen hinten dran, um die Richtlinie zu erfüllen. Der Hybridangriff kombiniert Liste und Maske: `-a 6` hängt die Zeichen hinter das Wort, `-a 7` davor.

```bash
# Jedes Wort der Liste gefolgt von zwei Ziffern
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

Dieser Befehl nimmt jedes Wort und hängt alle Ziffernpaare von `00` bis `99` hinten an. Mit `-a 7` und `?s?d` setzt du dagegen ein Sonderzeichen und eine Ziffer vor das Wort. In unserem Test hat der Hybridangriff `-a 6` mit zwei Ziffern `azienda26` gefunden, das keine Liste enthielt.

## NTLM und NetNTLMv2 unter Windows knacken

In einem Test gegen Active Directory begegnen dir zwei Hashes, die sich im Namen ähneln, aber verschiedene Dinge sind. Der NTLM-Hash (`-m 1000`) ist der feste Fingerabdruck des Passworts unter Windows und extrem schnell durchzuprobieren. Der NetNTLMv2-Hash (`-m 5600`) ist eine Antwort aus einem Challenge-Response-Verfahren, also ein Hin und Her bei der Authentifizierung, das sich jedes Mal ändert und deshalb langsamer zu knacken ist.

```bash
# NTLM-Hash mit einer Liste
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# NetNTLMv2-Hash im Netz mitgeschnitten
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

Der Unterschied zählt auch danach: Mit einem NTLM-Hash kommst du rein, ohne das Passwort überhaupt zu finden (Pass-the-Hash, also den Hash wie ein Passwort wiederverwenden). Mit einem NetNTLMv2 geht das nicht: Du knackst ihn oder leitest ihn per Relay weiter. Den NetNTLMv2-Hash fängst du im Netz mit Responder ab, das unter Linux NTLM-Hashes einsammelt, und die vollständige Technik findest du auf der Seite zu NTLM, Pass-the-Hash und Relay in Active Directory.

## Kerberos-Hashes: Kerberoasting und AS-REP Roasting

Zwei Angriffe auf Active Directory liefern dir Kerberos-Hashes, die du offline knacken kannst. Beim Kerberoasting fragst du Tickets für Dienste an und erhältst Hashes vom Typ `-m 13100` (RC4). Das AS-REP Roasting trifft Benutzer ohne Vorauthentifizierung und erzeugt Hashes vom Typ `-m 18200`. Extrahieren kannst du sie mit [Impacket, dem Python-Toolkit für SMB, Kerberos und AD](https://github.com/fortra/impacket).

![Kerberoasting, vom Ticket zum Passwort](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQzOSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgRG9tYWluLUNvbnRyb2xsZXIgfCBIYXNoY2F0JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEFuZnJhZ2UgZsO8ciBlaW4gRGllbnN0LVRpY2tldCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBUaWNrZXQsIHZlcnNjaGzDvHNzZWx0IG1pdCBkZW0gUGFzc3dvcnQgZGVzIERpZW5zdGVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEhhc2ggaW4gdGdzLnR4dCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDEgfCBQYXNzd29ydCBnZWZ1bmRlbiwgb2huZSB3ZWl0ZXJlbiBLb250YWt0IHp1bSBOZXR6d2VyayZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0MzkiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjQyNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjQyNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNDI3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzQuMDI0MSIgeT0iODkiIHdpZHRoPSIzMTMuMjg1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQW5mcmFnZSBmw7xyIGVpbiBEaWVuc3QtVGlja2V0PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iMjc2IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzMS4zMjc3IiB5PSIxNjIiIHdpZHRoPSIzMTguNjc4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gVGlja2V0LCB2ZXJzY2hsw7xzc2VsdCBtaXQgZGVtPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+UGFzc3dvcnQgZGVzIERpZW5zdGVzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzQiIHgyPSIxMDUuMzMzIiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxOTEuOTIzIiB5PSIyNTgiIHdpZHRoPSIxNzYuMTU0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBIYXNoIGluIHRncy50eHQ8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzMDciIHgyPSI0NTQuNjY3IiB5Mj0iMzA3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1OS43OTk0IiB5PSIzMzEiIHdpZHRoPSI0NDAuNDAxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBQYXNzd29ydCBnZWZ1bmRlbiwgb2huZSB3ZWl0ZXJlbiBLb250YWt0PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMzc2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj56dW0gTmV0endlcms8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MDMiIHgyPSIxMDUuMzMzIiB5Mj0iNDAzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5LYWxpPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Eb21haW4tQ29udHJvbGxlcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkhhc2hjYXQ8L3RleHQ+Cjwvc3ZnPgo=)

```bash
# Kerberoasting: Dienst-Tickets, dann die Suche nach dem Passwort
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: Benutzer ohne Vorauthentifizierung
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Achtung beim Verschlüsselungstyp: Wenn die Domain RC4 deaktiviert hat und AES nutzt, ändert sich der `-m`. Für den TGS-REP mit AES256 ist er `19700`, für den AS-REP mit AES256 ist er `32200`, ab Hashcat 7. Prüfe immer das Präfix des Hashes (`$krb5tgs` oder `$krb5asrep`) und den etype, bevor du startest, sonst findet Hashcat nie einen Treffer. Die vollständigen Anleitungen stehen auf den Seiten zum Kerberoasting (vom SPN bis zum Domain Admin) und zum AS-REP Roasting ohne Zugangsdaten.

## Hashes aus Linux und WLAN-Handshakes

Die Hashes unter Linux stammen aus der Shadow-Datei und haben den Benutzernamen davor: `--username` überspringt ihn. Der Typ sha512crypt (der mit `$6$` beginnt) ist `-m 1800`, von Haus aus langsam. Auf aktuellen Systemen beginnt der Hash mit `$y$`: Das ist yescrypt, noch langsamer, und braucht Hashcat 8 mit `-m 36100`.

```bash
# Hash aus der Shadow-Datei, mit dem Benutzernamen davor
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Für WLAN (WPA und WPA2) ist der Typ `-m 22000`. Den Mitschnitt musst du vorher mit `hcxpcapngtool` aus dem Paket hcxtools in einen Hash umwandeln. Das WPA-Passwort ist 8 bis 63 Zeichen lang, deshalb ist reine Brute Force selten praktikabel: Es kommt auf gezielte Listen an.

```bash
# Vom Mitschnitt zum Hash, dann die Suche nach dem Passwort
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## ZIP, PDF, Office und KeePass knacken

```bash
# Extrahiere den Hash aus der geschützten Datei
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Office-2013-Dokument, mit dem Dateinamen vor dem Hash
hashcat -m 9600 --username office.txt rockyou.txt
```

Eine geschützte Datei gibst du nicht direkt an Hashcat: Zuerst holst du ihren Hash heraus, dann suchst du das Passwort. Die Werkzeuge zum Extrahieren liefert John the Ripper mit, der auf Kali bereits installiert ist.

Das Ergebnis beginnt mit dem Dateinamen und einem Doppelpunkt: `--username` überspringt diesen Teil. Die Nummer für `-m` ändert sich mit der Formatversion, also vergleiche den Anfang des Hashes mit den offiziellen Beispielen. Bei alten ZIP-Dateien ist das Format PKZIP (`-m 17200` und ähnliche), bei denen mit AES ist es `-m 13600`.

## Gefundene Passwörter nutzen: Password Spray

Sobald du Passwörter geknackt hast, brauchst du sie für den nächsten Schritt: Du probierst sie bei den Konten der Domain aus (Password Spray). Extrahiere die Passwörter aus der potfile und verwende sie gegen die Dienste.

```bash
# Extrahiere nur die Passwörter aus den geknackten Hashes
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Konten werden nach wenigen Fehlversuchen gesperrt: Probiere **ein einziges Passwort auf einmal** bei allen Benutzern und warte dann, bevor du das nächste probierst. NetExec erledigt das mit einem Befehl:

```bash
# Ein geknacktes Passwort, einmal bei jedem Benutzer ausprobiert
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Wo `[+]` erscheint, ist das Paar gültig; steht daneben `Pwn3d!`, ist der Benutzer auch Administrator dieser Maschine. Um mit dem gefundenen Konto freigegebene Ordner zu öffnen, nimmst du Smbclient. Du brauchst eine schriftliche Genehmigung: Passwörter für fremde Konten zu testen ist strafbar.

## Hashcat-Fehler: Token length exception und die anderen

Einige Meldungen von Hashcat zeigen dir, wo du stehst, nicht, dass etwas kaputt ist. Lies sie so:

- `Exhausted`: alle Kombinationen sind durchprobiert, ohne dass alles gefunden wurde. Liste, Maske oder Regeln wechseln.
- `Approaching final keyspace`: nur noch wenige Wörter übrig, und die Geschwindigkeit sinkt. Das ist normal, du bist am Ende.
- `No hashes loaded` oder `Token length exception`: der `-m` ist falsch, oder der Hash ist abgeschnitten oder enthält überflüssige Leerzeichen oder Präfixe.
- `Separator unmatched`: das Zeichen, das die Teile des Hashes trennt, fehlt oder ist falsch, meist der Doppelpunkt zwischen Hash und Salt. Vergleiche die Zeile mit den offiziellen Beispielen.
- `Temperature abort trigger`: die Karte hat 90 Grad erreicht und ist angehalten. Senke die Last mit `-w 2`.

Und es gibt eine grundsätzliche Grenze: Hashcat errät, es kehrt nichts um. Ein langes, wirklich zufälliges Passwort, außerhalb jeder Liste und jedes vernünftigen Musters, fällt nicht. Bei unserem Test hat `k9$Tz!q7Lw2` Liste, Regeln und Hybridangriffen standgehalten. Genau das ist auch der Ausgangspunkt der Verteidigung.

## Wie du dich gegen Cracking schützt

Hashcat läuft auf dem Rechner des Angreifers: Die Suche nach dem Passwort hinterlässt keine Spuren in den Netzwerk-Logs. Die Verteidigung setzt deshalb früher an, nämlich beim Abgreifen des Hashes, und sorgt dafür, dass er schwer zu knacken ist.

Wenn du eine Website betreibst, speichere Passwörter nie mit MD5 oder SHA-256: Eine Grafikkarte probiert davon viel zu viele pro Sekunde. OWASP, das Referenzprojekt für Websicherheit, empfiehlt bewusst langsame Funktionen, an erster Stelle Argon2id, dann scrypt, bcrypt oder PBKDF2. Jeder Benutzer braucht außerdem einen Salt (einen Zufallswert, der dem Passwort hinzugefügt wird), damit zwei gleiche Passwörter nicht denselben Hash ergeben. Erhöhe den Rechenaufwand ab und zu: Die Karten der Angreifer werden schneller.

In einer Windows-Domain schützt du zuerst die auf dieser Seite genannten Ziele. Dienstkonten brauchen sehr lange Passwörter, am besten von Windows verwaltet (gMSA, Konten, die ihr Passwort selbst wechseln). Schalte RC4 ab und lass nur AES zu. Prüfe, dass bei keinem Benutzer die Kerberos-Vorauthentifizierung deaktiviert ist, und verbiete die gängigsten Passwörter. Den Diebstahl eines Hashes erkennst du dagegen: Auf dem Domain-Controller zeigt das Ereignis 4769 mit der Verschlüsselung `0x17` ein Ticket, das in RC4 angefordert wurde, das typische Zeichen des Kerberoasting.

Die Regel, die alles zusammenfasst: Die Verteidigung macht das Cracking nicht unmöglich, sondern so langsam, dass es sich nicht lohnt. Nötig sind zusammen ein langes, einzigartiges Passwort und eine langsame Speicherfunktion. In unserem Test waren die Hashes NTLM, also schnell durchzuprobieren: Standgehalten hat nur das zufällige Passwort.

## Häufige Fragen

### Hashcat oder John the Ripper: welches soll ich nehmen?

Hashcat, wenn du eine Grafikkarte und gängige Hashes hast: Dafür ist es gemacht. John the Ripper, wenn du nur mit dem Prozessor arbeitest, ein seltenes Format hast oder den Hash aus einer Datei extrahieren musst. Viele nutzen beide: John extrahiert, Hashcat sucht.

### Ist Hashcat legal?

Ja, das Programm ist frei, und du darfst es installieren. Auf deine eigenen Passwörter angewendet ist es unproblematisch, im Labor oder bei einem Test mit schriftlicher Genehmigung ebenso. In Deutschland ist das Beschaffen geschützter Daten ohne Erlaubnis nach § 202a StGB strafbar. Hashes zu knacken, die du von anderen abgegriffen hast, ist nicht erlaubt.

### Gibt es Hashcat online, auf Android oder mit grafischer Oberfläche?

Nicht in dieser Form: Das offizielle Projekt ist ein Programm für das Terminal auf dem Computer. Meide Seiten, die versprechen, Hashes zu knacken: Du übergibst Fremden ein echtes Passwort, vielleicht das eines Kunden. Auf dem Smartphone fehlen Leistung und Treiber, deshalb nutzt du es besser auf einem Computer.

### Funktioniert Hashcat ohne Grafikkarte?

Ja, mit dem reinen Prozessor über Intel CPU Runtime oder PoCL, aber viel langsamer. Unser Test lief genau so, auf der CPU: Er reicht für wenige Hashes und schwache Passwörter, für ernsthafte Kampagnen macht die GPU den Unterschied.

### Wie erkenne ich, welchen Hash-Typ ich habe?

Nicht am Aussehen: MD5 und NTLM haben dieselbe Form. `hashcat --identify` listet die möglichen Typen auf, entscheiden kannst du aber nur, wenn du weißt, woher der Hash stammt (ein Datenbank-Dump, Windows, ein WLAN-Mitschnitt).

### Kann ich Hashcat für Windows herunterladen?

Ja. Von der offiziellen Seite lädst du das Archiv mit den Programmdateien herunter, entpackst es und startest `hashcat.exe` in der Eingabeaufforderung im entpackten Ordner. Für mehr Tempo unter Windows brauchst du außerdem die Treiber deiner Karte (NVIDIA CUDA oder AMD HIP SDK).

### Wie lange braucht man für ein zufälliges 8-Zeichen-Passwort?

Das hängt vom Hash-Typ ab. Bei allen 95 Zeichen der Tastatur sind es 95 hoch 8 Kombinationen, rund 6,6 Billiarden. Bei 100 Milliarden Versuchen pro Sekunde, was mehreren Grafikkarten auf einem schnellen Hash wie NTLM entspricht, braucht man etwa 18 Stunden. Bei bcrypt, das bewusst langsam ist, wird dieselbe Suche praktisch undurchführbar. Miss deine Geschwindigkeit mit `hashcat -b -m 1000` und rechne nach.

## Quellen

- [Hashcat: offizielle Seite](https://hashcat.net/hashcat/)
- [Hashcat: Optionen und Hash-Typen](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: Maskenangriff](https://hashcat.net/wiki/doku.php?id=mask_attack)
