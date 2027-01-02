---
title: "Have I Been Pwned: Ist es sicher? Ergebnis und was tun"
description: Have I Been Pwned zeigt, ob deine E-Mail in einem Datenleck steckt. So erkennst du die echte Seite, liest das Ergebnis und weißt, was du bei einem Treffer tust.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned** ist eine kostenlose Seite, die dir sagt, ob deine E-Mail-Adresse in einem bekannten Datenleck auftaucht. Öffne `haveibeenpwned.com`, gib deine Adresse ein und lies die Liste der betroffenen Dienste: Du musst dich nicht registrieren, und niemand fragt dich nach dem Passwort deines Postfachs. Hier erfährst du, wie du das Ergebnis liest, was du bei einem Treffer tust und wie man dasselbe Archiv in einem Penetrationstest nutzt.

## Was ist Have I Been Pwned?

Es ist ein Archiv von Datenlecks, 2013 vom australischen Sicherheitsexperten Troy Hunt angelegt, der es bis heute betreibt. Wenn eine Seite gehackt wird und die Daten im Netz landen, erfasst Have I Been Pwned (oft abgekürzt als HIBP), welche E-Mail-Adressen darin vorkamen. Am 1. Januar 2027 zählte es **1.068 Datenlecks** und über **18 Milliarden** Adressen. Dieselbe Person kann mehrfach auftauchen.

Der Name bedeutet sinngemäß: „Wurde ich gehackt?“ *Pwned* stammt aus der Sprache der Videospieler: *owned* heißt besiegt oder übernommen, und die Schreibweise mit dem Tippfehler wurde berühmt. Man spricht es wie *owned* mit einem p davor, ungefähr „pond“.

## Ist Have I Been Pwned sicher und seriös?

Ja, wenn du auf der richtigen Seite bist. Du suchst nach einer E-Mail-Adresse, die kein Geheimnis ist, und die Seite antwortet mit den Namen der Datenlecks. Gestohlene Passwörter zeigt sie nicht und schickt sie dir auch nicht.

Zwei Dinge solltest du wissen, bevor du loslegst:

- Jeder kann nach deiner Adresse suchen. Deshalb tauchen heikle Datenlecks, etwa von Dating-Seiten, in der öffentlichen Suche nicht auf: Sichtbar sind sie nur für Personen, die nachweisen, dass ihnen das Postfach gehört.
- Du kannst dich mit der Seite **Opt-out** aus der öffentlichen Suche austragen lassen, indem du die E-Mail bestätigst.

Für die Seite selbst ist kein Einbruch bekannt. Im März 2025 ist allerdings Troy Hunt selbst auf Phishing hereingefallen: Dabei wurde die Liste mit rund 16.000 Abonnenten seines Blog-Newsletters erbeutet. Er hat das [am selben Tag](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) öffentlich gemacht und die Adressen in sein Archiv geladen. Die Moral: Das kann jedem passieren.

### Woran du die echte Seite erkennst

Die Adresse ist `https://haveibeenpwned.com`, mit der Endung `.com`. Im Jahr 2022 hat ESET eine Kopie mit demselben Namen, aber anderer Endung beschrieben, die auch dein Passwort abfragte, um es zu stehlen. Die Regel ist einfach: Die Suche nach der E-Mail-Adresse verlangt **nie** das Passwort deines Postfachs. Tippe die Adresse selbst ein und misstraue Links, die du per E-Mail bekommst.

### Gibt es Have I Been Pwned auf Deutsch?

Nein, die Seite ist auf Englisch. Für die Bedienung reichen ein paar Wörter, die du in der Tabelle weiter unten auf Deutsch findest. Der Übersetzer deines Browsers funktioniert zwar, verändert aber auch die Namen der Dienste. Wenn dir ein Name seltsam vorkommt, schau in die englische Originalversion.

## Wie du prüfst, ob deine E-Mail-Adresse betroffen ist

1. Öffne `haveibeenpwned.com` im Browser.
2. Trage deine E-Mail-Adresse ein und drück auf den Suchknopf.
3. Lies die Liste: Zu jedem Datenleck findest du den Namen des Dienstes, das Datum und die Datenarten, die abgeflossen sind.
4. Wiederhole das mit allen Adressen, auch mit den alten.
5. Aktiviere **Notify me**: Dann bekommst du eine Nachricht, wenn deine Adresse in einem künftigen Datenleck auftaucht.

### So liest du das Ergebnis

| Was du liest | Was das bedeutet | Was du tun solltest |
| --- | --- | --- |
| Keine Datenlecks | Deine Adresse ist in den Archiven, die die Seite kennt, nicht enthalten | Lass die Benachrichtigungen aktiv: Das ist keine Garantie |
| Breach | Ein Dienst wurde gehackt und deine E-Mail-Adresse war dabei | Ändere das Passwort dieses Dienstes |
| Compromised data | Welche Datenarten abgeflossen sind: Passwort, Telefon, Adresse | Richte dich nach diesen Angaben |
| Stealer logs | Deine E-Mail-Adresse stand in Daten, die ein Schadprogramm auf einem Computer abgegriffen hat | Prüfe den Computer, säubere ihn und ändere danach alles |
| Unverified | Die Daten wirken teilweise echt, die Herkunft ist aber nicht belegt | Vorsicht, aber keine Panik |
| Paste | Die Adresse stand in einem online veröffentlichten Text | Das muss kein Datenleck sein |
| Spam list | Die Adresse stand auf einer Liste für Spam | Rechne mit mehr Betrugsmails |

### „Oh no, pwned“: Wurde ich gehackt?

Nicht unbedingt. Das heißt, dass ein **Dienst**, bei dem du ein Konto hattest, Daten verloren hat, nicht dass jemand in dein Postfach eingedrungen ist. Gefährlich wird es, wenn du dasselbe Passwort auch anderswo benutzt hast. Angreifer probieren automatisch E-Mail-und-Passwort-Kombinationen auf vielen Seiten aus. Man nennt das Credential Stuffing.

Ausnahme ist die Angabe *stealer logs*. Dann stammen die Daten von einem Infostealer, also einem Schadprogramm, das Passwörter und Cookies vom Computer einer Person kopiert. Wenn die Adresse dir gehört, kann das infizierte Gerät also dein eigenes sein.

### Kann man nach der Handynummer suchen?

Nicht mehr über die Website. Die Suche nach Handynummer und Benutzername wurde im Mai 2025 mit der Version 2.0 entfernt. Sie deckte nur zwei Fälle ab: die Nummern, die 2021 bei Facebook abgeflossen sind, und die Snapchat-Benutzernamen. In der API, den Schnittstellen, über die Programme Daten abrufen, ist sie noch vorhanden, aber Troy Hunt warnt, dass man dort keine neuen Daten dieser Art erwarten sollte. Dort schreibt man die Handynummer im internationalen Format: Ländervorwahl und Nummer, ohne die führende Null.

Wenn du dir um deine Handynummer Sorgen machst, schau bei den Datenlecks deiner E-Mail-Adresse nach dem Eintrag **Phone numbers**.

## Have I Been Pwned: Was tun, wenn du betroffen bist?

Fang bei den Datenarten an, nicht bei der Anzahl der Treffer:

1. **Passwort**: Ändere es bei diesem Dienst und überall, wo du es verwendet hast. Fang mit dem Postfach an, denn damit lassen sich alle anderen Passwörter zurücksetzen.
2. **E-Mail**: Rechne mit Phishing, das sich auf diesen Dienst beruft. Nicht anklicken: Öffne die Seite selbst.
3. **Telefon**: Sei vorsichtig bei SMS und Anrufen von angeblichen Bankmitarbeitern.
4. **Dokumente oder Personendaten**: Bewahre den Nachweis über das Datenleck auf und fordere bei der Schufa die kostenlose Kopie deiner Daten an, um zu sehen, ob jemand Verträge in deinem Namen abgeschlossen hat.
5. **Kreditkarte**: Ruf deine Bank an und lass die Karte ersetzen.

Aktiviere danach die Zwei-Faktor-Authentifizierung, zuerst beim Postfach, und benutze einen [Passwortmanager](/de/artikel/passwort-manager/). Ein eigenes Passwort für jede Seite macht aus einem Datenleck nur noch ein Ärgernis. In der Anleitung zum Data Breach findest du deine Rechte und was das Unternehmen tun muss, das die Daten verloren hat.

> Wenn du eine Erpresser-E-Mail mit einem alten Passwort von dir bekommst, stammt sie fast immer aus einem dieser Datenlecks. Das heißt nicht, dass dich jemand beobachtet. Zahl nicht.

### Kann man die eigene E-Mail-Adresse aus den Datenlecks löschen?

Aus dem Archiv von Have I Been Pwned ja, mit dem Opt-out. Aus den Dateien, die unter Kriminellen kursieren, nicht: Kein Dienst kann sie zurückholen. Wer dir gegen Bezahlung verspricht, dich „aus dem Darknet zu löschen“, verkauft etwas, das er nicht leisten kann.

## Have I Been Pwned: Passwort prüfen, ohne es preiszugeben

Mit der Seite **Passwords** prüfst du, wie oft ein Passwort in Datenlecks vorkam. Ein Passwort auf einer Website einzugeben wirkt wie eine schlechte Idee, aber hier erhält die Seite es gar nicht. Der Browser berechnet den Hash (SHA-1) und schickt nur die ersten **5 Zeichen**. Der Server antwortet mit allen Hashes, die so beginnen, und der Abgleich findet auf deinem Computer statt. Die Methode heißt *k-anonymity*.

![So prüfst du ein Passwort, ohne es zu senden](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IERlaW4gQnJvd3NlciB8IFB3bmVkIFBhc3N3b3JkcyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQYXNzd29ydCBlaW5nZWJlbiZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBOdXIgZGllIGVyc3RlbiA1IFplaWNoZW4gZGVzIEhhc2hlcyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBBbGxlIEhhc2hlcywgZGllIHNvIGJlZ2lubmVuJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFZlcmdsZWljaCBsb2thbCwgaGllciBkYXMgRXJnZWJuaXMmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDY0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9Ijc4Ljg5OTkiIHk9IjExNCIgd2lkdGg9IjIyMy41MzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBQYXNzd29ydCBlaW5nZWJlbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjEyLjExMyIgeT0iMTg3IiB3aWR0aD0iMzE0LjQ0MSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIE51ciBkaWUgZXJzdGVuIDUgWmVpY2hlbiBkZXM8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5IYXNoZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNC42MTciIHk9IjI4MyIgd2lkdGg9IjMwOS40MzMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBbGxlIEhhc2hlcywgZGllIHNvIGJlZ2lubmVuPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzMyIiB4Mj0iMjg0IiB5Mj0iMzMyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1My42NjkzIiB5PSIzNTYiIHdpZHRoPSIyNzMuOTk1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM3OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gVmVyZ2xlaWNoIGxva2FsLCBoaWVyIGRhczwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPkVyZ2VibmlzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0MjgiIHgyPSIxMDUuMzMzIiB5Mj0iNDI4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRlaW48L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ccm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHduZWQ8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UGFzc3dvcmRzPC90ZXh0Pgo8L3N2Zz4K)

Das geht auch im Terminal, ohne Konto und ohne Schlüssel. Dieses Skript fragt das Passwort ab, ohne es anzuzeigen:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# SHA-1-Hash in Großbuchstaben, auf deinem Computer berechnet
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Nur das 5-Zeichen-Präfix wird gesendet
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Mit dem Passwort `Password1` kam am 1. Januar 2027 diese Antwort:

```text
Password:
Found in breaches: 3462096
```

Die Kopfzeile `Add-Padding: true` fügt Scheinzeilen mit dem Zähler 0 hinzu: Wer den Netzwerkverkehr beobachtet, kann aus der Länge der Antwort das Präfix nicht ableiten.

### Die meistgestohlenen Passwörter

Hier siehst du, wie oft einige Passwörter am 1. Januar 2027 vorkamen. Es sind die ersten, die Angreifer ausprobieren. Verwende sie deshalb nie:

| Passwort | Anzahl in Datenlecks |
| --- | --- |
| `123456` | über 210 Millionen |
| `12345678` | über 70 Millionen |
| `password` | über 52 Millionen |
| `qwerty` | über 30 Millionen |
| `hallo123` | 921.000 |
| `passwort` | 894.000 |
| `schalke04` | 516.000 |

Eine **Null** heißt nicht, dass das Passwort stark ist. Sie heißt nur, dass es noch nicht aufgetaucht ist: Name, Jahreszahl und Stadt errät man trotzdem mit den Regeln von [Hashcat](/de/artikel/hashcat/).

## Have I Been Pwned im Penetrationstest

Öffentliche Datenlecks gehören zu den ersten Dingen, die sich ein Angreifer bei einem Unternehmen ansieht. In einem autorisierten Test dient dasselbe Archiv drei Zwecken: herausfinden, welche Adressen offenliegen, die vielversprechendsten Benutzernamen auswählen und messen, wie viele interne Passwörter schon bekannt sind.

> Nach Adressen anderer Personen suchst du nur, wenn das im schriftlichen Auftrag vorgesehen ist. Das sind personenbezogene Daten, auch wenn sie öffentlich sind.

### Datenlecks zu einem Unternehmen suchen

Die Liste der Datenlecks ist öffentlich und braucht keinen Schlüssel:

```bash
# Vollständige Liste der Datenlecks herunterladen
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Deutsche Seiten mit Datenleck: Datum, Domain, Konten
jq -r '.[] | select(.Domain | endswith(".de")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort | tail -5
# Die fünf zuletzt hinzugefügten Datenlecks
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Nur Archive aus Infostealern
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

Der zweite Befehl lieferte am 1. Januar 2027 diese Seiten mit der Domain `.de`, die letzten 5 nach Datum:

```text
2024-08-15	schenkyou.de	237349
2025-01-30	rezeptwelt.de	3123439
2025-03-30	samsung.de	216333
2025-07-13	nius.de	6090
2026-09-09	afd.de	345439
```

Das Archiv enthält nur die Diebstähle, die Troy Hunt bekannt wurden. Dass eine Firma nicht auftaucht, beweist nicht, dass sie nie gehackt wurde.

### Eine Adresse mit der API suchen

Die Suche nach E-Mail-Adressen über die API ist kostenpflichtig: Du brauchst einen Schlüssel, ab 4,39 Dollar im Monat bei jährlicher Zahlung für 10 Anfragen pro Minute. Um deine Skripte zu testen, gibt es einen Testschlüssel mit erfundenen Adressen:

```bash
# Offizieller Testschlüssel: funktioniert nur mit Testadressen
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Code | Bedeutung |
| --- | --- |
| 200 | Gefunden: Die Antwort listet die Datenlecks auf |
| 401 | Schlüssel fehlt oder ist ungültig |
| 403 | Die Kopfzeile `user-agent` fehlt |
| 404 | Kein öffentliches Ergebnis |
| 429 | Zu viele Anfragen: warte so viele Sekunden, wie in `Retry-After` angegeben |

Ein `404` beweist nicht, dass die Adresse sauber ist: Heikle Datenlecks bleiben verborgen.

In der Praxis sammelt man die Adressen mit theHarvester, prüft die Datenlecks und bevorzugt Personen, die in den *stealer logs* auftauchen. Passwörter bekommt man von Have I Been Pwned nicht: Die Seite gibt keine heraus. Die Liste zeigt aber, bei wem ein langsames, abgestimmtes Password Spraying oder eine Phishing-Simulation Sinn ergibt.

### Die ganze Domain deines Unternehmens prüfen

Wenn du eine Domain verwaltest, siehst du alle betroffenen Firmenadressen. Du meldest dich im Dashboard an, fügst die Domain hinzu und belegst, dass sie dir gehört: mit einem DNS-Eintrag, einer Datei auf der Website, einem Meta-Tag oder einer E-Mail an eine Adresse wie `security@`. Bis zu 10 betroffene Adressen ist die Prüfung kostenlos.

### Bekannte Passwörter in NTLM-Hashes finden

Nach einem autorisierten Dump mit secretsdump kannst du dem Kunden sagen, wie viele Passwörter der Domain schon kursieren, ohne eines zu knacken. Pwned Passwords nimmt auch die NTLM-Hashes an, die Windows verwendet:

```bash
# hashes.txt: Zeilen Benutzer:rid:lm:nt::: aus secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Mit zwei Laborkonten, das erste mit dem Passwort `password`, ist das Ergebnis:

```text
LAB\alice 52373976
LAB\bob 0
```

Auch hier gehen immer nur 5 Zeichen raus. Für einen Kunden ist es trotzdem besser, ohne Netzwerk zu arbeiten: Das offizielle Werkzeug lädt die NTLM-Bereiche auf deinen Computer herunter. Es setzt .NET SDK 10 oder höher voraus.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

Im Bericht schreibst du nur Zahlen, nie Passwörter im Klartext: wie viele Konten, wie viele Administratoren, wie viele Dienstkonten. Das versteht auch die Geschäftsführung.

## Wie sich ein Unternehmen mit diesen Daten schützt

- **Sperre bekannte Passwörter** schon bei der Wahl, mit derselben API oder mit den Funktionen deines Identitätssystems. Die [NIST-Richtlinien](https://pages.nist.gov/800-63-4/sp800-63b.html) verlangen genau diesen Abgleich.
- **Aktiviere Benachrichtigungen für die Domain**, damit du von einem Datenleck erfährst, bevor das Phishing kommt.
- **Reagiere auf stealer logs** wie auf einen infizierten Computer: Isoliere das Gerät, beende die Sitzungen und ändere danach die Passwörter. Wer sie auf dem infizierten Rechner ändert, gibt sie dem Angreifer gleich wieder preis.
- **Verwende Passkeys oder Hardware-Schlüssel** für wichtige Konten: Ein gestohlenes Passwort allein reicht dann nicht mehr.
- **Begrenze Anmeldeversuche** und prüfe fehlgeschlagene Logins auf vielen Konten von derselben Adresse.

## Alternativen zu Have I Been Pwned

Als Alternative zu Have I Been Pwned bieten sich diese Dienste an:

| Dienst | Was er zusätzlich kann | Das solltest du wissen |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Einfache Oberfläche und Benachrichtigungen | Nutzt die Daten von Have I Been Pwned |
| Identity Leak Checker (HPI) | Archiv des Hasso-Plattner-Instituts in Potsdam | Auf Deutsch, und das Ergebnis kommt per E-Mail |
| Passwortprüfung von Chrome, Apple und Firefox | Vergleicht alle gespeicherten Passwörter | Funktioniert nur für Passwörter, die dort gespeichert sind |
| Kostenpflichtige Dienste, die Passwörter anzeigen | Rohere Daten | Gestohlene Daten zu verarbeiten kann strafbar sein: nur mit Auftrag und rechtlicher Beratung |

Für eine Privatperson reichen Have I Been Pwned und die Prüfung im eigenen Passwortmanager. Wenn du wissen willst, was nach dem Diebstahl mit den Daten passiert, lies den Leitfaden zum [Darknet](/de/artikel/darknet/).

## Häufige Fragen zu Have I Been Pwned

### Ist Have I Been Pwned kostenlos?

Ja, für die Suche auf der Seite, die Benachrichtigungen, die Passwortprüfung und kleine Domains. Bezahlt werden die Suchen über die API und Domains mit vielen betroffenen Adressen.

### Warum taucht meine Adresse bei einer Seite auf, bei der ich nie angemeldet war?

Das kann eine Sammlung mehrerer Diebstähle sein, eine Spam-Liste, ein Dienst, der seinen Namen geändert hat, oder eine Firma, die deine Daten gekauft hat. Manchmal hat jemand deine E-Mail-Adresse einfach falsch getippt.

### Ich habe mein Passwort geändert. Warum bin ich noch als betroffen gelistet?

Weil die Liste die Vergangenheit zeigt. Das Datenleck bleibt auch dann drin, wenn du das Problem gelöst hast. Es gibt nichts, was du „abhaken“ könntest.

### Gibt es eine offizielle App?

Have I Been Pwned nutzt man im Browser, auch auf dem Handy. Lade keine Apps herunter, die den Namen kopieren und nach Passwörtern oder Zahlungen fragen.

### Wie oft sollte man prüfen?

Einmal reicht, wenn du die Benachrichtigungen aktivierst. Ohne Benachrichtigungen alle drei bis vier Monate.

## Quellen

- [NIST SP 800-63B: Passwörter](https://pages.nist.gov/800-63-4/sp800-63b.html)
