---
title: "Passkey: Was ist das, wie erstellen, löschen und umgehen"
description: Was ist ein Passkey, wie du ihn bei Google, Amazon und iPhone erstellst und löschst und wie falsche Seiten ihn umgehen. Mit lokalem Test zum Nachbauen.
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: passkey
ai_label: translated
---
Ein **Passkey** ist ein digitaler Schlüssel, der das Passwort ersetzt. Er liegt auf deinem Handy, am Computer oder in einem Passwort-Manager, und du benutzt ihn mit derselben Geste, mit der du dein Gerät entsperrst: Fingerabdruck, Gesicht oder PIN. Du musst nichts merken und nichts in ein Formular tippen, deshalb kann eine falsche Seite ihn dir nicht abluchsen. Hier erfährst du, wie du ihn erstellst, wo du ihn findest und wie du ihn bei Google, Amazon, Microsoft, Apple und WhatsApp wieder löschst, und was passiert, wenn du dein Handy verlierst. Du suchst den Code, den Kopfhörer oder Auto verlangen? Dann geh zum Bluetooth-Passkey: gleicher Name, andere Sache. Danach kommt der offensive Teil. Der Passkey hält gut, also greifen Angreifer drumherum an: Sie bringen dich zurück zum Passwort, klauen die schon offene Sitzung oder gehen über die Kontowiederherstellung. Schauen wir uns an, wie das geht und wie man es in einem autorisierten Test prüft.

## Was ist ein Passkey?

Wenn du einen Passkey erstellst, erzeugt dein Gerät zwei zusammengehörige Schlüssel. Der **private** bleibt im Gerät oder in deinem Passwort-Manager. Der **öffentliche** geht an die Seite. Die Seite bekommt nie ein Geheimnis: Wenn jemand ihre Datenbank klaut, kommt er mit den öffentlichen Schlüsseln nirgendwo rein.

Ein Beispiel. Du öffnest einen Online-Shop, tippst ins Feld für den Benutzernamen, dein Konto erscheint, du legst den Finger auf den Sensor und bist drin. Kein Passwort und meist auch kein SMS-Code.

Fingerabdruck und Gesicht **werden nicht an die Seite geschickt**. Sie sagen nur dem Gerät: „Ich bin’s, nimm den Schlüssel.“

### Unterschied zwischen Passwort und Passkey

| Frage | Passwort | Passkey |
| --- | --- | --- |
| Wer kennt es | Du und, geschützt, die Seite | Niemand: den privaten Schlüssel sieht man nicht |
| Kann man es auf einer falschen Seite eintippen | Ja | Nein, er ist an die echte Domain gebunden |
| Kann man es woanders wiederverwenden | Ja, und das ist das häufigste Problem | Nein, jede Seite hat ihren eigenen |
| Wenn die Seite gehackt wird | Muss geändert werden | Der öffentliche Schlüssel reicht nicht zum Einloggen |
| Wenn du das Handy verlierst | Ändert nichts | Hängt davon ab, wo er gespeichert war |
| Schwachstelle | Diebstahl und Wiederverwendung | Entsperren des Geräts und Kontowiederherstellung |

### Synchronisiert oder ans Gerät gebunden

- **Synchronisiert**: liegt in einem Passwort-Manager wie Passwörter von Apple, Google-Passwort-Manager, Microsoft Password Manager oder Bitwarden. Du findest ihn auf allen Geräten, die mit demselben Konto verbunden sind.
- **An das Gerät gebunden**: bleibt an einem einzigen Ort, zum Beispiel an einem USB-Sicherheitsschlüssel oder Windows Hello. Schwerer zu kopieren, aber wenn du das Gerät verlierst, ist der Passkey weg.

Für fast alle passt die erste Variante. Wer wichtige Systeme betreut, nimmt die zweite mit einem Ersatzschlüssel.

## Wie funktioniert ein Passkey?

Ein Passkey ist ein Schlüsselpaar, das bei jedem Login eine Zufallszahl signiert. Darunter liegt **WebAuthn**, der Standard, mit dem eine Seite den Browser um eine Signatur bitten kann. Die Kombination aus WebAuthn und dem Protokoll, das mit Handys und physischen Schlüsseln spricht, heißt FIDO2. Bei jedem Login schickt die Seite eine Challenge, also eine Zufallszahl, die nur einmal benutzt wird. Das Gerät signiert sie, und die Seite prüft die Signatur mit dem öffentlichen Schlüssel.

![So sieht die Anmeldung mit Passkey aus](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEdSB8IEJyb3dzZXIgfCBHZXLDpHQgfCBTZWl0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDQgfCBBbm1lbGRlc2VpdGUgw7ZmZm5lbiZxdW90OywgJnF1b3Q7NCAmZ3Q7IDIgfCBDaGFsbGVuZ2UgbWl0IFp1ZmFsbHN6YWhsIHVuZCBEb21haW5uYW1lJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEZyYWd0IG5hY2ggZGVtIFNjaGzDvHNzZWwgZGllc2VyIERvbWFpbiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBGaW5nZXJhYmRydWNrLCBHZXNpY2h0IG9kZXIgUElOJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFNpZ25pZXJ0ZSBDaGFsbGVuZ2UmcXVvdDssICZxdW90OzIgJmd0OyA0IHwgU2lnbmF0dXIgdW5kIGVjaHRlIEFkcmVzc2UgZGVyIFNlaXRlJnF1b3Q7LCAmcXVvdDs0ICZndDsgMSB8IEfDvGx0aWdlIFNpZ25hdHVyOiBkdSBiaXN0IGRyaW4mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI3MjAiIGhlaWdodD0iNjM1IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iNzUiIHgyPSI5OSIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyNzMiIHkxPSI3NSIgeDI9IjI3MyIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NDciIHkxPSI3NSIgeDI9IjQ0NyIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI2MjEiIHkxPSI3NSIgeDI9IjYyMSIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjI0NC45NTkiIHk9Ijg5IiB3aWR0aD0iMjMwLjA4MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQW5tZWxkZXNlaXRlIMO2ZmZuZW48L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTM4IiB4Mj0iNjE3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjcuMzc3IiB5PSIxNjIiIHdpZHRoPSI0MzkuMjQ2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBDaGFsbGVuZ2UgbWl0IFp1ZmFsbHN6YWhsIHVuZCBEb21haW5uYW1lPC90ZXh0PgogIDxsaW5lIHgxPSI2MjEiIHkxPSIyMTEiIHgyPSIyNzciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNi40NTQiIHk9IjIzNSIgd2lkdGg9IjI4Ny4wOTIiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEZyYWd0IG5hY2ggZGVtIFNjaGzDvHNzZWw8L3RleHQ+CiAgPHRleHQgeD0iMzYwIiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRpZXNlciBEb21haW48L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjMwNyIgeDI9IjQ0MyIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTYuNTE5NiIgeT0iMzMxIiB3aWR0aD0iMzUyLjk2MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gRmluZ2VyYWJkcnVjaywgR2VzaWNodCBvZGVyIFBJTjwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIzODAiIHgyPSI0NDMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Ni4zMDciIHk9IjQwNCIgd2lkdGg9IjIyNy4zODYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI0MjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFNpZ25pZXJ0ZSBDaGFsbGVuZ2U8L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjQ1MyIgeDI9IjI3NyIgeTI9IjQ1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUwLjEwNCIgeT0iNDc3IiB3aWR0aD0iMzkzLjc5MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI0NDciIHk9IjQ5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gU2lnbmF0dXIgdW5kIGVjaHRlIEFkcmVzc2UgZGVyIFNlaXRlPC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSI1MjYiIHgyPSI2MTciIHkyPSI1MjYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwNC41MTMiIHk9IjU1MCIgd2lkdGg9IjMxMC45NzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI1NzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjcuIEfDvGx0aWdlIFNpZ25hdHVyOiBkdSBiaXN0IGRyaW48L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjU5OSIgeDI9IjEwMyIgeTI9IjU5OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ccm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+R2Vyw6R0PC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2VpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Zwei Details machen den Unterschied. Der Browser schreibt **die echte Adresse** der Seite in die Daten, die signiert werden. Und eine schon benutzte Challenge gilt nicht mehr, deshalb bringt es nichts, den Datenverkehr mitzuschneiden und nochmal abzuspielen.

## Gibt es einen Passkey-Generator?

Nein, du brauchst keinen Passkey-Generator. Den Passkey erstellt **dein Gerät**, sobald die Seite ihn anbietet, und er ist schon zufällig und für jedes Konto verschieden. Du siehst ihn nicht, du kopierst ihn nicht und du wählst ihn nicht aus.

Eine Seite, die verspricht, einen Passkey zum Einfügen woanders zu „generieren“, meint etwas anderes:

- ein **zufälliges Passwort**: dafür nimm den Generator eines [Passwort-Managers](/de/artikel/passwort-manager/);
- einen Code für **Bluetooth** oder ein WLAN;
- eine Testseite für Entwickler, nur für die nützlich.

Wenn dich eine Seite bittet, deinen Passkey einzutippen, mach sie zu. Ein echter Passkey wird nicht eingetippt.

## Google-Passkey einrichten, finden und löschen

Du brauchst mindestens Windows 10, macOS Ventura, Android 9 oder iOS 16, einen aktuellen Browser und eine aktive Bildschirmsperre. Erstelle den Passkey **nur auf einem eigenen Gerät**: Wer es entsperren kann, kommt in dein Google-Konto, auch wenn du dich abgemeldet hast.

### Google-Passkey erstellen

1. Öffne `myaccount.google.com/signinoptions/passkeys` und melde dich an.
2. Tippe auf **Passkey erstellen**. Willst du ihn auf einen physischen Schlüssel legen, wähle **Anderes Gerät verwenden**.
3. Entsperre das Gerät mit Fingerabdruck, Gesicht oder PIN.
4. Wiederhole das auf einem zweiten Gerät, dann hast du einen Ersatz.

Klappt es nicht sofort, ist das nicht zwingend ein Fehler: Google warnt, dass ein neuer Passkey bis zu 7 Tage brauchen kann, bis er fürs Login gilt. Im Inkognito-Modus kannst du ihn womöglich nicht erstellen.

### Wo finde ich den Google-Passkey

Es gibt zwei verschiedene Listen, und genau da verwechselt man leicht.

- **Der Passkey deines Google-Kontos** steht auf der oben genannten Seite: Google-Konto, **Sicherheit und Anmeldung**, **Passkeys und Sicherheitsschlüssel**.
- **Die Passkeys anderer Seiten**, die bei Google gespeichert sind, liegen im **Google-Passwort-Manager**: In Chrome öffnest du das Menü und dann **Passwörter und Autofill**.

Die Seite zeigt den Namen des Passkeys, nie den Schlüssel. Das ist so richtig.

### Google-Passkey löschen

1. Öffne das Google-Konto und tippe auf **Sicherheit und Anmeldung**.
2. Tippe im Abschnitt „So melden Sie sich in Google an“ auf **Passkeys und Sicherheitsschlüssel**.
3. Wähle den Passkey und tippe auf **Entfernen**.

Du willst ihn behalten, aber vorher mit dem Passwort rein? Im selben Abschnitt schaltest du **Wenn möglich, Passwort überspringen** aus. Die offizielle Anleitung ist Googles Seite zu den [Passkeys des Kontos](https://support.google.com/accounts/answer/13548313?hl=de).

Chrome kann auch selbst Passkeys anlegen, wenn du dich auf einer Seite mit gespeichertem Passwort anmeldest. Ausschalten geht in den Einstellungen des Passwort-Managers unter **Für eine schnellere Anmeldung Passkey automatisch erstellen lassen**.

### Wie melde ich mich mit dem Handy-Passkey am Computer an?

Du gibst deinen Benutzernamen ein, wählst **Andere Option wählen** und dann den Passkey. Auf dem Computer erscheint ein QR-Code: Scanne ihn mit dem Handy und bestätige mit Fingerabdruck oder PIN. **Bluetooth muss auf beiden Geräten an sein**, denn so prüft man, dass sie nah beieinander sind. Der Passkey wird nicht auf den Computer kopiert.

## Bluetooth-Passkey: wo du den Code findest

Der Bluetooth-Passkey ist der **Kopplungscode** zwischen zwei Geräten, zum Beispiel Handy und Auto. Er hat nichts mit den Passkeys von Websites zu tun und öffnet kein Konto.

- **Ein Code auf dem Bildschirm**: eine sechsstellige Zahl von 000000 bis 999999, die in diesem Moment erzeugt wird. Tippe sie auf dem anderen Gerät ein oder bestätige, dass sie auf beiden gleich ist.
- **Kein Bildschirm** (Kopfhörer, Lautsprecher, ältere Zubehörteile): Verlangt es einen Code, schau ins Handbuch. Findest du nichts, [Google empfiehlt](https://support.google.com/android/answer/9075925?hl=de), die häufigsten auszuprobieren, 0000 und 1234.
- **Auto**: Starte die Kopplung im Menü des Autos und schau aufs Display. Der Code erscheint dort oder auf dem Handy.

Wenn nach einem Bluetooth-Code gefragt wird und du **gerade nichts koppelst**, lehn ab: Die Anfrage kann von fremden Geräten kommen.

## Passkey erstellen und löschen: Amazon, Microsoft, iPhone, WhatsApp

Die Regel gilt überall: Der Passkey wird **an zwei Orten** gelöscht. Auf der Seite, damit er nicht mehr gilt. Im Passwort-Manager, in dem er gespeichert ist, damit das Gerät ihn nicht mehr anbietet. Löschst du ihn nur vom Handy, akzeptiert die Seite ihn weiterhin von einem anderen synchronisierten Gerät.

### Passkey Amazon

- **Erstellen**: Mein Konto, **Anmelden und Sicherheit**, dann **Einrichten** neben Passkey.
- **Löschen**: gleiche Seite, öffne **Passkey**, tippe aufs Mülleimer-Symbol und bestätige. Danach auch aus dem Passwort-Manager entfernen.
- **Wissenswert**: Amazon erlaubt einen pro Passkey-Manager. Auf einem Amazon eines anderen Landes kann ein weiterer nötig sein. Das Passwort funktioniert weiter.

### Passkey Microsoft, Outlook und Windows

- **Erstellen**: öffne `account.live.com/proofs/manage`, wähle aus, eine neue Anmeldemethode hinzuzufügen, dann Gesicht, Fingerabdruck, PIN oder Sicherheitsschlüssel. Das gilt auch für Outlook, weil es dasselbe Konto ist.
- **Speicherort wählen**: Passwort-Manager, Handy, physischer Schlüssel oder Windows Hello. Mit **Windows Hello bleibt er nur auf diesem Computer** und lässt sich nicht wiederherstellen, wenn du den Computer verlierst oder das System neu installierst.
- **Windows-11-Passkeys ansehen**: Einstellungen, **Konten**, **Passkeys**.
- **Arbeits- oder Schulkonto**: `mysignins.microsoft.com/security-info`, falls die Organisation das zulässt.

### Passkey Apple auf dem iPhone

- **Aktivieren**: du brauchst den iCloud-Schlüsselbund und die Zwei-Faktor-Authentifizierung. Es gibt keinen „Passkey“-Schalter zum Einschalten.
- **Erstellen**: Öffne Seite oder App, geh in die Kontoeinstellungen und tippe bei der Passkey-Abfrage auf **Fortfahren**.
- **Finden**: App **Passwörter**, Eintrag **Passkeys**.
- **Löschen**: App Passwörter, **Passkeys**, Konto wählen, **Bearbeiten**, **Löschen**, **Passkey löschen**.

### Passkey WhatsApp

WhatsApp nutzt Passkeys für zwei verschiedene Dinge.

- **Zugang zu deinem Konto**: Suche in den App-Einstellungen nach „Passkey“. Ist der Eintrag da, erstellst und verwaltest du ihn dort. Namen und Position können sich mit der Version ändern.
- **Schutz des Chat-Backups**: Einstellungen, **Chats**, **Chat-Backup**, **Ende-zu-Ende-verschlüsseltes Backup**. Angekündigt wurde das am 30. Oktober 2025, es ersetzt das Passwort oder den 64-stelligen Schlüssel.

Der Passkey **hält nicht** jemanden auf, der dich überredet, ein fremdes Gerät per QR mit deinem Konto zu verbinden. Ist das schon passiert, folge der Anleitung „[WhatsApp gehackt](/de/artikel/whatsapp-gehackt/)“.

### Wo finde ich den Passkey auf Android, Samsung und Facebook?

Auf Android landen Passkeys meist im Google-Passwort-Manager; auf Samsung-Handys kann der Manager Samsung Pass sein. Bei **Facebook** erstellst und verwaltest du ihn im Kontencenter, das gilt auch für Messenger. Schau auf den Namen im Speicherfenster: Dort findest du ihn wieder.

## Passkey auf ein neues Handy übertragen

Du kopierst keine Datei. Du hast drei Wege:

1. **Gleiches Ökosystem**: Melde dich auf dem neuen Handy mit demselben Apple- oder Google-Konto an. Synchronisierte Passkeys kommen von selbst. Google kann nach der PIN des Passwort-Managers oder der Bildschirmsperre des alten Android fragen.
2. **Von iPhone zu Android oder umgekehrt**: Geh auf die Seite mit dem alten Passkey, über den QR-Code, und **erstelle einen neuen** auf dem neuen Handy. Das klappt über Marken hinweg.
3. **Übertrag zwischen Passwort-Managern**: Es gibt einen Standard der FIDO Alliance, um Passkeys und Passwörter sicher von einem Manager zum anderen zu bringen. Er funktioniert nur, wenn beide Manager ihn unterstützen.

Lösche das alte Handy **erst**, nachdem du den Zugang vom neuen aus getestet hast.

## Handy mit Passkey verloren: was tun?

Wer es findet, muss es erst entsperren, deshalb zählt eine lange PIN mehr als früher. So gehst du vor:

1. **Sperre oder lösche das Handy** von einem anderen Gerät aus, mit „Wo ist?“ von Apple oder „Mein Gerät finden“ von Google.
2. **Melde dich im Hauptkonto an** von einem Gerät, das du noch hast, oder mit Passwort und zweitem Faktor.
3. **Entferne den Passkey des verlorenen Handys** bei Google, Microsoft, Amazon und den anderen wichtigen Seiten.
4. **Hol die anderen zurück**, indem du das neue Handy mit demselben Passwort-Manager verbindest.

Mit dem iCloud-Schlüsselbund braucht die Wiederherstellung Apple-Konto und Passwort, eine SMS an deine Nummer und den Gerätecode. Es sind höchstens zehn Versuche: Danach wird die Kopie vernichtet.

War der Passkey nur auf diesem Gerät, lässt er sich nicht wiederherstellen. Du meldest dich mit einer anderen Methode an und erstellst einen neuen. Deshalb braucht man für die wichtigen Konten **zwei an verschiedenen Orten**.

## Warum Phishing gegen einen Passkey nicht funktioniert

Jeder Passkey gehört zu einem Domainnamen, der **RP-ID** heißt (die Kennung der Seite). Der Browser vergleicht sie mit der geöffneten Seite, nicht du. Eine Adresse, die der echten ähnelt, täuscht einen Menschen, aber für den Browser ist es ein anderer Name, Schluss.

![Eine falsche Seite versucht, den Passkey zu nutzen](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDUzMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPcGZlciB8IEJyb3dzZXIgfCBGYWxzY2hlIFNlaXRlIHwgRWNodGUgU2VpdGUmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDQgfCDDlmZmbmV0IGVpbmUgQW5tZWxkdW5nIHVuZCBiZWtvbW10IGVpbmUgZWNodGUgQ2hhbGxlbmdlJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAyIHwgRnJhZ3QgbmFjaCBlaW5lciBTaWduYXR1ciBmw7xyIGRpZSBlY2h0ZSBTZWl0ZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBBYmdlbGVobnQ6IERvbWFpbiBwYXNzdCBuaWNodCZxdW90OywgJnF1b3Q7ISAzICZndDsgMSB8IFplaWd0IGVpbmVuIEZlaGxlciB1bmQgc2NobMOkZ3QgZGFzIFBhc3N3b3J0IHZvciZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI1MzMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSIxMDAiIHgyPSI5OSIgeTI9IjUyMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyNzMiIHkxPSIxMDAiIHgyPSIyNzMiIHkyPSI1MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMTAwIiB4Mj0iNDQ3IiB5Mj0iNTIxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjEwMCIgeDI9IjYyMSIgeTI9IjUyMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjM5MC4wNjkiIHk9IjExNCIgd2lkdGg9IjI4Ny44NjIiIGhlaWdodD0iODEiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNTM0IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIMOWZmZuZXQgZWluZSBBbm1lbGR1bmcgdW5kPC90ZXh0PgogIDx0ZXh0IHg9IjUzNCIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5iZWtvbW10IGVpbmUgZWNodGU8L3RleHQ+CiAgPHRleHQgeD0iNTM0IiB5PSIxODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkNoYWxsZW5nZTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjA5IiB4Mj0iNjE3IiB5Mj0iMjA5IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMTYuNDU0IiB5PSIyMzMiIHdpZHRoPSIyODcuMDkyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBGcmFndCBuYWNoIGVpbmVyIFNpZ25hdHVyPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjc4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5mw7xyIGRpZSBlY2h0ZSBTZWl0ZTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMzA1IiB4Mj0iMjc3IiB5Mj0iMzA1IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMjQuMzUxIiB5PSIzMjkiIHdpZHRoPSIyNzEuMjk4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMzUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBYmdlbGVobnQ6IERvbWFpbiBwYXNzdDwvdGV4dD4KICA8dGV4dCB4PSIzNjAiIHk9IjM3NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+bmljaHQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjQwMSIgeDI9IjQ0MyIgeTI9IjQwMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTAuOTM0MiIgeT0iNDI1IiB3aWR0aD0iMzY0LjEzMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjQ0NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gWmVpZ3QgZWluZW4gRmVobGVyIHVuZCBzY2hsw6RndCBkYXM8L3RleHQ+CiAgPHRleHQgeD0iMjczIiB5PSI0NzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlBhc3N3b3J0IHZvcjwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDk3IiB4Mj0iMTAzIiB5Mj0iNDk3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9Ijk5IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+T3BmZXI8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QnJvd3NlcjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkZhbHNjaGU8L3RleHQ+CiAgPHRleHQgeD0iNDQ3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TZWl0ZTwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5FY2h0ZSBTZWl0ZTwvdGV4dD4KPC9zdmc+Cg==)

Deshalb fällt auch Echtzeit-Phishing durch, bei dem ein Proxy wie Evilginx dazwischen sitzt und alles an die echte Seite weiterreicht. Passwort und Codes kommen durch, die Signatur nicht. Schau dir aber die letzte Zeile des Diagramms an: Der Angriff endet dort nicht, er wechselt den Weg.

## Passkey ausgehebelt: so kommt man trotzdem in ein Konto

Kaum jemand greift die Kryptografie an. Man greift das an, was drumherum liegt. Das sind die Wege, die man kennen und in einen Test zur Kontoübernahme aufnehmen sollte.

| Weg | Was der Angreifer braucht | Was ihn stoppt |
| --- | --- | --- |
| Rückfall auf Passwort oder SMS | Eine schwache Methode, die noch aktiv ist | Diese Methode entfernen |
| Sitzungs-Cookie | Malware oder eine Lücke in der Seite | Kurze Sitzungen, ans Gerät gebunden |
| Bösartige Erweiterung | Eine Erweiterung mit Zugriff auf die Seiten | Liste erlaubter Erweiterungen |
| Gerätecode | Dass du einen Code auf einer echten Seite eintippst | Diesen Ablauf blockieren |
| Kontowiederherstellung | E-Mail, SIM oder Kundenservice | Wiederherstellung so stark wie der Zugang |
| Heimlich hinzugefügter Passkey | Eine schon offene Sitzung | Neue Prüfung, bevor er hinzugefügt wird |

### Downgrade: zurück zu Passwort oder SMS

Das ist der direkteste Weg. Die falsche Seite behauptet, der Passkey sei „nicht verfügbar“, und bietet eine andere Methode an. Wählst du Passwort und Code, nimmt der Proxy sie zusammen mit dem Cookie.

Proofpoint hat das im August 2025 gegen Microsoft Entra ID gezeigt. Der Proxy gab sich als Browser aus, den dieser Dienst nicht mit FIDO unterstützt, etwa Safari unter Windows, und die Anmeldeseite bot dann die schwachen Methoden an. Die Forscher schrieben, dass sie das bis dahin **nicht in echten Angriffen gesehen** hatten.

So prüfst du es, mit einem Testkonto, bei dem Passkey und App-Code aktiv sind:

1. Öffne die Anmeldung im normalen Browser und notiere die angebotenen Methoden.
2. Füge in [Burp Suite](/de/artikel/burp-suite/) eine Regel hinzu, die den Header `User-Agent` durch den eines nicht unterstützten Browsers ersetzt.
3. Wiederhole und vergleiche. Verschwindet der Passkey und taucht ein Code auf, existiert der Rückfall.
4. Melde dich mit der schwachen Methode an. Der Beweis ist die Sitzung **ohne Passkey**, nicht der Bildschirm.
5. Brich die Passkey-Abfrage ab und schau, was die Seite dann anbietet: Oft reicht das schon.

### Diebstahl des Sitzungs-Cookies

Der Passkey schützt den Moment des Logins. Danach erkennt dich die Seite an einem **Cookie** (einer kleinen Datei, die sagt: „Dieser Browser war schon drin“). Wer es kopiert, kommt ohne Fingerabdruck und ohne Passkey rein.

Gestohlen wird es von Programmen, die Browser leerräumen, oder über eine Lücke der Seite. Im Test öffnest du eine Sitzung mit dem Passkey, kopierst das Cookie in einen zweiten Browser und prüfst, ob es funktioniert. Dann meldest du dich im ersten ab und probierst es erneut: Bleibt der zweite drin, schließt das Abmelden die Sitzung auf dem Server nicht. Techniken und Payloads stehen unter Session Hijacking.

### Bösartige Browser-Erweiterungen

Eine Erweiterung, die Seiten lesen und ändern kann, arbeitet **in der echten Seite**, wo die Domain stimmt. Sie kann die Funktionen austauschen, mit denen die Seite den Passkey anfordert, einen falschen Fehler zeigen und dich zum Passwort drängen, oder in der schon offenen Sitzung handeln.

Chrome hat außerdem eine eigene Berechtigung, `webAuthenticationProxy`, gedacht für Desktop-Fernsteuerungsprogramme: Die Erweiterung, die sie nutzt, bekommt die WebAuthn-Anfragen statt des Browsers. Bei einer Kontrolle im Unternehmen ist das einer der ersten Punkte, nach denen man sucht:

```bash
# Sucht Chrome-Erweiterungen, die die Berechtigung für Passkeys verlangen (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Ein Treffer ist noch kein Beweis für Malware: Es kann ein Werkzeug für Fernwartung sein. Man vergleicht ihn mit der Liste der genehmigten.

### Phishing mit dem Gerätecode

Hier funktioniert der Passkey **und wird wirklich benutzt**, aber für jemand anderen. Der Angreifer startet eine Anmeldung, die für TVs und Terminals gedacht ist, bekommt einen Code und schickt ihn dir mit einer Ausrede: ein Meeting, ein Dokument. Du öffnest die echte Microsoft-Seite, gibst den Code ein und bestätigst mit dem Passkey. Die Tokens (die temporären Sitzungsschlüssel) gehen an ihn.

Microsoft hat eine solche Kampagne beschrieben, aktiv seit August 2024, der Gruppe Storm-2372 zugeschrieben, mit gefälschten Teams-Einladungen. Die Domain ist echt, deshalb hilft die Browserprüfung nicht. Einfache Regel: **Gib nie einen Code ein, den dir jemand anderes geschickt hat**. Weitere Köder stehen im Leitfaden zu Phishing.

### Kontowiederherstellung und Support

Ein Konto ist nur so stark wie seine schwächste Wiederherstellung. Führt „ich habe den Passkey nicht mehr“ zu einer SMS, kommt der Angreifer über einen SIM-Tausch an deine Nummer. Führt es zu einer E-Mail, greift er diese an. Im Unternehmen ruft man den Support an und gibt sich als Kollege aus, der das Handy gewechselt hat.

Im Test gehst du jedes „ich kann mich nicht anmelden“ durch und notierst, welchen Nachweis es verlangt. Die klassischen Fälle stehen unter Passwort-Reset-Angriff.

### Einen Passkey des Angreifers hinzufügen

Wer eine offene Sitzung hat, versucht, **seinen eigenen** Passkey zu registrieren. Ab dann wirft dich der Passwortwechsel nicht mehr raus. Zu prüfen: Verlangt die Seite vor dem Hinzufügen eine neue Prüfung? Schickt sie eine Warnung? Zeigt sie ihn mit Datum und Namen in der Liste?

### QR-Code und Nähe

Der Login per QR prüft über Bluetooth, dass Handy und Computer nah beieinander sind, ein per E-Mail aus der Ferne geschickter QR reicht also nicht. Eine Lücke, CVE-2024-9956, erlaubte einer Seite, die auf dem Handy offen war, diese Anfrage mit einem einzigen Tipp zu starten, wenn das Gerät des Angreifers in Bluetooth-Reichweite war. Chrome, Safari und Firefox für Mobilgeräte haben sie behoben. Weitere QR-Tricks stehen im Leitfaden zu Quishing.

## Passkeys mit einem virtuellen Authenticator testen

Du brauchst weder Fingerabdrücke noch USB-Schlüssel. Chrome hat einen **virtuellen Authenticator**, also ein vorgetäuschtes Gerät, das Test-Passkeys erstellt und signiert. Nutze ihn nur auf eigenen Seiten oder auf solchen, die in einem schriftlichen Auftrag stehen.

### Im Browser, mit DevTools

1. Öffne die Entwicklerwerkzeuge, Menü **More tools**, dann **WebAuthn**.
2. Hake **Enable virtual authenticator environment** an.
3. Füge einen Authenticator hinzu: Protokoll `ctap2`, Transport `internal`, mit residenten Schlüsseln und Benutzerprüfung.
4. Registriere einen Passkey auf der Seite. Er erscheint in der Tabelle mit dem Signaturzähler.

Von dort kannst du das Credential auch exportieren und löschen, um den Weg „ich habe das Gerät verloren“ zu testen.

### Was die Seite wirklich verlangt

Füge das in die Konsole ein, bevor du dich anmeldest. Es zeigt die Optionen, die die Seite verlangt, und die Bits der Antwort:

```javascript
// Umhüllt die Originalfunktion und protokolliert Anfrage und Antwort
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** ist 1, wenn jemand anwesend war. **UV** ist 1, wenn Fingerabdruck oder PIN geprüft wurden. **BE** und **BS** zeigen, ob der Passkey synchronisiert werden kann und ob er es ist.
- Bei einem Authenticator ohne Benutzerprüfung hat `preferred` in unserem Test mit `UP: 1 | UV: 0` geantwortet, während `required` vom Browser abgelehnt wurde.
- Bietet die Seite den Passkey als Zwei-Faktor-Anmeldung an, akzeptiert aber UV mit 0, hast du ein Problem gefunden: Der Besitz des Geräts reicht.

Derselbe Test zeigt das Risiko der Erweiterungen: Wenige Zeilen auf der Seite sehen jede Anfrage und können sie ändern.

### Die falsche Seite lokal testen

Dieses Skript erstellt einen Passkey auf einer Testseite und fordert ihn dann von einer Seite mit anderem Namen an. Du brauchst:

- **Node.js** und **Python 3**;
- **Google Chrome**: Das Skript sucht es unter `/usr/bin/google-chrome`, passe den Pfad an, falls deins woanders liegt;
- einen **normalen Benutzer**: starte es nicht als root.

Bereite einen leeren Ordner vor:

```bash
# Installiert die Bibliothek, die Chrome steuert
npm install playwright-core
# Stellt den aktuellen Ordner auf Port 8000 bereit, nur auf diesem Computer
python3 -m http.server 8000 --bind 127.0.0.1
```

Speichere den Code in `passkey-lab.js` und starte ihn aus einem zweiten Terminal mit `node passkey-lab.js`. Die Namen, die auf `.localhost` enden, zeigen auf deinen Computer.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Schaltet den virtuellen Authenticator ein: kein echter Fingerabdruck, kein physischer Schlüssel
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Fragt den Browser nach einer Signatur für die angegebene Domain
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Echte Seite: erstellt den Passkey, zuerst ML-DSA-44, P-384 als Reserve
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Falsche Seite: fragt zuerst den Passkey der echten Seite, dann einen für den eigenen Namen
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Hier das Ergebnis mit Chrome 158 und playwright-core 1.66.1. Die Challenge ändert sich bei jedem Start:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Echte Seite**: Die Signatur enthält `origin`, die Adresse, die der Browser geschrieben hat.
- **Falsche Seite, die den echten Namen verlangt**: sofortige Ablehnung, noch bevor der Schlüssel gesucht wird.
- **Falsche Seite, die den eigenen Namen verlangt**: kein Passkey passt.

Der Fehler nennt außerdem `.well-known/webauthn`. Das ist die Datei, mit der ein Unternehmen anderen seiner Domains erlaubt, denselben Passkey zu nutzen. Im Test liest du sie beim Ziel: Eine vergessene oder abgelaufene Domain in dieser Liste **hebt den Schutz auf**.

### Was der Server prüfen muss

Der Browser erledigt die Hälfte der Arbeit. Die andere Hälfte liegt beim Server, und dort stecken die Fehler. Wiederhole die Anmeldung in Burp und ändere jeweils ein Element:

| Prüfung | Richtige Antwort | Wenn er sie akzeptiert |
| --- | --- | --- |
| Dieselbe Antwort zweimal schicken | Ablehnung, die Challenge ist schon benutzt | Man kommt rein, indem man eine aufgezeichnete Anfrage wiederholt |
| Eine Challenge aus einer anderen Sitzung nutzen | Ablehnung | Die Challenge ist nicht an den Anmeldenden gebunden |
| Antwort aus einem anderen Ursprung | Ablehnung | Der Schutz vor Phishing fällt weg |
| Benutzerprüfung fehlt | Ablehnung, wenn sie verlangt ist | Der zweite Faktor fehlt |
| Kennung eines Passkeys eines anderen Kontos | Ablehnung | Möglicher Zugriff auf das falsche Konto |
| Passkey mit einer alten Sitzung hinzufügen | Neue Prüfung | Ein gestohlenes Cookie wird zu dauerhaftem Zugang |
| Einen gerade gelöschten Passkey nutzen | Ablehnung | Das Entfernen ist nur optisch |

Änderst du `origin` im Text, bricht die Signatur, also sagt eine Ablehnung in diesem Fall nicht, welche Prüfung angeschlagen hat. Um die Herkunft wirklich zu testen, braucht man eine signierte Antwort von einer anderen Adresse, im Labor.

## Passkey und P-256: was sich 2027 ändert

Viele Passkeys von heute nutzen eine Signatur auf elliptischer Kurve namens **P-256** (im Code ES256, Nummer -7). Am 30. Dezember 2026 hat das NIST, die US-Normenbehörde, sie zusammen mit Ed25519 als **abzulösende** Algorithmen eingestuft. Es empfiehlt, sofort umzustellen, und will sie nach dem 31. Dezember 2027 nicht mehr zulassen, außer zur Prüfung bereits bestehender Signaturen. Diese Termine gelten für alle, die US-Standards befolgen müssen; für alle anderen sind sie eine starke Empfehlung, kein Verbot. Die [Tabelle des NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) lässt P-256 noch in einer doppelten Signatur zu, neben einem zugelassenen Algorithmus. Die neuen Termine kommen von den Fortschritten bei Quantencomputern und neuen Forschungsergebnissen zur Kryptografie.

**Wenn du Passkeys nutzt**, mach weiter: Sie sind viel besser als ein Passwort. Der Algorithmus wird bei der Erstellung festgelegt, ein alter Passkey wird also nicht aktualisiert. Wenn dir eine Seite anbietet, einen neuen zu erstellen, sag ja, prüf den Login und lösche dann den alten.

**Wenn du eine Seite betreibst**:

1. Erfasse den Algorithmus jedes gespeicherten Passkeys mit `getPublicKeyAlgorithm()`.
2. Stell ML-DSA, die quantenresistente Signatur (-48, -49, -50), an den Anfang, dann ES384 (-35).
3. Entferne P-256 und Ed25519 aus neuen Registrierungen, sobald die Nutzer eine geprüfte Alternative haben. OWASP nennt den 30. Juni 2027.
4. Lass den Ersatz registrieren, bevor du den alten widerrufst.

Achtung bei der Kompatibilität: Es gibt physische Schlüssel, die nur ES256 kennen und sich mit einer Liste ohne diesen Wert nicht registrieren lassen. In unserem Test hat der virtuelle Authenticator von Chrome 158 ML-DSA-44 akzeptiert und ES384 abgelehnt, wenn nur dieser Algorithmus angegeben war.

## Wie du merkst, dass jemand den Passkey umgeht

Die nützlichen Ereignisse sind nicht die Signaturfehler. Es sind die Gewohnheitswechsel:

- ein Konto, das immer den Passkey nutzt, meldet sich mit Passwort und SMS an;
- ein **neuer Passkey**, kurz nach einem Login von einem ungewöhnlichen Ort oder Gerät;
- ein Login mit Gerätecode von jemandem, der weder TV, Terminals noch Meeting-Räume nutzt;
- dieselbe Sitzung aus zwei Netzen oder zwei Browsern;
- eine Kontowiederherstellung, gefolgt vom Entfernen der bestehenden Passkeys;
- ein Signaturzähler, der zurückläuft: Das kann auf eine Kopie hindeuten, passiert bei synchronisierten Passkeys aber auch ohne Angriff.

## Wie du ein Konto mit Passkey schützt

### Für dich

1. **Erstelle zwei Passkeys** an verschiedenen Orten für E-Mail, Bank und Passwort-Manager.
2. **Entferne schwache Methoden**, die die Seite dich entfernen lässt, zuerst SMS. Ein Passkey neben einem schwachen Passwort entfernt das Passwort nicht.
3. **Schütze das synchronisierende Konto** (Apple, Google, Microsoft oder den Manager) und nutze einen langen Entsperrcode.
4. **Findet sich der Passkey nicht, halt an.** Prüf die Adresse, bevor du das Passwort wählst, denn es kann eine falsche Seite sein.
5. **Behalte wenige Erweiterungen** und gib keine Codes ein, die dir andere geschickt haben.
6. **Prüf ab und zu die Liste** der Passkeys und offenen Sitzungen.

### Für eine Seite oder ein Unternehmen

- **Kein stiller Rückfall**: Scheitert der Passkey, biete nicht von selbst eine schwächere Methode an.
- **Bei Microsoft Entra ID** erzwingst du über eine Richtlinie für bedingten Zugriff die Authentifizierungsstärke „Phishing-resistant MFA“ für Administratoren und sensible Daten. So endet der Trick mit dem nicht unterstützten Browser in einer Sperre.
- **Sperr den Gerätecode**: In den Bedingungen der Richtlinie öffnest du **Authentication Flows**, wählst **Device code flow** und dann **Block access**. Starte im Nur-Bericht-Modus, um zu sehen, wer ihn nutzt.
- **Verlang eine neue Prüfung**, bevor ein Passkey hinzugefügt oder entfernt wird, und informiere den Nutzer über einen bereits bekannten Kanal.
- **Verkürze die Sitzungen** und widerrufe die offenen nach einer Wiederherstellung. In Chrome binden Device Bound Session Credentials die Sitzung an einen Geräteschlüssel, so verfällt ein kopiertes Cookie schnell.
- **Nutze eine gepflegte Bibliothek** für WebAuthn und eine enge RP-ID: Eine kompromittierte Subdomain innerhalb dieses Namens kann dieselben Passkeys anfordern.

## Häufige Fragen zu Passkeys

### Ist ein Passkey sicher?

Ja, für fast alle ist er sicherer als ein Passwort mit SMS-Code, weil man ihn keiner falschen Seite übergeben kann. Gegen ein infiziertes Gerät, eine gestohlene Sitzung oder eine schwache Wiederherstellung schützt er nicht.

### Was sagt das BSI zu Passkeys?

Das BSI, das Bundesamt für Sicherheit in der Informationstechnik, [bewertet sie positiv](https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Accountschutz/Passkeys/passkeys-anmelden-ohne-passwort_node.html): Bietet dir ein Dienst, dem du vertraust, einen Passkey an, kannst du ihn ohne Bedenken statt des Passworts nutzen.

Beachte aber einen Unterschied: Das Telefon mit dem Finger zu entsperren heißt **nicht**, schon einen Passkey zu haben. Er muss für jedes Konto einmal erstellt werden.

Wer einen FIDO2-Schlüssel nutzt, sollte am besten zwei kaufen, damit der zweite als Ersatz bereitliegt.

### Ersetzt der Passkey die Zwei-Faktor-Authentifizierung?

Oft ja. Er verbindet etwas, das du hast, das Gerät, mit etwas, das du bist oder weißt, Fingerabdruck oder PIN. Google überspringt den zweiten Schritt, wenn du dich mit einem Passkey anmeldest. Bei Seiten, die ihn nur als zweiten Faktor anbieten, bleibt dagegen das Passwort.

### Kann ich einen Passkey teilen?

Bei Apple ja, über die geteilten Passwortgruppen in der App Passwörter. Wer in der Gruppe ist, kommt in dein Konto, deshalb gilt das nur für vertraute Personen. Änderst du deine Meinung, entferne ihn aus der Gruppe und erstelle einen neuen Passkey.

### Warum bietet die Seite mir keinen Passkey an oder sagt, es gibt keinen?

Die Meldung „kein Passkey verfügbar“ heißt, dass **dieses Gerät** für diese Seite keinen findet. Prüfe der Reihe nach:

1. **Konto**: Nutzt das Handy dasselbe Google- oder Apple-Konto, mit dem du ihn erstellt hast?
2. **Manager**: Er kann in einem anderen Passwort-Manager liegen, der für das automatische Ausfüllen aktiviert sein muss.
3. **Bildschirmsperre und Inkognito**: Die erste muss an sein, das zweite aus.
4. **Bluetooth**: Muss auf beiden Geräten an sein, wenn du per QR anmeldest.
5. **System und Browser**: Aktualisiere sie. Google verlangt mindestens Android 9 oder iOS 16.

Findest du ihn nicht, melde dich mit einer anderen Methode an und erstelle einen neuen. War er vorher da und jetzt nicht mehr, **schau auf die Adresse**: Es kann eine falsche Seite sein.

### Warum funktioniert meine Anmeldung bei der Arbeitsagentur mit Passkey nicht?

Meist liegt es am Gerät oder an einer halb fertigen Einrichtung. Prüf diese Punkte, denn das Portal der Bundesagentur für Arbeit [legt den Passkey in den Kontoeinstellungen an](https://www.arbeitsagentur.de/passkey):

- **Gerät**: Der Passkey kann an das Gerät gebunden sein, auf dem du ihn erstellt hast. Versuch es dort.
- **Halb fertige Einrichtung**: Nach dem Erstellen fragt das Portal, ob du das Passwort löschen oder mit einem zweiten Faktor schützen willst.
- **Passkey gelöscht**: Dann brauchst du einen anderen Zugang, also BundID oder Benutzername und Passwort mit der App BA-Secure oder einem TOTP-Code.
- **Funktion gesperrt**: Der Passkey gibt nur die Basisregistrierung her. Einige Dienste des Portals können eine höhere Vertrauensstufe verlangen.

Einmal drin findest du unter „Kontoeinstellungen“ den Punkt „Passkeys verwalten“: Dort kannst du ihn umbenennen, entfernen oder einen neuen anlegen.

### Was sind die Nachteile von Passkeys?

- **Du hängst vom Anbieter ab**: Synchronisierte Passkeys folgen dem Apple- oder Google-Konto. Verlierst du es, verlierst du auch sie.
- **Wer das Gerät entsperrt, kommt rein**: Wer die PIN deines Handys kennt, kann deine Passkeys nutzen. Erstell sie nicht auf einem geteilten Gerät.
- **Jeder Dienst macht es anders**: Bei Amazon kannst du zum Beispiel nur einen pro Manager anlegen, und das Passwort bleibt funktionsfähig.

### Ist der Passkey Pflicht? Was kostet er?

Meist ist er freiwillig, und er kostet nichts, wenn Handy oder Computer ihn unterstützen. Die Bildschirmsperre reicht. Ein physischer Schlüssel ist optional und kostet extra. Ohne Passkey bleibst du bei Passwort und zweitem Faktor und damit dem Phishing ausgesetzt. Einige Dienste machen ihn jedoch gerade zur Pflicht.

### Lassen sich Passkeys vom Computer stehlen?

Ein Schadprogramm, das mit deinen Rechten läuft, ist auch bei Passkeys ein ernstes Problem: Es kann auf die Entsperrung warten oder die offene Sitzung nutzen. Schlüssel, die von einem Chip oder einem physischen Schlüssel aufbewahrt werden, sind viel schwerer zu kopieren. Nach einer Infektion säubere den Computer, beende alle Sitzungen und erstelle die Passkeys neu.

## Quellen

- [Microsoft: Passkey erstellen und speichern](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: beschleunigter Übergang bei Algorithmen](https://csrc.nist.gov/projects/crypto-transitions/timelines)
