---
title: "WhatsApp gelöschte Nachrichten lesen: Was wirklich geht"
description: "WhatsApp gelöschte Nachrichten lesen: mit und ohne Backup. Android, iPhone, Benachrichtigungen, lokale Kopien, msgstore.db und Apps, die du meiden solltest."
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: whatsapp-geloeschte-nachrichten-lesen
keyword: whatsapp gelöschte nachrichten lesen
ai_label: translated
---
Um WhatsApp gelöschte Nachrichten lesen zu können, brauchst du eine Kopie, die **vor** der Löschung entstanden ist: ein Backup bei Google oder iCloud, eine lokale Kopie auf dem Android-Telefon, den Benachrichtigungsverlauf oder den Chat bei der anderen Person. Gibt es keine davon, kann WhatsApp die Nachrichten nicht zurückholen, und keine App kann sie erfinden. Das Wichtigste vorab: Mach **kein neues Backup**. Es überschreibt das alte, das deinen Chat vielleicht noch enthält.

## Wie kann ich gelöschte Nachrichten bei WhatsApp lesen?

Mit einer Kopie von vor der Löschung. Wie gut die Chancen stehen, hängt davon ab, wer gelöscht hat und welche Kopie es gibt. Such dir die Zeile, die auf dich zutrifft:

| Was ist passiert? | Lässt es sich wiederherstellen? | Wo fängst du an? |
| --- | --- | --- |
| Du hast selbst eine Nachricht oder einen Chat gelöscht, auch aus Versehen | Ja, wenn das Backup älter ist als die Löschung | Backup bei Google oder iCloud |
| Der Absender hat die Nachricht gelöscht | Manchmal, nur der Text | Benachrichtigungsverlauf von Android |
| Du hast WhatsApp deinstalliert | Ja, wenn es ein Backup gibt | Neu installieren und auf Wiederherstellen tippen |
| Du hast kein Backup in der Cloud | Manchmal | Lokale Kopien, altes Telefon, die andere Person |
| Die selbstlöschende Nachricht ist weg | Fast nie | Benachrichtigungen, Antworten, die sie zitieren |

Weiter unten steht auch der technische Teil: wie du das verschlüsselte Backup auf dem Computer öffnest, was in der Datenbank übrig bleibt und wie ein Angreifer dieselben Kopien ausnutzt.

## Zuerst: Sichere die Kopie, die du schon hast

1. Tipp nicht auf **Jetzt sichern** und setz das Telefon nicht auf die Werkseinstellungen zurück.
2. Öffne **Einstellungen**, **Chats**, **Chat-Backup** und lies Datum und Uhrzeit des letzten Backups.
3. Ist das Datum **älter** als die Löschung, kann die Nachricht darin stecken. Pausier das automatische Backup: Auf Android läuft das tägliche nachts.
4. Ist das Datum **neuer**, brauchst du dieses Backup nicht. Geh weiter zu den Wegen ohne Backup.
5. Hast du eben erst mit „Für mich löschen“ gelöscht? Tipp auf **Rückgängig**: Du hast 5 Sekunden.

Prüf auch die archivierten Chats oben in der Liste. Ein archivierter Chat verschwindet aus der Ansicht, ist aber nicht gelöscht: Such ihn nach Namen und hol ihn wieder heraus.

## Gelöschten WhatsApp-Chat mit Backup wiederherstellen

Die Wiederherstellung startest du nicht in den Einstellungen: Du musst die App deinstallieren und neu installieren. Das gilt für eine einzelne Nachricht genauso wie für einen ganzen Chat, weil das Backup alles so zurückholt, wie es zu diesem Zeitpunkt war.

Der Preis: **Du verlierst die Nachrichten, die nach dem Backup kamen.** Exportiere deshalb vorher die neueren Chats, die du brauchst: unter **Mehr**, **Chat exportieren**. Du bekommst eine Textdatei zum Lesen, die WhatsApp nicht wieder importieren kann.

### WhatsApp gelöschte Nachrichten lesen auf Android mit Google-Backup

Das geht auf Android mit dem Google-Backup so:

1. Prüf, ob das Backup vollständig ist und älter als die Löschung.
2. Kontrolliere, dass du dieselbe Nummer und dasselbe Google-Konto benutzt, mit dem es erstellt wurde.
3. Schließ das Ladegerät an und verbinde dich mit einem WLAN.
4. Deinstalliere WhatsApp, installier es erneut aus dem Play-Store und bestätige die Nummer.
5. Tipp auf **Wiederherstellen**. Tippst du auf **Überspringen**, ersetzt das nächste Backup das alte.
6. Lass die App offen, bis die Chats erscheinen. Fotos und Videos kommen später im Hintergrund.

### WhatsApp gelöschte Nachrichten lesen auf dem iPhone mit iCloud

Mit dem iCloud-Backup stellst du sie so wieder her:

1. Prüf unter **Einstellungen**, **dein Name**, **iCloud**, **iCloud Drive**, ob die Synchronisierung aktiv und WhatsApp eingeschaltet ist.
2. Deinstalliere WhatsApp und installiere es aus dem App-Store neu.
3. Bestätige die Nummer und das Apple-Konto.
4. Tipp auf **Chatverlauf wiederherstellen** und schließ die App nicht, bis du die Unterhaltungen siehst.

Ein Backup von Android lässt sich nicht auf dem iPhone wiederherstellen, und auch nicht umgekehrt. Für den Wechsel des Systems gibt es die Chat-Übertragung.

### Wenn die Wiederherstellung nicht klappt

- **Das Backup wird nicht gefunden**: Meist stimmt die Nummer oder das Konto nicht.
- **Ein Passwort oder Schlüssel wird verlangt**: Das Backup ist Ende-zu-Ende-verschlüsselt, also nur für dich lesbar. Ohne Passwort, [Passkey](/de/artikel/passkey/) (der Zugangsschlüssel, der auf dem Gerät gespeichert ist) oder den 64-stelligen Schlüssel geht nichts. WhatsApp kann dir keine Kopie davon schicken.
- **Das Backup ist alt**: Ab 120 Tagen kann die Wiederherstellung scheitern. Google kann Backups löschen, die seit fünf Monaten nicht aktualisiert wurden.
- **Die Wiederherstellung bricht wegen zu wenig Speicher ab**: Gib Speicher frei, ohne das Backup zu löschen, und versuch es dann erneut.

Die aktuelle Vorgehensweise mit den Fehlermeldungen steht in der [offiziellen Anleitung von WhatsApp](https://faq.whatsapp.com/618575946635920).

## WhatsApp gelöschte Nachrichten ohne Backup wiederherstellen

„Ohne Backup“ heißt meist ohne Kopie in der Cloud. Auf Android gibt es aber oft eine Kopie auf dem Telefon, und die Nachrichten können auch woanders liegen.

### Die lokalen Kopien der letzten Tage auf Android

WhatsApp speichert auf Android jeden Tag eine Kopie der Datenbank im Speicher des Telefons. Mit einer Dateiverwaltung findest du sie hier:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

Die Datei `msgstore.db.crypt14` oder `msgstore.db.crypt15` ist die neueste Kopie. Daneben kann es Dateien mit Datum im Namen geben, etwa `msgstore-yyyy-mm-dd`: Das sind die Kopien der Vortage. Genau das ist der Unterschied zu Google, das nur das letzte Backup behält.

So benutzt du sie:

1. **Kopier den ganzen Ordner `WhatsApp` sofort auf einen Computer.** Das ist dein Sicherheitsnetz.
2. Wähl die Datei mit dem Datum vor der Löschung.
3. Hast du den **64-stelligen Schlüssel**, öffne die Datei auf dem Computer, ohne das Telefon anzufassen: Die Methode steht weiter unten.
4. Hast du den Schlüssel nicht, bleibt die Wiederherstellung über die App. Benenn die gewählte Datei wie die Hauptdatei, zum Beispiel `msgstore.db.crypt14`, und behalte die gleiche Endung. Trenn das Google-Konto vom Telefon, installier WhatsApp neu, leg den Ordner zurück an seinen Platz und suche nach **Wiederherstellen**.

Schritt 4 ist ein Versuch, keine Garantie. Die Methode ist seit Jahren bekannt, aber die aktuelle Anleitung von WhatsApp spricht nur vom Backup in der Cloud, und wir haben sie auf keinem Telefon getestet. Lösch das Google-Backup nicht, um sie zum Laufen zu bringen, wie manche Anleitungen empfehlen: Du könntest die einzige brauchbare Kopie wegwerfen.

### Auf dem iPhone ohne iCloud-Backup

Das iPhone hat keinen Ordner mit täglichen Kopien zum Durchsuchen. Es bleiben drei Wege: ein Telefon-Backup, das du mit dem Finder oder iTunes auf dem Computer gemacht hast, ein altes iPhone, das du noch nicht neu aufgesetzt hast, oder der Chat bei der anderen Person.

### Altes Telefon, Computer und andere Person

- **Altes Telefon**: Ist WhatsApp darauf noch installiert, aktualisier es nicht und stell es nicht wieder her. Schau dir zuerst den Chat an.
- **WhatsApp Web und Desktop**: Die Web- und Desktop-Version machen keine Backups und stellen auch keine wieder her. Die Löschung wird auf alle **online** verbundenen Geräte übertragen. Ein Computer, der ausgeschaltet war, hat die Nachricht vielleicht noch: Schalt ihn ohne Netz ein und schau nach, bevor du ihn verbindest.
- **Die andere Person**: Hast du „Für mich löschen“ gewählt, ändert sich in ihrem Chat nichts. Bitte sie, dir die Nachricht weiterzuleiten oder den Chat zu exportieren. Das ist der einfachste Weg, und fast niemand denkt daran.

## Vom Absender gelöschte WhatsApp-Nachrichten: So liest du sie

Wenn jemand „Für alle löschen“ wählt, steht an der Stelle des Textes „Diese Nachricht wurde gelöscht“. Das kann er innerhalb von **zwei Tagen** nach dem Versand tun. Auf Android hast du eine realistische Chance: Der Text ist vorher vielleicht schon in einer Benachrichtigung erschienen.

### Der Benachrichtigungsverlauf auf Android

1. Öffne **Einstellungen**, **Benachrichtigungen**, **Benachrichtigungsverlauf**. Bei Samsung steckt er meist unter **Erweiterte Einstellungen**.
2. Schalte **Benachrichtigungsverlauf verwenden** ein.
3. Ab da findest du die kürzlich ignorierten Benachrichtigungen und die der letzten 24 Stunden.

Die Grenzen sind wichtiger als der Trick:

- Er muss **schon aktiv** sein, wenn die Nachricht ankommt. Wird er später eingeschaltet, startet er leer.
- War der Chat offen oder stumm geschaltet, ohne Benachrichtigungen, gibt es nichts zu lesen.
- Es bleiben nur ein paar Zeilen Text. Fotos, Videos und Sprachnachrichten fehlen.
- Manche Telefone haben diesen Punkt nicht.

### Gelöschte Nachrichten ohne App lesen

Der Benachrichtigungsverlauf gehört zu Android: Du installierst nichts, und kein Fremder liest deine Chats. Schalt ihn jetzt ein, denn er holt nichts aus der Vergangenheit zurück.

Ohne App hast du zwei weitere Wege: Du schaust dir die Antworten an, die die Nachricht zitieren, oder du fragst ein anderes Gruppenmitglied, das damals ohne Netz war. Bei Samsung und Xiaomi kann der Weg anders sein, und auf manchen Modellen fehlt die Option: Such in der Suchleiste der Einstellungen nach „Benachrichtigungsverlauf“.

### Gelöschte Nachrichten auf dem iPhone lesen

Auf dem iPhone gibt es keinen gleichwertigen Verlauf. Dir bleiben drei Möglichkeiten:

- Die **Vorschau** der Benachrichtigung, solange sie noch im Benachrichtigungszentrum steht.
- Eine **Antwort**, die die Nachricht zitiert.
- Ein **Backup**, das nach dem Eingang und vor der Löschung entstanden ist. Stellst du es wieder her, verlierst du aber alles, was danach kam.

Eine App, die du später installierst, bringt keinen vierten Weg: Auf dem iPhone sind die Daten von WhatsApp für andere Apps abgeschottet.

### Die Antworten, die die Nachricht zitieren

Hat jemand vor der Löschung auf die Nachricht geantwortet, kann der Zitatblock noch den Text enthalten. Scroll durch den Chat und schau dir die Antworten an: Das funktioniert auch auf dem iPhone, in Gruppen und bei selbstlöschenden Nachrichten.

### Selbstlöschende Nachrichten: Lassen sie sich wiederherstellen?

Fast nie. Selbstlöschende Nachrichten verschwinden nach 24 Stunden, 7 Tagen oder 90 Tagen für alle. Ein Backup von vor dem Ablauf enthält sie, aber WhatsApp löscht sie beim Wiederherstellen. Sie können noch in einer Benachrichtigung, in einem Zitat oder in einem Chat stehen, in den sie weitergeleitet wurden.

## WhatsApp versehentlich deinstalliert: So stellst du es wieder her

Die App zu deinstallieren löscht das Konto nicht. Installier WhatsApp neu aus dem offiziellen Store, bestätige **dieselbe Nummer** und tipp auf **Wiederherstellen**, sobald es dir das anbietet. Du bekommst die Chats bis zum letzten Backup zurück.

Hast du kein Backup, kommen Gruppen und Kontakte aus dem Adressbuch zurück, die Unterhaltungen nicht. Bevor du aufgibst, schau nach, ob auf dem Android-Telefon noch der Ordner mit den lokalen Kopien liegt und ob du ein altes Telefon mit den Chats hast.

Hast du dagegen in den Einstellungen **Konto löschen** benutzt? Das ist etwas anderes: Damit werden auch das Profil und das Backup gelöscht, nicht nur das App-Symbol.

## Gelöschte WhatsApp-Fotos, Videos und Sprachnachrichten

Dateien haben ihr eigenes Leben, getrennt von den Nachrichten. Auch wenn der Chat verschwunden ist, kann das Foto noch auf dem Telefon liegen.

1. **Android**: Öffne `Android/media/com.whatsapp/WhatsApp/Media` mit der Dateiverwaltung. Darin liegen die Ordner für Bilder, Videos, Dokumente und Sprachnachrichten. Die Dateien sind nicht verschlüsselt.
2. **Galerie**: Such nach dem WhatsApp-Album und dem Papierkorb der Galerie.
3. **iPhone**: Schau in der App Fotos nach. War das Speichern aktiviert, kann die Datei auch nach „Für alle löschen“ noch dort liegen.
4. **Backup**: Die Wiederherstellung holt die Mediendateien zurück. Videos nur, wenn du **Videos einschließen** aktiviert hattest.

Hast du mit „Für mich löschen“ ein Foto aus deinem Chat entfernt, hat es die andere Person noch.

## WhatsApp-Backup auf dem Computer öffnen

Hier beginnt der forensische Teil. Er dient dazu, eine Kopie zu lesen, ohne die App neu zu installieren, vorab zu prüfen, ob eine Nachricht wirklich da ist, bevor du das Telefon anfasst, und bei einem Auftrag zu arbeiten.

Mach das **nur mit deinem eigenen Telefon oder mit einem schriftlichen Auftrag** des Eigentümers. Fremde Chats zu öffnen, auch die von Partnern und Familienmitgliedern, kann strafbar sein: In Deutschland bestraft § 202a StGB, wer sich unbefugt Zugang zu fremden Daten verschafft und dabei eine Sicherung überwindet, etwa eine PIN.

Die Dateien, die auf Android zählen:

| Datei | Was sie enthält | Root nötig? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Verschlüsseltes Backup mit dem 64-stelligen Schlüssel | Nein |
| `msgstore.db.crypt14` | Verschlüsseltes Backup mit einem Schlüssel, den die App verwahrt | Nein zum Kopieren, ja für den Schlüssel |
| `/data/data/com.whatsapp/databases/msgstore.db` | Aktive Datenbank, im Klartext | Ja |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Schlüssel für die crypt15-Dateien | Ja |

Root ist die vollständige Kontrolle über das Telefon. Root zu erlangen kann Daten löschen: Bei einem Gerät mit Nachrichten, die du sichern willst, ist das nicht der erste Schritt.

### Dateien mit adb kopieren

`adb` ist das Google-Werkzeug, um vom Computer aus mit Android zu sprechen. Aktivier **USB-Debugging** in den Entwickleroptionen, verbinde das Kabel und bestätige die Abfrage auf dem Bildschirm.

```bash
# Prüft, ob das Telefon verbunden und freigegeben ist
adb devices
# Listet die lokalen Kopien mit Datum und Größe auf
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Kopiert den Ordner auf den Computer und behält die Zeitstempel bei
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Berechnet den Hash jeder Datei, um zu belegen, dass sie sich nicht ändert
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Achte auf die Daten: Du brauchst die neueste Kopie von denen **vor** der Löschung. Meldet `adb devices` `unauthorized`, entsperr das Telefon und bestätige den Computer. Bei WhatsApp Business lautet der Paketname `com.whatsapp.w4b`, und der Pfad ändert sich.

### crypt15-Datei mit dem 64-stelligen Schlüssel entschlüsseln

`crypt15` ist das Format der Backups mit Ende-zu-Ende-Verschlüsselung, auch bei denen auf dem Telefon. Den 64-stelligen Schlüssel siehst du, wenn du den Schutz aktivierst. Hast du dich für ein **Passwort** entschieden, öffnet es die Datei nicht: Damit holst du nur den Schlüssel von den Servern von WhatsApp zurück.

Das Werkzeug ist [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), frei verfügbar und in Python geschrieben:

```bash
# Legt eine isolierte Umgebung an und installiert die Werkzeuge
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Zeigt die WhatsApp-Version und die letzten zwei Ziffern der Nummer
wainfo msgstore.db.crypt15
# Entschlüsselt: an der Stelle von KEY_64_DIGITS den Schlüssel ohne Leerzeichen eintragen
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

Wir haben es an einer erfundenen Datenbank getestet, verschlüsselt mit einem Testschlüssel. Mit dem richtigen Schlüssel:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

Die erste Zeile ist kein Fehler: Das Programm sucht eine Datei mit diesem Namen, findet sie nicht und nimmt die Ziffern. Die erhaltene Datenbank war identisch mit dem Original. Mit einem falschen Schlüssel:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Trau dem Wort „corrupted“ nicht: In unserem Test war die Datei intakt und der Schlüssel falsch. Prüf zuerst die Ziffern.

Bei einer Datei `crypt14` ist der Befehl derselbe, aber statt der Ziffern kommt die Datei `key` aus dem privaten Ordner der App, also mit Root. Ohne Schlüssel lässt sich nichts entschlüsseln: Wer das Gegenteil verspricht, will dir etwas anderes verkaufen.

### Nachrichten in msgstore.db lesen

`msgstore.db` ist eine SQLite-Datenbank, also ein Archiv in einer einzigen Datei, das man mit Textbefehlen abfragt. Die Nachrichten liegen in der Tabelle `message`.

```bash
# Nachrichten in zeitlicher Reihenfolge, mit lesbarem Datum in UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Sucht ein Wort in allen Chats
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` hat den Wert 1, wenn die Nachricht von dir ist. `message_type` gibt den Typ an: 0 Text, 1 Bild, 2 Audio, 3 Video, **15 gelöschte Nachricht**. In unserem Test ist die Zeile mit Typ 15 da, mit Uhrzeit und Absender, aber ohne Text:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## Was von einer gelöschten Nachricht in der Datenbank übrig bleibt

Eine Zeile aus einer SQLite-Datenbank zu löschen, vernichtet nicht immer die Bytes. Es hängt davon ab, wie die App sie konfiguriert hat und wie viel Zeit vergeht. Es gibt vier Spuren zu suchen, immer **auf einer Kopie**.

### Der zitierte Text in den Antworten

Die Tabelle `message_quoted` bewahrt den Text der Nachricht, auf die jemand geantwortet hat. Mit dieser Abfrage siehst du Zitate von Nachrichten, die nicht mehr da sind:

```bash
# Zitate, deren Originalnachricht verschwunden ist
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

Nachricht 4 wurde gelöscht, die Antwort 5 hat sie verraten. Diese Spur hält am längsten, weil sie zu einer Nachricht gehört, die noch vorhanden ist.

### Die fehlenden Nummern

Jede Nachricht bekommt eine fortlaufende Nummer. Ein Sprung zeigt entfernte Zeilen an, auch wenn der Text nicht mehr da ist:

```bash
# Lücken in den Nummern der Nachrichtentabelle
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

Die Lücke zeigt, **dass** etwas entfernt wurde, aber nicht, was oder von wem. Auch abgelaufene selbstlöschende Nachrichten können Lücken hinterlassen. Auf dem iPhone gilt dieselbe Überlegung für die Spalte `Z_PK` der Tabelle `ZWAMESSAGE` in `ChatStorage.sqlite`.

### Die WAL-Datei

Neben der aktiven Datenbank liegt `msgstore.db-wal`, ein Protokoll, in das SQLite die Änderungen schreibt, bevor es sie in die Hauptdatei übernimmt. Bis dieses Zusammenführen passiert, kann sie bereits gelöschte Nachrichten enthalten. In einem Test, den Belkasoft veröffentlicht hat, einer Firma, die forensische Werkzeuge herstellt, hat auf Android gerade die WAL-Datei die meisten gelöschten Nachrichten wieder hergegeben. Auf dem iPhone kam keine einzige zurück.

```bash
# Sucht lesbaren Text in der WAL-Datei, ohne die Datenbank zu öffnen
strings -n 8 msgstore.db-wal | less
```

Achte auf die Reihenfolge: Kopier `msgstore.db` und `msgstore.db-wal` zusammen und lies das Protokoll, **bevor** du die Datenbank öffnest. In unserem Test hat ein einfaches Lesen mit `sqlite3` gereicht, und die WAL-Datei war weg und mit ihr die Nachricht. Die WAL-Datei liegt im privaten Ordner der App, also brauchst du Root.

### Der freie Speicherplatz

Gelöschte Zeilen können im freien Speicher der Datei bleiben, bis andere Daten sie überschreiben. Wir haben dieselbe Nachricht auf drei Arten gelöscht und den Text mit `strings` gesucht:

| Wie gelöscht | Ist der Text noch in der Datei? |
| --- | --- |
| `DELETE` mit `secure_delete` ausgeschaltet | Ja |
| `DELETE` mit `secure_delete` eingeschaltet | Nein |
| `DELETE` gefolgt von `VACUUM` | Nein |

`secure_delete` ist die Option, die mit Nullen überschreibt, `VACUUM` baut die Datei neu auf. Der Test betrifft SQLite allgemein, er zeigt nicht, wie WhatsApp auf deinem Telefon konfiguriert ist. Ein verschlüsseltes Backup ist eine Momentaufnahme der Datenbank: Öffne es und such, aber erwarte keine Wunder vom freien Speicher.

## Wie ein Angreifer gelöschte Chats liest

Die Kopien, die dich retten, sind auch ein Ziel. Wer einen Chat löscht und das Backup irgendwo liegen lässt, hat nur das gelöscht, was er sieht.

![Vom entsperrten Telefon zu den gelöschten Chats](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBbmdyZWlmZXIgfCBUZWxlZm9uIHwgQ29tcHV0ZXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRXJsYXVidCBVU0ItRGVidWdnaW5nIGbDvHIgZGVuIGVpZ2VuZW4gQ29tcHV0ZXImcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBLb3BpZXJ0IGRpZSBCYWNrdXBzIGRlciBsZXR6dGVuIFRhZ2UmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU3VjaHQgaW4gZGVuIEZvdG9zIG5hY2ggZGVtIFNjcmVlbnNob3QgZGVzIFNjaGzDvHNzZWxzJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgRXJow6RsdCBkaWUgNjQgWmlmZmVybiZxdW90OywgJnF1b3Q7ISAxICZndDsgMyB8IEVudHNjaGzDvHNzZWx0IGRpZSBLb3BpZSB2b24gdm9yIGRlciBMw7ZzY2h1bmcmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTU4IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQyLjQ5ODUiIHk9Ijg5IiB3aWR0aD0iMjk2LjMzNiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEVybGF1YnQgVVNCLURlYnVnZ2luZyBmw7xyPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZGVuIGVpZ2VuZW4gQ29tcHV0ZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU1LjQwMjciIHk9IjE4NSIgd2lkdGg9IjI3MC41MjgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBLb3BpZXJ0IGRpZSBCYWNrdXBzIGRlcjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmxldHp0ZW4gVGFnZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjU3IiB4Mj0iMTA1LjMzMyIgeTI9IjI1NyIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMzUuOTUwMSIgeT0iMjgxIiB3aWR0aD0iMzA5LjQzMyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFN1Y2h0IGluIGRlbiBGb3RvcyBuYWNoIGRlbTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPlNjcmVlbnNob3QgZGVzIFNjaGzDvHNzZWxzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzUzIiB4Mj0iMjc2IiB5Mj0iMzUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3My42OTk3IiB5PSIzNzciIHdpZHRoPSIyMzMuOTM0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gRXJow6RsdCBkaWUgNjQgWmlmZmVybjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDI2IiB4Mj0iMTA1LjMzMyIgeTI9IjQyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iOTIuNTQxNCIgeT0iNDUwIiB3aWR0aD0iMzc0LjkxNyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gRW50c2NobMO8c3NlbHQgZGllIEtvcGllIHZvbiB2b3IgZGVyPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNDk1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5Mw7ZzY2h1bmc8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI1MjIiIHgyPSI0NTQuNjY3IiB5Mj0iNTIyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BbmdyZWlmZXI8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlRlbGVmb248L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Db21wdXRlcjwvdGV4dD4KPC9zdmc+Cg==)

Die Wege, die du in einem autorisierten Test prüfen solltest:

| Weg | Was man braucht | Was man bekommt |
| --- | --- | --- |
| Lokale Kopien | Entsperrtes Telefon und Schlüssel | Chats, wie sie in den letzten Tagen waren |
| Screenshot des Schlüssels | Zugriff auf die Galerie oder die Foto-Cloud | Den Schlüssel: wa-crypt-tools liest ihn auch aus einem Bild |
| Google- oder Apple-Konto | Passwort und zweiter Faktor | Das Backup, leichter lesbar, wenn es nicht Ende-zu-Ende verschlüsselt ist |
| Zugriff auf Benachrichtigungen | Eine App mit dieser Berechtigung | Eingehender Text, auch wenn er danach gelöscht wird |
| Verknüpftes Gerät | Ein QR-Code oder ein bestätigter Code | Die vorhandenen Chats und neue Nachrichten |

Der Zugriff auf Benachrichtigungen wird am meisten unterschätzt. Eine App, die ihn bekommt, erhält vom System jede neue Benachrichtigung, nicht nur die von WhatsApp: E-Mails und Codes eingeschlossen. Manche Spyware arbeitet so, ohne die Verschlüsselung zu knacken. Glaubst du, dass gerade jemand in deinem Konto ist, folge der Anleitung zu [WhatsApp gehackt](/de/artikel/whatsapp-gehackt/).

### So merkst du es

- **Verknüpfte Geräte**: Öffne die Liste in WhatsApp und trenn alle, die du nicht kennst.
- **Zugriff auf Benachrichtigungen**: Such in den Android-Einstellungen nach Apps mit dieser Berechtigung und entzieh sie allen, die sie nicht brauchen.
- **USB-Debugging**: Ist es an und nutzt du es nicht, widerruf die Freigaben und schalte es aus.

```bash
# Apps, die Benachrichtigungen lesen
adb shell settings get secure enabled_notification_listeners
# Von dir installierte Apps, mit dem Store, aus dem sie stammen
adb shell pm list packages -3 -i
```

Im ersten Ergebnis solltest du jeden Namen erkennen: Uhr, Auto, Launcher. Einen unbekannten Namen musst du nachschlagen. Im zweiten schau auf Apps ohne Store als Quelle.

## WhatsApp gelöschte Nachrichten lesen mit einer App: welche du meiden solltest

Eine App, die du erst nach der Löschung installierst, kann WhatsApp gelöschte Nachrichten auf einem normalen Telefon nicht lesen: Android trennt die Apps voneinander. Das tun die Apps, die du im Netz findest, wirklich:

- **Apps, die Benachrichtigungen speichern**: Sie funktionieren nur für Nachrichten nach der Installation und lesen alle Benachrichtigungen mit. Der Benachrichtigungsverlauf von Android leistet fast dasselbe, ohne die Chats einem Fremden zu geben.
- **Kostenpflichtige Programme für den Computer**: Oft zeigen sie eine Vorschau und verlangen Geld für den Rest. Bevor du zahlst, verlang, dass dir eine **eigene** Nachricht angezeigt wird, von der du weißt, dass du sie gelöscht hast.
- **Veränderte WhatsApp-Versionen**: Sie versprechen, dass Nachrichten nicht verschwinden, aber du gibst Konto und Chats an einen Unbekannten.
- **Dienste, die nur eine Telefonnummer verlangen**: Betrug. 2026 hat ESET CallPhantom beschrieben, 28 Apps im Play-Store mit über 7,3 Millionen Downloads. Die Apps versprachen Anrufprotokolle, SMS und WhatsApp-Anrufe zu jeder beliebigen Nummer: Die Daten waren erfunden und erschienen erst nach der Zahlung.

Die Regel ist einfach: Wer den Bestätigungscode, den 64-stelligen Schlüssel oder den Zugang zu deinem Google-Konto verlangt, holt keine Nachrichten zurück. Er nimmt sie dir weg.

Hast du schon bezahlt? Kündige das Abo im Play-Store, verlange die Erstattung und informier deine Bank, wenn du die Karte außerhalb des Stores eingegeben hast. Entzieh der App danach die Berechtigungen und deinstalliere sie.

### Kann man gelöschte WhatsApp-Nachrichten kostenlos wiederherstellen?

Alle Methoden, die funktionieren, sind kostenlos: die Wiederherstellung aus dem Backup, der Benachrichtigungsverlauf, die lokalen Kopien und der Chat bei der anderen Person. Auch die Werkzeuge zum Öffnen des Backups auf dem Computer sind frei.

Ein kostenpflichtiges Programm hat keine geheime Tür. Es liest dieselben Kopien, und wenn keine da sind, findet es nichts. Misstrau jedem, der einen kostenlosen Scan anbietet und Geld verlangt, um das Ergebnis zu sehen.

## So verlierst du keine Chats mehr und hältst sie sicher

1. **Schalte das automatische Backup** täglich oder wöchentlich ein und prüf ab und zu das Datum.
2. **Aktiviere das Ende-zu-Ende-verschlüsselte Backup** unter **Einstellungen**, **Chats**, **Chat-Backup**. Das gilt auch für die Kopien auf dem Telefon.
3. **Wähl den 64-stelligen Schlüssel**, wenn du die Kopien auf dem Computer öffnen willst. Bewahr ihn in einem [Passwort-Manager](/de/artikel/passwort-manager/) auf, nie in einem Screenshot.
4. **Auf dem iPhone** schalte WhatsApp im allgemeinen iCloud-Backup ab, wenn du das verschlüsselte einschaltest: Das allgemeine hat nicht den Schutz von WhatsApp.
5. **Schalte den Benachrichtigungsverlauf ein**, wenn du damit einverstanden bist, dass jeder, der dein Telefon entsperrt, ihn lesen kann.
6. **Exportiere wichtige Chats**: Arbeit, Verträge, Beweise. Die Datei bleibt auch, wenn du das Telefon wechselst.
7. **Um eine Unterhaltung wirklich zu löschen**, entfern den Chat, mach dann ein neues Backup und denk an die lokalen Kopien der letzten Tage. Die andere Person behält ihre Kopie.

## Häufige Fragen

### Lassen sich gelöschte WhatsApp-Nachrichten immer wiederherstellen?

Nein. Du brauchst eine Kopie, die vor der Löschung entstanden ist. WhatsApp erklärt, dass es gelöschte Nachrichten nicht an deiner Stelle wiederherstellen kann, und ein neues Backup ersetzt das alte.

### Gibt es einen Papierkorb bei WhatsApp?

Nein, für Nachrichten nicht. Du hast nur die Schaltfläche **Rückgängig** für 5 Sekunden nach „Für mich löschen“. Der Papierkorb, den manche Anleitungen nennen, ist der der Galerie und betrifft Fotos und Videos.

### Kann man Nachrichten wiederherstellen, die schon lange gelöscht sind?

Nur aus einer Kopie von damals: einem alten Telefon, einem Backup auf dem Computer oder der Datei eines exportierten Chats. Google behält nur das letzte Backup, nach Monaten automatischer Sicherungen ist also das brauchbare Backup schon überschrieben.

### Kann ich gelöschte Nachrichten von einem anderen Telefon wiederherstellen?

Von deinem neuen Telefon ja, wenn du dieselbe Nummer und dasselbe Konto wie im Backup nutzt. Vom Telefon einer anderen Person nein: Dafür bräuchtest du ihre Zustimmung und ihre Zugangsdaten, und mit der bloßen Nummer bekommst du nichts.

## Quellen
