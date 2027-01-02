---
title: "Come recuperare messaggi WhatsApp cancellati: cosa funziona"
slug: recuperare-messaggi-whatsapp-cancellati
description: "Come recuperare messaggi WhatsApp cancellati con o senza backup, anche dal mittente: Android, iPhone, notifiche, copie locali, msgstore.db e app da evitare."
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01T12:00:00.000Z
lastmod: 2027-01-01T12:00:00.000Z
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
---
Per recuperare messaggi WhatsApp cancellati serve una copia fatta **prima** della cancellazione: il backup su Google o iCloud, una copia locale sul telefono Android, la cronologia delle notifiche oppure la chat dell'altra persona. Se non esiste nessuna di queste copie, WhatsApp non può restituirteli e nessuna app può inventarli. La cosa urgente è una: **non fare un nuovo backup**. Prende il posto di quello vecchio, che forse contiene ancora la tua chat.

## Come recuperare messaggi WhatsApp cancellati: quando è possibile

Dipende da chi ha cancellato e da quale copia esiste. Parti dalla riga che ti riguarda:

| Che cosa è successo | Si può recuperare? | Da dove si parte |
| --- | --- | --- |
| Hai cancellato tu un messaggio o una chat, anche per sbaglio | Sì, se il backup è più vecchio della cancellazione | Backup Google o iCloud |
| Il mittente ha eliminato il messaggio | A volte, solo il testo | Cronologia notifiche di Android |
| Hai disinstallato WhatsApp | Sì, se c'è un backup | Reinstalla e tocca Ripristina |
| Non hai un backup nel cloud | A volte | Copie locali, vecchio telefono, altra persona |
| Il messaggio effimero è sparito | Quasi mai | Notifiche, risposte che lo citano |

Più sotto c'è anche la parte tecnica: come si apre il backup cifrato sul computer, che cosa rimane nel database e come un attaccante sfrutta le stesse copie.

## Prima di tutto: salva la copia che hai già

1. Non toccare **Esegui backup** e non ripristinare il telefono ai dati di fabbrica.
2. Apri **Impostazioni**, **Chat**, **Backup delle chat** e leggi data e ora dell'ultimo backup.
3. Se la data è **precedente** alla cancellazione, il messaggio può essere lì dentro. Sospendi il backup automatico: su Android quello giornaliero parte di notte.
4. Se la data è **successiva**, quel backup non ti serve. Passa alle strade senza backup.
5. Hai cancellato da pochi istanti con «Elimina per me»? Tocca **Annulla**: hai 5 secondi.

Controlla anche le chat archiviate, in cima all'elenco. Una chat archiviata sparisce dalla vista ma non è cancellata: la cerchi per nome e la riporti fuori.

## Recuperare una chat WhatsApp cancellata con il backup

Il ripristino non si avvia dalle impostazioni: devi disinstallare e reinstallare l'app. Funziona sia per un messaggio sia per una chat intera, perché il backup rimette tutto com'era in quel momento.

C'è un prezzo: **perdi i messaggi arrivati dopo il backup**. Prima di procedere esporta le chat recenti che ti servono, da **Altro**, **Esporta chat**. Ottieni un file di testo da leggere, che WhatsApp non può importare di nuovo.

### Su Android con il backup Google

1. Verifica che il backup sia completo e che sia nato prima della cancellazione.
2. Controlla di avere lo stesso numero e lo stesso account Google usati per crearlo.
3. Collega il caricabatterie e una rete Wi-Fi.
4. Disinstalla WhatsApp, reinstallalo dal Play Store e verifica il numero.
5. Tocca **Ripristina**. Se tocchi **Salta**, il backup successivo prende il posto di quello vecchio.
6. Lascia aperta l'app finché compaiono le chat. Foto e video arrivano dopo, in secondo piano.

### Su iPhone con iCloud

1. In **Impostazioni**, **il tuo nome**, **iCloud**, **iCloud Drive** controlla che la sincronizzazione sia attiva e che WhatsApp sia acceso.
2. Disinstalla WhatsApp e reinstallalo dall'App Store.
3. Verifica il numero e l'account Apple.
4. Tocca **Ripristina cronologia chat** e non chiudere l'app finché non vedi le conversazioni.

Un backup fatto su Android non si ripristina su iPhone, e nemmeno il contrario. Per cambiare sistema si usa il trasferimento delle chat.

### Quando il ripristino non funziona

- **Non trova il backup**: quasi sempre il numero o l'account non è quello giusto.
- **Chiede una password o una chiave**: il backup è cifrato end-to-end, cioè leggibile solo da te. Senza password, passkey (la chiave di accesso salvata sul dispositivo) o chiave di 64 cifre non si apre. WhatsApp non può mandartene una copia.
- **Il backup è vecchio**: oltre i 120 giorni il ripristino può fallire. Google può eliminare i backup non aggiornati da cinque mesi.
- **Si ferma per lo spazio**: libera memoria senza cancellare il backup, poi riprova.

La procedura aggiornata, con i messaggi di errore, è nella [guida ufficiale di WhatsApp](https://faq.whatsapp.com/618575946635920).

## Recuperare messaggi WhatsApp cancellati senza backup

«Senza backup» di solito vuol dire senza copia nel cloud. Su Android però esiste spesso una copia sul telefono, e i messaggi possono stare anche altrove.

### Le copie locali dei giorni scorsi su Android

WhatsApp per Android salva ogni giorno una copia del database nella memoria del telefono. Con un gestore di file la trovi qui:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

Il file `msgstore.db.crypt14` o `msgstore.db.crypt15` è la copia più recente. Accanto possono esserci file con una data nel nome, tipo `msgstore-yyyy-mm-dd`: sono le copie dei giorni precedenti. È la differenza più utile rispetto a Google, che conserva solo l'ultimo backup.

Come si usano:

1. **Copia subito tutta la cartella `WhatsApp` su un computer.** È la tua rete di sicurezza.
2. Scegli il file con la data precedente alla cancellazione.
3. Se hai la **chiave di 64 cifre**, aprilo sul computer senza toccare il telefono: il metodo è più sotto.
4. Se non hai la chiave, resta il ripristino dall'app. Rinomina il file scelto come quello principale, per esempio `msgstore.db.crypt14`, mantenendo la stessa finale. Scollega dal telefono l'account Google, reinstalla WhatsApp, rimetti la cartella al suo posto e cerca **Ripristina**.

Il punto 4 è un tentativo, non una garanzia. È un metodo conosciuto da anni, ma la guida attuale di WhatsApp parla solo di backup nel cloud e noi non lo abbiamo provato su un telefono. Non cancellare il backup Google per farlo riuscire, come suggeriscono alcune guide: potresti buttare l'unica copia buona.

### Su iPhone senza backup iCloud

iPhone non ha una cartella di copie giornaliere da sfogliare. Restano tre strade: un backup del telefono fatto con Finder o iTunes sul computer, un vecchio iPhone che non hai ancora ripristinato, oppure la chat dell'altra persona.

### Vecchio telefono, computer e altra persona

- **Vecchio telefono**: se WhatsApp è ancora installato, non aggiornarlo e non ripristinarlo. Guarda prima la chat.
- **WhatsApp Web e Desktop**: non fanno backup e non li ripristinano. La cancellazione si propaga ai dispositivi collegati **online**. Un computer rimasto spento può avere ancora il messaggio: accendilo senza rete e guarda, prima di collegarlo.
- **L'altra persona**: se hai scelto «Elimina per me», nella sua chat non cambia nulla. Chiedile di inoltrarti il messaggio o di esportare la chat. È la strada più semplice e quasi nessuno ci pensa.

## Messaggi WhatsApp cancellati dal mittente: come leggerli

Quando qualcuno sceglie «Elimina per tutti», al posto del testo compare «Questo messaggio è stato eliminato». Può farlo entro **due giorni** dall'invio. Su Android hai una possibilità concreta: il testo era già passato da una notifica.

### La cronologia delle notifiche su Android

1. Apri **Impostazioni**, **Notifiche**, **Cronologia notifiche**. Sui Samsung di solito è dentro **Impostazioni avanzate**.
2. Attiva **Usa cronologia notifiche**.
3. Da quel momento trovi le notifiche ignorate da poco e quelle delle ultime 24 ore.

I limiti contano più del trucco:

- Deve essere **già attiva** quando arriva il messaggio. Accesa dopo, parte vuota.
- Se avevi la chat aperta o silenziata senza notifiche, non c'è nulla da leggere.
- Restano poche righe di testo. Foto, video e vocali non ci sono.
- Alcuni telefoni non hanno questa voce.

### Leggere i messaggi eliminati su iPhone

Su iPhone non esiste una cronologia equivalente. Ti restano tre possibilità:

- L'**anteprima** della notifica, finché è ancora nel centro notifiche.
- Una **risposta** che cita il messaggio.
- Un **backup** partito dopo l'arrivo e prima dell'eliminazione: ripristinandolo però perdi tutto quello che è arrivato dopo.

Un'app installata dopo non aggiunge una quarta strada: su iPhone i dati di WhatsApp sono chiusi alle altre app.

### Le risposte che citano il messaggio

Se qualcuno ha risposto al messaggio prima della cancellazione, il riquadro della citazione può contenere ancora il testo. Scorri la chat e guarda le risposte: funziona anche su iPhone, nei gruppi e con i messaggi effimeri.

### Messaggi effimeri: si possono recuperare?

Quasi mai. I messaggi effimeri spariscono dopo 24 ore, 7 giorni o 90 giorni per tutti. Un backup creato prima della scadenza li contiene, ma WhatsApp li elimina quando ripristini. Possono restare in una notifica, in una citazione o in una chat dove sono stati inoltrati.

## Ho cancellato WhatsApp per errore: come ripristinarlo

Disinstallare l'app non elimina l'account. Reinstalla WhatsApp dallo store ufficiale, verifica **lo stesso numero** e tocca **Ripristina** quando te lo propone. Ritrovi le chat fino all'ultimo backup.

Se non avevi un backup, i gruppi e i contatti della rubrica tornano, le conversazioni no. Prima di arrenderti guarda se nel telefono Android c'è ancora la cartella con le copie locali e se hai un vecchio telefono con le chat.

Hai invece usato **Elimina account** dalle impostazioni? Quella è un'altra operazione: cancella anche il profilo e il backup, non soltanto l'icona.

## Foto, video e vocali WhatsApp cancellati

I file hanno una vita separata dai messaggi. Anche quando la chat è sparita, la foto può essere ancora nel telefono.

1. **Android**: apri `Android/media/com.whatsapp/WhatsApp/Media` con il gestore di file. Dentro ci sono le cartelle di immagini, video, documenti e note vocali. I file non sono cifrati.
2. **Galleria**: cerca l'album WhatsApp e il cestino della galleria.
3. **iPhone**: guarda nell'app Foto. Se il salvataggio era attivo, il file può restare lì anche dopo «Elimina per tutti».
4. **Backup**: il ripristino riporta i file multimediali. I video solo se avevi acceso **Includi video**.

Se con «Elimina per me» hai rimosso una foto dalla tua chat, l'altra persona ce l'ha ancora.

## Aprire il backup WhatsApp sul computer

Qui comincia la parte forense. Serve a leggere una copia senza reinstallare l'app, a controllare se un messaggio c'è davvero prima di toccare il telefono e a lavorare su un incarico.

Fallo **solo sul tuo telefono o con un incarico scritto** del proprietario. Aprire le chat di un'altra persona, partner e familiari compresi, può essere reato: l'articolo 616 del codice penale punisce chi legge corrispondenza chiusa non diretta a lui, anche informatica.

I file che contano su Android:

| File | Che cosa contiene | Serve il root? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Backup cifrato con la chiave di 64 cifre | No |
| `msgstore.db.crypt14` | Backup cifrato con una chiave tenuta dall'app | No per copiarlo, sì per la chiave |
| `/data/data/com.whatsapp/databases/msgstore.db` | Database vivo, in chiaro | Sì |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Chiave dei file crypt15 | Sì |

Il root è il controllo completo del telefono. Ottenerlo può cancellare i dati: su un dispositivo con messaggi da salvare non è la prima mossa.

### Copiare i file con adb

`adb` è lo strumento di Google per parlare con Android dal computer. Attiva **Debug USB** nelle opzioni sviluppatore, collega il cavo e accetta la richiesta sullo schermo.

```bash
# Controlla che il telefono sia collegato e autorizzato
adb devices
# Elenca le copie locali con data e dimensione
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Copia la cartella sul computer, mantenendo le date
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Calcola l'impronta di ogni file, per dimostrare che non cambia
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Guarda le date: ti serve la copia più recente fra quelle **precedenti** alla cancellazione. Se `adb devices` scrive `unauthorized`, sblocca il telefono e accetta il computer. Con WhatsApp Business il nome del pacchetto è `com.whatsapp.w4b` e cambia il percorso.

### Decifrare un file crypt15 con la chiave di 64 cifre

`crypt15` è il formato dei backup con crittografia end-to-end, anche di quelli salvati sul telefono. La chiave di 64 cifre compare quando attivi la protezione. Se hai scelto una **password**, non apre il file: serve solo a farsi restituire la chiave dai server di WhatsApp.

Lo strumento è [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), libero e scritto in Python:

```bash
# Crea un ambiente isolato e installa gli strumenti
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Mostra versione di WhatsApp e ultime due cifre del numero
wainfo msgstore.db.crypt15
# Decifra: al posto di KEY_64_DIGITS scrivi la chiave senza spazi
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

Lo abbiamo provato su un database inventato, cifrato con una chiave di prova. Con la chiave giusta:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

La prima riga non è un errore: il programma cerca un file con quel nome, non lo trova e usa le cifre. Il database ottenuto era identico all'originale. Con una chiave sbagliata:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Non fidarti della parola «corrupted»: nella nostra prova il file era sano e la chiave sbagliata. Ricontrolla prima le cifre.

Per un file `crypt14` il comando è lo stesso, ma al posto delle cifre va il file `key` preso dalla cartella privata dell'app, quindi con il root. Senza chiave non si decifra niente: chi promette il contrario sta vendendo altro.

### Leggere i messaggi in msgstore.db

`msgstore.db` è un database SQLite, cioè un archivio in un solo file che si interroga con comandi testuali. I messaggi stanno nella tabella `message`.

```bash
# Messaggi in ordine di tempo, con la data leggibile in UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Cerca una parola in tutte le chat
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` vale 1 se il messaggio è tuo. `message_type` dice il tipo: 0 testo, 1 immagine, 2 audio, 3 video, **15 messaggio eliminato**. Nella nostra prova la riga di tipo 15 c'è, con ora e mittente, ma senza testo:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## Che cosa resta di un messaggio cancellato nel database

Cancellare una riga da un database SQLite non sempre distrugge i byte. Dipende da come l'app lo ha configurato e da quanto tempo passa. Ci sono quattro tracce da cercare, sempre **su una copia**.

### Il testo citato nelle risposte

La tabella `message_quoted` conserva il testo del messaggio a cui qualcuno ha risposto. Questa ricerca mostra le citazioni di messaggi che non ci sono più:

```bash
# Citazioni il cui messaggio originale è sparito
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

Il messaggio 4 era stato cancellato, la risposta 5 lo ha tradito. È la traccia che dura di più, perché appartiene a un messaggio ancora vivo.

### I numeri che mancano

Ogni messaggio riceve un numero progressivo. Un salto indica righe rimosse, anche quando il testo non c'è più:

```bash
# Intervalli di numeri mancanti nella tabella dei messaggi
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

Il buco dice **che** qualcosa è stato tolto, non che cosa né da chi. Anche i messaggi effimeri scaduti possono lasciarne. Su iPhone lo stesso ragionamento vale per la colonna `Z_PK` della tabella `ZWAMESSAGE`, dentro `ChatStorage.sqlite`.

### Il file WAL

Accanto al database vivo c'è `msgstore.db-wal`, un registro dove SQLite scrive le modifiche prima di unirle al file principale. Finché non avviene l'unione può contenere messaggi già cancellati. In una prova pubblicata da Belkasoft, che produce strumenti forensi, su Android proprio il WAL ha restituito la maggior parte dei messaggi cancellati. Su iPhone non ne è tornato nessuno.

```bash
# Cerca testo leggibile nel registro, senza aprire il database
strings -n 8 msgstore.db-wal | less
```

Attenzione all'ordine: copia insieme `msgstore.db` e `msgstore.db-wal`, e leggi il registro **prima** di aprire il database. Nella nostra prova è bastata una semplice lettura con `sqlite3` per far sparire il file WAL, e con lui il messaggio. Il WAL sta nella cartella privata dell'app, quindi serve il root.

### Lo spazio libero

Le righe cancellate possono restare nello spazio libero del file finché altri dati non le coprono. Abbiamo cancellato lo stesso messaggio in tre modi e cercato il testo con `strings`:

| Come viene cancellato | Il testo è ancora nel file? |
| --- | --- |
| `DELETE` con `secure_delete` spento | Sì |
| `DELETE` con `secure_delete` acceso | No |
| `DELETE` seguito da `VACUUM` | No |

`secure_delete` è l'opzione che sovrascrive con zeri, `VACUUM` ricostruisce il file. La prova riguarda SQLite in generale, non dimostra come è configurato WhatsApp sul tuo telefono. Un backup cifrato è una fotografia del database: aprilo e cerca, ma non aspettarti miracoli dallo spazio libero.

## Come un attaccante legge le chat cancellate

Le stesse copie che ti salvano sono un bersaglio. Chi cancella una chat e lascia in giro il backup ha cancellato solo ciò che vede.

![Dal telefono sbloccato alle chat cancellate](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2NhbnRlIHwgVGVsZWZvbm8gfCBDb21wdXRlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBdXRvcml6emEgaWwgZGVidWcgVVNCIGRlbCBwcm9wcmlvIGNvbXB1dGVyJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgQ29waWEgaSBiYWNrdXAgZGVpIGdpb3JuaSBzY29yc2kmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQ2VyY2EgbmVsbGUgZm90byBsbyBzY3JlZW5zaG90IGRlbGxhIGNoaWF2ZSZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IE90dGllbmUgbGUgNjQgY2lmcmUmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDMgfCBEZWNpZnJhIGxhIGNvcGlhIHByZWNlZGVudGUgYWxsYSBjYW5jZWxsYXppb25lJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU1OCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0My42NTQxIiB5PSI4OSIgd2lkdGg9IjI5NC4wMjUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBdXRvcml6emEgaWwgZGVidWcgVVNCIGRlbDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnByb3ByaW8gY29tcHV0ZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjUzLjY2OTMiIHk9IjE4NSIgd2lkdGg9IjI3My45OTUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBDb3BpYSBpIGJhY2t1cCBkZWkgZ2lvcm5pPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+c2NvcnNpPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI2OS42NTUxIiB5PSIyODEiIHdpZHRoPSIyNDIuMDIzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQ2VyY2EgbmVsbGUgZm90byBsbzwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNjcmVlbnNob3QgZGVsbGEgY2hpYXZlPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzUzIiB4Mj0iMjc2IiB5Mj0iMzUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI4Ni4wMjYxIiB5PSIzNzciIHdpZHRoPSIyMDkuMjgxIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gT3R0aWVuZSBsZSA2NCBjaWZyZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDI2IiB4Mj0iMTA1LjMzMyIgeTI9IjQyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMTEwLjI2MSIgeT0iNDUwIiB3aWR0aD0iMzM5LjQ3OSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gRGVjaWZyYSBsYSBjb3BpYSBwcmVjZWRlbnRlIGFsbGE8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0OTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmNhbmNlbGxhemlvbmU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI1MjIiIHgyPSI0NTQuNjY3IiB5Mj0iNTIyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BdHRhY2NhbnRlPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5UZWxlZm9ubzwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbXB1dGVyPC90ZXh0Pgo8L3N2Zz4K)

Le strade da mettere in un test autorizzato:

| Strada | Che cosa serve | Che cosa ottiene |
| --- | --- | --- |
| Copie locali | Telefono sbloccato e chiave | Chat com'erano nei giorni scorsi |
| Screenshot della chiave | Accesso alla galleria o al cloud delle foto | La chiave: wa-crypt-tools la legge anche da un'immagine |
| Account Google o Apple | Password e secondo fattore | Il backup, leggibile più facilmente se non è end-to-end |
| Accesso alle notifiche | Un'app con quel permesso | Il testo in arrivo, anche se poi viene eliminato |
| Dispositivo collegato | Un QR o un codice approvato | Le chat presenti, i messaggi nuovi |

L'accesso alle notifiche è il più sottovalutato. Un'app che lo ottiene riceve dal sistema ogni nuova notifica, non soltanto quelle di WhatsApp: email e codici compresi. Alcuni [spyware](/articoli/spyware/) lavorano così, senza bucare la crittografia. Se pensi che qualcuno sia dentro il tuo account adesso, segui la guida su [WhatsApp hackerato](/articoli/whatsapp-hackerato/).

### Come accorgersene

- **Dispositivi collegati**: apri l'elenco in WhatsApp e disconnetti quelli che non riconosci.
- **Accesso alle notifiche**: nelle impostazioni di Android cerca le app con quel permesso e toglilo a chi non ne ha bisogno.
- **Debug USB**: se è acceso e non lo usi, revoca le autorizzazioni e spegnilo.

```bash
# App che leggono le notifiche
adb shell settings get secure enabled_notification_listeners
# App installate da te, con lo store di provenienza
adb shell pm list packages -3 -i
```

Nel primo risultato dovresti riconoscere ogni nome: orologio, auto, launcher. Un nome sconosciuto va cercato. Nel secondo guarda le app senza uno store come origine.

## App per recuperare messaggi WhatsApp cancellati: quali evitare

Un'app installata **dopo** la cancellazione non può leggere i dati privati di WhatsApp su un telefono normale: Android tiene separate le app. Ecco che cosa fanno davvero quelle che trovi in giro:

- **App che salvano le notifiche**: funzionano solo dai messaggi successivi all'installazione e leggono tutte le notifiche. La cronologia di Android fa quasi lo stesso senza dare le chat a un estraneo.
- **Programmi per computer a pagamento**: spesso mostrano un'anteprima e chiedono soldi per il resto. Prima di pagare pretendi di vedere un messaggio **tuo** che sai di avere cancellato.
- **Versioni modificate di WhatsApp**: promettono di non far sparire i messaggi, ma affidi account e chat a uno sconosciuto.
- **Servizi che chiedono solo un numero di telefono**: truffa. Nel 2026 ESET ha descritto CallPhantom, 28 app del Play Store con oltre 7,3 milioni di download. Promettevano registri di chiamate, SMS e chiamate WhatsApp di qualsiasi numero: i dati erano inventati e comparivano dopo il pagamento.

La regola è semplice: chi chiede il codice di verifica, la chiave di 64 cifre o l'accesso al tuo account Google non sta recuperando i messaggi. Te li sta prendendo.

Hai già pagato? Disdici l'abbonamento dal Play Store, chiedi il rimborso e avvisa la banca se hai dato la carta fuori dallo store. Poi togli all'app i permessi e disinstallala.

### Si possono recuperare i messaggi WhatsApp cancellati gratis?

Tutti i metodi che funzionano sono gratuiti: il ripristino del backup, la cronologia delle notifiche, le copie locali, la chat dell'altra persona. Anche gli strumenti per aprire il backup sul computer sono liberi.

Un programma a pagamento non ha una porta segreta. Legge le stesse copie, e se non ci sono non trova nulla. Diffida di chi offre la scansione gratis e chiede soldi per vedere il risultato.

## Come non perdere più le chat e tenerle al sicuro

1. **Attiva il backup automatico** giornaliero o settimanale e controlla ogni tanto la data.
2. **Attiva il backup crittografato end-to-end** in **Impostazioni**, **Chat**, **Backup delle chat**. Vale anche per le copie sul telefono.
3. **Scegli la chiave di 64 cifre** se vuoi poter aprire le copie sul computer. Conservala in un [password manager](/articoli/password-manager/), mai in uno screenshot.
4. **Su iPhone** spegni WhatsApp nel backup generale di iCloud quando attivi quello cifrato: il primo non ha la protezione di WhatsApp.
5. **Accendi la cronologia delle notifiche**, se accetti che chi sblocca il telefono possa leggerla.
6. **Esporta le chat importanti**: lavoro, contratti, denunce. Il file resta anche se cambi telefono.
7. **Per cancellare davvero** una conversazione elimina la chat, poi fai un nuovo backup e ricorda le copie locali dei giorni scorsi. L'altra persona conserva la sua.

## Domande frequenti

### I messaggi cancellati su WhatsApp si possono recuperare sempre?

No. Serve una copia nata prima della cancellazione. WhatsApp dichiara di non poter recuperare i messaggi eliminati al posto tuo, e un nuovo backup sostituisce quello vecchio.

### Esiste un cestino di WhatsApp?

No, per i messaggi non c'è. Hai solo il tasto **Annulla** per 5 secondi dopo «Elimina per me». Il cestino che alcune guide citano è quello della galleria e riguarda foto e video.

### Si possono recuperare messaggi cancellati da tempo?

Solo da una copia di allora: un vecchio telefono, un backup sul computer o il file di una chat esportata. Google conserva soltanto l'ultimo backup, quindi dopo mesi di backup automatici quello utile è già stato sostituito.

### Posso recuperare i messaggi cancellati da un altro telefono?

Dal tuo nuovo telefono sì, se usi lo stesso numero e lo stesso account del backup. Dal telefono di un'altra persona no: servono il suo consenso e le sue credenziali, e con il solo numero non si ottiene nulla.

## Fonti


