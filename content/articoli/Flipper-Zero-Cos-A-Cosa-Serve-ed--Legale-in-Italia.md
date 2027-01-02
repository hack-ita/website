---
title: "Flipper Zero: cos'è, a cosa serve ed è legale in Italia?"
slug: flipper-zero
description: "Flipper Zero: a cosa serve, prezzo, alternative e firmware. Guida pratica a badge NFC e RFID, cancelli e BadUSB, con quello che è legale fare in Italia."
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2026-10-11T23:38:24.913Z
lastmod: 2027-01-01T00:00:00.000Z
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
---
**Il Flipper Zero è un dispositivo tascabile che legge, salva e in certi casi copia badge, telecomandi e altri segnali senza fili.** In Italia comprarlo è legale: conta su che cosa lo usi. Qui trovi prezzo, alternative e firmware, poi le prove pratiche passo per passo e i modi per difendersi.

## Che cos'è il Flipper Zero

È un piccolo apparecchio con schermo, tasti e batteria, prodotto da Flipper Devices. Dentro ha le antenne e i chip che di solito stanno in strumenti separati. Legge un segnale, lo salva e, quando la tecnologia lo permette, lo ripete al posto dell'originale.

Non è una bacchetta magica: funziona bene con tecnologie vecchie o senza cifratura, poco con quelle moderne. Gran parte dei video virali mostra impianti datati oppure scene preparate.

## A cosa serve e che cosa c'è dentro

Serve a capire e provare gli oggetti che comunicano a pochi metri. Chi fa sicurezza lo usa per mostrare a un cliente che un badge si copia o che una porta USB accetta qualsiasi cosa.

| Parte | Con che cosa parla | Che cosa ci fai |
| --- | --- | --- |
| Sub-GHz | Telecomandi di cancelli e garage, sensori radio | Ascolti, salvi, ritrasmetti dove è permesso |
| NFC (13,56 MHz) | Badge recenti, tessere dei trasporti, tag | Leggi, salvi, emuli |
| RFID (125 kHz) | Badge e portachiavi più vecchi | Leggi, emuli, copi su una tessera vergine |
| Infrarossi | TV, condizionatori, proiettori | Telecomando universale |
| iButton | Chiavi a contatto di portoni e cancelli | Leggi, salvi, emuli |
| USB e Bluetooth | Computer | Fa da tastiera e digita comandi (BadUSB) |
| GPIO | Schede elettroniche e moduli esterni | Colleghi Wi-Fi, GPS o un circuito da studiare |

Può fare anche da chiave di sicurezza U2F, cioè il secondo passaggio per entrare in un account web.

## È legale in Italia?

**Sì: comprarlo e averlo in tasca è legale.** Non esiste un divieto sull'apparecchio. Quello che può essere illegale è l'uso.

| Che cosa fai | Si può? |
| --- | --- |
| Leggi un badge, un cancello o un telecomando tuo | Sì |
| Provi i sistemi di un cliente con autorizzazione scritta | Sì, nei limiti scritti lì |
| Copi il badge dell'ufficio senza chiedere all'azienda | No, anche se il badge lo hai in tasca tu |
| Apri un cancello o una porta che non è tua | No, può essere un reato |
| Trasmetti su frequenze non ammesse o disturbi una comunicazione | No |

In Italia le frequenze sono regolate dal Codice delle comunicazioni elettroniche. Il firmware ufficiale blocca da solo quelle vietate nella tua zona. Un firmware che toglie il blocco non cambia la legge: risponde chi trasmette. Prima di un viaggio controlla le regole del Paese: in Brasile, per esempio, il dispositivo è stato sequestrato alla dogana.

## Prezzo e dove comprarlo

Sul negozio ufficiale costa **169 dollari più la spedizione**. Il prezzo può cambiare secondo il Paese e il periodo. In Europa lo vendono anche rivenditori come Lab401. Aggiungi una microSD, perché nella scatola non c'è.

- **Amazon**: qui il Flipper Zero di solito lo vendono terzi, non Flipper Devices. Controlla chi spedisce e quanto costa in più.
- **AliExpress e Temu**: un Flipper Zero a prezzo molto basso è quasi sempre un **clone**, oppure una custodia o un accessorio.
- **Usato**: un Flipper Zero di seconda mano costa meno, ma fatti mostrare la lettura di un tag e un aggiornamento completo, dall'inizio alla fine. Poi reinstalla tu il firmware ufficiale: non sai che cosa c'è sopra.

## Alternative al Flipper Zero

La scelta dipende da che cosa vuoi fare, non da quale costa meno:

| Dispositivo | Meglio del Flipper per | Peggio per |
| --- | --- | --- |
| LilyGO T-Embed CC1101 con firmware Bruce | Wi-Fi già incluso, oltre a Sub-GHz e NFC | Meno immediato: il firmware lo installi e lo aggiorni tu |
| Proxmark3 | Badge: va molto più a fondo su RFID e NFC | Non fa altro e richiede studio |
| HackRF One | Radio: riceve e trasmette da 1 MHz a 6 GHz e mostra lo spettro | Costo, ingombro e competenze |
| Smartphone con NFC | Leggere i tag più comuni, gratis | Niente 125 kHz e niente Sub-GHz |

Per imparare un po' di tutto il Flipper resta il più semplice. Se ti interessano solo i badge, parti dal Proxmark3.

### Flipper Zero 2 e Flipper One: sono la stessa cosa?

No. Un **Flipper Zero 2** non risulta annunciato. Il **Flipper One**, presentato il 21 maggio 2026 e finanziato su Kickstarter a novembre, è un computer Linux tascabile. Lavora su reti, Wi-Fi e 5G, non su badge e telecomandi: è un prodotto diverso, non il successore. Se ti servono NFC, RFID e Sub-GHz, non ha senso aspettarlo.

## Primo avvio: microSD e aggiornamento

1. **Inserisci la microSD.** Senza, diverse app non possono salvare nulla.
2. **Collega il Flipper** al telefono con Flipper Mobile App, oppure al computer con qFlipper.
3. **Installa la versione Release**, quella stabile. Le versioni Dev e Release Candidate servono a chi fa prove.
4. **Controlla la zona.** L'aggiornamento riconosce il Paese e sblocca le frequenze permesse lì.
5. **Prova su una cosa tua**, per esempio la tessera dell'autobus con l'app NFC.

Se l'app Sub-GHz dice che serve un aggiornamento, hai saltato il terzo passo.

## Come si usa il Flipper Zero: le prove pratiche

Le prove che seguono valgono per oggetti tuoi o per un [penetration test](/articoli/penetration-test/) autorizzato. I nomi dei menu sono in inglese, come sullo schermo.

### Copiare un badge RFID a 125 kHz

Sono i badge più facili: trasmettono un numero fisso, senza password, a chiunque si avvicini. Molti uffici e palestre li usano ancora.

1. Apri **125 kHz RFID**, scegli **Read** e appoggia il badge sul retro.
2. Premi **More**, poi **Save**, e dagli un nome.
3. Da **Saved** scegli **Emulate** per usare il Flipper come badge.
4. Per farne una copia fisica scegli **Write** e appoggia una tessera vergine **T5577**.

Se non legge nulla, il badge è probabilmente NFC. Se scrive `Successfully written` ma la porta non si apre, controlla la tessera: il messaggio può comparire anche su una di sola lettura che contiene già gli stessi dati.

### Leggere un badge NFC e trovare le chiavi MIFARE Classic

Una **MIFARE Classic** è divisa in settori, ognuno chiuso da due chiavi. Il Flipper prova prima un elenco di chiavi note. Se alcuni settori restano chiusi, sfrutta una debolezza della cifratura Crypto-1: si finge il badge, raccoglie le risposte del lettore e ne ricava la chiave. L'attacco si chiama **MFKey32**.

![Come si ricava la chiave di un badge MIFARE Classic](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM0MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBMZXR0b3JlIGRlbGxhIHBvcnRhJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNpIHByZXNlbnRhIGNvbWUgaWwgYmFkZ2UmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBSaXNwb25kZSBjb24gbnVtZXJpIGxlZ2F0aSBhbGxhIGNoaWF2ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBUb3JuYSBjb24gbGEgY2hpYXZlIGNhbGNvbGF0YSBlIGxhIGNvcGlhIGRlbCBiYWRnZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzNDMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzMzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzMzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMzcuNjEiIHk9Ijg5IiB3aWR0aD0iMjg0Ljc4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTaSBwcmVzZW50YSBjb21lIGlsIGJhZGdlPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjgwLjAyMjQiIHk9IjE2MiIgd2lkdGg9IjM5OS45NTUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIFJpc3BvbmRlIGNvbiBudW1lcmkgbGVnYXRpIGFsbGEgY2hpYXZlPC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9Ijc0LjYyOTYiIHk9IjIzNSIgd2lkdGg9IjQxMC43NDEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFRvcm5hIGNvbiBsYSBjaGlhdmUgY2FsY29sYXRhIGUgbGEgY29waWE8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRlbCBiYWRnZTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMzA3IiB4Mj0iNDEwIiB5Mj0iMzA3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RmxpcHBlciBaZXJvPC90ZXh0PgogIDxyZWN0IHg9IjI4OCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQxNCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+TGV0dG9yZSBkZWxsYSBwb3J0YTwvdGV4dD4KPC9zdmc+Cg==)

1. Leggi il badge con **NFC**, poi **Read**, e salvalo.
2. Apri il badge salvato e scegli **Extract MF Keys**.
3. Avvicina il Flipper al lettore più volte, finché non ha raccolto 10 risposte.
4. Calcola le chiavi con **Mfkey32** nell'app del telefono, oppure con l'app MFKey sul Flipper, che ci mette alcuni minuti.
5. Rileggi il badge: con le chiavi nuove si aprono altri settori.

Non hai accesso al lettore? Su alcune carte funziona anche l'attacco alla sola carta: dopo **Read** scegli **More** e **Crack nonces in MFKey32**. Per una copia fisica serve una **magic card**, una tessera speciale a cui si può cambiare il numero di serie, scritta con l'app NFC Magic.

**Dove si ferma.** I badge con cifratura moderna, come MIFARE DESFire configurato bene, non si aprono così. Di una carta di credito il Flipper legge alcuni dati, ma non crea una carta che paga.

### Cancelli e telecomandi: Sub-GHz

Prima domanda: il codice è fisso o cambia? Con il codice fisso la copia funziona. Con il **rolling code**, che cambia a ogni pressione, no.

1. Apri **Sub-GHz**, poi **Frequency Analyzer**, e tieni premuto il telecomando vicino al Flipper per leggere la frequenza.
2. Torna indietro, scegli **Read** e premi di nuovo il telecomando.
3. Guarda il protocollo. Se il menu ti lascia salvare, è statico: **Save** e poi **Send** davanti al cancello.
4. Se il protocollo è sconosciuto usa **Read RAW**, che registra il segnale così com'è, come un registratore.

In Europa il Flipper trasmette solo fra `433.05 - 434.79` MHz e fra `868.15 - 868.55` MHz. Se compare `Transmission is blocked`, non è guasto: quella frequenza qui è vietata.

> Non registrare il telecomando della tua auto con Read RAW. Il telecomando può perdere la sincronia e smettere di funzionare: la documentazione ufficiale spiega come rimediare, e a volte serve il concessionario.

### BadUSB: il Flipper che scrive da solo sul computer

Collegato via USB, il Flipper si presenta come una tastiera. Il computer si fida delle tastiere, quindi accetta tutto quello che digita. I comandi stanno in un file di testo scritto in **DuckyScript**. Questo è innocuo e mostra il problema a un cliente:

```text
REM Prova innocua: apre il Blocco note e scrive una riga
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` preme Windows e R insieme, `DELAY` aspetta in millisecondi, `STRINGLN` scrive e preme Invio. In un test autorizzato il passo dopo è raccogliere una prova, per esempio utente e diritti:

```text
REM Salva sul PC chi è l'utente e quali diritti ha
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Salva il file come `.txt` e copialo nella cartella `badusb` della microSD con qFlipper.
2. Chiudi qFlipper, altrimenti la porta è occupata.
3. Sul Flipper apri **Bad USB**, scegli il file e, con il tasto sinistro, la disposizione della tastiera (layout) del computer bersaglio. Con quella sbagliata i simboli escono diversi.
4. Collega il cavo e premi **Run**.

Funziona solo con lo schermo sbloccato, e chi è davanti vede le finestre aprirsi. È una tecnica vicina a quella di un [keylogger](/articoli/keylogger/) hardware: la difesa comincia da chi può toccare il computer.

### Wi-Fi con la scheda ESP32 e Marauder

Il Flipper **non ha il Wi-Fi**. Serve una scheda esterna con chip ESP32, collegata ai pin in alto, e il firmware **Marauder**. Sulla tua rete puoi vedere gli access point, sceglierne uno e provare se regge una disconnessione forzata:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` cerca le reti, `list -a` le elenca con un numero, `select -a 0` sceglie la prima. `attack -t deauth` scollega i dispositivi e disturba chiunque usi quella rete: mai su reti di altri. Per lavorare sulla password conviene un computer con [Kali Linux](/articoli/kali-linux/) e una scheda Wi-Fi adatta.

### Il Flipper Zero può fare da jammer?

Un **jammer** copre le comunicazioni con il rumore. Il firmware ufficiale non ha questa funzione. Esistono moduli e app di terzi, ma disturbare Bluetooth, allarmi o telefoni è vietato, anche per scherzo. Chi ha un allarme senza fili può difendersi con un modello che segnala da solo il disturbo radio.

### Comandare il Flipper dal computer

C'è anche una riga di comando. Il modo più semplice è il sito `lab.flipper.net` con Chrome, alla voce CLI. Da Linux:

```bash
# Trova il Flipper fra le porte seriali
ls /dev/serial/by-id/

# Si collega
screen /dev/ttyACM0
```

Scrivi `help` per l'elenco dei comandi. I pin servono anche a parlare con una scheda elettronica: il passo successivo è [JTAG, la porta di debug dei chip](/articoli/jtag/).

## Firmware Flipper Zero: ufficiale, Momentum, Unleashed o RogueMaster

Il **firmware** è il sistema operativo del Flipper. Per iniziare tieni quello ufficiale. Gli altri nascono da lì e aggiungono funzioni:

| Firmware | Che cosa aggiunge | Per chi |
| --- | --- | --- |
| Ufficiale | Stabilità e limiti radio del tuo Paese | Chi inizia e chi lavora dai clienti |
| Momentum | Aspetto e menu da personalizzare, molte app. Continua il vecchio Xtreme | Chi lo usa ogni giorno |
| Unleashed | Blocchi di zona tolti, più protocolli, salvataggio di molti rolling code | Chi sa quali frequenze può usare |
| RogueMaster | La raccolta più ampia di app e animazioni | Chi vuole provare tutto |

Unleashed avverte che allargare le frequenze può danneggiare l'hardware. Per tornare indietro collega il Flipper a qFlipper e reinstalla la versione ufficiale: i dati sulla microSD restano.

### App per Flipper Zero e file pronti

Le app si installano dal catalogo dentro Flipper Mobile App, oppure da `lab.flipper.net` con il Flipper collegato. Telecomandi a infrarossi, script BadUSB e animazioni sono raccolti in progetti pubblici su GitHub. Prima di lanciare uno script scritto da altri aprilo e leggilo: è un file di testo, e digita sul tuo computer qualsiasi cosa ci sia scritta.

## Che cosa non può fare

- **Aprire le auto moderne.** Il rolling code rende inutile la copia di un segnale già usato.
- **Clonare carte di credito** che funzionano nei negozi.
- **Entrare in uno smartphone.** Le notifiche a raffica via Bluetooth danno fastidio, ma non aprono il telefono, e iOS e Android le hanno in gran parte bloccate.
- **Trovare la password del Wi-Fi** da solo.
- **Aprire qualsiasi porta.** Dipende dal badge, e con quelli a cifratura moderna si ferma.

## Come difendersi dal Flipper Zero

Il Flipper non crea i problemi: mostra quelli che ci sono già. Parti da ciò che usi davvero:

| Che cosa usi | Il rischio | Che cosa fare |
| --- | --- | --- |
| Badge a 125 kHz | Si copia in pochi secondi | Sostituiscilo, non c'è modo di correggerlo |
| MIFARE Classic | Le chiavi si possono ricavare | Passa a badge con cifratura moderna e chiavi tue, non quelle di fabbrica |
| Lettore che controlla solo il numero del badge | Basta copiare il numero | Attiva la verifica cifrata sul lettore: non basta che il badge la supporti |
| Cancello a codice fisso | Si registra e si ripete | Ricevitore e telecomandi a rolling code |
| Computer con USB aperte | Comandi digitati da una falsa tastiera | Blocca lo schermo quando ti alzi e autorizza solo le periferiche note |

In azienda aggiungi un controllo che costa poco: cerca nei registri degli accessi lo stesso badge usato in due posti troppo lontani o a orari strani. È il segno tipico di una copia.

## Domande frequenti sul Flipper Zero

### Il Flipper Zero può aprire un cancello?

Sì, se il telecomando usa un codice fisso e la frequenza è ammessa. Con il rolling code la semplice copia non funziona.

### Il Flipper Zero può copiare una carta di credito?

No. Legge alcuni dati esposti dal contactless, ma la copia non può pagare.

### Vale la pena comprare il Flipper Zero?

Sì, se vuoi imparare come funzionano badge, telecomandi e radio con un solo apparecchio, oppure se fai test di sicurezza fisica. No, se speri di aprire qualsiasi porta o se ti interessa soprattutto il Wi-Fi: dopo una settimana resta nel cassetto.

### Si può portare il Flipper Zero in aereo?

Di solito sì, nel bagaglio a mano perché ha una batteria al litio. Nessuna regola della TSA, la sicurezza degli aeroporti americani, lo cita. Il personale però decide caso per caso: nel settembre 2023 all'aeroporto di Gatwick un passeggero se l'è visto togliere e consegnare alla polizia. Viaggia con il dispositivo spento e controlla che sia ammesso nel Paese di arrivo.

### Si può rintracciare un Flipper Zero?

Da solo non dice chi sei: non ha una SIM e un segnale copiato non porta il tuo nome. Le tracce restano attorno: il registro degli accessi segna badge e ora, le telecamere mostrano chi c'era e una trasmissione radio si può localizzare mentre è in corso.

### Serve saper programmare?

No per leggere badge, telecomandi e infrarossi. Un po' di pratica serve per BadUSB, riga di comando e schede esterne.

### Qual è il miglior firmware per Flipper Zero?

Quello ufficiale per iniziare, Momentum se vuoi più app e personalizzazione.

### Quale microSD serve?

Una normale scheda di marca, classe 10. Comprala a parte, perché nella confezione non c'è.

## Fonti

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
