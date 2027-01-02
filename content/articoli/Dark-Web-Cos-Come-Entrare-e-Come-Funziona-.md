---
title: 'Dark Web: Cos’è, Come Entrare e Come Funziona '
slug: dark-web
description: 'Cos''è il dark web, la differenza con deep web e Tor, l''economia criminale che ci circola davvero e cosa c''è di vero nelle leggende come le Red Room.'
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2026-09-27T00:00:00.000Z
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
---

# Dark Web: Deep Web, Legalità e Sicurezza

Il dark web comprende servizi e contenuti ospitati su reti progettate per non essere direttamente raggiungibili dal web tradizionale — come i servizi .onion della rete Tor — e accessibili solo con software specifici. Non è di per sé un covo di criminali né semplicemente "la parte pericolosa di internet": è un livello di rete con proprietà tecniche precise — anonimato per chi pubblica e per chi naviga — che può essere usato per proteggere un giornalista quanto per vendere dati rubati. È l'uso che se ne fa a determinare la legalità, non l'accesso in sé.

**In breve:**

* **Deep web** — tutto ciò che i motori di ricerca non indicizzano (email, intranet, database): per lo più legale e quotidiano
* **Dark web** — la porzione del deep web accessibile solo con software dedicati, progettata per l'anonimato
* **Darknet** — a rigore, la rete overlay (Tor è la più diffusa) su cui il dark web gira; nel linguaggio comune i due termini vengono però usati come sinonimi
* **Tor** — la rete di anonimizzazione più usata per raggiungerlo, tramite l'onion routing
* **.onion** — l'indirizzo dei siti raggiungibili solo dentro la rete Tor
* **Legalità** — usare Tor e accedere al dark web non è reato; lo sono le attività illecite eventualmente svolte lì dentro

## Surface Web, Deep Web e Dark Web: le Differenze

I due termini "deep web" e "dark web" vengono usati come sinonimi quasi ovunque, ma descrivono livelli diversi di uno stesso schema a tre strati.

| Livello     | Cosa comprende                                                                                                                                                                             | Come si accede                                    |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------- |
| Surface web | Le pagine indicizzate da Google e dagli altri motori di ricerca — quello che navighi ogni giorno                                                                                           | Browser normale                                   |
| Deep web    | Tutto ciò che NON è indicizzato: la tua casella email, l'home banking, le cartelle cliniche online, un database aziendale interno, un articolo dietro paywall                              | Accesso diretto o login, nessun software speciale |
| Dark web    | Una porzione specifica e molto più piccola del deep web, progettata apposta per restare irraggiungibile senza un software dedicato e per garantire anonimato a chi pubblica e a chi visita | Software specifico come Tor Browser               |

Il deep web è, nella stragrande maggioranza dei casi, contenuto perfettamente legale e quotidiano, semplicemente non pubblico — la tua webmail non è "dark web" solo perché Google non la indicizza. Ogni dark web è deep web, ma il deep web è quasi interamente qualcos'altro.

## Come Funziona: Tor e l'Onion Routing

Il modo più comune per raggiungere il dark web è **Tor** (The Onion Router), una rete di anonimizzazione nata da un progetto della Marina degli Stati Uniti e oggi mantenuta dal Tor Project, un'organizzazione no profit. Il meccanismo che le dà il nome è l'**onion routing**: il traffico viene avvolto in più livelli di cifratura, uno per ogni nodo che attraverserà. Per un normale sito internet, il circuito passa attraverso tre relay — un nodo di ingresso, uno intermedio e un nodo di uscita che si affaccia sul resto della rete. Ogni nodo toglie un livello di cifratura e conosce solo il passo prima e quello dopo di sé, mai l'intero percorso.

Per i servizi .onion il meccanismo cambia: sia il client sia il servizio costruiscono ciascuno il proprio circuito di tre relay verso un **punto di rendezvous** scelto a caso, per un totale di circa sei hop — e non esiste un nodo di uscita, perché la connessione non lascia mai la rete Tor. È il motivo per cui gli onion service restano protetti anche dal lato di chi li pubblica, non solo di chi li visita.

Tor **non garantisce un anonimato perfetto**: proteggere davvero l'identità richiede di non fare login con account personali, non inserire dati identificativi nei form, non installare plugin o estensioni nel browser (possono bypassare le protezioni) e non usare servizi come i torrent attraverso la rete, che espongono comunque l'indirizzo IP reale.

I siti raggiungibili solo dentro questa rete usano indirizzi che terminano in **.onion** invece che in .com o .it — stringhe generate dalla chiave crittografica del servizio stesso, non registrate presso un'autorità come i domini normali. Non fanno parte del normale sistema DNS: un browser tradizionale non sa nemmeno come risolverli, e sono raggiungibili solo passando attraverso la rete Tor.

## Come Accedere al Dark Web in Sicurezza

Il modo standard per entrarci è scaricare **[Tor Browser](https://www.torproject.org/)** dal sito ufficiale del Tor Project — l'unica fonte da cui scaricarlo, perché copie modificate distribuite altrove sono un vettore comune di malware. L'installazione è identica a quella di un browser qualsiasi; una volta aperto, instrada automaticamente tutto il traffico attraverso la rete Tor e permette di visitare sia i normali siti .com/.it (in forma anonima) sia i siti .onion. Su iPhone il Tor Project non pubblica un'app ufficiale: l'alternativa che consiglia è **Onion Browser**, sviluppata da terzi ma esplicitamente supportata dal progetto Tor per iOS.

Poche regole pratiche riducono la maggior parte dei rischi concreti:

* **Non scaricare file** da siti .onion sconosciuti: è il vettore di infezione più comune in assoluto in questo contesto.
* **Non usare le tue credenziali reali** o effettuare login su account personali mentre navighi sul dark web.
* **Non installare plugin o estensioni** nel Tor Browser: possono compromettere l'anonimato che la rete garantisce di base.
* **Non fidarti di ciò che leggi**: l'assenza di qualsiasi controllo su chi pubblica rende il dark web un terreno fertile per truffe, ancora più che per contenuti illegali veri e propri.

Sulla VPN un chiarimento che smentisce un consiglio molto diffuso online: il Tor Project stesso **sconsiglia** di abbinare una VPN a Tor a meno di sapere esattamente come configurare entrambe, perché una combinazione fatta male può ridurre l'anonimato invece di aumentarlo. Per la navigazione normale con Tor Browser, usarlo da solo è già la configurazione pensata per essere sicura di default.

### Tor vs VPN: Non Sono la Stessa Cosa

|                                 | Tor                                        | VPN                                        |
| ------------------------------- | ------------------------------------------ | ------------------------------------------ |
| Instrada il traffico attraverso | Tre (o più) relay indipendenti             | Un singolo server del provider             |
| Accede ai siti .onion           | Sì                                         | No                                         |
| Chi deve fidarsi di chi         | Nessun nodo singolo vede l'intero percorso | Il provider VPN vede tutto il tuo traffico |
| Velocità                        | Più lenta                                  | Generalmente più veloce                    |
| Obiettivo principale            | Anonimato e resistenza alla censura        | Privacy della connessione verso il tuo ISP |

Una VPN nasconde il tuo traffico al tuo provider internet ma il provider VPN stesso può vederlo; Tor distribuisce la fiducia su più nodi indipendenti ma è più lento e, da solo, non nasconde al tuo ISP il fatto che stai usando Tor. Sono strumenti con obiettivi diversi, non uno sostituto dell'altro.

### Come Entrare nel Dark Web dal Telefono

Su **Android** c'è Tor Browser ufficiale: si installa dal Google Play Store o dal sito del Tor Project. Su **iPhone** si usa Onion Browser, l'app consigliata dal Tor Project.

Negli store trovi molte app che si chiamano «dark web browser» e non hanno niente a che fare con Tor: controlla sempre chi le pubblica. Dal telefono valgono le stesse regole del computer, con una in più: non aprire i file scaricati con altre app, perché quelle si collegano senza Tor.

### Controllare che Tor Browser sia Originale

Il Tor Project firma ogni file. Con questi comandi su Linux prendi la sua chiave e controlli l'installatore. I nomi dei file cambiano a ogni versione, quindi usa quelli che hai scaricato:

```bash
# Importa la chiave degli sviluppatori di Tor Browser
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Salva la chiave in un file
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Controlla la firma del file scaricato
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Se leggi `Good signature` il file è quello originale. Con qualsiasi altro risultato non installarlo.

### Livelli di Sicurezza Aggiuntivi

Tor Browser ha uno slider di sicurezza integrato (Impostazioni → Privacy e sicurezza → Livello di sicurezza) che al livello più alto disattiva JavaScript su tutti i siti: riduce parecchio la superficie d'attacco per exploit del browser, al costo di rompere alcune funzionalità interattive delle pagine. Chi ha esigenze di anonimato più elevate spesso va oltre il solo Tor Browser: **Whonix** instrada tutto il traffico di sistema (non solo del browser) attraverso Tor usando due macchine virtuali separate, così che anche un'applicazione compromessa non riesca a rivelare l'indirizzo IP reale bypassando Tor per errore. Per un uso più occasionale, **Tails** — un sistema operativo live avviabile da chiavetta USB che non lascia traccia sul computer usato — è l'alternativa più diffusa.

## Cosa Sono i Siti .onion

Un indirizzo .onion è generato automaticamente dalla chiave pubblica del servizio quando viene creato: è per questo che appare come una stringa casuale di caratteri (nella versione attuale del protocollo, 56 caratteri) invece che come un nome scelto liberamente. Questo design elimina la necessità di un'autorità centrale che assegni gli indirizzi — chiunque può creare un servizio .onion senza registrarlo da nessuna parte — ma ha una conseguenza diretta sul modo in cui si trovano questi siti: non esiste un registro pubblico consultabile, e un indirizzo va condiviso direttamente o trovato tramite un motore di ricerca dedicato.

## Come Trovare Siti .onion

Non esiste un registro pubblico consultabile degli indirizzi .onion, quindi il modo in cui si trovano varia. Il metodo più affidabile è la fonte diretta: molti servizi pubblicano il proprio indirizzo .onion sul sito ufficiale in chiaro, oppure lo segnalano tramite **Onion-Location**, un'intestazione che Tor Browser riconosce automaticamente e che offre di reindirizzarti alla versione .onion di un sito quando la visiti dal web normale.

**I motori di ricerca del dark web.** In alternativa esistono motori di ricerca dedicati che effettuano il proprio crawling all'interno della rete Tor — **Ahmia** è tra i più noti perché applica filtri espliciti contro contenuti come materiale pedopornografico, una scelta di design che non tutti i motori del dark web condividono. Il limite strutturale resta lo stesso di sempre: un motore può indicizzare solo ciò che riesce a raggiungere seguendo link noti, e molti servizi .onion restano irraggiungibili proprio perché progettati per non esserlo.

Un altro nome che ricorre spesso è **The Hidden Wiki**, una delle directory .onion più note e longeve della storia del dark web. A differenza di Ahmia, però, non applica alcun filtro: mescola senza distinzione link a servizi legittimi e link a contenuti illegali, ed è stata più volte clonata da versioni fasulle pensate per rubare dati a chi le visita. Proprio per questo non è un punto di partenza consigliabile — un motore filtrato o la fonte diretta di un servizio restano scelte più sicure.

## Siti .onion Sicuri da Visitare

**Un sito ufficiale del dark web non esiste.** Il dark web non ha un proprietario, quindi chi si presenta come «sito ufficiale» o «dark web .com» sta usando il nome per attirare visite. Esistono invece siti conosciuti che hanno anche una versione .onion:

| Sito | Che cosa ci trovi |
| --- | --- |
| BBC News e Deutsche Welle | Notizie, leggibili anche dove sono censurate |
| ProPublica, The Guardian, The New York Times | Giornalismo e inchieste |
| SecureDrop | Le caselle con cui le redazioni ricevono documenti in modo anonimo |
| Ahmia | Un motore di ricerca che filtra i contenuti peggiori |
| Tor Project | Programmi e guide ufficiali |

Per arrivarci apri il sito normale con Tor Browser. Se esiste la versione .onion, nella barra compare un pulsante per passarci. È più sicuro che copiare un indirizzo da un elenco, perché le copie false cambiano pochi caratteri su 56.

## Cosa si Trova nel Dark Web

Il contenuto si divide grosso modo in due categorie, e la seconda occupa molto più spazio mediatico della prima nonostante non sia necessariamente la più diffusa:

**Uso legittimo.** Piattaforme di whistleblowing come SecureDrop, usate da testate come il New York Times e il Guardian per ricevere documenti da fonti anonime in sicurezza, e **GlobaLeaks**, framework simile usato anche in ambito anticorruzione; **OnionShare**, tool open source per condividere file in modo anonimo attraverso la rete Tor senza passare da un server terzo; specchi .onion di siti che vuoi restino raggiungibili anche sotto censura — BBC News, ProPublica e persino Facebook mantengono un proprio servizio .onion per questo motivo; forum di attivisti, dissidenti politici e giornalisti che operano sotto regimi che limitano la rete Tor stessa (Cina, Russia, Iran, Turchia). Una curiosità tecnica poco nota: non tutti i siti .onion sono pubblici allo stesso modo — un servizio può richiedere una chiave di autenticazione oltre al semplice indirizzo, restando invisibile e inaccessibile a chiunque non l'abbia ricevuta direttamente da chi lo gestisce.

**Uso illecito.** Mercati che vendono dati rubati, credenziali compromesse (spesso il punto di arrivo di una campagna di [phishing](/articoli/phishing/) riuscita), malware pronto all'uso, droghe, armi e beni contraffatti; forum di [black hat](/articoli/white-hat-black-hat-grey-hat/) dove si comprano e vendono exploit e accessi compromessi. I marketplace di questo tipo diventati più noti al grande pubblico — Silk Road e AlphaBay su tutti — sono stati smantellati da operazioni di polizia internazionali, con i gestori arrestati e i fondi sequestrati; Dream Market ha invece cessato le attività nel 2019 in circostanze meno chiare. Questi casi evidenziano la natura instabile dei marketplace criminali, che possono cessare improvvisamente le proprie attività a seguito di operazioni delle forze dell'ordine, sequestri o decisioni dei loro stessi gestori. Il Dark Web ospita anche contenuti e attività di estrema gravità, tra cui materiale legato allo sfruttamento minorile, oggetto di indagini e operazioni di contrasto a livello internazionale. Si tratta di fenomeni che esulano dagli obiettivi di questo approfondimento e che vengono citati esclusivamente per completezza del quadro.

## Siti Dark Web

**Nota:** I marketplace del Dark Web menzionati in questo articolo sono riportati esclusivamente a scopo informativo, educativo e di ricerca in ambito cybersecurity e Threat Intelligence. L'obiettivo è documentare l'evoluzione delle attività criminali online, analizzarne i rischi e sensibilizzare lettori e professionisti sulle minacce informatiche. HackITA non promuove, sostiene né incoraggia l'utilizzo di queste piattaforme o l'acquisto di beni e servizi illegali. Non vengono forniti link di accesso, indirizzi onion o indicazioni per effettuare transazioni.

### Marketplace del Dark Web monitorati nel 2026

Nel panorama del Dark Web esistono numerosi marketplace utilizzati per attività commerciali illegali. Alcuni operano su scala internazionale, mentre altri si rivolgono prevalentemente a specifiche aree geografiche o comunità linguistiche.

Di seguito vengono riportati alcuni dei marketplace più citati nei monitoraggi e nelle analisi pubblicate nel 2026. La loro inclusione ha esclusivamente finalità documentale e di ricerca: non rappresenta una raccomandazione, una valutazione di affidabilità o un invito all'utilizzo.

### Marketplace occidentali e internazionali

| Marketplace                | Area e caratteristiche generali                                                                                           | Stato delle segnalazioni                                                                                           |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **TorZon Market**          | Marketplace generalista con presenza internazionale.                                                                      | Segnalato online nei monitoraggi di novembre 2026; citato da UNODC tra i principali mercati occidentali rimanenti. |
| **WeTheNorth**             | Marketplace con orientamento prevalentemente canadese.                                                                    | Segnalato online il 24 novembre 2026.                                                                              |
| **Black Ops**              | Marketplace generalista, con una componente significativa dedicata ai prodotti digitali.                                  | Segnalato online il 24 novembre 2026.                                                                              |
| **Catharsis**              | Marketplace presente nell'ecosistema internazionale dei mercati underground.                                              | Segnalato online il 24 novembre 2026.                                                                              |
| **Mars Market**            | Marketplace comparso nell'ecosistema successivo alla frammentazione dei grandi mercati precedenti.                        | Segnalato online il 24 novembre 2026.                                                                              |
| **Vortex**                 | Marketplace presente in diverse directory di monitoraggio.                                                                | Segnalato online il 19 novembre 2026.                                                                              |
| **Omega**                  | Marketplace presente nei monitoraggi dell'ecosistema underground.                                                         | Segnalato online il 19 novembre 2026.                                                                              |
| **CannaExpress (CannaEx)** | Marketplace di nicchia riportato nelle directory specializzate.                                                           | Segnalato online il 19 novembre 2026; classificazione commerciale da verificare.                                   |
| **Atlas Market**           | Marketplace presente nei sistemi di monitoraggio delle piattaforme underground.                                           | Segnalato online il 24 novembre 2026; informazioni pubbliche limitate.                                             |
| **Flugsvamp 4.0**          | Marketplace svedese, documentato anche nel rapporto del CAN, centro di ricerca svedese sulle dipendenze e sulle sostanze. | Presenza documentata in un rapporto del 2026 e segnalazione online il 24 novembre 2026.                            |
| **DrugHub**                | Marketplace prevalentemente associato al commercio di sostanze illegali.                                                  | Stato non univoco: alcuni monitoraggi lo segnalano online, mentre altri lo indicano offline nel novembre 2026.     |
| **Awazon**                 | Marketplace emerso nel 2025 e ancora citato da alcune directory specializzate.                                            | Indicato come attivo da DNM Watch, ma scarsamente documentato e senza conferme indipendenti sufficienti.           |

### Marketplace dell'ecosistema russofono

Il panorama dei marketplace underground non è limitato alle piattaforme occidentali. Una parte molto significativa dell'economia criminale del Dark Web è costituita da mercati prevalentemente russofoni.

Secondo un'analisi pubblicata da TRM Labs nell'ottobre 2026, questo ecosistema ha rappresentato circa il 95% del volume economico rilevato dai mercati darknet analizzati tra gennaio e settembre 2026, escludendo le transazioni in Monero.

| Marketplace             | Area e caratteristiche generali                                                                                   | Attività documentata                                                                                            |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| **Kraken Market**       | Uno dei principali marketplace russofoni, con una forte presenza nell'economia underground dell'Europa orientale. | Indicato da TRM Labs come il maggiore marketplace darknet attualmente operativo nell'analisi dell'ottobre 2026. |
| **Blacksprut**          | Marketplace appartenente all'ecosistema russofono.                                                                | Circa 140 milioni di dollari di volume transazionale rilevato da TRM Labs tra gennaio e settembre 2026.         |
| **Mega Darknet Market** | Marketplace dell'ecosistema russofono, emerso nella fase successiva alla chiusura di Hydra.                       | Circa 90 milioni di dollari di volume transazionale rilevato nello stesso periodo.                              |
| **OMG!OMG!**            | Marketplace prevalentemente associato all'ecosistema russofono.                                                   | Circa 50 milioni di dollari di volume transazionale rilevato nello stesso periodo.                              |

I dati economici riportati per questi ultimi marketplace descrivono attività transazionali osservate nel periodo considerato e non costituiscono una verifica in tempo reale della raggiungibilità delle piattaforme.

### Volatilità e attendibilità dei marketplace

La presenza di un marketplace nelle directory specializzate non garantisce che sia ancora operativo, che i suoi gestori siano autentici o che le attività commerciali proseguano regolarmente.

È importante considerare anche i casi di chiusura improvvisa, sequestri e cosiddetti *exit scam*, situazioni in cui i gestori interrompono le operazioni sottraendo i fondi degli utenti.

Tra gli esempi più significativi degli ultimi anni figurano:

* **Abacus Market**: cessazione delle operazioni nel luglio 2025, in circostanze riconducibili a un exit scam.
* **Archetyp Market**: sequestrato dalle autorità tedesche nel giugno 2025.
* **DarkMatter**: segnalato come exit scam nel 2026.
* **Nexus Market**: segnalato come exit scam nel settembre 2026.

Il fenomeno dimostra quanto sia instabile questo ecosistema e quanto rapidamente possano cambiare gli equilibri tra le piattaforme.

Per chi si occupa di cybersecurity e Threat Intelligence, il monitoraggio di questi ambienti può offrire informazioni utili sull'evoluzione delle minacce, sulla circolazione di dati compromessi e sulle dinamiche del cybercrime organizzato.

###### *Nota metodologica: gli stati riportati rappresentano osservazioni e segnalazioni disponibili in date specifiche del novembre 2026. Le informazioni provengono da fonti di monitoraggio e analisi pubbliche, non da una certificazione delle piattaforme. Non vengono forniti indirizzi onion, mirror o istruzioni di accesso.*

## L'Economia Sommersa: Non Solo Droga

L'immagine di mercati che vendono soltanto sostanze illegali è ormai riduttiva. Una parte consistente del cybercrime moderno ruota attorno ad accessi e dati, non a beni fisici — e capire come funziona aiuta a capire perché certi attacchi avvengono a catena invece che come opera isolata di un singolo criminale.

| Cosa si scambia              | Cosa significa                                                                                                                                                                                                 |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credenziali e session cookie | Username, password e token di sessione rubati tramite malware, phishing o data breach — un cookie di sessione valido permette di riutilizzare un accesso già autenticato senza nemmeno conoscere la password   |
| Initial access               | Un accesso già ottenuto a una rete aziendale (VPN, RDP, account privilegiato), venduto da chi lo ha compromesso a chi lo sfrutterà in un secondo momento — chi entra e chi attacca sono spesso persone diverse |
| Exploit e vulnerabilità      | Codice o informazioni per sfruttare falle non ancora corrette (0-day) o già note (n-day); il valore varia molto in base alla gravità e alla diffusione del software colpito                                    |
| Leak site da ransomware      | Pagine .onion dove un gruppo pubblica, o minaccia di pubblicare, dati rubati a un'azienda che si è rifiutata di pagare — il modello noto come doppia estorsione                                                |

Questa separazione dei ruoli — chi ottiene l'accesso, chi lo compra, chi conduce l'attacco, chi gestisce l'estorsione — è uno degli aspetti più concreti di come funziona davvero il cybercrime organizzato oggi: una filiera con specializzazioni diverse, non il lavoro di un singolo hacker isolato in una stanza buia.

### Dark Web e Telegram

Una parte di questo commercio si è spostata su **Telegram**: canali e bot vendono carte rubate, password e malware economico. Kaspersky ha seguito oltre 800 canali bloccati fra il 2021 e il 2024 e ha visto crescere le chiusure. Le vendite di maggior valore restano sui forum del dark web, dove conta la reputazione. Telegram però non è il dark web: si apre con un'app normale ed è legato a un numero di telefono.

## Come Sapere se i Tuoi Dati Sono nel Dark Web

Non serve entrare nel dark web per scoprirlo. Scrivi la tua email su **Have I Been Pwned** (`haveibeenpwned.com`), un servizio gratuito: ti dice in quali fughe di dati compare. Il **dark web report di Google non c'è più**: le scansioni si sono fermate il 15 gennaio 2026 e il servizio è stato chiuso il 16 febbraio.

Se trovi la tua email:

1. Cambia la password di quel sito e di tutti quelli dove l'avevi riusata.
2. Attiva il secondo fattore, a partire dalla posta.
3. Chiudi le sessioni aperte sugli altri dispositivi: una password nuova non sempre le interrompe.
4. Se ci sono dati della carta, bloccala dalla banca.

Cancellare i dati dal dark web non è possibile, e chi lo promette a pagamento non può mantenerlo. Puoi solo renderli inutili. Che cosa fare dopo una fuga di dati è spiegato nella guida al [data breach](/articoli/data-breach/).

## Il Mito dell'Anonimato Totale: Due Cose che Quasi Nessuno Sa

Due convinzioni molto diffuse sul dark web sono, nella pratica, sbagliate — e capirle è probabilmente la parte più istruttiva di questo articolo.

**Pagare in Bitcoin non significa essere anonimi.** Ogni transazione resta registrata per sempre, in chiaro, sulla blockchain pubblica: chiunque può consultarla. Società di analisi forense specializzate collaborano di routine con le forze dell'ordine per ricostruire il flusso di fondi tra wallet, e il punto debole arriva quasi sempre quando qualcuno converte le criptovalute in euro o dollari su un exchange regolamentato, che per legge deve identificare i propri utenti. Diversi casi giudiziari di rilievo — Silk Road compreso — sono stati risolti seguendo il denaro sulla blockchain, non violando Tor.

**Un marketplace che funziona normalmente non è garanzia di nulla.** Il caso più clamoroso è quello di Hansa Market: quando la polizia olandese ne prese il controllo nel giugno 2017, non lo chiuse — lo tenne operativo sotto copertura per circa un mese, proprio mentre migliaia di utenti dell'appena chiuso AlphaBay (chiusura coordinata sotto il nome Operation Bayonet) vi si riversavano credendolo un rifugio sicuro. In quelle settimane la polizia olandese registrò le password in chiaro, intercettò gli ordini prima che i messaggi venissero cifrati con PGP e raccolse oltre 10.000 indirizzi di consegna reali, poi condivisi con Europol. Un sito che accetta il login e processa un ordine normalmente può comunque essere gestito, in quel momento, da chi sta già indagando su chi lo usa.

## Laboratorio: Creare un Sito .onion di Prova

Per capire davvero come funziona, creane uno tuo. Serve una macchina Linux con un server web che risponde solo in locale:

```bash
sudo apt install tor nginx
```

Aggiungi queste due righe al file `/etc/tor/torrc`. Dicono dove tenere le chiavi e verso quale porta mandare le visite:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Controlla la configurazione, riavvia Tor e leggi l'indirizzo che ha creato:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

Nella stessa cartella c'è la chiave privata: chi la copia può fingersi il tuo sito. Nota anche che non hai aperto nessuna porta sul router, perché Tor usa solo connessioni in uscita. È comodo per chi pubblica, ed è il motivo per cui un attaccante può usare lo stesso sistema per tenersi un accesso a una rete.

## Tor in Azienda: Come Riconoscerlo e Limitarlo

Gli attaccanti usano Tor per nascondere da dove arrivano e per parlare con i computer infetti. In [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/) è la tecnica **T1090.003**, proxy a più passaggi.

Chi **arriva** sul tuo sito da Tor si riconosce, perché i nodi di uscita sono pubblici:

```bash
# Scarica gli indirizzi dei nodi di uscita di Tor
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Conta le visite arrivate da quei nodi, indirizzo per indirizzo
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

Molti tentativi di accesso da quei nodi meritano un blocco sulla pagina di login. Bloccare tutto il sito, invece, lascia fuori anche chi usa Tor per la sua privacy.

Chi **esce** verso Tor dalla rete interna si cerca sui computer: un programma `tor` o `proxychains` che nessuno ha installato, oppure connessioni cifrate continue verso molti indirizzi mai visti. Su un server non c'è quasi mai un motivo valido.

## Leggende del Dark Web: Cosa è Vero e Cosa no

Intorno al dark web circolano da anni storie che ne hanno costruito la fama sinistra, ma che reggono male a un controllo dei fatti.

**Le "Red Room".** La leggenda più diffusa parla di siti nascosti dove sarebbe possibile assistere in diretta a violenze estreme pagando in criptovaluta. Nonostante decine di racconti online, non esistono prove pubbliche affidabili che una Red Room di questo tipo abbia mai funzionato davvero come descritto: la maggior parte dei casi documentati si è rivelata una truffa, in cui alla vittima viene chiesto un pagamento per uno streaming che poi non esiste, seguito da ulteriori richieste di denaro.

**Sicari a pagamento.** Diversi siti .onion nel tempo hanno dichiarato di offrire omicidi su commissione. Le indagini che li hanno seguiti non hanno mai documentato un caso in cui un omicidio sia stato effettivamente compiuto tramite uno di questi servizi: quasi tutti si sono rivelati raggiri per estorcere denaro a chi ci credeva, e in alcuni casi chi ha tentato di commissionarli è finito comunque sotto processo per il solo tentativo.

**I "livelli segreti" di internet.** Una storia molto popolare su forum e video descrive il web come diviso in livelli sempre più nascosti e pericolosi. Non corrisponde a nessuna struttura tecnica reale — internet non è organizzato a livelli — ed è nata come pura creepypasta, la stessa categoria di leggenda urbana di internet a cui appartengono le Red Room.

Il filo conduttore è sempre lo stesso: paura e curiosità sono l'esca perfetta per una truffa. Chi entra nel dark web aspettandosi il peggio scopre spesso che il rischio reale è molto più banale — essere raggirato, infettato o identificato — non le storie horror che circolano online.

## Il Dark Web è Illegale?

No — e vale la pena essere chiari su questo, perché è il punto più frainteso dell'intero argomento. Usare Tor e accedere al dark web non costituisce reato in Italia né nella maggior parte dei paesi del mondo, con l'eccezione di stati come Cina, Russia, Iran e Turchia, dove è la rete Tor stessa a essere limitata o vietata. Quello che resta illecito sono le attività specifiche eventualmente compiute una volta dentro: acquistare beni o servizi illegali, accedere o diffondere contenuti proibiti, commettere frodi o accessi abusivi a sistemi informatici — esattamente gli stessi reati che restano tali sul resto di internet, non regole nuove create dal contesto. "Ho trovato questo per caso" non è una difesa legale valida se, una volta trovato contenuto illegale, lo si scarica, conserva o ridistribuisce consapevolmente.

### La Polizia Può Rintracciarti?

Sì, e di solito senza violare Tor. Le indagini conosciute sfruttano gli errori: la propria email usata una volta di troppo, un indirizzo di consegna, un pagamento in Bitcoin, oppure un sito gestito di nascosto dalla polizia, come Hansa. Aprire una pagina .onion legale non ti mette nei guai. Comprare, vendere o scaricare materiale illegale sì.

### Silk Road, il Mercato più Famoso

Silk Road è il caso che ha fatto conoscere il dark web a tutti. Ross Ulbricht lo aprì nel 2011 e vendeva soprattutto droga, pagata in Bitcoin. Nel 2013 le autorità americane chiusero il sito e lo arrestarono in una biblioteca pubblica della California. Nel 2015 fu condannato all'ergastolo e il 21 gennaio 2025 ha ricevuto la grazia dal presidente Trump. A tradirlo furono soprattutto le tracce lasciate fuori da Tor: nei primi messaggi sul progetto aveva usato un indirizzo email con il suo nome.

## Il Film «Unfriended: Dark Web» Racconta la Verità?

No, è un horror del 2018: un ragazzo prende un portatile che non è suo e finisce nel mirino di un gruppo criminale. Usa nomi e paure reali, ma le violenze in diretta a pagamento appartengono alle leggende spiegate sopra.

## FAQ

**Cos'è il dark web?** È la porzione di internet raggiungibile solo con software specifici come Tor, progettata per garantire anonimato sia a chi pubblica sia a chi naviga — una piccola parte del più ampio deep web (tutto ciò che i motori di ricerca non indicizzano).

**Qual è la differenza tra deep web e dark web?** Il deep web è tutto il contenuto non indicizzato da Google (email, database, intranet aziendali) ed è per la maggior parte assolutamente legale e quotidiano. Il dark web è una sua sottoparte specifica, accessibile solo con Tor o software simili e progettata per l'anonimato avanzato.

**Come si accede al dark web?** Scaricando Tor Browser dal sito ufficiale del Tor Project — l'unica fonte sicura — e navigando come con un browser normale verso indirizzi .onion.

**Usare Tor è legale in Italia?** Sì, con la stessa base giuridica di qualsiasi altro software: l'uso di Tor non rende di per sé illegale un'attività, quello che può diventare reato è il comportamento specifico tenuto, non lo strumento usato per tenerlo.

**Cosa si trova davvero nel dark web?** Un mix di servizi legittimi per privacy e libertà d'informazione (whistleblowing, specchi di testate censurate altrove) e mercati o forum dedicati ad attività illegali — la percezione mediatica enfatizza la seconda categoria più di quanto rifletta l'uso reale della rete.

**È pericoloso navigare nel dark web?** Il rischio principale non è legale ma pratico: malware distribuito tramite download, truffe su marketplace senza alcuna garanzia, e l'assenza totale di moderazione o controllo qualità su qualsiasi contenuto trovato.

**Serve una VPN per entrare nel dark web?** No, non è necessaria: Tor Browser da solo è già pensato per essere sicuro di default, e lo stesso Tor Project sconsiglia di abbinare una VPN a meno di saperla configurare correttamente insieme a Tor.

**Tor nasconde completamente l'identità?** No. Riduce moltissimo la tracciabilità del traffico, ma un login con account personali, dati inseriti in un form o un plugin del browser possono comunque identificarti — l'anonimato dipende anche dal comportamento, non solo dallo strumento.

**Si può usare Tor senza entrare nel dark web?** Sì. La maggior parte di chi usa Tor Browser lo fa per navigare in modo anonimo sul web normale, senza mai visitare un sito .onion — Tor e dark web non sono sinonimi.

**Google indicizza il dark web?** No. I siti .onion non fanno parte del sistema DNS tradizionale e non sono raggiungibili dai crawler dei motori di ricerca standard: servono motori dedicati che effettuano il proprio crawling dentro la rete Tor.

**Le Red Room esistono davvero?** Non ci sono prove pubbliche affidabili che dimostrino l'esistenza di una Red Room funzionante come la descrive la leggenda. La maggior parte dei casi documentati riconducibili a questo nome si è rivelata una truffa a scopo di estorsione.

**Qual è la differenza tra Tor e dark web?** Tor è il software e la rete usati per raggiungere il dark web in modo anonimo; il dark web è l'insieme dei contenuti e servizi raggiungibili tramite quella rete. Si può usare Tor senza mai toccare il dark web, ma non si può accedere al dark web senza un software come Tor.
