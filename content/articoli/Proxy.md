---
title: "Proxy: Cos'è, Come si Imposta e Come lo Usano gli Hacker"
slug: proxy
description: Cos'è un proxy, come si imposta su Windows, Android e iPhone e perché tra quelli gratis ne ha funzionato solo il 34,5%. Poi SOCKS5 e pivoting, con prove.
image: /proxy.webp
draft: false
date: 2027-01-01T12:00:00.000Z
lastmod: 2027-01-01T12:00:00.000Z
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
---
Un **proxy** è un computer che sta in mezzo fra te e Internet: tu mandi la richiesta a lui, lui la gira al sito e ti riporta la risposta. Il sito vede l'indirizzo IP del proxy, non il tuo. **Non è una VPN**: di solito vale per un solo programma e non cifra da solo il traffico, e chi lo gestisce vede almeno quali siti apri. Qui trovi come si imposta, quanto rischi con quelli gratis e come un proxy si usa per attaccare: Burp, SOCKS, pivoting e furto di sessioni.

## Proxy: significato e a cosa serve

In inglese «proxy» vuol dire **delegato**, chi agisce al posto tuo. In informatica un server proxy fa proprio questo: parla con il sito per conto tuo. La parola si usa anche fuori dai computer: una «guerra per procura» è una proxy war, e in statistica un indicatore proxy è un dato che ne sostituisce uno difficile da misurare.

![Una richiesta che passa da un proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IFByb3h5IHwgU2l0byZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBWb2dsaW8gbGEgcGFnaW5hIGRlbCBzaXRvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IExhIGNoaWVkZSBjb24gaWwgc3VvIGluZGlyaXp6byBJUCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBSaXNwb25kZSBhbCBwcm94eSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBUaSBjb25zZWduYSBsYSBwYWdpbmEmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjU4LjY3NjkiIHk9Ijg5IiB3aWR0aD0iMjYzLjk4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gVm9nbGlvIGxhIHBhZ2luYSBkZWwgc2l0bzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjI3NiIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjEwLjM4IiB5PSIxNjIiIHdpZHRoPSIzMTcuOTA4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gTGEgY2hpZWRlIGNvbiBpbCBzdW8gaW5kaXJpenpvPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+SVA8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNCIgeDI9IjQ1NC42NjciIHkyPSIyMzQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI2Mi45NTkiIHk9IjI1OCIgd2lkdGg9IjIxMi43NDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSaXNwb25kZSBhbCBwcm94eTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwNyIgeDI9IjI4NCIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNjcuNzI5MSIgeT0iMzMxIiB3aWR0aD0iMjQ1Ljg3NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFRpIGNvbnNlZ25hIGxhIHBhZ2luYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgwIiB4Mj0iMTA1LjMzMyIgeTI9IjM4MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlByb3h5PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2l0bzwvdGV4dD4KPC9zdmc+Cg==)

Si usa per motivi molto diversi:

- **Azienda e scuola:** bloccare siti, registrare la navigazione, controllare i file scaricati.
- **Posizione:** vedere un sito come appare da un altro Paese.
- **Velocità:** tenere una copia delle pagine richieste spesso (cache).
- **Siti web:** stare davanti ai server, dividere le visite e gestire HTTPS.
- **Test di sicurezza:** fermare una richiesta, cambiarla e guardare come reagisce l'applicazione.
- **Attacco:** nascondere da dove si arriva o entrare in una rete interna passando da un computer già compromesso.

### Che cosa vede chi gestisce il proxy

| Traffico | Che cosa vede il proxy |
| --- | --- |
| Sito in HTTP | Tutto: pagine, moduli, cookie, password. Può anche modificare la risposta |
| Sito in HTTPS | Nome del sito, orari e quantità di dati. Non il contenuto |
| HTTPS con un suo certificato installato sul tuo dispositivo | Di nuovo tutto, come nel primo caso |

L'ultima riga è la più importante. Se un servizio ti chiede di installare un **certificato** per usare il suo proxy, gli stai dando il potere di aprire il traffico cifrato. È normale su un computer aziendale gestito o in un laboratorio. Non lo è per un servizio gratuito.

## Tipi di server proxy

| Tipo | Dove sta | A cosa serve |
| --- | --- | --- |
| **Forward proxy** | Davanti a chi naviga | È il proxy classico: esce su Internet per conto degli utenti |
| **Reverse proxy** | Davanti ai server | Riceve le visite e le smista ai server che stanno dietro |
| **Proxy trasparente** | Sulla rete | Intercetta il traffico senza che tu abbia configurato niente |
| **Proxy web** | In una pagina | Scrivi un indirizzo nella pagina e il sito si apre lì dentro |
| **Proxy SOCKS5** | In un programma o su un server | Trasporta connessioni di ogni tipo, non solo pagine web |
| **Proxy residenziale** | Nelle case | Esce dalla linea di un utente normale, così sembra un visitatore qualsiasi |
| **Proxy da datacenter** | In un server affittato | Veloce ed economico, ma il suo indirizzo si riconosce facilmente |

I venditori parlano anche di proxy «anonimi» e «ad alto anonimato» (elite). La differenza sta nelle intestazioni, le righe che accompagnano la richiesta. Un proxy può dichiararsi con `Via` e scrivere il tuo indirizzo in `X-Forwarded-For`. Uno anonimo non scrive il tuo indirizzo, uno elite non scrive nemmeno di essere un proxy. Resta comunque lui a conoscerti.

### HTTP o SOCKS5: quale scegliere

Un **proxy HTTP** capisce il web. Per un sito HTTPS riceve il comando `CONNECT` e apre un tubo verso il server. Un **proxy SOCKS5** non guarda che cosa trasporta: va bene per browser, SSH, posta, scansioni. Nessuno dei due cifra il tratto fra te e il proxy, se non lo fa già il programma che usi.

Con SOCKS5 c'è un dettaglio che tradisce molti: **chi traduce il nome del sito in indirizzo**. Con `curl` si vede bene.

```bash
# Il nome viene risolto dal tuo computer: chi gestisce il tuo DNS lo vede
curl --socks5 127.0.0.1:1080 http://intranet.example/
# Il nome viene risolto dal proxy: dal tuo computer non esce
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

Nella nostra prova con un nome inesistente il primo comando si è fermato subito, senza toccare il proxy. Con il secondo l'errore è comparso sul server dall'altra parte. In Firefox la stessa scelta è la casella **Utilizza proxy per DNS con SOCKS v5**.

## Proxy, VPN e Tor: le differenze

| Domanda | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| Che cosa passa di lì? | Di solito un programma | Tutto il dispositivo | Il browser Tor o i programmi configurati |
| Cifra il tratto fino al server? | Non da solo | Sì | Sì, a strati |
| Chi sa chi sei e dove vai? | Il gestore del proxy | Il gestore della VPN | Nessun nodo da solo |
| Velocità | Alta, se il server è buono | Alta | Bassa |
| Quando sceglierlo | Un test, un'app, una rete aziendale | Wi-Fi pubblico, accesso al lavoro | Anonimato verso il sito |

Scegli il **proxy** se ti serve far uscire un solo programma da un altro indirizzo. Scegli una [VPN](/articoli/vpn/) se vuoi proteggere tutto il traffico su una rete di cui non ti fidi. Scegli **Tor** se nessuno, nemmeno chi gestisce il servizio, deve collegarti al sito: come funziona è spiegato nella guida al [dark web](/articoli/dark-web/).

Nessuno dei tre ti nasconde se entri con il tuo account. Cookie, accessi e caratteristiche del browser ti riconoscono anche quando l'indirizzo IP è cambiato.

## Proxy web gratis: come funziona e che rischi ci sono

Un **proxy web** (proxy site, proxy online) è una pagina con una casella: scrivi l'indirizzo e il sito si apre dentro. Non installi niente, e per vedere una pagina pubblica da un altro Paese può bastare. I limiti arrivano presto: video che non partono, accessi che falliscono, controlli «non sono un robot» continui.

Il rischio è come funziona: la pagina la scarica e la riscrive **lui**, poi la manda a te. Quindi può leggere anche quello che scrivi nei moduli di un sito HTTPS, perché la connessione cifrata finisce sul suo server.

Le liste di **free proxy** sono un'altra cosa: indirizzi e porte da inserire nelle impostazioni. Un gruppo di ricercatori li ha provati ogni giorno per 30 mesi. Su oltre 640.600 proxy gratuiti raccolti da 11 elenchi:

- solo il **34,5%** ha funzionato almeno una volta;
- **16.923** modificavano il contenuto delle pagine;
- **42.206** sembravano girare su router MikroTik, cioè apparecchi che forse il proprietario non sa di condividere.

**Qual è il miglior proxy gratis?** Uno gestito da te, per esempio su un server tuo con `ssh -D`, oppure il piano gratuito di un fornitore che ha un nome, una sede e un'informativa chiara. Mai un indirizzo anonimo preso da una lista. Se devi proprio usarne uno, fallo senza entrare in nessun account, solo su siti HTTPS, senza installare certificati o programmi. Se il browser avvisa che il certificato non è valido, chiudi.

### Proxy residenziali: quando l'uscita è casa di qualcuno

Un **proxy residenziale** vende l'indirizzo di linee domestiche. Alcune persone accettano in cambio di pochi soldi. Molte non lo sanno: il codice arriva dentro app gratuite, VPN gratuite o box TV già infetti quando li compri.

Nel gennaio 2026 Google ha colpito una di queste reti, **IPIDEA**, e ha contato oltre 600 app Android con il suo codice dentro. Per chi si ritrova in una rete simile il danno è concreto: le azioni di uno sconosciuto partono dal suo indirizzo, e il suo dispositivo diventa una porta verso la rete di casa.

Diffida delle app che pagano per la «banda inutilizzata» e dei box che promettono tutto lo streaming gratis.

### Un proxy apre i siti bloccati?

A volte sì, se il blocco guarda solo l'indirizzo o il DNS. Spesso no: piattaforme video, giochi e servizi di streaming riconoscono gli indirizzi dei proxy e li rifiutano. Su una rete scolastica o aziendale, aggirare il filtro può violare il regolamento. E un contenuto illegale resta illegale anche visto da un proxy.

## Come impostare un proxy

Ti servono due dati: **indirizzo** (o nome) e **porta**, per esempio `proxy.example` e `8080`. Te li dà l'amministratore della rete o il servizio. Se invece hai un indirizzo che finisce con `.pac`, è uno script che sceglie il proxy da solo: va nella voce della configurazione automatica.

### Proxy su Windows

1. Apri **Impostazioni**, **Rete e Internet**, **Proxy**.
2. In **Configurazione manuale del proxy**, accanto a **Usa un server proxy**, scegli **Configura**.
3. Accendi l'interruttore, scrivi indirizzo e porta, poi **Salva**.
4. Se ci sono siti da aprire senza proxy, mettili nelle eccezioni separati da un punto e virgola.

Le connessioni VPN hanno un'impostazione proxy a parte, come dice la [guida di Microsoft](https://support.microsoft.com/it-it/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1). Dal terminale controlli così:

```powershell
# Proxy dell'utente: ProxyEnable a 0 vuol dire spento
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Indirizzo e porta scritti nelle impostazioni
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy dei programmi che usano WinHTTP, che è un'impostazione diversa
netsh winhttp show proxy
```

### Proxy su Android

1. Apri **Impostazioni**, **Rete e Internet**, **Internet**.
2. Tocca la rete Wi-Fi a cui sei collegato: si aprono i **Dettagli rete**. Poi scegli **Modifica**.
3. Apri le **Opzioni avanzate**, trova **Proxy** e scegli **Manuale**.
4. Compila **Nome host proxy** e **Porta proxy**, poi salva.

Sono i nomi di Android senza personalizzazioni: la tua marca può averli cambiati, e allora cerca «proxy» nelle impostazioni. È Android stesso ad avvisare che il proxy lo usa il browser e che **altre app potrebbero ignorarlo**.

### Proxy su iPhone

1. Apri **Impostazioni**, **Wi-Fi**.
2. Tocca la **(i)** accanto alla rete a cui sei collegato.
3. Scorri fino alla voce per configurare il proxy e passa alla modalità manuale.
4. Scrivi server e porta, poi salva.

Anche qui vale solo per quella rete. Con i dati mobili il proxy non viene usato.

### Proxy nel browser e sul Mac

**Chrome** segue di norma il proxy del sistema. **Firefox** può averne uno suo: nelle impostazioni, pannello **Generale**, cerca la parte sulla rete e scegli **Configurazione manuale dei proxy**. Per questo è comodo nei test, perché il resto del computer continua a uscire normalmente.

Sul **Mac** apri **Impostazioni di Sistema**, **Rete**, scegli il servizio, poi **Dettagli** e **Proxy**.

Chrome accetta anche un proxy all'avvio, utile per un profilo separato:

```bash
# Un profilo a parte che esce da un proxy SOCKS5 locale
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy da terminale su Linux

```bash
# Un solo comando
curl -x http://proxy.example:8080 http://example.com/
# Tutti i programmi di questa finestra che leggono queste variabili
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Indirizzi da raggiungere senza proxy
export no_proxy=localhost,127.0.0.1
# Spegne tutto
unset http_proxy https_proxy no_proxy
```

Se `curl` sembra ignorare il proxy che gli hai dato, guarda `no_proxy`: nella nostra prova un indirizzo compreso in quella lista è andato diretto anche con il proxy scritto nel comando. `curl --noproxy ''` annulla la lista.

### Come togliere il proxy e quando preoccuparsi

Torna nella stessa schermata e spegni l'interruttore, oppure scegli **Nessuno** su Android. Su iPhone spegni il proxy dalla stessa voce in cui l'hai acceso; in Firefox scegli **Nessun proxy**. Se il browser dice che non riesce a connettersi al server proxy, di solito c'è un indirizzo vecchio rimasto nelle impostazioni.

Se a casa trovi un proxy che **non hai messo tu**, prendilo sul serio. Alcuni malware ne impostano uno per far passare la navigazione da un loro programma. Spegnilo, controlla i programmi e le estensioni installate da poco, fai una scansione e guarda se è comparso un certificato che non conosci. Se si riaccende da solo, qualcosa lo sta rimettendo. Su un computer dell'azienda invece è normale: chiedi prima di toccarlo.

## Proxy di intercettazione: Burp Suite e mitmproxy

Da qui in poi si lavora solo su sistemi tuoi o con un permesso scritto. Le uscite che vedi vengono da un nostro laboratorio isolato, con le versioni indicate dove conta.

Un **proxy di intercettazione** sta fra il tuo browser e l'applicazione che stai testando. Ferma ogni richiesta, te la mostra in chiaro e ti lascia cambiarla prima che parta. È il modo più veloce per vedere che un controllo fatto solo nella pagina non protegge niente: basta cambiare il prezzo, l'identificativo o il ruolo dopo che il browser ha già dato l'assenso.

- [Burp Suite](/articoli/burp-suite/) ascolta su `127.0.0.1:8080` e ha l'interfaccia più completa per le applicazioni web.
- [OWASP ZAP](/articoli/owasp-zap/) è gratuito e libero.
- [mitmproxy](/articoli/mitmproxy/) lavora da terminale e si comanda con script Python.

```bash
# Proxy normale sulla porta 8080, che stampa le richieste
mitmdump -p 8080
# Salva tutto il traffico in un file da riaprire dopo
mitmdump -p 8080 -w traffic.mitm
# Sta davanti a un server solo, senza configurare il client
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Cattura un solo programma dello stesso computer
mitmproxy --mode local:curl
```

### Perché HTTPS dà errore e come si risolve

Per leggere HTTPS il proxy crea al volo un certificato falso per ogni sito. Il client lo rifiuta finché non si fida dell'autorità che lo ha firmato. Con `curl` e mitmproxy 12.3.2 abbiamo visto questo:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

E nella finestra del proxy la stessa cosa vista dall'altra parte:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

Indicando il certificato del proxy la richiesta passa, e chi emette il certificato del sito diventa mitmproxy:

```bash
# Si fida del certificato di mitmproxy solo per questo comando
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

Su un telefono di prova imposti il proxy del Wi-Fi e apri `mitm.it` per scaricare il certificato. Su iPhone va anche attivata la fiducia completa in **Impostazioni**, **Generali**, **Info**, **Attendibilità certificati**. Tutti i passaggi sono nella [documentazione di mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

Se il browser funziona e un'app no, i motivi tipici sono tre: l'app ignora il proxy, non si fida dei certificati aggiunti dall'utente, oppure usa il **certificate pinning** (accetta solo un certificato scelto in anticipo). Un'app che si rifiuta di parlare con il tuo proxy, in quel punto, è fatta bene.

> Togli il certificato di prova quando hai finito. Chi ruba la chiave privata di quel proxy può fingersi qualsiasi sito davanti al tuo dispositivo.

## Proxy SOCKS e pivoting: entrare in una rete interna

Il **pivoting** è usare un computer compromesso come passaggio verso una rete che da fuori non raggiungi. Nel nostro laboratorio ci sono tre macchine:

| Macchina | Indirizzo | Che cosa raggiunge |
| --- | --- | --- |
| Attaccante | `10.10.14.5` | Solo il pivot |
| Pivot | `10.10.14.20` e `172.16.5.1` | Tutte e due le reti |
| Server interno | `172.16.5.10` | Solo la rete interna |

Dall'attaccante il server interno non risponde. Ogni tecnica qui sotto lo rende raggiungibile.

![Un proxy SOCKS attraverso il pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2NhbnRlIHwgUGl2b3QgfCBTZXJ2ZXIgaW50ZXJubyZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEFwcmUgaWwgdHVubmVsIGUgdW4gcHJveHkgU09DS1MgbG9jYWxlJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAyIHwgQ2hpZWRlIGxhIHBhZ2luYSBkZWwgc2VydmVyIGludGVybm8mcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBTaSBjb2xsZWdhIGRhbGxhIHJldGUgaW50ZXJuYSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBSaXNwb25kZSBhbCBwaXZvdCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBMYSByaXNwb3N0YSB0b3JuYSBuZWwgdHVubmVsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2MCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU0OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1My42NjkzIiB5PSIxMTQiIHdpZHRoPSIyNzMuOTk1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQXByZSBpbCB0dW5uZWwgZSB1biBwcm94eTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlNPQ0tTIGxvY2FsZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNzUuNjI1NyIgeT0iMjEwIiB3aWR0aD0iMjMwLjA4MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIENoaWVkZSBsYSBwYWdpbmEgZGVsPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+c2VydmVyIGludGVybm88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyODIiIHgyPSIyNzYiIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI1My45MDciIHk9IjMwNiIgd2lkdGg9IjIzMC44NTIiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBTaSBjb2xsZWdhIGRhbGxhIHJldGU8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5pbnRlcm5hPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzNzgiIHgyPSI0NTQuNjY3IiB5Mj0iMzc4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNjcuOTY3IiB5PSI0MDIiIHdpZHRoPSIyMDIuNzMzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmlzcG9uZGUgYWwgcGl2b3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0NTEiIHgyPSIyODQiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjM5Ljk5NDciIHk9IjQ3NSIgd2lkdGg9IjMwMS4zNDQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDk3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBMYSByaXNwb3N0YSB0b3JuYSBuZWwgdHVubmVsPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1MjQiIHgyPSIxMDUuMzMzIiB5Mj0iNTI0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+QXR0YWNjYW50ZTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBpdm90PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2VydmVyPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPmludGVybm88L3RleHQ+Cjwvc3ZnPgo=)

### ssh -D: un proxy SOCKS con quello che c'è già

Se hai un accesso [SSH](/articoli/ssh/) al pivot non devi caricare niente.

```bash
# Proxy SOCKS sulla porta 1080 del tuo computer, senza aprire una shell
ssh -D 1080 -N -f james@10.10.14.20
# Prova: la pagina interna arriva attraverso il pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` crea il proxy, `-N` non esegue comandi, `-f` manda SSH in secondo piano. Se invece trovi un SOCKS già aperto su una macchina, parti dalla guida alla [porta 1080](/articoli/porta-1080-socks-proxy/). Se il pivot può uscire ma tu non puoi entrare, si fa al contrario:

```bash
# Dal pivot: il proxy SOCKS si apre sulla macchina dell'attaccante
ssh -R 1080 -N -f james@10.10.14.5
```

Con la sola porta dopo `-R` SSH fa da SOCKS: la porta si apre da te, le connessioni partono dal pivot. Usa un account creato apposta: quel pivot ha in mano una chiave che entra da te.

### proxychains: far passare anche chi non conosce i proxy

[Proxychains](/articoli/proxychains/) intercetta le connessioni di un programma e le manda nel proxy. In fondo a `/etc/proxychains4.conf` metti il tuo e togli la riga di esempio:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Scansione completa di tre porte attraverso il pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

Dal nostro laboratorio, con proxychains 4.17 e Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Che cosa va storto di solito:

- **Scansione SYN (`-sS`)**: non passa. Costruisce i pacchetti a mano e salta il proxy. Da noi ha risposto `failed to determine route`. Usa `-sT`.
- **Ping e UDP**: proxychains trasporta solo TCP. Serve `-Pn`, altrimenti l'host sembra spento.
- **Porte chiuse o filtrate**: non fidarti della differenza, attraverso un proxy i due casi si confondono.
- **Programmi compilati in modo statico**, come molti scritti in Go: ignorano proxychains. Cerca la loro opzione per il proxy.
- **Lentezza**: scegli poche porte, oppure carica lo scanner sul pivot.

### chisel: un SOCKS dentro HTTP

[Chisel](/articoli/chisel/) è un solo programma che fa da client e da server. Il tunnel viaggia in una connessione web, utile quando dal pivot si esce solo verso porte da browser.

```bash
# Attaccante: aspetta il pivot e accetta tunnel al contrario
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: si collega fuori e apre un SOCKS sulla macchina dell'attaccante
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

Il server conferma con una riga che finisce in `R:127.0.0.1:1080=>socks: Listening`. Da quel momento curl e proxychains si usano come prima. Senza `--auth` chiunque trovi la tua porta può usare il server: mettilo sempre. Senza TLS la prima richiesta è leggibile in rete, e porta scritto `chisel-v3`.

### ligolo-ng: una rotta al posto del proxy

[Ligolo-ng](/articoli/ligolo-ng/) non usa SOCKS. Crea una scheda di rete virtuale sul tuo computer: la rete interna diventa una rotta, e i programmi funzionano senza proxychains.

```bash
# Attaccante: avvia il server con un certificato generato da lui
sudo ./proxy -selfcert
# Pivot: si collega, non servono permessi di amministratore
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

L'impronta del certificato la stampa il comando `certificate_fingerprint` nella console del server. Poi, sempre nella console:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

Nella nostra prova `nmap -sS` ha dato lo stesso risultato della scansione con proxychains, in meno tempo. Il server però deve creare la scheda di rete, quindi sul **tuo** computer servono i permessi di amministratore. All'avvio avvisa anche che il nome predefinito `ligolo` nel certificato è un indizio per chi difende.

### Quale usare

| Strumento | Da caricare sul pivot | Passa `nmap -sS`? | Quando conviene |
| --- | --- | --- | --- |
| `ssh -D` | Niente | No | Hai già una chiave o una password SSH |
| chisel | Un file | No | Si esce solo con traffico web |
| ligolo-ng | Un file | Sì | Rete grande, molti strumenti, test lungo |

Il metodo completo, con più salti uno dopo l'altro, è nella guida al [pivoting](/articoli/pivoting/).

## Trovare un proxy aperto

Un **proxy aperto** accetta richieste da chiunque. Se sta su una macchina con un piede nella rete interna, è un pivot già pronto: nessun exploit, basta chiedere. Le porte da guardare sono `3128` (Squid), `8080`, `8888` e `1080` (SOCKS).

```bash
# Cerca i proxy nella rete autorizzata
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Controlla se il proxy apre davvero un indirizzo interno
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# La stessa prova a mano
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

Nella nostra prova Nmap ha risposto `Potentially OPEN proxy`, e `curl` ha mostrato la pagina interna. Gli argomenti contano: senza, lo script prova a raggiungere un sito su Internet e può non accorgersi di un proxy che arriva solo all'interno.

Nel rapporto scrivi che cosa si raggiunge: pannelli, servizi in ascolto su `127.0.0.1` del proxy, indirizzi del cloud. È lo stesso danno di una [SSRF](/articoli/ssrf/) (un server convinto a fare richieste per te). Squid ha una guida sua: [porta 3128](/articoli/porta-3128-squid-proxy/).

## Reverse proxy: a cosa serve e come si abusa

Un **reverse proxy** sta davanti ai server di un sito. Nginx, HAProxy, Traefik e le reti come Cloudflare fanno questo lavoro: ricevono la visita, gestiscono HTTPS e passano la richiesta all'applicazione. **Nginx Proxy Manager** è un pannello che permette di farlo dal browser, molto usato nei server di casa.

Il problema nasce quando proxy e applicazione **non capiscono la stessa cosa**.

### X-Forwarded-For: fingersi un altro indirizzo

L'applicazione dietro al proxy vede sempre l'indirizzo del proxy. Quello vero arriva scritto in un'intestazione, che però può mandare anche il visitatore.

```bash
# Il visitatore dichiara un indirizzo inventato
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Con la configurazione più copiata di Nginx, `$proxy_add_x_forwarded_for`, nella nostra prova l'applicazione ha ricevuto questo:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

Il valore falso è il **primo**, quello vero l'ultimo. Un'applicazione che legge il primo si lascia ingannare: salta limiti di tentativi, liste di indirizzi ammessi e registri. Prova con `127.0.0.1` su un pannello che risponde solo in locale.

Si corregge così: il primo proxy della catena **sovrascrive** l'intestazione, e l'applicazione si fida solo dei proxy che conosce.

```nginx
# Butta via quello che ha scritto il visitatore
proxy_set_header X-Forwarded-For $remote_addr;
```

### Una barra dimenticata in proxy_pass

```nginx
# Sbagliato: manca la barra dopo /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

Nella nostra prova, chiedendo `/api../admin`, il server dietro ha ricevuto `/v1/../admin`. Se l'applicazione risolve i due punti, si esce dalla cartella pubblicata e si arriva a `/admin`. Con `location /api/` il trucco non funziona.

```bash
# --path-as-is impedisce a curl di sistemare il percorso da solo
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Quando invece proxy e server non sono d'accordo su **dove finisce** una richiesta si arriva all'[HTTP request smuggling](/articoli/http-request-smuggling/). E se scopri l'indirizzo vero del server, magari da un vecchio record DNS, provi a parlargli senza passare dal proxy e dalle sue protezioni. Per questo il server deve accettare connessioni solo dal suo reverse proxy.

## Adversary-in-the-middle: il proxy che ruba la sessione

Nell'**adversary-in-the-middle** (AiTM) il sito falso non è una copia: è un reverse proxy davanti al sito **vero**. La vittima vede la pagina autentica, scrive la password e supera anche il secondo fattore. Il proxy tiene il cookie di sessione, cioè la prova che l'accesso è già avvenuto.

![Il furto della sessione con un reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYzMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaXR0aW1hIHwgU2l0byBkZWxsJiN4Mjc7YXR0YWNjYW50ZSB8IFNpdG8gdmVybyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBcHJlIGlsIGxpbmsgZSBzY3JpdmUgbGEgcGFzc3dvcmQmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBHaXJhIGxhIHBhc3N3b3JkIGFsIHNpdG8gdmVybyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBDaGllZGUgaWwgc2Vjb25kbyBmYXR0b3JlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEluc2VyaXNjZSBpbCBjb2RpY2UmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBHaXJhIGlsIGNvZGljZSZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IElsIGNvb2tpZSBkaSBzZXNzaW9uZSByZXN0YSBhbGwmI3gyNzthdHRhY2NhbnRlJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjYzMyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjYyMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2NC4wNjk3IiB5PSIxMTQiIHdpZHRoPSIyNTMuMTk0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQXByZSBpbCBsaW5rIGUgc2NyaXZlIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+cGFzc3dvcmQ8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzNC44NCIgeT0iMjEwIiB3aWR0aD0iMjY4Ljk4NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIEdpcmEgbGEgcGFzc3dvcmQgYWwgc2l0bzwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnZlcm88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjQ1NC42NjciIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIzMi4zMzYiIHk9IjMwNiIgd2lkdGg9IjI3My45OTUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBDaGllZGUgaWwgc2Vjb25kbyBmYXR0b3JlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzU1IiB4Mj0iMjg0IiB5Mj0iMzU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI4Mi41NTkzIiB5PSIzNzkiIHdpZHRoPSIyMTYuMjE1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSW5zZXJpc2NlIGlsIGNvZGljZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQyOCIgeDI9IjI3NiIgeTI9IjQyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjg0LjE0NSIgeT0iNDUyIiB3aWR0aD0iMTcwLjM3NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIEdpcmEgaWwgY29kaWNlPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1MDEiIHgyPSI0NTQuNjY3IiB5Mj0iNTAxIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMjUuNTk1IiB5PSI1MjUiIHdpZHRoPSIyODcuNDc3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU0NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Ni4gSWwgY29va2llIGRpIHNlc3Npb25lIHJlc3RhPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU3MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+YWxsJ2F0dGFjY2FudGU8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1OTciIHgyPSIyODQiIHkyPSI1OTciIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5WaXR0aW1hPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TaXRvPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+ZGVsbCdhdHRhY2NhbnRlPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdG8gdmVybzwvdGV4dD4KPC9zdmc+Cg==)

Microsoft ha descritto una campagna di questo tipo contro più di 10.000 organizzazioni, fatta con Evilginx2. Con il cookie rubato gli attaccanti entravano nella posta senza rifare l'accesso e si inserivano nelle conversazioni sui pagamenti.

Il punto debole è uno: **l'indirizzo nella barra non è quello giusto**. Il lucchetto non aiuta, perché anche il proxy ha un certificato valido. Codici SMS e app con i numeri non bastano. Una [passkey](/articoli/passkey/) o una chiave fisica sì, perché risponde solo al dominio per cui è nata.

In un test autorizzato si concordano prima destinatari, durata e fine delle sessioni raccolte. Come si prepara è nella guida a [Evilginx](/articoli/evilginx3-aitm-mfa-bypass/).

## Come scoprire un proxy o un tunnel nella rete

| Segnale | Che cosa può essere | Dove guardare |
| --- | --- | --- |
| `sshd` che apre connessioni verso molti host interni | `ssh -D` | Connessioni del server, registro di SSH |
| Una connessione web che resta aperta per ore | chisel o simili | Registri del proxy aziendale e del firewall |
| `chisel-v3` in una richiesta con `Upgrade: websocket` | chisel senza TLS | IDS, cattura di rete |
| Certificato con nome `ligolo`, porta `11601` | ligolo-ng con i valori predefiniti | Registri TLS |
| Un solo server che prova tante porte interne | Scansione attraverso un pivot | Firewall interno |
| Accesso riuscito da un posto o un provider nuovo, poi regole strane nella posta | Cookie rubato con AiTM | Registri degli accessi, posta |

Nomi e porte si cambiano in un minuto. Regge meglio guardare il **comportamento**: un server che non ha motivo di parlare con i computer interni e inizia a farlo.

### Vedere un tunnel SSH dal pivot

```bash
# Connessioni aperte con il programma che le usa
sudo ss -tnp state established
# Tentativi di inoltro falliti o rifiutati da SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

Nella nostra prova, con il proxy in uso, sul pivot si vedeva lo **stesso processo** `sshd` con due connessioni: una dall'attaccante e una verso il server interno.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Dopo la scansione, nel registro del nostro pivot c'erano anche le porte chiuse:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Chiudere la strada

1. Dove gli inoltri SSH non servono, metti `AllowTcpForwarding no` in `sshd_config`. Nella nostra prova il proxy si apriva ancora sul computer dell'attaccante, ma ogni richiesta veniva rifiutata e scritta nel registro. Chi ha una shell può comunque caricare altro: è un ostacolo, non un muro.
2. **Limita le uscite.** Un server deve raggiungere solo gli indirizzi che gli servono. Chisel e ligolo-ng partono da dentro verso fuori.
3. **Separa le reti**, così un pivot non vede tutto.
4. Sul proxy aziendale chiedi l'autenticazione e vieta le destinazioni interne e `127.0.0.1`.
5. Contro l'AiTM usa passkey o chiavi fisiche e accetta gli accessi solo da dispositivi gestiti. Se un account è caduto, **revoca le sessioni**: cambiare password può non bastare.

## Domande frequenti sui proxy

### È meglio tenere il proxy attivo o disattivato?

A casa, disattivato: se non ne hai uno da usare non ti manca niente. In azienda lascia quello impostato dall'amministratore. L'opzione di Windows che **rileva automaticamente** le impostazioni è un'altra cosa e non vuol dire che stai usando un proxy.

### Usare un proxy è legale?

Il proxy è uno strumento di rete normale: Windows ha perfino una schermata per impostarlo. Conta che cosa ci fai: entrare in un sistema senza permesso resta un reato anche passando da dieci proxy. Per un caso concreto chiedi a un avvocato. Il gestore può avere registri che portano a te.

### Come faccio a sapere se sto usando un proxy?

Guarda le impostazioni di rete del dispositivo e quelle di Firefox, che possono essere diverse. Poi confronta il tuo indirizzo IP pubblico su un sito che lo mostra, con il browser e con il telefono sui dati mobili. Un proxy trasparente non compare nelle impostazioni: un indizio è il certificato di un sito famoso emesso dalla tua azienda invece che da un'autorità pubblica.

## Fonti

- [MDN: proxy server e tunnel](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: usare un server proxy in Windows, con le pagine ufficiali degli altri sistemi](https://support.microsoft.com/it-it/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: certificati, modalità e opzioni](https://docs.mitmproxy.org/stable/concepts/certificates/)
