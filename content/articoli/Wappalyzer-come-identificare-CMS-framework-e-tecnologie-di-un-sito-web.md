---
title: "Wappalyzer: cos'è, come si usa e cosa fare dopo"
slug: wappalyzer
description: Wappalyzer scopre con quali tecnologie è fatto un sito. Come installarlo su Chrome e Firefox, usarlo da terminale e passare dal risultato alla falla da provare.
image: /wappalyzer.webp
draft: false
date: 2026-04-01T00:00:00.000Z
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
lastmod: 2027-01-01T00:00:00.000Z
---
Wappalyzer è un'estensione gratuita che mostra le tecnologie di un sito: CMS, server, librerie. Qui impari a usarla nel browser e da terminale, a riconoscere i risultati sbagliati e a scegliere il controllo giusto per ogni tecnologia trovata.

## Cos'è Wappalyzer e a cosa serve

**Wappalyzer** è un'estensione gratuita per il browser che ti dice **con che cosa è fatto un sito**. Apri una pagina, premi l'icona e leggi il CMS (il programma che gestisce i contenuti, come WordPress), il server web, le librerie JavaScript e gli strumenti di statistica.

Lo usano sviluppatori, agenzie e chi fa sicurezza. In un penetration test è uno dei primi passi: se sai che cosa c'è sotto, sai quali falle cercare. Questa fase si chiama **fingerprinting**, cioè prendere l'impronta del sito.

## Come installare Wappalyzer su Chrome, Firefox e telefono

| Dove lo usi | Come si installa |
| --- | --- |
| Chrome, Brave e Opera | Dal Chrome Web Store |
| Firefox | Dai componenti aggiuntivi di Mozilla |
| Edge | Dallo store di Edge |
| Android | Con Firefox, dai suoi componenti aggiuntivi: Chrome per Android non accetta estensioni |
| Safari, iPhone e iPad | Dall'App Store, con l'app Wappalyzer |

Parti dalla [pagina ufficiale delle app](https://www.wappalyzer.com/apps/): ti porta allo store giusto ed eviti le copie. Non serve registrarsi.

### Come usare Wappalyzer

1. Apri il sito che vuoi controllare e aspetta che finisca di caricarsi.
2. Premi l'icona di Wappalyzer. Se non la vedi, cercala nel menu a forma di puzzle e fissala alla barra.
3. Leggi le tecnologie, divise per categoria. Accanto ad alcune c'è la versione.
4. Apri altre pagine: login, carrello e area clienti possono usare programmi diversi dalla home.

L'ultimo passo è quello che quasi tutti saltano. Un blog in WordPress e un negozio su un altro programma possono stare sotto lo stesso nome.

## Wappalyzer è gratis? Piani e prezzi

Sì, l'estensione è gratuita e non scade. Paghi solo se vuoi dati sulle aziende o grandi quantità di siti.

| Piano | Prezzo | Che cosa aggiunge |
| --- | --- | --- |
| Gratis | 0 $ | Estensione e ricerche singole. Con un conto gratuito vedi anche lo storico di 12 mesi |
| Plus | 15 $ al mese, pagamento annuale | Contatti e dati dell'azienda |
| Pro | 200 $ al mese | Elenchi di siti per chi vende |
| Business | 375 $ al mese | Più volumi e più persone |
| API | Da 49 $ per 500 crediti | Ricerche fatte da un programma |

Per un penetration test basta la versione gratuita insieme agli strumenti da terminale che trovi sotto.

## Wappalyzer è sicuro? Quali dati invia

L'analisi avviene **dentro il tuo browser**. Se la condivisione è attiva, però, l'estensione manda ogni tanto a Wappalyzer il **nome del sito** e le **tecnologie trovate**. Non invia il contenuto delle pagine né l'indirizzo completo. Lo dice la [sua informativa](https://www.wappalyzer.com/privacy/), che prevede anche la vendita di questi dati.

> Stai lavorando sul sito riservato di un cliente? Prima spegni la condivisione nelle impostazioni dell'estensione. Altrimenti il nome di un server interno può finire fuori.

## Come fa Wappalyzer a riconoscere le tecnologie

Ogni programma lascia tracce. Wappalyzer le confronta con un catalogo di impronte: intestazioni del server, cookie, nomi dei file, scritte nel codice della pagina.

![Dalle tracce della pagina alla prossima prova](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IFdhcHBhbHl6ZXIgfCBTaXRvJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEFwcmkgbGEgcGFnaW5hJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IEludGVzdGF6aW9uaSwgY29va2llLCBmaWxlJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFdvcmRQcmVzcywgbmdpbngsIFBIUCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBDb250cm9sbGkgbWlyYXRpJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxOTIuMzA4IiB5PSI4OSIgd2lkdGg9IjE3NS4zODQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEFwcmkgbGEgcGFnaW5hPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iNDU0LjY2NyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM4LjQ5OSIgeT0iMTYyIiB3aWR0aD0iMjYxLjY2OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEludGVzdGF6aW9uaSwgY29va2llLCBmaWxlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjExIiB4Mj0iMjg0IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Ny43MTM5IiB5PSIyMzUiIHdpZHRoPSIyNjUuOTA2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gV29yZFByZXNzLCBuZ2lueCwgUEhQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODQiIHgyPSIxMDUuMzMzIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxODYuMTQ1IiB5PSIzMDgiIHdpZHRoPSIxODcuNzEiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbnRyb2xsaSBtaXJhdGk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTciIHgyPSI0NTQuNjY3IiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5UdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2FwcGFseXplcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdG88L3RleHQ+Cjwvc3ZnPgo=)

Molte le puoi riconoscere anche da solo:

| Traccia | Che cosa indica |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, cioè Node.js |
| Percorso `/wp-json/` | WordPress |
| Percorso `/_next/static/` | Next.js |
| Percorso `/administrator/` | Joomla |

### Controllare a mano con curl

Due comandi bastano per vedere le stesse prove che legge l'estensione:

```bash
# Intestazioni e cookie
curl -sI http://192.168.56.20
```

```bash
# Tracce di WordPress nel codice della pagina
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

Sul nostro sito di prova rispondono così:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## Quanto è affidabile: la prova con quattro strumenti

Abbiamo preparato una pagina che dichiara WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 e jQuery 3.6.4, **senza nessun database**. Poi l'abbiamo controllata con quattro strumenti.

| Strumento | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer da terminale | Senza versione | Senza versione | Indicato, ma non c'era |
| httpx | 7.4.33 | Senza versione | Indicato, ma non c'era |
| WhatWeb | 7.4.33 | 3.6.4 | Non indicato |
| curl a mano | 7.4.33 | 3.6.4 | Non indicato |

Il programma ha segnato **MySQL con fiducia 100**, ma nessuno lo aveva visto: lo deduce perché WordPress di solito lo usa. Nel report scrivi solo quello che hai verificato.

Anche la versione va presa con cautela. Un server può dichiararne una falsa, e alcune distribuzioni Linux correggono le falle senza cambiare il numero.

## Wappalyzer da terminale

Molte guide ti fanno installare il pacchetto `wappalyzer` da npm: **non è più supportato**. Oggi c'è [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), un progetto libero che usa le impronte dell'estensione:

```bash
# Installazione su Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Analisi veloce, senza aprire un browser
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Senza `--scan-type` parte il modo `full`: apre un browser nascosto, quindi è più lento ma vede anche le pagine costruite con JavaScript. Per tanti siti usa un file:

```bash
# Molti siti: un indirizzo per riga, risultato in CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Molte applicazioni mostrano il meglio solo dopo l'accesso. Con il cookie della tua sessione controlli anche quelle pagine:

```bash
# Pagina dietro login: usa il cookie della tua sessione
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer in un penetration test

L'estensione va bene per un sito. Con cento sottodomini serve [httpx](/articoli/httpx/), che usa lo stesso catalogo di Wappalyzer con l'opzione `-td`:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Insieme a [Subfinder](/articoli/subfinder/) passi dal nome di un dominio alla mappa di tutti i siti attivi:

```bash
# Dal dominio ai siti attivi, con le tecnologie di ognuno
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Ora interroga il file. Il primo comando isola i siti WordPress, il secondo conta le tecnologie:

```bash
# Solo i siti fatti con WordPress
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Elenco delle tecnologie, dalla più usata
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Guarda soprattutto **i casi unici**. Se novanta siti usano lo stesso programma e uno no, quello è spesso il server dimenticato, e quindi il meno aggiornato.

### Dalla tecnologia alla falla: che cosa provare

Il nome di una tecnologia vale poco se non porta a una prova. Questa tabella ti dà la prima mossa:

| Hai trovato | Prova subito | Che cosa puoi ottenere |
| --- | --- | --- |
| WordPress | WPScan su plugin e utenti | Plugin con falle note, nomi per il login |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Utente e password del database |
| Drupal prima di 7.58 o 8.5.1 | CVE-2018-7600 | Esecuzione di comandi |
| Spring Boot | `/actuator/env` e `/actuator/heapdump` | Configurazione e copia della memoria |
| Laravel | `/.env` | Password e chiave dell'applicazione |
| Next.js | CVE-2025-29927 | Pagine riservate senza login |
| GraphQL | Introspezione | Elenco di tipi e campi |
| Twig, Jinja2 e simili | [SSTI](/articoli/ssti-server-side-template-injection/) | Esecuzione di codice dal modello della pagina |
| JavaScript con file `.map` | Aprire i file `.map` | Codice originale, indirizzi nascosti |

Con [Nuclei](/articoli/nuclei/) puoi far scegliere i controlli alla tecnologia trovata, oppure limitarli tu:

```bash
# Nuclei sceglie i controlli in base alle tecnologie trovate
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Solo i controlli per WordPress, sulla lista di prima
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` tiene basso il numero di richieste al secondo: meno rischi di rallentare il sito.

### I comandi pronti per ogni tecnologia

**WordPress.** Cerca plugin vulnerabili (`vp`) e nomi utente (`u`):

```bash
# WordPress: plugin vulnerabili e nomi utente
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Se la risposta contiene `password`, la falla c'è:

```bash
# Joomla: configurazione leggibile senza password (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** La prima risposta elenca le pagine aperte, la seconda la configurazione:

```bash
# Spring Boot: variabili e pagine di controllo
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Un `200` con la password del database è già un risultato grave:

```bash
# Laravel: file con password e chiavi
curl -s http://192.168.56.20/.env
```

**Next.js.** Se la prima risposta ti manda al login e la seconda dà `200`, il controllo degli accessi si può saltare. Le versioni vecchie usano un valore diverso, quindi un esito negativo non chiude la questione:

```bash
# Next.js: confronta le due risposte (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Se ricevi l'elenco dei tipi, hai la mappa dell'API:

```bash
# GraphQL: chiede l'elenco dei tipi
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Usa questi comandi solo su sistemi tuoi o con un'autorizzazione scritta. Se trovi password vere, fermati, prendi la prova minima e avvisa il cliente.

## Alternative a Wappalyzer: BuiltWith, WhatRuns e WhatWeb

| Strumento | Come funziona | Quando sceglierlo |
| --- | --- | --- |
| **BuiltWith** | Sito web con ricerche e storico | Vedere che cosa usava un sito in passato |
| **WhatRuns** | Estensione per il browser | Una seconda opinione mentre navighi |
| [WhatWeb](/articoli/whatweb/) | Terminale, con prove più o meno insistenti | Leggere bene le versioni |
| **httpx** | Terminale, usa il catalogo di Wappalyzer | Controllare centinaia di siti |

La coppia migliore è **Wappalyzer mentre navighi e WhatWeb per confermare**: leggono tracce diverse e si correggono a vicenda.

## Wappalyzer non trova niente: perché succede

| Che cosa vedi | Causa probabile | Che cosa fare |
| --- | --- | --- |
| Solo Cloudflare o un'altra CDN | C'è un servizio davanti al server | Guarda i sottodomini: spesso uno risponde direttamente |
| Nessuna versione | Il sito la nasconde | Cerca `ver=` nel codice della pagina o confronta i file pubblici |
| Meno risultati che nel browser | La pagina nasce con JavaScript | Passa al modo `full` |
| L'icona resta vuota | La pagina era già aperta | Ricaricala |

## Come nascondere le tecnologie del tuo sito

Togli prima i numeri di versione, che sono il dato più comodo per chi attacca:

```bash
# nginx, dentro il blocco http
server_tokens off;
```

```bash
# PHP, nel file php.ini
expose_php = Off
```

```bash
# WordPress, nel file functions.php del tema figlio
remove_action('wp_head', 'wp_generator');
```

Poi controlla il risultato con i due comandi `curl` di prima. Ricorda però che **nascondere non è riparare**: un plugin vecchio resta attaccabile anche senza numero.

- **Aggiorna** programma, plugin e librerie, e togli quelli che non usi.
- **Chiudi** `/actuator`, `/.env` e i file `.map` dal server web.
- **Ferma il robot** di Wappalyzer con una regola per `WappalyzerBot` in robots.txt. Chi visita il sito con l'estensione vede comunque le tecnologie.
- **Tieni un elenco** di quello che usi: quando esce una falla sai subito se ti riguarda.

### Accorgersi di chi sta studiando il sito

Chi usa solo l'estensione sembra un visitatore normale: **nei log non lo distingui**. Si vede invece il passo dopo, quando partono le prove su molti indirizzi. Questo comando conta le pagine inesistenti richieste da ogni IP:

```bash
# Indirizzi che chiedono molte pagine inesistenti
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Un IP con centinaia di errori 404 in pochi minuti sta cercando qualcosa. Se fra le richieste vedi `/.env`, `/actuator/env` o `/wp-json/` su un sito che non li usa, è una scansione automatica.

## Domande frequenti

**Usare Wappalyzer è legale?** Sì: legge quello che il sito manda a qualunque visitatore. Le prove successive, come WPScan o Nuclei, richiedono invece un'autorizzazione.

**Il sito si accorge che uso Wappalyzer?** Dall'estensione no, perché lavora nel tuo browser. Gli strumenti da terminale mandano invece richieste che restano nei log.

**Wappalyzer trova le vulnerabilità?** No. Dice quali programmi ci sono. Sta a te cercare se quella versione ha falle note.

**Posso vedere che tema WordPress usa un sito?** Spesso sì. Nel codice della pagina il nome sta dopo `wp-content/themes/`.

## Fonti

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei e WPScan: dalla tecnologia ai controlli](https://github.com/projectdiscovery/nuclei)
- [NVD: falle legate alla tecnologia trovata](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
