---
title: "Deep Web: Cos'è, Come Entrare e Differenza col Dark Web"
slug: deep-web
description: "Deep web: cos'è, come entrare, quali motori di ricerca usare e che differenza c'è col dark web. Con le tecniche per trovare pagine nascoste e proteggerle."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2026-10-07T23:18:15.769Z
lastmod: 2027-01-01T00:00:00.000Z
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
---
Il **deep web** è tutto ciò che sta online ma che Google non mostra: la tua posta, l'home banking, le cartelle cliniche, gli archivi con ricerca interna. Ci entri ogni giorno con un browser normale, quasi sempre facendo login. Il **dark web** è un'altra cosa: una piccola parte nascosta apposta, che si apre solo con programmi come Tor. Qui trovi la differenza, come entrare nel deep web, quali motori di ricerca usare e come un hacker etico scopre le pagine che un'azienda credeva invisibili.

## Deep web: cos'è e cosa contiene

Un motore di ricerca lavora in tre passi: trova una pagina, la legge e la mette nel suo indice, cioè nell'elenco da cui pesca i risultati. Se uno dei tre passi non avviene, la pagina esiste ma non compare nelle ricerche. È nel deep web.

Succede per motivi molto normali:

| Perché resta fuori | Esempio |
| --- | --- |
| Serve un login | Email, home banking, area clienti, chat private |
| La pagina nasce solo dopo una ricerca | Orari dei treni, catalogo di una biblioteca |
| Serve un abbonamento | Articoli a pagamento, riviste scientifiche |
| Il sito chiede di non mostrarla | Pagine con la regola `noindex` |
| Nessuno l'ha mai collegata | Un file caricato e dimenticato sul server |

Le prime quattro righe sono scelte. L'ultima spesso è un errore, ed è quella che interessa a chi fa [OSINT](/articoli/maltego/) (ricerca di informazioni da fonti aperte) e penetration test.

> «Non si trova su Google» non vuol dire «è protetto». Se una pagina si apre senza login, chiunque ne conosca l'indirizzo può leggerla.

## Differenza tra surface web, deep web e dark web

| Aspetto | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| Che cos'è | Le pagine che trovi con Google | Le pagine fuori dall'indice | Una piccola parte nascosta apposta |
| Come si apre | Browser normale | Browser normale, di solito con login | Tor Browser o programmi simili |
| Indirizzi | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Esempio | Un giornale online | La tua casella di posta | Un forum raggiungibile solo con Tor |
| È legale? | Sì | Sì | Entrarci sì, comprare droga o dati rubati no |

Tutto il dark web è fuori da Google, quindi fa parte del deep web. Il contrario non vale: la tua posta è deep web, ma con il dark web non c'entra niente. Per la parte nascosta c'è la guida al [dark web](/articoli/dark-web/).

### È vero che il deep web è il 90% di Internet?

Nessuno lo sa. La cifra gira insieme alla foto dell'iceberg, e quasi tutte le stime risalgono a uno studio di Michael Bergman pubblicato nel 2001, quando il web era un altro mondo. Che la parte non indicizzata sia molto più grande è ragionevole. Un numero preciso e aggiornato, invece, non c'è.

## Come entrare nel deep web

Non esiste una porta d'ingresso. Dipende da che cosa cerchi:

1. Per i tuoi dati apri il sito e fai login: posta, banca, fascicolo sanitario.
2. Per documenti e ricerche usa i motori specializzati della prossima sezione.
3. Per una pagina cancellata cerca la copia nella Wayback Machine.
4. Per un archivio pubblico entra nel sito e usa la sua casella di ricerca: Google vede la casella, non tutti i risultati.

Nessuno di questi passi richiede un programma speciale.

### Serve Tor?

No. Tor Browser serve per i siti `.onion`, cioè per il dark web. È una versione di Firefox che fa passare il traffico attraverso più computer di volontari. Usarlo per leggere la posta non ti porta in nessun posto nuovo.

### Come navigare dal telefono

Allo stesso modo: browser o app, e login. Negli store ci sono app con «Deep Web» nel nome che promettono accessi segreti. Sono browser con un'etichetta accattivante: prima di installarne una controlla chi la pubblica e quali permessi chiede. Per i siti `.onion` su Android esiste Tor Browser ufficiale.

### C'è un sito da cui entrare?

No, e diffida di chi lo vende. Gli elenchi di «link deep web» contengono quasi sempre indirizzi `.onion`, quindi dark web, e molti sono morti o copie truffaldine di altri siti.

## Motori di ricerca del deep web

Questi strumenti cercano dove Google arriva male. Sono legali, gratuiti da consultare e si aprono con il browser che hai già.

| Strumento | Che cosa ci trovi |
| --- | --- |
| Wayback Machine | Vecchie versioni di siti, anche spariti |
| Google Scholar e BASE | Articoli scientifici e tesi |
| PubMed | Ricerche mediche |
| WorldCat e OPAC SBN | Cataloghi delle biblioteche, nel mondo e in Italia |
| crt.sh | I certificati dei siti, e quindi i loro sottodomini |
| [Shodan](/articoli/shodan/) | Dispositivi e servizi collegati a Internet |
| Ahmia | Siti `.onion`, cioè dark web |

## Come gli hacker trovano le pagine nascoste

Per chi attacca, il deep web interessante è quello nato per sbaglio: backup, vecchi pannelli, documenti interni. Nei penetration test questa fase si chiama ricognizione (raccolta di informazioni prima dell'attacco). Negli esempi `example.com` è un segnaposto: al suo posto metti solo un dominio tuo o per cui hai un'autorizzazione scritta.

![Da una pagina dimenticata ai dati](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2NhbnRlIHwgRm9udGkgcHViYmxpY2hlIHwgU2l0byBhemllbmRhbGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQ2VyY2EgdmVjY2hpIGluZGlyaXp6aSBlIHNvdHRvZG9taW5pJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFVuIHBlcmNvcnNvIGNoZSBHb29nbGUgbm9uIG1vc3RyYSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBBcHJlIGxhIHBhZ2luYSBzZW56YSBsb2dpbiZxdW90OywgJnF1b3Q7ISAzICZndDsgMSB8IElsIHNlcnZlciByaXNwb25kZSBjb24gaSBkYXRpJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1Ni41NTgzIiB5PSIxMTQiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQ2VyY2EgdmVjY2hpIGluZGlyaXp6aSBlPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c290dG9kb21pbmk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjM2LjcyMDUiIHk9IjIxMCIgd2lkdGg9IjMwNy44OTIiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBVbiBwZXJjb3JzbyBjaGUgR29vZ2xlIG5vbjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPm1vc3RyYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjgyIiB4Mj0iMTA1LjMzMyIgeTI9IjI4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTM1LjEwNiIgeT0iMzA2IiB3aWR0aD0iMjg5Ljc4OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQXByZSBsYSBwYWdpbmEgc2VuemEgbG9naW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTUiIHgyPSI0NTQuNjY3IiB5Mj0iMzU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMjcuOTgiIHk9IjM3OSIgd2lkdGg9IjMwNC4wNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gSWwgc2VydmVyIHJpc3BvbmRlIGNvbiBpIGRhdGk8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MjgiIHgyPSIxMDUuMzMzIiB5Mj0iNDI4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QXR0YWNjYW50ZTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Rm9udGk8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5wdWJibGljaGU8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2l0byBhemllbmRhbGU8L3RleHQ+Cjwvc3ZnPgo=)

### Google dork: quello che l'indice ha già preso

Una dork è una ricerca con operatori che restringono i risultati. Trova i file finiti nell'indice per errore.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

L'ultima riga mostra i sottodomini diversi da quello principale. Migliaia di ricerche già pronte sono nel [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), curato da OffSec. I documenti trovati raccontano anche altro: con [FOCA](/articoli/foca/) leggi nomi utente e programmi rimasti nei metadati (le informazioni nascoste dentro un file).

### robots.txt e sitemap: la lista che il sito pubblica da solo

Il file `robots.txt` dice ai motori quali cartelle non visitare. È pubblico, quindi a volte indica proprio quello che si voleva nascondere.

```bash
# Cartelle che il sito chiede di non visitare
curl -s https://example.com/robots.txt | grep -i disallow
# Indirizzi dichiarati nella sitemap
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: gli indirizzi di ieri

Un pannello tolto dal menu può essere ancora acceso. L'archivio conserva gli indirizzi visti negli anni:

```bash
# Tutti gli indirizzi archiviati del dominio, senza doppioni
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Solo i file che di solito non dovrebbero essere pubblici
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certificati: i sottodomini che nessuno ha pubblicizzato

Quasi ogni certificato HTTPS finisce in un registro pubblico. Ci trovi nomi come `dev`, `vpn` o `staging`.

```bash
# Nomi presenti nei certificati del dominio
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Per allargare la ricerca ad altre fonti ci sono [Subfinder](/articoli/subfinder/) e [Amass](/articoli/amass/).

### File JavaScript: gli indirizzi scritti nel codice

Il codice che gira nel browser contiene spesso i percorsi delle API (le porte con cui le applicazioni si scambiano dati).

```bash
# Percorsi scritti tra virgolette dentro un file JavaScript
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: provare i nomi uno per uno

Se nessuna fonte aiuta, si prova un elenco di nomi comuni e si guarda come risponde il server.

```bash
# Prova i nomi della lista e mostra solo le risposte utili
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Stessa cosa per file di backup
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` sceglie i codici da mostrare, `-rate` limita le richieste al secondo per non mettere in difficoltà il server. Filtri, sottodomini e parametri sono nella [guida a ffuf](/articoli/ffuf/); in alternativa c'è [Gobuster](/articoli/gobuster/).

### Dalla pagina trovata all'accesso ai dati

Trovare un indirizzo è metà del lavoro. Il test serio è capire se è protetto davvero:

| Che cosa trovi | Che cosa provi | Se funziona |
| --- | --- | --- |
| Una pagina interna | Aprirla senza login | Manca il controllo degli accessi |
| `/api/invoices?id=10` | Cambiare 10 in 11 con un tuo utente di prova | È un [IDOR](/articoli/idor/): vedi dati di altri |
| Una cartella `/.git/` | Leggere `/.git/HEAD` | Il codice sorgente può essere ricostruito |
| Un archivio cloud | Elencare i file senza credenziali | Il bucket (la cartella nel cloud) è pubblico |
| Un vecchio pannello | Cercare versione e credenziali di fabbrica | Punto di ingresso nella rete |

```bash
# Codice di risposta di ogni indirizzo trovato: 200 senza login merita attenzione
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Repository Git esposto: se risponde con "ref:", il problema c'è
curl -s https://example.com/.git/HEAD
# Bucket S3 leggibile da chiunque
aws s3 ls s3://example-bucket --no-sign-request
```

In un test autorizzato ci si ferma alla prova minima: un solo documento, niente copie in massa. Per gli archivi cloud c'è [S3Scanner](/articoli/s3scanner/).

## Laboratorio: nascondi una pagina e ritrovala

Bastano cinque minuti e il tuo computer. Questo sito di prova ha una cartella «segreta» citata solo in `robots.txt`.

```bash
# Crea il sito di prova
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Accendilo, raggiungibile solo dal tuo computer
python3 -m http.server 8080 --bind 127.0.0.1
```

Da un secondo terminale fai la parte dell'attaccante:

```bash
# Il sito stesso indica la cartella
curl -s http://127.0.0.1:8080/robots.txt
# La risposta è 200: il file si apre senza login
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Una lista di quattro nomi basta a ritrovarla anche senza robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

Il primo comando mostra `Disallow: /old-backup/`, il secondo `200`, l'ultimo `old-backup` e `js`. Nessuna di queste pagine è su Google, eppure sono tutte aperte.

## Come proteggere le pagine che non devono essere trovate

La regola è una: **nascondere non è proteggere**. Ogni pagina riservata deve chiedere chi sei, anche se nessuno ne conosce l'indirizzo.

| Misura | Che cosa fa | Basta da sola? |
| --- | --- | --- |
| Login e permessi controllati dal server | Blocca chi non deve entrare | Sì, è la base |
| `noindex` | Toglie la pagina dai risultati di Google | No, la pagina resta aperta |
| `robots.txt` | Chiede ai motori di non visitarla | No, ed è pubblico |
| Indirizzo lungo e casuale | Rende difficile indovinarla | No, può finire in una chat o nei log |

Un dettaglio che sbagliano in molti: se blocchi una pagina in `robots.txt`, Google non può leggere il suo `noindex` e l'indirizzo può comparire lo stesso. Lo spiega la [documentazione di Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing): per togliere una pagina dall'indice serve `noindex` senza blocco, oppure una password.

Su Nginx una cartella si chiude così:

```nginx
# Password obbligatoria e nessuna presenza nei motori
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# File nascosti come .git e .env mai serviti
location ~ /\.(?!well-known) {
    deny all;
}
```

Chi cerca pagine nascoste lascia tracce: centinaia di errori 404 dallo stesso indirizzo in pochi minuti. Per vederle:

```bash
# Indirizzi IP con più pagine inesistenti richieste
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Poi rifai ogni mese su te stesso le ricerche di questa guida: dork, certificati e archivio. Quello che trovi tu lo trova anche un altro.

## Il deep web è legale? È pericoloso?

È legale: lo usi quando leggi la posta. Diventa reato entrare in un'area protetta senza permesso, che in Italia è accesso abusivo a sistema informatico (art. 615-ter del codice penale). Un indirizzo indovinato non è un invito: se trovi dati altrui esposti, fermati e avvisa chi gestisce il sito.

Nemmeno i virus c'entrano con il fatto che una pagina sia o no su Google. I rischi veri sono due: il [phishing](/articoli/phishing/), cioè pagine di login false che rubano la password, e i tuoi dati che escono da un servizio bucato. Nel secondo caso leggi che cosa fare dopo un [data breach](/articoli/data-breach/).

## I livelli del deep web e la leggenda di Mariana's Web

In rete gira un'immagine con cinque, sette o otto livelli, fino a **Mariana's Web**, un fondo segreto raggiungibile solo con computer quantistici. Non esiste nessuna rete documentata con questo nome, né una classificazione tecnica a livelli. Le distinzioni reali sono tre: indicizzato, non indicizzato, raggiungibile solo con reti come Tor.

### Video inquietanti e red room

I «video del deep web» che trovi su YouTube sono, appunto, su YouTube. Di solito sono filmati di fantasia o giochi a enigmi con un titolo forte. Le **red room**, dirette di violenze a pagamento, sono considerate una bufala: nessuna è mai stata dimostrata. I siti che vendono il biglietto vogliono i tuoi soldi.

Lo stesso vale per gli «esperimenti umani» e le «bambole umane»: sono racconti dell'orrore scritti come se fossero veri, copiati da un sito all'altro senza una fonte controllabile.

### Soldi falsi e altri annunci

Gli annunci di banconote false stanno sul dark web, su Telegram e anche sui social comuni. Spesso sono truffe a chi compra, e comprare denaro falso per usarlo è comunque reato.

## Deep web e Telegram

Telegram non è il deep web. Le chat private però non compaiono su Google, quindi la definizione tecnica le comprende. Canali e gruppi «deep web» offrono spesso archivi di password rubate o link: dentro ci sono malware, truffe e dati di persone vere. Chi lavora nella difesa li osserva per sapere se l'azienda è stata nominata, senza comprare né scaricare.

## Deep Web: il documentario e l'album

«Deep Web» è anche il titolo di un documentario del 2015 di Alex Winter. Racconta Silk Road, il mercato nascosto, e il processo a Ross Ulbricht. A dispetto del titolo parla quindi di dark web. «No Love Deep Web» è invece un album del gruppo Death Grips, uscito nel 2012.

## Domande frequenti sul deep web

### Che differenza c'è tra deep web e dark web?

Il deep web è tutto ciò che i motori di ricerca non mostrano, come la tua posta. Il dark web è la piccola parte che si apre solo con reti come Tor.

### Come si accede al deep web?

Con un browser normale: apri il sito e fai login, oppure usi la sua ricerca interna. Tor serve solo per gli indirizzi `.onion`.

### Posso trovare il deep web con Google?

Per definizione no, ma Google può portarti al sito giusto. Da lì usi il login o la casella di ricerca interna. Le dork trovano invece pagine che sono nell'indice e non dovrebbero esserci.

### Qual è il miglior motore di ricerca per il deep web?

Dipende da che cosa cerchi: Google Scholar o BASE per gli studi, WorldCat per i libri, Wayback Machine per i siti spariti, Ahmia per i siti `.onion`.

### La polizia può vedere che cosa faccio nel deep web?

Leggere la tua posta o la tua banca è attività normale. In un'indagine i gestori dei servizi possono dover consegnare i dati che conservano, come per qualsiasi altro sito.

## Fonti

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: ricognizione, metafile; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Laboratorio locale provato l'1/1/2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
