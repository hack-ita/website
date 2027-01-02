---
title: "Shodan: cos'è, come funziona e come si usa (con dork)"
slug: shodan
description: "Shodan trova webcam, server e database esposti su Internet. Guida pratica: account gratis, filtri, dork, ricerca per IP, API e come togliere i tuoi dati."
image: /shodan-search-engine-guide.webp
draft: false
date: 2026-02-25T00:00:00.000Z
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
lastmod: 2027-01-01T00:00:00.000Z
---
**Shodan è il motore di ricerca dei dispositivi collegati a Internet: mostra quali porte sono aperte e che cosa risponde.** Qui impari a usarlo da zero: account gratuito, filtri, dork pronti e riga di comando. Poi vedi come si usa in un penetration test e come togliere dalla vista le tue macchine.

## Cos'è Shodan e a cosa serve

Google cerca pagine web. Shodan cerca **apparecchi e servizi**: server, router, telecamere, stampanti, database, sistemi di controllo industriale. Si collega a ogni indirizzo di Internet, prova le porte più comuni e salva la risposta. Quella risposta si chiama **banner**: di solito contiene il nome del programma, la versione e qualche impostazione.

Chi attacca lo usa per trovare un bersaglio debole senza mandargli un solo pacchetto. Chi difende lo usa per scoprire che cosa ha lasciato aperto prima degli altri.

## Come funziona Shodan

![Shodan raccoglie prima le risposte, tu cerchi nell'archivio](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEaXNwb3NpdGl2byB8IFNob2RhbiB8IFR1JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFByb3ZhIGxlIHBvcnRlIHBpw7kgY29tdW5pJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJpc3BvbmRlIGNvbiBpbCBiYW5uZXImcXVvdDssICZxdW90OzMgJmd0OyAyIHwgQ2VyY2hpIGNvbiB1biBmaWx0cm8mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgUmljZXZpIGkgZGF0aSBnacOgIHJhY2NvbHRpJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0OC4yNzY1IiB5PSI4OSIgd2lkdGg9IjI4NC43OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFByb3ZhIGxlIHBvcnRlIHBpw7kgY29tdW5pPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMzgiIHgyPSIxMDUuMzMzIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2Mi4zMzYzIiB5PSIxNjIiIHdpZHRoPSIyNTYuNjYxIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUmlzcG9uZGUgY29uIGlsIGJhbm5lcjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjIxMSIgeDI9IjI3NiIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjU2Ljc5NiIgeT0iMjM1IiB3aWR0aD0iMjI1LjA3NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIENlcmNoaSBjb24gdW4gZmlsdHJvPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjg0IiB4Mj0iMjg0IiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzYuOTU4IiB5PSIzMDgiIHdpZHRoPSIyNjQuNzUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBSaWNldmkgaSBkYXRpIGdpw6AgcmFjY29sdGk8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1NyIgeDI9IjQ1NC42NjciIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRpc3Bvc2l0aXZvPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaG9kYW48L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5UdTwvdGV4dD4KPC9zdmc+Cg==)

Quando cerchi, quindi, leggi un archivio: il dispositivo non vede il tuo indirizzo. L'archivio però ha una data. Shodan rilegge Internet almeno una volta alla settimana e la ricerca mostra gli ultimi **30 giorni**: una porta può essere già chiusa.

## Shodan è gratis? Quanto costa e come funzionano i crediti

Sì, per iniziare basta un account gratuito. I limiti arrivano con i **crediti di ricerca**: se ne consuma uno quando usi un filtro oppure apri la seconda pagina. Un credito vale 100 risultati e si rinnova a inizio mese.

| Che cosa usi | Che cosa ti serve |
| --- | --- |
| Ricerca con una parola, prima pagina | Account gratuito, nessun credito |
| InternetDB (porte e CVE di un IP) | Niente, nemmeno l'account |
| Filtri, pagine successive, download | Crediti di ricerca |
| Nuova lettura di un IP | Crediti di scansione, uno per IP |
| Filtro `vuln` | Piano che lo comprende oppure account universitario |

La **Membership** si paga una volta sola, 49 dollari, e dà 100 crediti al mese: per studiare è la scelta più sensata. In passato è stata venduta più volte a pochi dollari, anche durante il Black Friday. Con un'email universitaria puoi chiedere gratis l'aggiornamento accademico. I prezzi cambiano: guarda la pagina ufficiale prima di pagare.

## Come usare Shodan: la prima ricerca

1. Registrati su **shodan.io** e accedi.
2. Scrivi il nome di un prodotto, per esempio `nginx`, e guarda i risultati.
3. Aggiungi un filtro: `nginx country:IT` mostra solo l'Italia.
4. Apri un IP: trovi porte, banner, certificato e data dell'ultima lettura.
5. Usa la colonna a sinistra per vedere Paesi, porte e organizzazioni più frequenti.

Quattro regole bastano per quasi tutto:

- Un filtro si scrive `filtro:valore`, **senza spazi** dopo i due punti.
- Se il valore contiene spazi servono le virgolette: `org:"Acme Corporation"`.
- Più filtri insieme valgono tutti.
- Il segno meno davanti esclude: `-country:US`.

Il filtro `country:IT` cerca l'Italia, `city:` una città. La posizione viene stimata dall'indirizzo IP, quindi può essere sbagliata.

### Mappe, immagini ed estensione per il browser

Oltre alla ricerca su shodan.io ci sono altre tre strade:

- **Shodan Maps** (`maps.shodan.io`) mette i risultati sulla mappa: utile per vedere dove si concentra un problema.
- **Shodan Images** (`images.shodan.io`) mostra solo le schermate raccolte.
- **L'estensione ufficiale** per Chrome e Firefox mostra IP, Paese e porte aperte del sito che stai visitando.

Non esiste un programma da scaricare per iniziare: bastano il sito o il client da riga di comando. Diffida delle app che ti chiedono la chiave API.

## Filtri Shodan: la tabella da tenere aperta

| Filtro | Esempio | Che cosa trova |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Tutto quello che risponde nella tua rete |
| `org` e `asn` | `org:"Acme Corporation"` | Indirizzi di un'azienda o di un operatore |
| `hostname` | `hostname:example.com` | Macchine con quel nome DNS |
| `port` | `port:3389` | Una porta precisa |
| `product` e `version` | `product:nginx version:1.18.0` | Programma e versione |
| `http.title` | `http.title:"Index of /"` | Titolo della pagina |
| `http.html` | `http.html:"admin login"` | Testo dentro la pagina |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Siti con la stessa icona |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certificati emessi per quel nome |
| `has_screenshot` | `has_screenshot:true` | Servizi di cui esiste un'immagine |
| `after` e `before` | `after:01/12/2026` | Data della lettura, giorno/mese/anno |
| `hash` | `port:23 -hash:0` | Con il meno toglie le risposte vuote |

## Shodan dorks: le ricerche che trovano servizi aperti

Un **dork** è una ricerca già pronta per un caso preciso. Questi cercano servizi che rispondono senza password o che mostrano troppo. Nella [ricognizione](/articoli/reconnaissance/) di un penetration test aggiungi sempre `net:` o `org:` con il perimetro scritto nell'autorizzazione.

| Che cosa è esposto | Dork | Perché è grave |
| --- | --- | --- |
| Desktop remoto VNC senza password | `"authentication disabled" "RFB 003.008"` | Chiunque vede e usa lo schermo |
| MongoDB senza password | `"MongoDB Server Information" port:27017 -authentication` | Dati leggibili e cancellabili |
| API di Docker | `"Docker Containers:" port:2375` | Si arriva a comandare il server |
| Cartelle condivise Windows | `"Authentication: disabled" port:445` | File aperti a tutti |
| FTP anonimo | `"220" "230 Login successful." port:21` | File scaricabili, a volte modificabili |
| Debug di Android | `"Android Debug Bridge" "Device" port:5555` | Comandi sul telefono o sulla TV |
| Jenkins senza login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Codice e credenziali dei progetti |
| Controllori industriali Siemens | `"Siemens, SIMATIC" port:161` | Un controllore industriale su Internet |

Un risultato non prova la falla. Alcuni sono **honeypot**, cioè trappole messe apposta per osservare chi attacca, e altri sono già stati corretti. Per i singoli servizi parti dalle guide su [RDP](/articoli/porta-3389-rdp/), [MongoDB](/articoli/porta-27017-mongodb/) ed [Elasticsearch](/articoli/porta-9200-elasticsearch/).

## Shodan webcam e camera: trovare le telecamere esposte

Le telecamere finiscono su Shodan perché il router le rende raggiungibili da fuori, spesso con la password di fabbrica. Queste ricerche riconoscono i modelli dal banner:

| Che cosa cerca | Ricerca |
| --- | --- |
| Flussi video RTSP con un'immagine salvata | `port:554 has_screenshot:true` |
| Telefoni usati come telecamera | `"Server: IP Webcam Server" "200 OK"` |
| Programma Yawcam per PC | `"Server: yawcam" "Mime-Type: text/html"` |

**Trovare una telecamera non ti autorizza ad aprirla.** Provare una password su un impianto altrui può essere reato anche se la password è «admin». Per controllare casa tua cerca il tuo IP pubblico e guarda se compare la porta 554 o la pagina di accesso. Come funziona quel protocollo è spiegato in [porta 554 RTSP](/articoli/porta-554-rtsp/).

## Cercare un IP gratis con InternetDB

InternetDB è il servizio di Shodan per chi vuole una risposta veloce. Non servono account né chiave:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` sono le porte viste aperte, `vulns` i CVE collegati alla versione trovata. È comodo per ordinare una lunga lista di IP prima delle prove vere.

## Shodan da riga di comando

La **API key** (la chiave personale per usare Shodan da programma) si trova nella pagina del tuo account. Mettila nella variabile `SHODAN_API_KEY` e non salvarla mai in un repository pubblico.

```bash
# Ambiente separato e client ufficiale
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Salva la chiave sul computer
shodan init "$SHODAN_API_KEY"
# Crediti rimasti
shodan info
```

> Se compare `No module named 'pkg_resources'`, manca setuptools: il client 1.31.0 ne ha bisogno, ma le versioni recenti di Python non lo installano più da sole. Per questo è già nel comando sopra.

I comandi da usare per primi:

```bash
# Quanti risultati ci sono, senza scaricarli
shodan count port:3389 country:IT
# Tutto quello che Shodan sa di un IP
shodan host 203.0.113.10
# Anche le letture passate
shodan host --history 203.0.113.10
```

`count` non consuma crediti: parti da lì e restringi la ricerca finché il numero è gestibile. `--history` arriva fino a 90 giorni fa.

### Scaricare i risultati senza sprecare crediti

Scarica una volta, poi lavora sul file. `parse` e `convert` leggono dal tuo disco e non costano nulla.

```bash
# Scarica una volta sola (100 risultati = 1 credito)
shodan download --limit 500 acme net:203.0.113.0/24
# Poi filtra il file quante volte vuoi, gratis
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Foglio di calcolo per il report
shodan convert acme.json.gz xlsx
```

## Shodan in un penetration test: dal nome dell'azienda ai bersagli

Supponi di avere solo un dominio e un'autorizzazione firmata. Il giro è questo:

1. **Trova le macchine.** Parti da dominio, certificati e rete dell'azienda.
2. **Guarda l'insieme.** Porte e prodotti strani saltano fuori dalle statistiche.
3. **Cerca quello che nessuno ricorda**: server di prova, pannelli, vecchie VPN.
4. **Conferma** con una scansione tua: Shodan può essere indietro di giorni.
5. **Prova la falla** solo sui bersagli confermati e compresi nell'incarico.

```bash
# Sottodomini e record DNS, con i dettagli degli IP
shodan domain --details example.com
# Porte, prodotti e CVE più frequenti nella rete
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Se `stats` mostra poche macchine, allarga con [Amass](/articoli/amass/), che cerca i sottodomini in molte altre fonti.

### Trovare il server dietro una CDN

Una CDN, per esempio Cloudflare, nasconde l'indirizzo vero del sito. Spesso però il server risponde ancora a tutti con lo stesso certificato o la stessa icona. Nel primo caso basta `ssl.cert.subject.cn:example.com`. Nel secondo serve il numero che Shodan calcola dall'icona:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Salva lo script come `favicon_hash.py` e usa il numero nel filtro `http.favicon.hash`. Un IP che non appartiene alla CDN è un candidato. Se risponde davvero, chi attacca può saltare il firewall web: la difesa è accettare traffico solo dagli indirizzi della CDN.

### Confermare con Nmap e Nuclei

```bash
# Conferma con Nmap gli indirizzi trovati
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

Da qui in poi i pacchetti partono da te e si vedono nei log. [Nmap](/articoli/nmap/) dice se la porta è ancora aperta, [Nuclei](/articoli/nuclei/) controlla le falle note. Nmap può anche interrogare solo l'archivio di Shodan, senza toccare il bersaglio:

```bash
# Consulta i dati di Shodan senza mandare pacchetti al bersaglio
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Attento ai **CVE** (i numeri che identificano una falla). Shodan li deduce quasi sempre dalla versione e li segna come non verificati. Una distribuzione Linux può aver corretto il difetto senza cambiare il numero di versione: nel report scrivi solo quello che hai confermato.

## Usare l'API di Shodan con Python

Questo script elenca i servizi della tua rete e si ferma ai primi 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` passa da solo alla pagina successiva e consuma un credito ogni 100 risultati: il limite nel codice ti evita di finirli per sbaglio. Per tanti indirizzi singoli conviene InternetDB.

## Alternative a Shodan

| Servizio | Quando sceglierlo |
| --- | --- |
| Censys | Certificati e host descritti nel dettaglio |
| ZoomEye | Secondo parere, con buona copertura in Asia |
| FOFA | Ricerca di pannelli e applicazioni web |
| InternetDB | Controllo veloce di tanti IP, gratis |

Ognuno guarda Internet in momenti diversi. In un incarico importante usane almeno due: quello che manca in uno spesso c'è nell'altro.

### Censys o Shodan: quale scegliere?

Parti da **Shodan** se cerchi dispositivi, telecamere, impianti industriali o vuoi dork già pronti: ha più esempi pubblici e un client semplice. Parti da **Censys** se lavori sui certificati o vuoi ricostruire tutte le macchine legate a un dominio.

## Come togliere i tuoi dispositivi da Shodan

Bloccare gli indirizzi di Shodan non basta: gli altri continuano a vederti. Conta chiudere quello che non serve.

| Che cosa trovi | Che cosa fai |
| --- | --- |
| Desktop remoto, SSH, pannelli di amministrazione | Accesso solo da VPN, con secondo fattore |
| Database e API di Docker | Ascolto solo in locale o sulla rete interna, accesso con password |
| Telecamere, NAS, stampanti | Togli l'apertura della porta dal router e spegni UPnP (aperture automatiche) |
| Sito dietro CDN | Il firewall accetta solo gli indirizzi della CDN |
| Versione vecchia | Aggiorna: nasconderla nel banner non chiude la falla |

Dopo la correzione chiedi una nuova lettura, che costa un credito di scansione per IP:

```bash
# Chiedi una nuova lettura dopo aver chiuso la porta
shodan scan submit 203.0.113.10
```

Se non hai crediti, aspetta la lettura successiva. Un servizio chiuso sparisce dalla ricerca al massimo dopo 30 giorni.

### Shodan Monitor: farsi avvisare quando si apre una porta

Shodan Monitor tiene d'occhio le tue reti e ti scrive quando cambia qualcosa. Con la Membership copri 16 indirizzi IP.

```bash
# Crea l'avviso sulla tua rete e mostra il suo ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Avvisi utili: servizio nuovo, database aperto, falla, certificato scaduto
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Stessa cosa partendo dal dominio
shodan alert domain example.com
```

Al posto di `ALERT_ID` metti il codice mostrato da `alert list`. L'avviso più importante è `new_service`: segnala ogni porta che prima non c'era. Aggiungi anche il dominio, perché una macchina accesa nel cloud può stare fuori dalla tua rete.

## Shodan è legale?

**Sì: cercare su Shodan è legale**, perché leggi dati già raccolti. Cambia tutto quando ti colleghi al dispositivo.

| Che cosa fai | Si può? |
| --- | --- |
| Cercare e leggere i risultati | Sì |
| Controllare i tuoi IP o quelli di un cliente, con la sua autorizzazione | Sì |
| Entrare in un servizio altrui senza password | No: in Italia può essere accesso abusivo (art. 615-ter del codice penale) |
| Provare la password di fabbrica | No, vale la stessa regola |

Se trovi per caso un servizio esposto e pericoloso, non aprirlo: avvisa il proprietario o il CSIRT Italia con IP, porta e data.

## Domande frequenti su Shodan

### Shodan può trovare la mia posizione o il mio computer di casa?

La posizione esatta no: di un IP mostra Paese e città, cioè una stima. Del computer di casa vede il router, cioè l'indirizzo pubblico. Un PC dietro il router compare solo se qualcuno ha aperto una porta verso di lui.

### Ogni quanto si aggiorna Shodan?

Almeno una volta alla settimana. Le reti seguite con Shodan Monitor vengono rilette più volte al giorno.

### Perché un filtro non dà risultati?

Di solito c'è uno spazio dopo i due punti, mancano le virgolette oppure il filtro non è compreso nel tuo piano, come `vuln`.

### Che cosa significa il nome Shodan?

Viene da SHODAN, l'intelligenza artificiale nemica del videogioco System Shock. Nelle arti marziali giapponesi shodan è il primo dan della cintura nera, ma con il motore di ricerca non c'entra.

### Shodan e Google sono la stessa cosa?

No. Google legge il contenuto delle pagine, Shodan la risposta dei servizi, anche quelli senza un sito.

## Fonti

- [Shodan Help Center: search syntax, credits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: network monitoring, timeframes, vulnerabilities](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: property hashes and favicon](https://help.shodan.io/mastery/property-hashes)
