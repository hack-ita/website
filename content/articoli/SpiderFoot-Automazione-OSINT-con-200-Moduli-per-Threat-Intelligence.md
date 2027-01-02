---
title: "SpiderFoot: cos'è, installazione e come usarlo per l'OSINT"
slug: spiderfoot
description: SpiderFoot raccoglie informazioni pubbliche su domini, email e IP. Installazione, sito ufficiale, comandi, scansione passiva e lettura dei risultati OSINT.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2026-02-08T00:00:00.000Z
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
lastmod: 2027-01-01T00:00:00.000Z
---
SpiderFoot è un programma gratuito e open source che automatizza l'OSINT (la raccolta di informazioni pubbliche): gli dai un dominio, un'email o un IP e lui interroga decine di fonti, collegando ciò che trova. Gira sul tuo computer, con una pagina web locale o da terminale. I comandi qui sotto valgono per la versione 4.0, su Kali o dal sorgente con Python 3. Usali in laboratorio o su bersagli per cui hai un'autorizzazione scritta.

## SpiderFoot per l'OSINT: che cosa trova e come funziona

SpiderFoot parte da un solo dato e ne ricava altri: **ogni risultato di un modulo diventa il punto di partenza dei successivi**. Un modulo è un componente che interroga una fonte o svolge un'operazione. Il dato che produce si chiama evento.

![Da un dominio alle porte](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IFNwaWRlckZvb3QgfCBGb250aSBwdWJibGljaGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRG9taW5pbyBleGFtcGxlLmNvbSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBDZXJ0aWZpY2F0aSBlIEROUyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTb3R0b2RvbWluaW8gZGV2LmV4YW1wbGUuY29tJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEluZGlyaXp6byBJUCBkZWwgc290dG9kb21pbmlvJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFBvcnRlIG5vdGUgYSBTaG9kYW4mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmlzdWx0YXRpIGUgY29ycmVsYXppb25pJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU4NyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2Ny4zNDM5IiB5PSIxMTQiIHdpZHRoPSIyNDYuNjQ2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRG9taW5pbyBleGFtcGxlLmNvbTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjY4LjM1MiIgeT0iMTg3IiB3aWR0aD0iMjAxLjk2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIENlcnRpZmljYXRpIGUgRE5TPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzguMTc1IiB5PSIyNjAiIHdpZHRoPSIxODIuMzE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU290dG9kb21pbmlvPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZGV2LmV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzMyIiB4Mj0iMjg0IiB5Mj0iMzMyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTUuMzg3IiB5PSIzNTYiIHdpZHRoPSIzMDcuODkyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM3OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSW5kaXJpenpvIElQIGRlbCBzb3R0b2RvbWluaW88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQwNSIgeDI9IjQ1NC42NjciIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1My4xMzciIHk9IjQyOSIgd2lkdGg9IjIzMi4zOTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQb3J0ZSBub3RlIGEgU2hvZGFuPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDc4IiB4Mj0iMjg0IiB5Mj0iNDc4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2MS41NjU5IiB5PSI1MDIiIHdpZHRoPSIyNTguMjAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjUyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gUmlzdWx0YXRpIGUgY29ycmVsYXppb25pPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1NTEiIHgyPSIxMDUuMzMzIiB5Mj0iNTUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TcGlkZXJGb290PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Rm9udGk8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cHViYmxpY2hlPC90ZXh0Pgo8L3N2Zz4K)

- **Che cosa puoi cercare:** dominio o sottodominio, nome host, indirizzo IP, rete in formato CIDR (un blocco di indirizzi), ASN (il numero che identifica la rete di un operatore), email, telefono, nome utente, nome di persona, indirizzo Bitcoin.
- **Che cosa può trovare:** sottodomini, email, profili social, bucket cloud (spazi di archiviazione online), fughe di dati, porte, metadati dei documenti e risultati nel dark web tramite TOR.
- **A chi serve:** a chi fa un penetration test (attacco simulato e autorizzato) e deve raccogliere informazioni sul bersaglio, e a chi difende un'azienda e vuole sapere che cosa lascia in giro.

Nella nostra prova in laboratorio la versione 4.0.0 elenca 232 moduli. Di questi, 85 prevedono una chiave API (un codice personale per usare un servizio esterno). Puoi iniziare senza: la maggior parte dei moduli funziona comunque, e molti servizi che chiedono la chiave hanno un piano gratuito.

SpiderFoot non sfrutta vulnerabilità. Produce una lista di indizi da verificare.

## Come scaricare e installare SpiderFoot

Su Kali usa il pacchetto: è la strada più breve. Su un altro sistema con Python 3 usa il sorgente. Cambia il nome del comando, `spiderfoot` su Kali e `python3 ./sf.py` dal sorgente, ma le opzioni sono le stesse.

### Kali Linux

```bash
# Installazione su Kali
sudo apt install spiderfoot

# Pagina web, raggiungibile solo dal tuo computer
spiderfoot -l 127.0.0.1:5001
```

Lascia aperto il terminale e vai con il browser su `http://127.0.0.1:5001`. Il pacchetto installa anche `spiderfoot-cli`, che si collega a uno SpiderFoot già acceso: per lanciare scansioni da terminale ti basta `spiderfoot`.

### Dal sorgente

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

Il comando `pip3` installa le librerie richieste. Se all'avvio un modulo non si carica, controlla per prima cosa che questo passaggio sia finito senza errori.

### Docker

Su Docker Hub non c'è un'immagine ufficiale del progetto: le guide che scrivono `docker pull spiderfoot/spiderfoot` rimandano a un nome che oggi non esiste. L'immagine (il pacchetto da cui parte il contenitore) si costruisce dal sorgente, con il file già pronto nella cartella:

```bash
# Dentro la cartella spiderfoot-4.0
docker build -t spiderfoot .

# Porta aperta solo sul tuo computer, risultati salvati in un volume
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Non togliere `127.0.0.1` da `-p`: con il solo `5001:5001` Docker apre la porta su tutte le interfacce, e chi è sulla tua rete può raggiungere una pagina che parte senza password.

### Windows e Android

Su Windows la via semplice è Kali in una macchina virtuale oppure il contenitore Docker. Per il telefono il progetto non distribuisce né un'app né un file APK: se ne trovi uno con questo nome, non viene da lì. Puoi però aprire dal browser del telefono uno SpiderFoot acceso sul tuo computer, dopo avergli messo una password.

## Sito ufficiale, versione online e SpiderFoot HX

Il progetto ufficiale è su [GitHub, nella pagina di smicallef](https://github.com/smicallef/spiderfoot), e il pacchetto sicuro più comodo è quello di Kali. Su Google il primo risultato è spesso un altro sito, quindi controlla dove sei:

| Indirizzo | Che cos'è |
| --- | --- |
| github.com/smicallef/spiderfoot | Il codice originale, da scaricare |
| spiderfoot.net | Il vecchio sito: oggi porta a Intel 471, la società che ha acquisito SpiderFoot |
| spiderfoot.tools | Un servizio online che dichiara di non essere affiliato al progetto |
| spiderfoot.xyz | Una guida indipendente |

**SpiderFoot HX** era la versione online gestita dall'azienda: le sue pagine non ci sono più. Oggi la versione originale gratuita si installa, non si usa da un sito. Prima di scrivere il dominio di un cliente o un'email in un servizio online che porta lo stesso nome, ricorda che la ricerca resta nei suoi sistemi.

## Prima scansione dalla GUI: quale modalità scegliere

Per la prima scansione scegli **Passive**: raccoglie dati senza toccare il bersaglio né i suoi affiliati.

1. Apri `New Scan` e dai un nome alla scansione.
2. Scrivi il bersaglio, per esempio `example.com`.
3. Scegli la modalità, oppure seleziona i singoli moduli.
4. Premi `Run Scan Now`.
5. Apri `Browse` per leggere i risultati divisi per tipo di dato.

| Modalità | Che cosa fa | Tocca il bersaglio? | Quando usarla |
| --- | --- | --- | --- |
| Passive | Accende solo i moduli che non lo contattano | No | Primo giro o regole che vietano il contatto diretto |
| Footprint | Cerca ciò che il bersaglio mostra su Internet | Sì, visita molto le sue pagine web | Mappa di un'azienda che hai il permesso di contattare |
| Investigate | Fa un po' di raccolta e interroga blacklist e fonti sui siti malevoli | Possibile: controlla i moduli | Dominio o IP sospetto |
| All | Accende tutti i moduli | Sì | Raccolta completa, quando puoi aspettare |

Footprint sembra un nome innocuo, ma genera visite che il bersaglio può vedere nei suoi registri. Anche con Passive resta una traccia altrove: i servizi esterni ricevono le tue richieste e possono associarle alla tua chiave API. In un incarico usa chiavi dedicate a quel cliente e revocale alla fine.

La durata dipende dai moduli accesi, dalla dimensione del bersaglio e dai limiti delle API.

## Login di SpiderFoot: come mettere una password

SpiderFoot non ha credenziali predefinite: **la pagina web di base si apre senza password**. Per attivare l'accesso crea un file chiamato `passwd` nella cartella dei dati di SpiderFoot, con una riga in questo formato:

`user:password`

Quando il file esiste, SpiderFoot chiede utente e password. La password sta in chiaro nel file, quindi scegline una che non usi altrove. Se lavori da solo, lascia il programma in ascolto su `127.0.0.1`: chi raggiunge una pagina senza password può leggere i risultati.

## Usare SpiderFoot da terminale e salvare i risultati

Per salvare una scansione usa `>` seguito dal nome del file. **L'opzione `-f` non indica un file**: mostra solo i tipi di dato chiesti con `-t`.

```bash
# Scansione passiva da terminale, risultato in CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Solo i moduli scelti: certificati, WHOIS ed email
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Elenco dei moduli e dei tipi di dato
spiderfoot -M
spiderfoot -T
```

| Opzione | Effetto |
| --- | --- |
| `-s` | Il bersaglio |
| `-u` | Sceglie i moduli per uso: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Usa solo i moduli che elenchi |
| `-t` | Chiede certi tipi di dato, i moduli si scelgono da soli |
| `-f` | Mostra solo i tipi chiesti con `-t` |
| `-x` | Usa solo i moduli che accettano direttamente il bersaglio |
| `-o` | Formato: `tab`, `csv` o `json` |
| `-q` | Nasconde i messaggi, **errori compresi** |
| `-max-threads` | Quanti moduli lavorano insieme |

Un file vuoto non dimostra che il bersaglio sia pulito. Ripeti il comando senza `-q`: se c'era un errore, ora lo vedi.

## Trovare sottodomini: dal giro passivo ai tentativi sul DNS

I sottodomini mostrano a chi attacca quali sistemi esistono. Nomi come `dev`, `staging`, `admin` o `vpn` meritano il primo controllo, perché possono indicare ambienti di prova o punti di accesso.

Dei tre comandi qui sotto **solo il primo è passivo**. Il secondo può accendere anche moduli che contattano il bersaglio, il terzo lo contatta di sicuro.

```bash
# Primo giro: solo moduli che non toccano il bersaglio
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Solo sottodomini, dai moduli che partono direttamente dal dominio: può toccare il bersaglio
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Prova nomi comuni: questo modulo tocca il bersaglio
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

Il primo comando salva tutti i tipi di dato. Nel secondo è `-f` a mostrare soltanto i nomi, mentre `-t` sceglie i moduli in base al tipo di dato, senza badare se toccano il bersaglio. L'opzione `-x` riduce il rumore, ma ferma anche la catena: non usa i moduli che lavorano solo sui dati scoperti strada facendo. Se il contatto è vietato, fermati al primo.

Ogni riga del CSV ha quattro parti: modulo, tipo di dato, dato di partenza e dato trovato. Con questo comando tieni solo i sottodomini, senza doppioni:

```bash
# Dal CSV a un elenco pulito di sottodomini
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Modulo | Che cosa ottieni | Tocca il bersaglio? |
| --- | --- | --- |
| `sfp_crt` | Nomi presenti nei vecchi certificati di crt.sh | No |
| `sfp_certspotter` | Nomi dai certificati di CertSpotter | No |
| `sfp_dnsbrute` | Sottodomini con nomi comuni | Sì |
| `sfp_dnszonexfer` | L'elenco DNS completo, se il server permette il trasferimento di zona | Sì |
| `sfp_spider` | Dati contenuti nelle pagine web | Sì |
| `sfp_subdomain_takeover` | Sottodomini che qualcun altro potrebbe prendersi | Sì |
| `sfp_s3bucket` | Archivi Amazon S3 con il nome del bersaglio, e prova a leggerne l'elenco | No, contatta Amazon |
| `sfp_archiveorg` | Vecchie versioni di file e pagine interessanti dalla Wayback Machine | No |

Un nome trovato in un vecchio certificato può non esistere più. Per allargare la ricerca confronta l'elenco con quello di [Amass, dedicato all'enumerazione dei sottodomini](/articoli/amass/).

## Cercare email, nomi utente e fughe di dati

Per cercare un'email con SpiderFoot scrivila come bersaglio, nella pagina web o dopo `-s`. Se parti da un dominio, cerchi invece gli indirizzi dell'azienda.

- `sfp_email` raccoglie gli indirizzi email.
- `sfp_hunter` chiede a hunter.io le email di un dominio.
- `sfp_accounts` cerca lo stesso nome utente su quasi 200 siti.
- `sfp_github` cerca repository pubblici collegati.
- Il collegamento a Have I Been Pwned segnala la presenza di un'email in fughe di dati note.

Chi attacca usa questi dati per ricostruire il formato degli indirizzi aziendali e scegliere le persone da colpire. MITRE ATT&CK, il catalogo pubblico delle tecniche di attacco, chiama questa raccolta di identità T1589.

Un'email in una fuga di dati **non significa che la password funzioni ancora**. Controlla la data e se il dato è in chiaro o è un hash (un'impronta della password). Un hash non si decifra: la password va ricavata craccandolo, cioè provando possibili password finché una produce la stessa impronta. Il riutilizzo si prova solo se l'incarico lo prevede. Anche un nome utente uguale su due siti può appartenere a persone diverse.

## Leggere i risultati: una correlazione non è una prova

Parti dalle correlazioni, poi torna al dato che le ha generate. Dalla versione 4.0, 37 regole pronte leggono i risultati e segnalano ciò che merita attenzione. Ogni segnalazione è un indizio da confermare a mano.

| Regola | Che cosa suggerisce | Che cosa verificare |
| --- | --- | --- |
| `database_exposed` | Database aperto su Internet | Se risponde ancora e di chi è |
| `remote_desktop_exposed` | Desktop remoto raggiungibile | Se la porta è aperta oggi |
| `cloud_bucket_open` | Archivio cloud aperto | Se appartiene davvero al bersaglio |
| `dns_zone_transfer_possible` | Il DNS consegna l'elenco dei nomi | Se il server accetta la richiesta |
| `dev_or_test_system` | Sistema di prova | Se è attivo e contiene dati reali |
| `outlier_webserver` | Server diverso dagli altri | Se è un sistema dimenticato |
| `open_port_version` | La porta rivela la versione | Se la versione dichiarata è vera |
| `email_in_multiple_breaches` | Email in più fughe di dati | Date e tipo di dati usciti |

Il livello di rischio è scritto nella regola, non misurato sul bersaglio. INFO non indica una falla.

Due tipi di dato ingannano spesso:

- `WEBSERVER_BANNER` è il testo con cui il server si presenta. Leggere «Apache 2.4» indica che cosa controllare, non che il server sia vulnerabile.
- `CO_HOSTED_SITE` indica un altro sito sullo stesso IP. Può essere un cliente dello stesso hosting: senza una conferma resta fuori dal test.

## SpiderFoot nel pentest: verificare host e porte

Dopo SpiderFoot controlla quali sottodomini rispondono, poi quali porte e servizi sono aperti. Da qui contatti il bersaglio: è scansione attiva (T1595) e può comparire nei suoi registri.

Parti da `subdomains.txt`, creato sopra, e togli i nomi fuori dall'autorizzazione.

```bash
# Quali sottodomini rispondono, con titolo e tecnologie
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Porte e versioni su un host autorizzato
nmap -sV -Pn 192.168.56.20 -oA host
```

In `live.txt` trovi gli host che rispondono via web, con codice di stato, titolo e tecnologie. Un nome assente può comunque avere altri servizi attivi. Per filtrare elenchi lunghi c'è la guida a [httpx per il probing HTTP](/articoli/httpx/).

Nel risultato di Nmap guarda le porte `open` e la colonna della versione. Con `-Pn` la scansione parte anche se l'host sembra spento, quindi può durare di più. Le altre opzioni sono nella pagina sui [comandi di Nmap per scansionare le porte](/articoli/nmap/).

## Ripetere la scansione ogni giorno

Una scansione pianificata fa emergere sottodomini ed esposizioni nuovi. Questo script crea una cartella per ogni giorno e ci salva il CSV:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Salvalo come `/opt/scripts/daily_osint_scan.sh`, rendilo eseguibile e aggiungi questa riga con `crontab -e` per avviarlo ogni notte alle 2:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

L'utente che lo esegue deve poter scrivere in `/var/scans`. Confronta i file di due giorni: un nome nuovo va controllato, uno sparito può dipendere da una fonte che non ha risposto.

## Creare moduli e regole personalizzate

Scrivi un modulo per interrogare una fonte che SpiderFoot non conosce. Scrivi una regola per segnalare una combinazione di dati già raccolti.

### Custom module in Python

Salva questo codice nella cartella `modules` di SpiderFoot, in un file Python che ha lo stesso nome della classe: `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` dice quali dati attivano il modulo.
- `producedEvents` dice quali dati può restituire.
- `handleEvent` fa il lavoro e salta i valori già visti.
- `notifyListeners` passa il risultato agli altri moduli.

Il codice è uno scheletro: se la fonte risponde, crea sempre il nome `subdomain` seguito dal dominio. Sostituisci quella parte con la lettura della risposta vera, altrimenti generi un dato falso che gli altri moduli useranno. Poi riavvia SpiderFoot e cerca `sfp_custom_example` nell'elenco di `-M`. Se non c'è, ricontrolla cartella e nome del file.

### Regole di correlazione in YAML

Una regola è una domanda al database dei risultati, scritta in YAML (un formato di testo a campi). Ha quattro sezioni principali:

| Sezione | A che cosa serve | Esempio a parole |
| --- | --- | --- |
| `collections` | Sceglie i dati | Prendi le porte aperte |
| `aggregation` | Li raggruppa | Uniscile per host |
| `analysis` | Li giudica | Tieni solo i gruppi che interessano |
| `headline` | Scrive la frase mostrata | Servizio da verificare su questo host |

Il modo più sicuro per iniziare è copiare una regola pronta simile e cambiarne una parte alla volta. Alcuni esempi in circolazione usano invece le chiavi `trigger` e `action`: non seguono questa struttura e non funzionano, quindi non partire da quelli.

Con `-C` applichi le regole a una scansione già fatta, senza raccogliere di nuovo i dati. Se la regola trova qualcosa, leggi la frase di `headline` e risali ai dati che l'hanno fatta scattare. Il limite è la raccolta: se nessun modulo ha cercato le porte, una regola sulle porte non segnala niente, anche se sono aperte.

## Alternative a SpiderFoot: quale strumento scegliere

Scegli SpiderFoot quando vuoi coprire molte fonti con poca configurazione. Gli altri strumenti convengono quando ti serve più controllo o una ricerca più stretta.

| Strumento | Come lavora | Quando preferirlo |
| --- | --- | --- |
| SpiderFoot | Raccolta e correlazione automatiche | Mappa ampia e controlli ripetuti |
| Maltego | Grafo guidato a mano | Seguire i legami fra persone, domini e aziende |
| Recon-ng | Moduli da terminale, adatti agli script | Controllare ogni singolo passaggio |
| theHarvester | Raccolta rapida e mirata | Un primo giro su email e sottodomini |

Puoi anche combinarli: raccogli con SpiderFoot, poi segui una relazione precisa nel [grafo di Maltego](/articoli/maltego/). Se vuoi un flusso ripetibile da terminale guarda [Recon-ng](/articoli/reconng/), mentre per un elenco veloce di indirizzi basta [theHarvester](/articoli/theharvester/).

## Problemi comuni

- **La scansione resta a 0%:** i moduli scelti potrebbero non accettare quel tipo di bersaglio. Un modulo per domini non parte da un IP.
- **Nessun risultato:** controlla di aver scritto bene il dominio, togli `-q` e leggi gli errori.
- **Limite di richieste superato:** la fonte ha bloccato le interrogazioni. Aggiungi la chiave API nelle impostazioni o controlla il tuo piano.
- **Un modulo non si carica:** può mancare una libreria Python. Ripeti l'installazione di `requirements.txt`.
- **Risultati non salvati:** controlla lo spazio su disco e i permessi della cartella dei dati.

## Come rilevare SpiderFoot e ridurre ciò che trova

Una scansione passiva è difficile da rilevare, perché avviene fuori dalla tua rete. La difesa più utile è ridurre i dati pubblici: lancia SpiderFoot sul tuo dominio e correggi ciò che emerge, in quest'ordine.

1. **Chiudi i servizi esposti.** Togli da Internet database e desktop remoto, e metti l'accesso remoto dietro una VPN. Rendi privati i bucket cloud.
2. **Spegni i sistemi dimenticati.** Dismetti gli ambienti di prova e cancella i loro record DNS. Un record che punta a un servizio abbandonato può permettere un subdomain takeover (qualcun altro prende il controllo del sottodominio).
3. **Blocca il trasferimento di zona.** Consentilo solo ai tuoi server DNS secondari.
4. **Rendi inutili le password uscite.** Attiva l'autenticazione a più fattori, cambia le password comparse in una fuga di dati e impedisci di riutilizzarle.
5. **Controlla i nuovi certificati.** I registri sono pubblici: un nome interno scritto in un certificato diventa visibile a tutti.
6. **Pulisci i documenti.** Togli i metadati prima di pubblicarli e limita i dettagli tecnici negli annunci di lavoro.

I moduli attivi invece lasciano tracce. Nei registri DNS cerca molte richieste per nomi inesistenti in poco tempo e tentativi di trasferimento di zona. In quelli web cerca un solo indirizzo che visita molte pagine in sequenza. Limita la frequenza delle richieste e crea un avviso su questi segnali: provano una scansione, non quale programma l'ha fatta.

Alcuni dati non si ritirano: WHOIS storico, vecchi certificati e fughe già pubblicate. Trattali come noti a chi attacca.

Proteggi anche il tuo SpiderFoot. Il suo database raccoglie email, punti deboli e dati dei clienti: tieni la pagina web locale, imposta la password e cancella le scansioni che non servono più.

## Domande frequenti su SpiderFoot

### SpiderFoot è gratis?

Sì, SpiderFoot 4.0 è software libero con licenza MIT. Possono costare alcuni servizi esterni che interroga: molti offrono un piano gratuito, con limiti sul numero di richieste.

### Usare SpiderFoot è legale?

Dipende da che cosa cerchi, su chi e con quali moduli. Consultare fonti pubbliche è diverso dal contattare i sistemi di altri, e anche i dati personali pubblici hanno regole proprie. Per un test serve un'autorizzazione scritta che indichi i bersagli e le attività permesse.

### SpiderFoot è sicuro da installare?

Il codice è aperto e Kali lo distribuisce come pacchetto: scaricalo da lì o dal progetto ufficiale. Il rischio pratico è la configurazione, perché la pagina web parte senza password. Lasciala raggiungibile solo dal tuo computer.

### Esiste un modo per usare SpiderFoot online?

Non nella versione originale: si usa dal browser, ma il programma gira sulla tua macchina. I siti che offrono SpiderFoot online non fanno parte del progetto. Se vuoi raggiungerlo da fuori casa, mettilo su un tuo server con una password e limita chi può entrare.

## Fonti

- [SpiderFoot su Kali Linux: pacchetto e opzioni](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: raccolta di informazioni sul bersaglio](https://attack.mitre.org/tactics/TA0043/)
