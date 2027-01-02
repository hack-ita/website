---
title: "Maltego: cos'è, download e come usarlo per l'OSINT"
slug: maltego
description: "Maltego spiegato semplice: cos'è, se è gratis, download e prima ricerca. Poi Transform, Machine, esempi OSINT per il pentest e come verificare i risultati."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2026-02-08T00:00:00.000Z
lastmod: 2027-01-01T00:00:00.000Z
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
---
**Maltego è un programma che cerca informazioni pubbliche su domini, email, persone e reti e le mostra come una mappa di collegamenti.** C'è una versione gratuita. Qui vedi come installarla, come fare la prima ricerca e come usarla in un test di sicurezza senza scambiare un indizio per una prova.

## Cos'è Maltego e a cosa serve

Maltego è un programma di **OSINT**, cioè di ricerca nelle fonti pubbliche. Parti da un dato, per esempio un dominio, un'email o un indirizzo IP. Maltego interroga diverse fonti e disegna una **mappa** di quello che è collegato.

Serve quando i dati sono tanti e contano i legami: due siti sullo stesso server, la stessa persona dietro due aziende, un vecchio sottodominio dimenticato. Chi attacca lo usa per preparare un test autorizzato. Chi difende lo usa per vedere che cosa si trova in giro sulla propria azienda.

Cinque parole bastano per capire il programma:

| Parola | Che cosa vuol dire | Esempio |
| --- | --- | --- |
| **Entity** | Un punto sulla mappa | `example.com`, un IP, un'email |
| **Transform** | La ricerca che parte da un punto e ne trova altri | Dal dominio ai suoi IP |
| **Link** | La linea fra due punti | Questo dominio usa questo IP |
| **Pivot** | Ripartire da un punto appena trovato | Dall'IP agli altri siti ospitati lì |
| **Machine** | Più Transform lanciate in fila | Footprint L1 su un dominio |

![Maltego chiede alle fonti e disegna i collegamenti](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IE1hbHRlZ28gfCBGb250aSBwdWJibGljaGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgSW5zZXJpc2NpIHVuIGRvbWluaW8mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVHJhbnNmb3JtOiBjaGUgY29zYSBzYWk/JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IElQLCBlbWFpbCwgc290dG9kb21pbmkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgTWFwcGEgZGVpIGNvbGxlZ2FtZW50aSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQaXZvdCBzdSB1biBwdW50byBudW92byZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNzQuMjc3NSIgeT0iMTE0IiB3aWR0aD0iMjMyLjc3OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEluc2VyaXNjaSB1biBkb21pbmlvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjcuMzI4IiB5PSIxODciIHdpZHRoPSIyODQuMDEiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm06IGNoZSBjb3NhIHNhaT88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNiIgeDI9IjQ1NC42NjciIHkyPSIyMzYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Ny43NDQiIHk9IjI2MCIgd2lkdGg9IjI0My4xNzkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBJUCwgZW1haWwsIHNvdHRvZG9taW5pPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzA5IiB4Mj0iMjg0IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2MC42MDI5IiB5PSIzMzMiIHdpZHRoPSIyNjAuMTI4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gTWFwcGEgZGVpIGNvbGxlZ2FtZW50aTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgyIiB4Mj0iMTA1LjMzMyIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTkuNDQ3MyIgeT0iNDA2IiB3aWR0aD0iMjYyLjQzOSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBpdm90IHN1IHVuIHB1bnRvIG51b3ZvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDU1IiB4Mj0iMjc2IiB5Mj0iNDU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWx0ZWdvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Rm9udGk8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cHViYmxpY2hlPC90ZXh0Pgo8L3N2Zz4K)

## Maltego è gratis? Piani e prezzi

Sì, esiste un piano gratuito senza scadenza. Si chiama **Basic** e comprende la Community Edition, spesso abbreviata in Maltego CE. Questi sono i prezzi letti sul sito ufficiale il 1° gennaio 2027:

| Piano | Prezzo | Crediti al mese |
| --- | --- | --- |
| Basic | 0 euro | 200 |
| Basic+ | 0 euro, con email governativa o di un'organizzazione | 1.000 |
| Entry | 3.000 euro all'anno | 10.000 |
| Professional | 7.500 euro all'anno | 20.000 o 40.000 |
| Enterprise | Su richiesta | Da concordare |

La versione gratuita ha due limiti che noterai presto: **24 risultati per ogni Transform** e **10.000 entity per grafo**. I crediti servono per i dati venduti da Maltego e quelli non usati si perdono a fine mese.

Nelle guide vecchie trovi ancora i nomi Classic e XL: oggi non sono più nella pagina dei prezzi. Se devi usare il piano gratuito per lavoro, controlla prima il contratto sul sito.

### Maltego license key, keygen e crack

Non ti serve una chiave di licenza per il piano gratuito: accedi con un account, il **Maltego ID**. I «keygen» e i «crack» sono programmi di sconosciuti da eseguire sul tuo PC, cioè il modo più classico per prendersi un malware. In più, le ricerche passano dai server di Maltego e di altri fornitori, quindi un programma modificato non ti regala i dati a pagamento.

## Maltego download e installazione

Scaricalo solo da **maltego.com**. Serve Java a 64 bit, versione 8, 11 o 17, e almeno 8 GB di RAM.

| Sistema | Che cosa scegliere |
| --- | --- |
| Windows | Il file EXE con Java compreso, se non hai già Java |
| Mac | Il file DMG, da trascinare in Applicazioni |
| Linux | Il pacchetto DEB, RPM oppure ZIP |
| Kali Linux | Il pacchetto `maltego`, con `apt` |

Su Kali:

```bash
sudo apt update
sudo apt install maltego
```

Su Ubuntu e Debian scarica il DEB e, dalla stessa cartella, usa il suo nome al posto di quello dell'esempio:

```bash
sudo apt install ./Maltego.deb
```

Al primo avvio scegli **Maltego ID**, poi **Online Activation** e **Browser Login**. Fai l'accesso nel browser e torna nel programma.

## Come usare Maltego: la prima ricerca

1. Apri un grafo nuovo.
2. Trascina sul foglio un'entity **Domain** e scrivi il dominio: il tuo, o uno per cui hai un permesso.
3. Fai clic destro: compare l'elenco delle Transform adatte a un dominio.
4. Lancia prima quelle sul DNS: trovano nomi, server di posta e indirizzi IP.
5. Scegli un risultato interessante e riparti da lì. Questo è il pivot.

Lancia una Transform alla volta. Con «tutte insieme» consumi crediti e riempi il grafo di dati che non hai chiesto.

### Le Machine: una ricerca già pronta

Una Machine esegue più passaggi da sola. Premi **Run Machine**, scegline una, inserisci il dominio e premi **Finish**. Queste sono già comprese e gratuite:

| Machine | Quando usarla |
| --- | --- |
| Footprint L1 | Primo sguardo a un dominio |
| Footprint L2 e L3 | Ricerca più ampia, con più risultati da ripulire |
| Footprint XXL | Aziende con molti domini |
| Company Stalker | Email legate a un dominio |
| Person - Email Address | Email di una persona |

Parti da L1. Le altre allargano la ricerca e, con essa, anche gli errori.

## Maltego OSINT: tre ricerche utili in un penetration test

Gli esempi usano `example.com`. Usa le stesse mosse solo sul perimetro scritto nel tuo incarico.

### Dal dominio ai server dimenticati

È la ricerca che rende di più. Parti dal dominio, trova i sottodomini e guarda i nomi: `old`, `dev`, `staging` e `vpn` indicano spesso macchine che nessuno aggiorna.

Una fonte ottima sono i **certificati HTTPS**: ogni certificato pubblico finisce in un registro aperto a tutti, con i nomi dei siti. Puoi leggerlo anche senza Maltego:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

Dagli IP trovati vai verso [Shodan](/articoli/shodan/), che mostra porte e servizi già visti da altri senza che tu tocchi il server.

### Dall'email alla persona

Da un indirizzo aziendale puoi risalire al nome, ai profili pubblici e allo schema delle email, per esempio nome punto cognome. Lo schema serve a preparare l'elenco degli utenti per una prova di password autorizzata.

Se l'email compare in una fuga di dati, hai trovato un **indizio, non una password**. Bisogna vedere che cosa contiene quella fuga. Se c'è un hash, va provato offline con [Hashcat](/articoli/hashcat/); se c'è solo l'email, sai soltanto che quell'account esisteva.

### Dall'IP agli altri siti

Dall'IP puoi passare alla rete e agli altri siti ospitati lì. Attenzione agli **hosting condivisi**: sullo stesso indirizzo possono vivere centinaia di siti di altre persone. Trovarsi vicini non vuol dire appartenere alla stessa azienda.

## Controllare un risultato prima di crederci

Una linea sul grafo dice «una fonte ha collegato questi due dati». Non dice che sia vero oggi. Prima di scriverlo in un report fatti tre domande: da quale fonte arriva, di quando è, lo conferma una seconda fonte?

Per un dominio bastano tre comandi. I primi due chiedono informazioni a servizi pubblici, il terzo **contatta davvero il server**, quindi serve il permesso:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Importare dati da theHarvester in Maltego

[theHarvester](/articoli/theharvester/) è più veloce a raccogliere email e sottodomini, Maltego è più bravo a mostrarli. Usali insieme. Prima raccogli e salva in JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Poi salva questo script come `harvest_to_csv.py`. Crea una tabella con il dominio nella prima colonna e quello che è stato trovato nella seconda:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Con un file di prova il risultato è questo:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

In Maltego apri la scheda **Import | Export**, scegli **Import a 3rd Party Table** e indica che cosa contiene ogni colonna. Il programma disegna le linee da solo.

## Creare una Transform in Python

Se hai una fonte tua, per esempio un inventario interno, puoi collegarla. Molte guide usano ancora `maltego-trx`, ma quel progetto è stato archiviato nel luglio 2026. Quello attuale si chiama **maltego-transforms** e vuole Python 3.11 o successivo.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Questo `project.py` prende un dominio e restituisce i suoi indirizzi IP:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Avvialo e, da un altro terminale, controlla che la Transform ci sia:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

In laboratorio la funzione, con il dominio `localhost`, ha restituito `127.0.0.1`. Per usarla nel programma aggiungi a Maltego l'indirizzo del server locale, che finisce con `/seed`. Lascia il server solo sul tuo PC: chi lo raggiunge può usare la tua fonte.

## Maltego lascia tracce?

Di solito il bersaglio non vede nulla, perché Maltego chiede a fonti esterne. Ci sono però due eccezioni:

- **alcune Transform contattano il sito**, per esempio quelle che ne fanno una copia o uno screenshot;
- **il fornitore dei dati sa che cosa hai cercato**, con quale account e quando.

Per un cliente usa account e chiavi separati, leggi la descrizione della Transform prima di lanciarla e a fine lavoro cancella grafi e chiavi. Ricorda anche che stai raccogliendo dati di persone vere: in Europa vale il GDPR, anche quando l'informazione è pubblica.

## Come difendersi: ridurre quello che Maltego trova su di te

- **Fai la ricerca sul tuo dominio** un paio di volte all'anno e confronta le mappe.
- **Spegni i sottodomini vecchi** e togli anche il record DNS.
- **Non mettere nomi riservati nei certificati**: finiscono in un registro pubblico.
- **Controlla le email aziendali** nelle fughe di dati e cambia le password coinvolte.
- **Togli i dettagli tecnici** da annunci di lavoro, profili e documenti pubblicati. Autore e programmi nascosti nei file si trovano con [FOCA](/articoli/foca/).

## Alternative a Maltego

| Programma | Scelta giusta quando |
| --- | --- |
| [theHarvester](/articoli/theharvester/) | Vuoi email e sottodomini in fretta |
| [SpiderFoot](/articoli/spiderfoot/) | Vuoi lanciare molti controlli in automatico |
| [Recon-ng](/articoli/reconng/) | Lavori da terminale e vuoi ripetere gli stessi passaggi |
| Maltego | Devi capire e mostrare i collegamenti |

Sono tutti utilizzabili gratis, almeno in una versione. Un percorso comodo è raccogliere con uno dei primi tre, mettere in ordine con Maltego e verificare a mano.

## Problemi comuni

| Problema | Causa probabile | Soluzione |
| --- | --- | --- |
| Maltego non parte | Java manca o è della versione sbagliata | Installa Java 17 a 64 bit, o il pacchetto Windows con Java compreso |
| Zero risultati | Manca una chiave, oppure i crediti sono finiti | Controlla le impostazioni della Transform e il tuo account |
| Sempre 24 risultati | È il limite della versione gratuita | Parti da un dato più preciso |
| Grafo illeggibile | Troppi punti | Cancella quelli senza collegamenti e dividi in più file |

## Domande frequenti

**Maltego è sicuro e affidabile?** Il programma ufficiale sì, se lo scarichi dal sito. I risultati invece vanno controllati: dipendono dalle fonti.

**Maltego è legale?** Sì. Conta come lo usi: raccogliere dati su una persona senza un motivo valido può violare la privacy, e provare ad accedere ai sistemi trovati senza permesso è reato.

**Si può usare Maltego online?** Sì, esiste una versione di Maltego Graph per il browser. Dal tuo account vedi se il tuo piano la comprende.

**Maltego scansiona le porte?** No, non è il suo lavoro. Può mostrarti dati già raccolti da altri, come quelli di Shodan. Per una scansione usa Nmap.

## Fonti

- [Maltego Docs: limiti della Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: installazione, requisiti e attivazione](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machines e importazione di tabelle](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
