---
title: "Nessus: cos'è, come si usa e come installarlo gratis"
slug: nessus
description: "Nessus, la guida pratica: download, installazione su Kali e Windows, limiti della versione gratuita, scansioni con credenziali, report e conferma delle falle."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2026-09-22T00:00:00.000Z
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
lastmod: 2027-01-01T00:00:00.000Z
---
**Nessus è il programma di Tenable che cerca falle note su computer, server e apparecchi di rete.** La versione gratuita, Nessus Essentials, oggi copre 5 indirizzi IP. Qui lo installi, fai la prima scansione e impari a capire quali risultati contano, come confermarli e come evitare che qualcuno rubi l'account usato per scansionare.

## Cos'è Nessus e a cosa serve

Nessus è un **vulnerability scanner** (un programma che cerca falle note) sviluppato da **Tenable**. Si collega alle macchine che gli indichi, riconosce porte, servizi e versioni e li confronta con migliaia di controlli pronti, chiamati **plugin**. Alla fine dà un elenco ordinato per gravità, con la spiegazione e la correzione.

Chi difende lo usa per sapere che cosa aggiornare prima. Chi fa [vulnerability assessment](/articoli/vulnerability-assessment/) o penetration test lo usa per non dimenticare niente su una rete grande. Nessus trova le falle, non le sfrutta: entrare resta compito tuo.

## Come funziona una scansione Nessus

![Da una scansione Nessus al controllo finale](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4OSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBNYWNjaGluYSB8IFR1JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IENlcmNhIHBvcnRlIGUgc2Vydml6aSBhcGVydGkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmlzcG9uZGUgY29uIG5vbWkgZSB2ZXJzaW9uaSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQcm92YSBpIHBsdWdpbiBhZGF0dGkgYSBxdWVpIHNlcnZpemkmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgUmVwb3J0IG9yZGluYXRvIHBlciBncmF2aXTDoCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBDb25mZXJtaSBsYSBmYWxsYSBhIG1hbm8mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDg5IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0NzciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0NzciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQ3NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjM3LjQ5MDkiIHk9Ijg5IiB3aWR0aD0iMzA2LjM1MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIENlcmNhIHBvcnRlIGUgc2Vydml6aSBhcGVydGk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSIyNzYiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjMyLjA5ODEiIHk9IjE2MiIgd2lkdGg9IjMxNy4xMzciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSaXNwb25kZSBjb24gbm9taSBlIHZlcnNpb25pPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMTEiIHgyPSIxMDUuMzMzIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0NS4wMDIzIiB5PSIyMzUiIHdpZHRoPSIyOTEuMzI5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHJvdmEgaSBwbHVnaW4gYWRhdHRpIGEgcXVlaTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNlcnZpemk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzMDciIHgyPSIyNzYiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEyOS43MTMiIHk9IjMzMSIgd2lkdGg9IjMwMC41NzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFJlcG9ydCBvcmRpbmF0byBwZXIgZ3Jhdml0w6A8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzODAiIHgyPSI0NTQuNjY3IiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzQuNDU1IiB5PSI0MDQiIHdpZHRoPSIyNjkuNzU4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gQ29uZmVybWkgbGEgZmFsbGEgYSBtYW5vPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUzIiB4Mj0iMjg0IiB5Mj0iNDUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OZXNzdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk1hY2NoaW5hPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHU8L3RleHQ+Cjwvc3ZnPgo=)

I plugin sono scritti in **NASL**, il linguaggio di Nessus. Ogni risultato ne riporta il numero: conservalo, perché serve per cercare la scheda ufficiale e per ripetere solo quel controllo.

## Nessus è gratis? Essentials, Professional, Expert e prezzi

Sì, **Nessus Essentials è gratuito**, ma oggi copre solo **5 indirizzi IP**. Molte guide scrivono ancora 16: era il limite vecchio. I suoi plugin arrivano con 30 giorni di ritardo, quindi le falle appena uscite non le vede.

| Versione | Indirizzi IP | Prezzo | Per chi è |
| --- | --- | --- | --- |
| Essentials | 5 | Gratis | Studio e rete di casa |
| Essentials Plus | 20 | 199 dollari all'anno, gratis per studenti e docenti verificati | Laboratorio, plugin in tempo reale |
| Professional | Illimitati | 4.790 dollari all'anno | Consulenti e penetration tester |
| Expert | Illimitati | Sul sito Tenable | Chi controlla anche siti web, cloud e domini esposti |

I 5 indirizzi contano in totale, non per singola scansione. Un indirizzo esce dal conto se non lo scansioni per 90 giorni. Le scansioni che cercano solo gli host accesi non consumano la licenza: usale per scegliere i cinque che contano.

## Nessus download: dove scaricarlo

Scaricalo solo dalla pagina ufficiale `tenable.com/downloads/nessus`. Il pacchetto giusto dipende dal sistema:

| Sistema | File da scegliere |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Evita le copie con crack e i siti che promettono Nessus Professional gratis: è un programma che gira da amministratore e conosce tutte le tue falle.

## Come installare Nessus su Kali Linux, Debian e Ubuntu

Gli esempi usano la versione 10.12.7: cambia il numero con quello che hai scaricato. Confronta prima il codice SHA256 con quello della pagina di download.

```bash
# Installa il pacchetto scaricato
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Avvia Nessus e controlla che sia attivo
sudo systemctl start nessusd
systemctl status nessusd

# Avvialo anche a ogni accensione
sudo systemctl enable nessusd
```

1. Apri `localhost:8834` nel browser, con https davanti. **8834** è la porta predefinita di Nessus.
2. Accetta l'avviso sul certificato: è creato dal programma stesso.
3. Scegli Nessus Essentials e registrati per ricevere per email il **codice di attivazione**.
4. Crea utente e password, poi aspetta che i plugin finiscano di prepararsi. Fino ad allora non puoi lanciare scansioni.

Se vuoi inserire il codice da terminale o controllare la licenza:

```bash
# Codice di attivazione e stato della licenza
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus su Windows e macOS

Apri l'installatore, accetta la licenza e lascia la cartella proposta. Alla fine si apre il browser sulla pagina di Nessus. Su Windows il servizio si chiama **Tenable Nessus**: se la pagina non risponde, riavvialo da Servizi.

### Nessus con Docker

L'immagine ufficiale è pensata per Nessus Professional o per uno scanner collegato alle altre piattaforme Tenable:

```bash
# Immagine ufficiale per Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

Il contenitore non conserva i dati: se lo sostituisci, perdi scansioni e impostazioni. Per imparare è più comoda l'installazione normale.

## Come usare Nessus: la prima scansione

1. **Trova gli host accesi.** Clicca **New Scan** e scegli **Host Discovery**, poi scrivi la rete, per esempio `192.168.56.0/24`.
2. **Scegli i bersagli.** Apri il risultato e segna gli indirizzi che ti interessano.
3. **Crea la scansione vera.** Scegli **Basic Network Scan** e inserisci quegli indirizzi.
4. **Controlla le porte.** In Discovery puoi passare da quelle comuni a tutte.
5. **Lancia e leggi.** Premi **Launch** e apri la scheda Vulnerabilities.

Di base Nessus prova circa 4.790 porte TCP comuni. La scansione delle porte UDP è spenta: se cerchi SNMP o DNS, accendila. Prima di partire puoi guardare la rete anche con [Nmap](/articoli/nmap/).

### Quale modello di scansione scegliere

| Modello | Quando usarlo |
| --- | --- |
| Host Discovery | Sapere chi è acceso |
| Basic Network Scan | Primo giro su qualsiasi macchina |
| Advanced Scan | Decidere tu porte, velocità e plugin |
| Advanced Dynamic Scan | Cercare una falla precisa, filtrando per CVE |
| Credential Validation | Provare le credenziali prima della scansione lunga |
| Credentialed Patch Audit | Elencare gli aggiornamenti mancanti |
| Active Directory Starter Scan | Cercare Kerberoasting, password vuote e deleghe pericolose |

Per una falla appena uscita crea un **Advanced Dynamic Scan** e filtra con il numero CVE: controlli tutta la rete per quel solo problema.

## Scansione con credenziali: perché trova molto di più

Senza credenziali Nessus vede quello che vede un estraneo: porte e versioni. Con un account entra nella macchina e legge gli aggiornamenti installati davvero. Trova di più e sbaglia di meno.

| Scansione | Che cosa vede | Quando serve |
| --- | --- | --- |
| Senza credenziali | Servizi raggiungibili dalla rete | Capire che cosa vede chi attacca |
| Con credenziali | Aggiornamenti, programmi e configurazioni | Sapere che cosa correggere |

In un incarico interno falle tutte e due: la differenza mostra che cosa è esposto subito e che cosa aiuta chi è già entrato.

### Linux: accesso con chiave SSH

Crea un utente solo per Nessus, senza password utilizzabile, che entra con una chiave. Ripeti la seconda parte su ogni server:

```bash
# Chiavi dedicate a Nessus
ssh-keygen -t ed25519 -f nessus_key

# Sul server Linux da controllare
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

In Nessus apri **Credentials**, scegli **SSH** e carica la chiave privata `nessus_key`. Per i controlli completi servono i permessi di root: si danno con `sudo`, scelto come metodo di elevazione. Se non conosci bene le chiavi parti dalla guida a [SSH](/articoli/ssh/).

### Windows: che cosa deve essere aperto

- Un account amministratore della macchina, meglio se di dominio e usato solo per le scansioni.
- Porte **139** e **445** raggiungibili da Nessus.
- Il servizio **Registro remoto** attivo: Nessus può avviarlo da solo durante la scansione.

Se l'account è locale, Windows toglie i privilegi di amministratore a chi si collega da fuori. Tenable consiglia questa chiave di registro:

```bash
:: Solo per gli account locali, non per quelli di dominio
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: A fine lavoro rimetti tutto com'era
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Finché resta attiva, però, aiuta anche chi attacca: con un hash rubato può usare gli account locali via SMB. Toglila appena hai finito, oppure usa un account di dominio.

### Come capire se le credenziali hanno funzionato

È l'errore più comune: la scansione finisce, il report sembra pulito, ma Nessus non è mai entrato. Cerca questi plugin tra i risultati:

| Plugin | Che cosa ti dice |
| --- | --- |
| 19506 | Riassunto della scansione: porte provate e controlli con credenziali sì o no |
| 141118 | Le credenziali sono valide |
| 110095 | Accesso riuscito, nessun problema di permessi |
| 104410 | Accesso fallito |
| 117887 | Ha letto gli aggiornamenti di sistema |

## Leggere i risultati e scartare i falsi positivi

Non partire dal numero di righe rosse. Quattro domande mettono in ordine quasi tutto:

- **Esiste un exploit pubblico?** Il report lo dice per ogni falla.
- **Quanto è probabile che venga usata?** Guarda il **VPR**, il voto di Tenable che tiene conto degli attacchi reali, oltre al CVSS che misura solo la gravità.
- **Da dove si raggiunge?** Un servizio su Internet viene prima di uno interno.
- **Che cosa c'è su quella macchina?** Un controller di dominio pesa più di una stampante.

Un falso positivo nasce spesso da una versione letta nel banner: la distribuzione Linux ha corretto la falla senza cambiare numero. Leggi **Plugin Output**, cioè la prova raccolta, e poi conferma. Se vuoi nascondere un risultato sbagliato usa le **Plugin Rules**: cambiano solo il report, il controllo viene eseguito lo stesso.

## Dal report Nessus ai bersagli di un penetration test

Da **Export** scegli il formato `.nessus`: è un file XML con tutti i dettagli. Questo script tiene solo le falle alte e critiche e mette in cima quelle con un exploit pubblico:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = alta, 4 = critica
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# Prima le falle con un exploit pubblico
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Crea una tabella ordinata dal report
python3 report.py scan.nessus > findings.csv
```

Salvalo come `report.py`. Se il file `.nessus` arriva da qualcun altro trattalo come non fidato, perché stai aprendo un XML scritto da altri.

### Confermare le falle a mano

Nel report finale scrivi solo quello che hai confermato. Alcuni risultati frequenti si controllano in pochi secondi:

```bash
# Conferma le falle SMB
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Conferma i cifrari deboli
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Risultato di Nessus | Che cosa permette |
| --- | --- |
| MS17-010 (plugin 97833) | Eseguire comandi su Windows senza conoscere credenziali (la falla EternalBlue) |
| SMB Signing not required (57608) | Inoltrare un accesso altrui verso quella macchina, cioè l'NTLM relay |
| SWEET32 (42873) | Cifratura debole: difficile da sfruttare, di solito in fondo alla lista |

Il secondo è segnato solo come medio, eppure in una rete Windows apre spesso la strada all'amministratore. Il colore non basta: conta che cosa puoi collegare. Il passaggio completo è nella guida a [SMB](/articoli/smb/).

### Portare i risultati in Metasploit

```bash
# Importa il report in Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Dopo `msfconsole` i comandi si scrivono dentro [Metasploit](/articoli/metasploit/), con il suo database attivo. `vulns` elenca le falle importate, `services -p 445 -R` mette gli host con quella porta aperta come bersagli del prossimo modulo.

## Nessus come bersaglio: rubare le credenziali della scansione

Nessus entra in tutte le macchine con un account potente. Per chi attacca è un regalo, e ci sono due strade.

**Una macchina compromessa aspetta la scansione.** Se Nessus accede in SSH con una password, un server controllato dall'attaccante può registrarla. Su Windows può catturare il tentativo di accesso, come fa Responder. Lo stesso account poi apre tutte le altre.

**Il server di Nessus.** Conserva credenziali, report e l'elenco delle falle non ancora corrette. Una password debole sulla porta 8834 vale quanto una mappa della rete.

| Rischio | Difesa |
| --- | --- |
| Password SSH registrata da un server compromesso | Chiavi SSH protette da una frase segreta, mai password |
| Account Windows riutilizzato altrove | Account dedicato, attivo solo durante la scansione, con Kerberos al posto di NTLM |
| Un solo account per tutto | Account diversi per server, PC e controller di dominio |
| Interfaccia raggiungibile da tutti | Ascolto solo in locale e accesso con tunnel SSH |
| Report copiati in cartelle condivise | File cifrati e accesso solo a chi corregge |

```bash
# Nessus risponde solo in locale
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# Dal tuo computer apri un tunnel verso il server
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Gli ultimi due passaggi lasciano la pagina raggiungibile solo dal server: la apri dal tuo computer, attraverso il tunnel, su `localhost:8834`.

### Accorgersi di una scansione Nessus nella propria rete

Una scansione fa rumore: un solo indirizzo prova migliaia di porte su molte macchine e lascia tentativi di accesso in serie. Registra l'indirizzo e gli orari del tuo scanner. Se vedi lo stesso comportamento da un altro indirizzo o fuori orario, trattalo come un attacco.

## Nessus, Nmap, OpenVAS o Nuclei?

| Strumento | Dove è forte | Limite |
| --- | --- | --- |
| Nessus | Tante falle note, controlli con credenziali, report pronto | 5 IP nella versione gratuita |
| Nmap | Porte, servizi e prove mirate | Non è un archivio completo di falle |
| OpenVAS (Greenbone) | Alternativa libera, nata dal codice di Nessus 2 | Più lavoro per installarlo e mantenerlo |
| Nuclei | Falle web ed esposizioni recenti, velocissimo | Vede poco dentro il sistema |

Per studiare bastano Nessus Essentials e Nmap. Per un sito aggiungi [Nuclei](/articoli/nuclei/), per una rete grande senza budget prova OpenVAS. Nessus fino al 2005 era libero: OpenVAS continua da quella versione.

## Problemi comuni di Nessus

| Problema | Soluzione |
| --- | --- |
| La pagina sulla porta 8834 non si apre | Controlla il servizio `nessusd` e usa `https`, non `http` |
| New Scan non è disponibile | I plugin si stanno ancora preparando: aspetta |
| Host accesi segnati come spenti | Spegni **Ping the remote host** in Host Discovery |
| Limite di host raggiunto | Hai già scansionato 5 indirizzi: aspetta 90 giorni o cambia licenza |
| Scansione Linux lentissima | Il prompt `PS1` dell'utente deve avere almeno quattro caratteri |

Hai dimenticato la password? Si cambia da terminale, senza reinstallare:

```bash
# Trova il tuo utente e cambia la password
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus aggiorna i plugin da solo ogni giorno. Per farlo subito:

```bash
# Aggiorna solo i plugin
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Domande frequenti su Nessus

### Qual è la differenza tra Nessus e Tenable?

Tenable è l'azienda, Nessus il suo scanner. Tenable Vulnerability Management è invece la piattaforma cloud che raccoglie i risultati di molti scanner.

### Che cos'è Nessus Agent?

È un piccolo programma installato sulla macchina da controllare, che fa i controlli dall'interno e manda i risultati. È utile per i portatili spesso fuori dalla rete e non richiede di inserire credenziali, ma non fa parte della versione gratuita.

### Nessus può bloccare un server?

È raro, ma può succedere con apparecchi vecchi o industriali. Lascia attivi i controlli sicuri, non aumentare la velocità e concorda un orario.

### Nessus funziona senza Internet?

Sì con Professional ed Expert, che hanno la registrazione offline. Nessus Essentials non la supporta.

### Posso scansionare qualsiasi indirizzo?

No. Solo macchine tue oppure di chi ti ha autorizzato per iscritto: una scansione non richiesta può bloccare un servizio e portarti problemi legali.

### Che cosa significa il nome Nessus?

È il nome inglese di Nesso, il centauro ucciso da Ercole nella mitologia greca.

## Fonti

- [Tenable Nessus: edizioni, limiti, modelli di scansione](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Installare Tenable Nessus: Linux, Windows, Docker, offline](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: creare una scansione, discovery, plugin, gravità](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
