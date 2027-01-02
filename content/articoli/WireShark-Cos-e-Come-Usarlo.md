---
title: "Wireshark: cos'è, download, filtri e come si usa"
slug: wireshark
description: "Wireshark spiegato semplice: download, prima cattura e filtri per IP, porta e protocollo. Poi password in chiaro, hash NTLM, HTTPS e segnali di un attacco."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2026-01-20T00:00:00.000Z
lastmod: 2027-01-01T00:00:00.000Z
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
---
**Wireshark è il programma gratuito che mostra tutto quello che passa sulla tua rete, pacchetto per pacchetto.** Qui lo installi, fai la prima cattura e impari i filtri che servono davvero. Poi vedi come si usa in un penetration test per trovare password, file e hash, e come riconoscere un attacco in corso.

## Cos'è Wireshark e a cosa serve

Wireshark è uno **sniffer**, cioè un programma che registra i pacchetti che passano dalla scheda di rete e te li mostra in chiaro, uno per uno. È gratuito, open source e nella versione che scarichi non manca niente. Un tempo si chiamava Ethereal.

Serve a tre cose:

- **Capire un guasto**: vedi quale pacchetto si perde e chi non risponde.
- **Attaccare in un test autorizzato**: trovi password in chiaro, hash e file che passano sulla rete.
- **Difendere**: riconosci scansioni, ARP spoofing e malware che chiama casa.

Gli hacker lo usano per la seconda voce: su una rete dove hanno già messo piede, ascoltano e raccolgono credenziali senza fare rumore.

Una cosa che Wireshark non fa: non buca niente da solo. Legge soltanto quello che arriva alla tua scheda.

## Wireshark download: Windows, Mac, Linux e Portable

Scaricalo solo dal sito ufficiale, **wireshark.org**. Al momento la versione stabile è la 5.0.1.

| Sistema | Che cosa scaricare |
| --- | --- |
| Windows | Windows x64 Installer, oppure Arm64 se hai un processore ARM |
| Mac | macOS Universal Disk Image |
| Linux | Il pacchetto della tua distribuzione |
| Chiavetta USB | Windows x64 PortableApps |

Su Windows accetta anche **Npcap** durante l'installazione: è il componente che cattura i pacchetti. Senza, puoi aprire file già salvati ma non registrare dal vivo.

### Installare Wireshark su Ubuntu, Debian e Kali Linux

Su Kali di solito c'è già. Su Ubuntu e Debian bastano questi comandi:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

Il secondo comando chiede se anche gli utenti normali possono catturare: rispondi **Sì**. Il terzo ti aggiunge al gruppo giusto. Poi esci e rientra nella sessione, altrimenti non vedrai le interfacce.

### Wireshark Portable, Android, iPhone e online

| Che cosa cerchi | Come si fa |
| --- | --- |
| Wireshark Portable | È la versione PortableApps per Windows. Per catturare dal vivo serve comunque Npcap |
| Wireshark per Android | Non esiste un'app ufficiale. PCAPdroid cattura il traffico del telefono senza root e salva un file da aprire sul PC |
| Wireshark per iPhone | Serve un Mac: colleghi il telefono via USB e crei l'interfaccia `rvi0` con `rvictl` |
| Wireshark online | Ci sono siti che analizzano un file caricato. Evitali con traffico vero: dentro possono esserci password |

Su Mac, con l'iPhone collegato:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Diffida degli APK che si chiamano «Wireshark»: non arrivano dal progetto.

## Come usare Wireshark: la prima cattura

1. Apri Wireshark e fai doppio clic sull'interfaccia che mostra traffico: Wi-Fi, `eth0` oppure `tun0` se usi una VPN da laboratorio.
2. Apri un sito o lancia il comando che vuoi osservare.
3. Premi il quadrato rosso per fermare la cattura.
4. Scrivi un filtro in alto, per esempio `dns`, e premi Invio.
5. Salva con **File**, **Save As**: ottieni un file `.pcapng` da riaprire quando vuoi.

La finestra ha tre parti. In alto c'è l'elenco dei pacchetti. Sotto trovi il pacchetto scelto, diviso per livelli: Ethernet, IP, TCP, applicazione. Nell'ultima ci sono i byte veri.

Prima di leggere i singoli pacchetti guarda il quadro generale, nel menu **Statistics**:

- **Protocol Hierarchy** dice quali protocolli ci sono. Se compare FTP o Telnet, parti da lì.
- **Conversations** mostra chi parla con chi e quanto.
- **Endpoints** elenca tutte le macchine viste.

## Perché vedo solo il mio traffico?

Perché lo switch consegna a ogni porta solo i pacchetti destinati a quella macchina. Da un computer qualsiasi vedi il tuo traffico più i messaggi inviati a tutti, come ARP e LLMNR. La **modalità promiscua**, che accetta anche i pacchetti destinati ad altri, non basta: quei pacchetti non arrivano proprio.

Per vedere il resto hai tre strade:

| Strada | Quando si usa |
| --- | --- |
| Porta mirror dello switch | Sei chi gestisce la rete: lo switch copia il traffico su una porta |
| Cattura sulla macchina giusta | Hai già accesso al server o al PC che ti interessa |
| ARP spoofing | In un test autorizzato: convinci la vittima che il router sei tu |

![Con l'ARP spoofing il traffico passa prima da te](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaXR0aW1hIHwgVHUgY29uIFdpcmVzaGFyayB8IFJvdXRlciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBEaWNpIGRpIGVzc2VyZSBpbCByb3V0ZXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgVGkgbWFuZGEgaWwgc3VvIHRyYWZmaWNvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IExvIGlub2x0cmkmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUmlzcG9zdGEgZGVsIHNlcnZlciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBMYSBjb25zZWduaSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNjEuNTY1OSIgeT0iMTE0IiB3aWR0aD0iMjU4LjIwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIERpY2kgZGkgZXNzZXJlIGlsIHJvdXRlcjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTYzIiB4Mj0iMTA1LjMzMyIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNjEuMTgwNyIgeT0iMTg3IiB3aWR0aD0iMjU4Ljk3MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFRpIG1hbmRhIGlsIHN1byB0cmFmZmljbzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjIzNiIgeDI9IjI3NiIgeTI9IjIzNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzAzLjIxMyIgeT0iMjYwIiB3aWR0aD0iMTMyLjI0MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIExvIGlub2x0cmk8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjMwOSIgeDI9IjQ1NC42NjciIHkyPSIzMDkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1NC42NzgiIHk9IjMzMyIgd2lkdGg9IjIyOS4zMTIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBSaXNwb3N0YSBkZWwgc2VydmVyPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzgyIiB4Mj0iMjg0IiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMTEuNjQyIiB5PSI0MDYiIHdpZHRoPSIxNTguMDUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBMYSBjb25zZWduaTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDU1IiB4Mj0iMTA1LjMzMyIgeTI9IjQ1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZpdHRpbWE8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR1IGNvbjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldpcmVzaGFyazwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Sb3V0ZXI8L3RleHQ+Cjwvc3ZnPgo=)

Il primo comando fa passare i pacchetti verso il router, così la vittima non resta senza rete. Il secondo avvia l'inganno: qui `192.168.56.20` è la vittima e `192.168.56.1` il router.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

Le altre tecniche sono nella guida allo [sniffing di rete](/articoli/sniffing/).

## Filtri Wireshark: cattura e visualizzazione

Wireshark ha due tipi di filtro con due scritture diverse. Confonderli è l'errore più comune.

| Tipo | Quando agisce | Esempio |
| --- | --- | --- |
| Filtro di cattura | Prima: quello che escludi non viene salvato | `host 192.168.56.20 and port 80` |
| Filtro di visualizzazione | Dopo: nasconde, ma i pacchetti restano nel file | `ip.addr == 192.168.56.20 && tcp.port == 80` |

Nel dubbio cattura tutto e filtra dopo. Il filtro di cattura serve quando la rete è molto carica o quando vuoi togliere la tua sessione SSH con `not port 22`.

### Filtrare per indirizzo IP

| Che cosa vuoi vedere | Filtro |
| --- | --- |
| Tutto il traffico di un IP | `ip.addr == 192.168.56.20` |
| Solo IP sorgente | `ip.src == 192.168.56.20` |
| Solo IP di destinazione | `ip.dst == 192.168.56.20` |
| Una sottorete intera | `ip.addr == 192.168.56.0/24` |
| Il dialogo fra due macchine | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Filtrare per porta e per protocollo

| Che cosa vuoi vedere | Filtro |
| --- | --- |
| Una porta TCP | `tcp.port == 443` |
| Porta sorgente | `tcp.srcport == 443` |
| Porta di destinazione | `tcp.dstport == 80` |
| Una porta UDP | `udp.port == 53` |
| Più porte insieme | `tcp.port in {80, 443, 8080}` |
| Un protocollo | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Se cerchi HTTPS, il nome del filtro è `tls`. Una parte dei siti però usa HTTP/3, che viaggia su UDP: aggiungi `quic` o non la vedrai.

### Filtrare per MAC address, testo e con AND, OR, NOT

| Che cosa vuoi vedere | Filtro |
| --- | --- |
| Un MAC address | `eth.addr == 02:00:00:00:00:01` |
| Un produttore di schede | `eth.addr[0:3] == 02:00:00` |
| Una parola nel pacchetto | `frame contains "password"` |
| Una parola, maiuscole o minuscole | `frame matches "(?i)passw"` |
| Due condizioni insieme (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Una delle due (OR) | `tcp.port == 80 or tcp.port == 443` |
| Tutto tranne il rumore (NOT) | `!(arp or dns)` |

I primi tre byte del MAC si chiamano **OUI** e dicono chi ha prodotto la scheda. Wireshark mostra già il nome del produttore; per un indirizzo solo c'è lo strumento OUI Lookup su wireshark.org. Un MAC può essere falsificato, quindi prendilo come indizio.

> **Attenzione a `!=`**: dalla versione 3.6 `ip.addr != 192.168.56.20` esclude davvero quell'indirizzo. Nelle guide vecchie trovi scritto il contrario.

## Trovare password in chiaro con Wireshark

Alcuni protocolli mandano nome utente e password senza cifrarli. Questi filtri ti portano direttamente al pacchetto giusto:

| Protocollo | Filtro | Che cosa trovi |
| --- | --- | --- |
| HTTP, modulo di login | `http.request.method == "POST"` | I campi del modulo |
| HTTP Basic | `http.authbasic` | Utente e password già decodificati |
| Cookie | `http.cookie or http.set_cookie` | La sessione da riusare |
| FTP | `ftp.request.command in {"USER", "PASS"}` | Le credenziali |
| Telnet | `telnet` | Tutto quello che viene digitato |
| POP3 | `pop.request.command == "PASS"` | La password della posta |
| IMAP | `imap.request contains "LOGIN"` | Utente e password |
| SMTP | `smtp.req.command == "AUTH"` | Credenziali in Base64 |
| SNMP | `snmp.community` | La community string, che vale come password |
| LDAP | `ldap.simple` | Password del bind semplice |

Trovato il pacchetto, clic destro, **Follow**, **TCP Stream**: Wireshark rimonta tutta la conversazione. Questa è una sessione FTP di laboratorio:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Con un file grande conviene [TShark](/articoli/tshark/), la versione da terminale. Il primo comando elenca le credenziali trovate, il secondo estrae i moduli di login:

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

La prima colonna è il numero del pacchetto: aprilo in Wireshark e leggi la password.

## Estrarre i file da una cattura

Se un file è passato senza cifratura, Wireshark lo ricompone. Vai su **File**, **Export Objects** e scegli HTTP, SMB, FTP-DATA o TFTP. Da terminale:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Cerca script, configurazioni e backup: spesso contengono altre password. Il filtro `smb2.filename` mostra i nomi dei file aperti sulle condivisioni [SMB](/articoli/smb/). Apri quello che estrai in una macchina virtuale: può essere malware.

## Ricavare un hash NTLMv2 da Wireshark

Quando Windows si autentica con [NTLM](/articoli/ntlm/), la password non passa in chiaro. Passa però una risposta calcolata dalla password, e quella si può attaccare offline. Servono due pacchetti: la sfida del server e la risposta del client, che trovi con `ntlmssp.messagetype == 0x00000003`.

Questi comandi prendono i pezzi e li mettono nel formato di Hashcat. Vanno bene per un file con **una sola** autenticazione; se ce ne sono di più, isola prima la conversazione.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

In laboratorio, con TShark 4.2.2, l'hash ottenuto così è stato craccato con Hashcat e ha restituito la password usata per la prova. Se la password è lunga e casuale, invece, non uscirà.

Due filtri simili, utili in Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` mostra i ticket di servizio con cifratura RC4, quelli cercati nel Kerberoasting. Il resto è nella guida a [Kerberos](/articoli/kerberos/).
- `llmnr or nbns or mdns` mostra i PC che chiedono un nome a tutta la rete: lì [Responder](/articoli/responder/) può rispondere al posto del server vero.

## Wireshark può vedere il traffico HTTPS?

Vede con quali siti parli, non le pagine che apri né quello che scrivi. Anche senza chiavi ricavi parecchio:

| Filtro | Che cosa dice |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | Il nome del sito richiesto, se non è nascosto da ECH |
| `tls.handshake.ja4` | L'impronta del programma che si collega: utile per riconoscere un malware |
| `dns.qry.name contains "example"` | Il nome cercato poco prima, se il DNS non è cifrato |

Per leggere il contenuto servono le chiavi della sessione. Firefox, Chrome e curl le salvano in un file quando esiste la variabile `SSLKEYLOGFILE`. Chiudi il browser, poi:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Avvia la cattura e visita il sito dal browser appena aperto.
2. Vai su **Edit**, **Preferences**, **Protocols**, **TLS**.
3. In **(Pre)-Master-Secret log filename** scegli il file `keys.log`.
4. Filtra con `http or http2`: ora leggi richieste e risposte.

Funziona sul tuo browser o su una macchina che controlli. Le chiavi di un altro computer non si indovinano catturando il traffico. Cancella il file quando hai finito: chi lo ha può decifrare tutto.

## Wireshark e Wi-Fi: cosa serve per catturare

Sul Wi-Fi vedi di norma solo il tuo traffico. Per ascoltare gli altri serve una scheda in **modalità monitor**, che riceve tutto quello che passa sul canale. Su Linux molte schede la supportano, su Windows poche.

Una rete WPA2 resta comunque cifrata. Wireshark la decifra solo se hai la password e hai catturato i quattro pacchetti iniziali, l'**handshake**, che trovi con `eapol`. La chiave si inserisce in **Preferences**, **Protocols**, **IEEE 802.11**: scrivi la password, i due punti e il nome della rete. Con WPA3 avere la password non basta per leggere il traffico degli altri.

Il filtro `wlan.fc.type_subtype == 0x0c` mostra i pacchetti di disconnessione: se sono tantissimi, qualcuno sta forse buttando fuori i client.

## Catturare su un computer remoto

In un test hai spesso una shell su un server senza interfaccia grafica. Con SSH lo catturi lì e lo guardi in tempo reale sul tuo PC:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` è importante: senza, cattureresti anche la connessione che trasporta la cattura. Se vuoi lasciarla accesa a lungo, `dumpcap` tiene solo gli ultimi dieci file da circa 100 MB e non riempie il disco:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Riconoscere un attacco con Wireshark

Ecco gli stessi strumenti dal lato di chi difende. Ogni filtro dà un indizio, poi va controllato.

| Sospetto | Filtro | Che cosa guardare |
| --- | --- | --- |
| Scansione delle porte | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Un solo IP verso tantissime porte |
| ARP spoofing | `arp.duplicate-address-detected` | Due MAC per lo stesso IP, spesso quello del router |
| DNS tunneling | `dns.qry.name.len > 50` | Nomi lunghi e casuali sotto lo stesso dominio |
| Malware che chiama casa | `tls.handshake.type == 1` | Connessioni allo stesso sito a intervalli regolari |
| Brute force sul web | `http.response.code >= 400` | Raffica di errori sulla pagina di login |
| Rete con problemi | `tcp.analysis.retransmission` | Pacchetti inviati di nuovo: di solito è un guasto, non un attacco |

Per il malware apri **Statistics**, **I/O Graph**: un picco ogni 60 secondi preciso si nota subito, in un elenco di pacchetti no. Sul secondo caso trovi altro nella guida al [DNS tunneling](/articoli/dns-tunneling/).

## Come difendersi da chi usa Wireshark

- **Cifra tutto**: HTTPS, SSH, SFTP e LDAPS al posto di HTTP, Telnet, FTP e LDAP semplice.
- **Usa SNMPv3** con cifratura al posto di SNMP v1 e v2c.
- **Attiva Dynamic ARP Inspection e DHCP Snooping** sugli switch: bloccano l'ARP spoofing.
- **Spegni LLMNR e NetBIOS** e rendi obbligatoria la firma SMB.
- **Usa WPA3** sul Wi-Fi, e una VPN sulle reti pubbliche.

Chi ascolta soltanto non manda pacchetti, quindi è quasi impossibile da scoprire. Nmap può provare a capire se una scheda sulla stessa rete è in modalità promiscua, ma il risultato è un indizio e non una prova:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wireshark o tcpdump: quale scegliere?

| Programma | Usalo quando |
| --- | --- |
| Wireshark | Devi capire e seguire una conversazione con il mouse |
| [TShark](/articoli/tshark/) | Vuoi gli stessi filtri dentro uno script |
| [tcpdump](/articoli/tcpdump/) | Sei su un server remoto e vuoi solo registrare |
| dumpcap | Devi catturare per ore con poca memoria |

La combinazione più comoda è questa: registri con tcpdump sul server, poi apri il file con Wireshark sul tuo PC.

## È legale usare Wireshark?

Sì, il programma è legale e puoi usarlo sulla tua rete e sulle macchine che gestisci. Cambia tutto se intercetti le comunicazioni di altri senza permesso: in Italia l'**articolo 617-quater** del codice penale prevede la reclusione da un anno e sei mesi a cinque anni.

Vale anche sul Wi-Fi di un bar o di un hotel: che la rete sia aperta non ti autorizza a leggere il traffico dei clienti. In un'azienda serve un incarico scritto che dica quali reti puoi catturare e per quanto tempo conservi i file.

## Errori comuni

| Problema | Causa probabile | Soluzione |
| --- | --- | --- |
| Nessuna interfaccia su Windows | Manca Npcap | Reinstalla Wireshark e lascia la spunta su Npcap |
| Nessuna interfaccia su Linux | Non sei nel gruppo `wireshark` | Ripeti i comandi di installazione, poi esci e rientra |
| Barra del filtro rossa | Hai scritto un filtro di cattura al posto di uno di visualizzazione | Usa `tcp.port == 80`, non `port 80` |
| Nessun pacchetto HTTP | Il sito usa HTTPS | Filtra con `tls` o `quic` |
| Vedi solo il tuo PC | C'è uno switch in mezzo | Porta mirror, oppure cattura sulla macchina giusta |

## Dove esercitarsi

Parti dalla tua rete: cattura mentre apri un sito e cerca la richiesta DNS, l'handshake TCP e quello TLS. Poi passa ai file già pronti: la pagina **SampleCaptures** del wiki di Wireshark ne ha per quasi ogni protocollo, mentre **malware-traffic-analysis.net** propone casi di infezioni vere con esercizi. I file del secondo sito possono contenere malware: usa una macchina virtuale isolata.

## Domande frequenti

**Wireshark è gratis?** Sì, anche per uso aziendale. Non esiste una versione a pagamento con più funzioni.

**È difficile da imparare?** Le basi no: con cinque filtri (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) risolvi già molti casi. Il tempo serve per conoscere i protocolli.

**ChatGPT può analizzare una cattura di Wireshark?** Può aiutarti a leggere una parte esportata come testo o a scrivere un filtro, ma può sbagliare i nomi dei campi: Wireshark colora di rosso un filtro scritto male. Non caricare traffico vero, perché può contenere password e dati personali.

**Qualcuno può accorgersi che uso Wireshark?** La sola cattura non lascia tracce sulla rete. Lasciano tracce l'ARP spoofing e il programma installato su un computer aziendale controllato.

## Fonti

- [Wireshark User Guide: installazione, filtri di cattura e di visualizzazione](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, download e versione stabile](https://www.wireshark.org/faq.html)
- [Wireshark Wiki: TLS e Wi-Fi, come decifrare](https://wiki.wireshark.org/TLS)
