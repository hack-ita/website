---
title: "Nmap: cos'è, comandi e come scansionare le porte"
slug: nmap
description: "Nmap spiegato semplice: download, comandi pronti e scansione di tutte le porte. Poi script NSE, UDP, firewall e come accorgersi di chi ti sta scansionando."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2026-02-20T00:00:00.000Z
lastmod: 2027-01-01T00:00:00.000Z
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
---
**Nmap è il programma gratuito che ti dice quali computer ci sono su una rete e quali porte hanno aperte.** Qui lo installi, lanci la prima scansione e trovi i comandi pronti da copiare. Poi vedi il percorso completo per un penetration test, gli script più utili e le tracce che una scansione lascia.

## Cos'è Nmap e a cosa serve

Nmap, cioè **Network Mapper**, è un programma gratuito e open source che manda pacchetti a un computer e guarda come risponde. Da quelle risposte capisce quattro cose:

- quali macchine sono accese;
- quali **porte** sono aperte, cioè quali servizi accettano connessioni;
- quale programma risponde su ogni porta, e spesso la versione;
- quale sistema operativo c'è probabilmente dietro.

Chi attacca lo usa per scegliere da dove entrare. Chi difende lo usa per scoprire che cosa ha lasciato aperto. Il comando è lo stesso, cambia chi ti ha dato il permesso.

## Nmap download: Windows, Linux, Mac e Android

| Sistema | Come si installa |
| --- | --- |
| Windows | Scarica il file `setup.exe` da **nmap.org**. Dentro trovi anche Zenmap e Npcap |
| Kali Linux | È già installato |
| Ubuntu e Debian | `sudo apt install nmap` |
| Mac | Pacchetto `.dmg` da nmap.org |
| Android | Nell'app Termux: `pkg install nmap`. Senza root alcune scansioni non funzionano |

Su Linux aggiorni l'elenco e installi così, poi controlli la versione:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

Su Windows installa il file scaricato da nmap.org, poi apri il Prompt dei comandi o PowerShell. I comandi di Nmap di questa guida sono gli stessi, senza `sudo`. Le scansioni avanzate vogliono una finestra aperta come amministratore.

### Zenmap e Nmap online

**Zenmap** è l'interfaccia grafica ufficiale: scegli un profilo, scrivi l'indirizzo e vedi il comando che sta usando. È un buon modo per iniziare.

**Nmap online** sono siti che lanciano la scansione dai loro server. Vanno bene per vedere le porte aperte del tuo indirizzo pubblico. Non vedono la tua rete interna e conoscono sia il bersaglio sia il risultato, quindi non usarli con i sistemi di un cliente.

## Come usare Nmap: la prima scansione

Negli esempi il bersaglio è `192.168.56.20`, una macchina di laboratorio. Parti da qui:

```bash
nmap 192.168.56.20
```

Senza altre opzioni Nmap controlla le 1.000 porte TCP più usate. Se invece non sai quali macchine ci sono, cerca prima quelle accese:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` trova i dispositivi senza guardare le porte. Il secondo comando salva solo gli indirizzi attivi, il terzo li scansiona tutti. Sulla rete locale Nmap usa l'ARP, che funziona anche quando il ping è bloccato.

## Comandi Nmap: la tabella da tenere aperta

| Opzione | Che cosa fa | Quando serve |
| --- | --- | --- |
| `-p 22,80` | Controlla solo quelle porte | Sai già che cosa cerchi |
| `-p-` | Controlla tutte le 65535 porte TCP | Sempre, in un test serio |
| `-F` | Solo le 100 porte più comuni | Hai fretta |
| `-sS` | SYN scan, veloce; richiede `sudo` | È la scelta predefinita da root |
| `-sT` | Connessione completa, senza privilegi | Non sei root o passi da un proxy |
| `-sU` | Porte UDP | DNS, SNMP, TFTP |
| `-sV` | Programma e versione | Porta aperta, non sai chi risponde |
| `-sC` | Script di base | Prime informazioni senza rischi particolari |
| `-O` | Sistema operativo | Devi capire se è Windows, Linux o altro |
| `-A` | `-O`, `-sV`, `-sC` e traceroute insieme | Laboratorio: fa molto rumore |
| `-Pn` | Salta il controllo «è acceso?» | Il ping è bloccato |
| `-n` | Non cerca i nomi DNS | Vuoi andare più veloce |
| `-T4` | Accelera | Rete stabile |
| `--open` | Mostra solo le porte aperte | Troppi risultati |
| `--reason` | Dice perché una porta ha quello stato | Un risultato non ti convince |
| `-oA scan` | Salva in tre formati | Sempre |

## Vedere quali porte sono aperte con Nmap

Ecco i casi più frequenti: una porta, più porte, un intervallo, tutte.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Per cercare la stessa porta su tutta la rete, per esempio SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed e filtered: che cosa vogliono dire

| Stato | Che cosa è successo |
| --- | --- |
| `open` | Un programma ha accettato la connessione |
| `closed` | La macchina risponde, ma lì non c'è nessun programma |
| `filtered` | Nessuna risposta: di solito c'è un firewall |
| `open / filtered` | Nmap non riesce a distinguere. Capita spesso con UDP |
| `unfiltered` | La porta si raggiunge, ma questa scansione non dice se è aperta |

Con `--reason` vedi la prova. In questa scansione di laboratorio la porta 8888 era bloccata apposta da un firewall:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

Il nome nella colonna **SERVICE** senza `-sV` è solo quello abituale di quella porta: qui `sun-answerbook` non c'entra nulla.

### SYN scan e connect scan: la differenza

![Nel SYN scan la connessione non viene mai completata](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgQmVyc2FnbGlvJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNZTjogcG9zc28gY29sbGVnYXJtaT8mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgU1lOIEFDSzogcG9ydGEgYXBlcnRhJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJTVDogbGFzY2lhIHN0YXJlJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjMyMCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjE0NS42OTkiIHk9Ijg5IiB3aWR0aD0iMjY4LjYwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU1lOOiBwb3NzbyBjb2xsZWdhcm1pPzwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNDkuMzU4IiB5PSIxNjIiIHdpZHRoPSIyNjEuMjgzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTWU4gQUNLOiBwb3J0YSBhcGVydGE8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIxMSIgeDI9IjE1MCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTc1LjU1MiIgeT0iMjM1IiB3aWR0aD0iMjA4Ljg5NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUlNUOiBsYXNjaWEgc3RhcmU8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjI4NCIgeDI9IjQxMCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5tYXA8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5CZXJzYWdsaW88L3RleHQ+Cjwvc3ZnPgo=)

`-sS` si ferma a metà: è più veloce e molti programmi non registrano la connessione. `-sT` la completa, quindi finisce più facilmente nei log. In tutti e due i casi un firewall o un IDS vede i pacchetti: «stealth» è un nome, non una garanzia.

## La scansione completa per un penetration test

Scansionare subito tutto con script e versioni è lento. Conviene farlo in due tempi: prima trovi tutte le porte TCP, poi approfondisci solo quelle aperte.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

La seconda riga mette le porte aperte in una variabile. Ecco una parte del risultato su una macchina di prova:

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

Si legge così: il sito elenca i file della cartella, quindi vale la pena aprirlo. Su SMB la firma non è obbligatoria, quindi quella macchina può essere un bersaglio per l'NTLM relay.

> `--min-rate 1000` è adatto a un laboratorio. Su una rete lenta può perdere porte: se il risultato ti sembra strano, ripeti senza.

### Scansione UDP con Nmap

Molti si fermano al TCP e perdono SNMP, DNS e TFTP. L'UDP è lento, perché spesso le porte aperte non rispondono. Parti dalle porte utili:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Aggiungere `-sV` aiuta a capire se una porta dubbia è aperta davvero.

## Script Nmap (NSE) per ogni servizio

Gli script, chiamati **NSE**, fanno domande precise a un servizio: se l'FTP accetta utenti anonimi, quali file ci sono su un sito, quale dominio Windows c'è dietro. Questa è la mappa dalla porta al passo successivo:

| Porta | Comando | Poi |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | [Porta 21](/articoli/porta-21-ftp/) |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/articoli/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | [Porta 25](/articoli/porta-25-smtp/) |
| 80 e 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | [ffuf](/articoli/ffuf/) e [Burp Suite](/articoli/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | [ldapsearch](/articoli/ldapsearch/) |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | [SMB](/articoli/smb/) e [NetExec](/articoli/netexec/) |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | [Porta 1433](/articoli/porta-1433-mssql/) |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Monta la cartella condivisa |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | [Porta 3306](/articoli/porta-3306-mysql/) |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Porta 3389](/articoli/porta-3389-rdp/) |

Altri tre controlli utili: il trasferimento di zona [DNS](/articoli/dns/), i cifrari TLS deboli e le informazioni SNMP.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Per trovare uno script e leggere che cosa fa prima di usarlo:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Cercare vulnerabilità con Nmap

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` controlla i vecchi problemi di SMB, compreso MS17-010, quello di EternalBlue. La categoria `vuln` prova davvero alcune debolezze e può far cadere un servizio fragile: in produzione concordala prima.

`vulners` invece confronta la versione con un archivio online di CVE. Attenzione ai falsi allarmi: molte distribuzioni correggono il difetto senza cambiare il numero di versione. Tieni conto anche che lo script manda nomi e versioni dei programmi a un servizio esterno.

### Trovare i domain controller

In una rete Windows cerca le macchine con queste porte aperte insieme: [Kerberos](/articoli/kerberos/), LDAP, SMB e Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap attraverso un tunnel

Se raggiungi la rete interna solo passando da una macchina già compromessa, usa proxychains. Serve `-sT`, perché il proxy trasporta connessioni complete e non pacchetti costruiti a mano. Il ping non passa, quindi aggiungi `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall e IDS: cosa funziona davvero

Prima di provare trucchi, scopri se il filtro c'è. L'ACK scan non cerca porte aperte: dice quali porte il firewall lascia passare.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Tecnica | Comando | Quanto aiuta |
| --- | --- | --- |
| Rallentare | `nmap -T2 --max-rate 10 192.168.56.20` | È la più utile: resta sotto le soglie di molti allarmi |
| Porta sorgente | `sudo nmap --source-port 53 192.168.56.20` | Solo contro firewall configurati male |
| Frammentare | `sudo nmap -f 192.168.56.20` | Poco: i firewall moderni ricompongono i pacchetti |
| Esche | `sudo nmap -D RND:5 192.168.56.20` | Confonde i log, ma il tuo indirizzo è nell'elenco |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Nasconde il tuo IP, ma serve una macchina intermedia con caratteristiche ormai rare |

C'è poi un dettaglio che tradisce quasi tutti: gli script web si presentano con il nome di Nmap. In laboratorio, una sola scansione con `-sV`, `http-title` e `http-enum` ha lasciato **2.212 richieste firmate** nel registro del server. Il nome si cambia così:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

Il numero di richieste però resta quello, e si nota comunque.

## Salvare i risultati e confrontarli

Nmap non salva nulla da solo. Con `-oA` ottieni tre file: testo, XML e una versione comoda per `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` riprende una scansione interrotta. `xsltproc` trasforma l'XML in una pagina da aprire nel browser. `ndiff` confronta due scansioni e mostra che cosa è cambiato: è il modo più semplice per accorgersi di una porta nuova.

### myNmap: tutto il percorso in un comando

Per CTF e laboratori abbiamo scritto **myNmap**, uno script open source che lancia in sequenza scansione completa, versioni, script, sistema operativo e UDP. Il motore resta Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Come accorgersi di una scansione Nmap

Ecco che cosa vede chi sta dall'altra parte:

- **Nel firewall**: un solo indirizzo che tocca decine di porte o di macchine in poco tempo.
- **Nel server web**: una raffica di errori 404 e la scritta `Nmap Scripting Engine`.
- **In Wireshark**: tanti pacchetti SYN senza una connessione completa.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Per difenderti:

- **Chiudi quello che non serve.** Una porta chiusa non si attacca.
- **Metti un [firewall](/articoli/firewall/)** che blocca tutto e apre solo il necessario, anche fra le reti interne.
- **Scansionati da solo** una volta a settimana e confronta i risultati con `ndiff`.
- **Non fidarti di una porta cambiata**: spostare SSH su un'altra porta riduce il rumore, ma `-p-` lo trova lo stesso.

## Nmap è legale?

Il programma sì. Puoi usarlo sulle tue macchine, nei laboratori e dove hai un permesso scritto. Scansionare sistemi di altri senza permesso è un terreno scivoloso: le leggi cambiano da Paese a Paese, il provider può bloccarti e, se dopo la scansione entri in un sistema, il reato è chiaro.

Anche gli autori di Nmap consigliano di avere sempre un'autorizzazione scritta. Per provare senza problemi c'è **scanme.nmap.org**, una macchina che il progetto mette a disposizione per qualche scansione di prova.

## Errori comuni

| Problema | Causa probabile | Soluzione |
| --- | --- | --- |
| `Host seems down` | Il ping è bloccato | Aggiungi `-Pn` |
| Tutte le porte `filtered` | Firewall, oppure VPN scollegata | Controlla la rete, poi prova `--reason` |
| La scansione non finisce mai | `-p-` con script e versioni insieme | Dividi in due tempi |
| Manca un servizio che sai esserci | È su una porta alta o su UDP | `-p-`, poi `-sU` |
| Errore di permessi | `-sS`, `-sU` e `-O` vogliono i privilegi | Usa `sudo`, oppure `-sT` |

## Domande frequenti

**Nmap è un rischio per la sicurezza?** Averlo sul PC no. Può dare problemi agli apparecchi vecchi e a quelli industriali, che a volte si bloccano anche con una scansione semplice.

**Nmap o Masscan?** [Masscan](/articoli/masscan/) è più veloce su reti enormi, Nmap è più preciso e riconosce i servizi. Spesso si usano uno dopo l'altro.

**Quanto dura una scansione?** Da pochi secondi a ore: dipende da quante porte controlli, da quante macchine e dal firewall. Premi Invio durante la scansione per vedere a che punto è.

**Nmap sostituisce uno scanner di vulnerabilità?** No. Trova servizi e qualche difetto noto; per un controllo completo serve un programma dedicato.

## Fonti

- [Nmap Reference Guide: tutte le opzioni](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: stati delle porte, scoperta host e tecniche](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: download e Zenmap](https://nmap.org/download.html)
