---
title: "Hashcat: come usarlo per craccare hash, con esempi"
slug: hashcat
description: "Come usare Hashcat su Kali e Windows: tipi di hash, dizionario, regole e maschere, con esempi per NTLM, Kerberos, Wi-Fi, ZIP e Office. Prova reale e difesa."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2026-02-04T00:00:00.000Z
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
lastmod: 2027-01-01T00:00:00.000Z
---
Hashcat recupera una password partendo dal suo hash: calcola l'impronta di milioni di password candidate e la confronta con quella che hai catturato, finché trova quella giusta. Non inverte l'hash (l'hash è l'impronta irreversibile con cui una password viene salvata): lo indovina provando. Gira su Linux, Windows e macOS, con scheda video o solo processore, ed è lo strumento con cui in un test autorizzato trasformi un hash preso da un database, da Windows o dal Wi-Fi in una password in chiaro. Ti serve prima l'hash da craccare e una lista di parole come rockyou.

## Installare Hashcat e verificare la scheda video

Su Kali, Debian e Ubuntu lo installi dai pacchetti. Su Windows scarichi l'archivio dei binari dalla pagina ufficiale, lo estrai e lanci `hashcat.exe` dal Prompt dei comandi dentro quella cartella. Sui computer Apple non serve altro.

```bash
# Installazione su Kali, Debian e Ubuntu
sudo apt install hashcat
```

Per andare veloce serve il driver giusto per la tua scheda: NVIDIA vuole il driver NVIDIA e il CUDA Toolkit; AMD su Linux ROCm, su Windows Adrenalin Edition e HIP SDK; Intel il Compute Runtime; con il solo processore usi Intel CPU Runtime o PoCL. Senza il driver Hashcat gira solo sul processore, molto più lentamente.

```bash
# Versione e schede riconosciute
hashcat --version
hashcat -I
```

`hashcat -I` elenca le schede che Hashcat vede. Se compare la tua GPU, sei pronto. Se dà `No devices found`, manca il driver: reinstallalo e riavvia. La versione attuale è la 8.1.0, del 30 novembre 2026.

```bash
# Velocità per un solo tipo di hash, qui NTLM
hashcat -b -m 1000
```

Il benchmark (`-b`) misura quanti hash al secondo la tua scheda prova per un tipo preciso. È il caso migliore: nella realtà la velocità dipende dal numero di hash e dal tipo di attacco. Se la scheda si scalda rallenta; a 90 gradi Hashcat si ferma da solo.

## Come si scrive un comando: -m e -a

Ogni comando segue sempre lo stesso ordine: con `-m` scegli il tipo di hash, con `-a` il tipo di attacco, poi indichi il file con gli hash e, per ultima, la lista di parole oppure la maschera. Il `-m` sbagliato è l'errore più comune: Hashcat non carica l'hash o non trova mai la password.

- `-a 0` dizionario: prova una lista di parole, una per una
- `-a 1` combinazione: unisce le parole di due liste
- `-a 3` maschera o forza bruta: prova tutte le combinazioni di un pattern
- `-a 6` parola più maschera: aggiunge caratteri in coda a ogni parola
- `-a 7` maschera più parola: aggiunge caratteri davanti

Alcune opzioni utili: `--show` rivede le password già trovate, `--left` gli hash ancora da trovare, `-o` salva il risultato su file, `-O` usa i kernel ottimizzati (più veloci, ma limitati a password corte), `-w` regola quanto carica la scheda. `--session` dà un nome al lavoro così puoi fermarlo e riprenderlo.

```bash
# Lavoro lungo con un nome, poi ripreso
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Premi `q` per fermare e salvare lo stato, poi `--restore` riparte esattamente da dove era arrivato: utile nelle campagne lunghe.

## Quale tipo di hash hai: i -m più frequenti

Non esiste un modo certo per riconoscere un hash guardandolo: il tipo si capisce da dove viene. Un MD5 e un NTLM sono entrambi 32 caratteri esadecimali e si assomigliano. Questa è la lista dei tipi che incontri più spesso in un test, con il loro numero di `-m`.

| Tipo | -m | Dove lo trovi |
| --- | --- | --- |
| MD5 | 0 | Vecchi database web |
| SHA1 | 100 | Git, sistemi datati |
| SHA2-256 | 1400 | File scaricati, app web |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Cattura in rete, Responder |
| sha512crypt ($6$) | 1800 | File shadow di Linux |
| yescrypt ($y$) | 36100 | File shadow di Debian, Ubuntu e Kali recenti, da Hashcat 8 |
| bcrypt ($2) | 3200 | App web recenti |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA e WPA2 | 22000 | Handshake Wi-Fi |
| 7-Zip | 11600 | Archivi 7z |
| Office 2013 | 9600 | Documenti protetti |
| ZIP (WinZip AES) | 13600 | Archivi zip protetti |
| PDF 1.4-1.6 | 10500 | Documenti PDF con password |
| KeePass | 13400 | Archivio di password |
| DCC2 | 2100 | Accessi di dominio salvati in Windows |

Se sbagli tipo, Hashcat dà `Token length exception` o `No hashes loaded`. Un hash NTLM, per esempio, deve essere 32 caratteri esadecimali senza spazi e senza prefissi davanti.

> Prova nostra, Hashcat 6.2.6: su un hash di 32 caratteri il comando `hashcat --identify hash.txt` ha elencato 11 tipi possibili, fra cui MD4, MD5 e NTLM. `--identify` restringe il campo, ma la scelta finale la fai tu sapendo da dove arriva l'hash.

## Attacco a dizionario: la prima cosa da provare

L'attacco a dizionario (`-a 0`) prova ogni parola di una lista. È veloce e cattura le password deboli o riusate, quindi si parte sempre da qui prima della forza bruta. La lista classica è rockyou: 14,3 milioni di password vere trapelate in passato.

```bash
# Su Kali rockyou è compressa: va estratta una volta
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Cerca la password di un hash MD5 con rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Quando trova, Hashcat segna lo stato come craccato e mostra l'hash seguito dalla password dopo i due punti. Se invece esaurisce la lista senza trovare tutto, ti serve una lista più grande, una maschera o delle regole. Oltre a rockyou valgono le raccolte di SecLists e CrackStation.

Nella nostra prova (Hashcat 6.2.6, solo processore), con una lista di otto parole la parola `password` è caduta subito. Le altre hanno richiesto regole e ibridi, che vedi sotto. Se preferisci la CPU o ti serve un formato raro, c'è l'alternativa storica [John the Ripper, che riconosce il formato da solo](/articoli/john-the-ripper/).

```bash
# Password già trovate e hash ancora aperti
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat ricorda in un file chiamato potfile le password già trovate. Se rilanci lo stesso comando salta gli hash già noti e li rivedi con `--show`.

## Regole: da una parola a decine di varianti

Una regola trasforma ogni parola della lista al volo: `password` diventa `Password`, `PASSWORD`, `password123`, `Password!`. Così copri le varianti che le persone costruiscono davvero, senza allungare la lista. È il passo giusto quando il dizionario liscio fallisce.

- `c` forza la maiuscola iniziale, `u` converte tutto in maiuscolo
- `$1` attacca un 1 in coda alla parola, `^1` lo antepone all'inizio
- `r` scrive la parola al contrario, `d` la duplica, `:` non la modifica

```bash
# Lista di parole più regole già pronte
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Le regole pronte stanno in `/usr/share/hashcat/rules`. La raccolta breve ora si chiama `best66.rule`; nella 6.2.6 era `best64.rule`. Una raccolta piccola moltiplica la lista di qualche decina di volte; le raccolte grandi (`dive.rule`) la moltiplicano per migliaia, ma rallentano.

```bash
# Una regola tua: maiuscola iniziale, anno e punto esclamativo
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Vedi cosa produce una regola, senza attaccare niente
hashcat --stdout -r year.rule words.txt
```

`--stdout` stampa le parole trasformate invece di attaccare: utile per controllare che la regola faccia quello che pensi prima di lanciarla sul serio.

> Nella nostra prova, con la regola best64 da 77 trasformazioni è caduta `admin123`; con una regola personale (maiuscola, anno e `!`) sono cadute `Summer2026!` e `Juventus1`. Cinque password su sei con appena otto parole di partenza. La sesta, `k9$Tz!q7Lw2`, casuale di 11 caratteri, è rimasta: nessuna lista e nessuna regola la produce.

## Maschera e forza bruta: provare i pattern

Quando le liste falliscono, l'attacco con maschera (`-a 3`) prova tutte le combinazioni di un pattern che descrivi tu. Ogni posizione ha un segnaposto: `?l` minuscole, `?u` maiuscole, `?d` cifre, `?s` simboli, `?a` tutto, `?h` cifre esadecimali. Una lettera scritta normale resta fissa.

```bash
# Una maiuscola, cinque minuscole e due cifre
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Descrivere bene il pattern taglia i tempi in modo enorme. Esempio ufficiale sulla password `Julia1984`: a forza bruta pura su maiuscole, minuscole e cifre di 9 caratteri sono 62 elevato a 9 combinazioni, più di 4 anni a 100 milioni al secondo. Con la maschera giusta (una lettera, quattro minuscole, quattro cifre) diventano 40 minuti.

```bash
# Da 6 a 8 caratteri, minuscole e cifre
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Con `-1` definisci un gruppo tuo (qui minuscole più cifre) e lo richiami con `?1`. `--increment` prova prima le lunghezze corte e poi allunga: utile quando non sai quanti caratteri ha la password. Più caratteri e più simboli aggiungi, più il tempo cresce in fretta: una password casuale lunga resta fuori portata.

## Attacchi ibridi: parola più numeri

Molte password aziendali sono una parola comune più qualche cifra o un simbolo in coda, per rispettare la policy. L'attacco ibrido unisce lista e maschera: `-a 6` aggiunge i caratteri dopo la parola, `-a 7` prima.

```bash
# Ogni parola della lista seguita da due cifre
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

Questo comando prende ogni parola e le aggiunge in coda tutte le coppie di cifre, da `00` a `99`. Con `-a 7` e `?s?d` davanti ottieni invece un simbolo e una cifra prima della parola. Nella nostra prova l'ibrido `-a 6` con due cifre ha preso `azienda26`, che nessuna lista conteneva.

## Craccare NTLM e NetNTLMv2 da Windows

In un test su Active Directory incontri due hash che si somigliano nel nome ma sono cose diverse. L'NTLM (`-m 1000`) è l'impronta statica della password in Windows, velocissima da provare. Il NetNTLMv2 (`-m 5600`) è una risposta challenge-response (un botta e risposta di autenticazione che cambia ogni volta), più lenta da craccare.

```bash
# Hash NTLM con una lista
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# Hash NetNTLMv2 catturato in rete
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

La differenza conta anche dopo: con un hash NTLM puoi entrare senza nemmeno trovare la password (Pass-the-Hash, cioè riusare l'hash come se fosse la password). Con un NetNTLMv2 no: o lo cracchi, o lo inoltri con un relay. L'hash NetNTLMv2 si cattura in rete con [Responder, che raccoglie gli hash NTLM su Linux](/articoli/responder/), e la tecnica completa la trovi nella pagina su [NTLM, Pass-the-Hash e relay in Active Directory](/articoli/ntlm/).

## Hash Kerberos: Kerberoasting e AS-REP Roasting

Due attacchi su Active Directory ti danno hash Kerberos da craccare offline. Il Kerberoasting chiede i ticket dei servizi e produce hash `-m 13100` (RC4). L'AS-REP Roasting colpisce gli utenti senza preautenticazione e produce hash `-m 18200`. Li estrai con [Impacket, il toolkit Python per SMB, Kerberos e AD](https://github.com/fortra/impacket).

![Kerberoasting, dal ticket alla password](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgQ29udHJvbGxlciBkaSBkb21pbmlvIHwgSGFzaGNhdCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBSaWNoaWVzdGEgZGVsIHRpY2tldCBkaSB1biBzZXJ2aXppbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBUaWNrZXQgY2lmcmF0byBjb24gbGEgcGFzc3dvcmQgZGVsIHNlcnZpemlvJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEhhc2ggaW4gdGdzLnR4dCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDEgfCBQYXNzd29yZCB0cm92YXRhLCBzZW56YSBhbHRyaSBjb250YXR0aSBjb24gbGEgcmV0ZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0ODciIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTUuNzg3OSIgeT0iMTE0IiB3aWR0aD0iMjY5Ljc1OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFJpY2hpZXN0YSBkZWwgdGlja2V0IGRpIHVuPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c2Vydml6aW88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijc1LjA0NzkiIHk9IjIxMCIgd2lkdGg9IjIzMS4yMzgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUaWNrZXQgY2lmcmF0byBjb24gbGE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5wYXNzd29yZCBkZWwgc2Vydml6aW88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjEwNS4zMzMiIHkyPSIyODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE5MS45MjMiIHk9IjMwNiIgd2lkdGg9IjE3Ni4xNTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggaW4gdGdzLnR4dDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1NSIgeDI9IjQ1NC42NjciIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjUyLjI4OCIgeT0iMzc5IiB3aWR0aD0iNDU1LjQyNCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUGFzc3dvcmQgdHJvdmF0YSwgc2VuemEgYWx0cmkgY29udGF0dGkgY29uIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5yZXRlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUxIiB4Mj0iMTA1LjMzMyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkthbGk8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbnRyb2xsZXIgZGk8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5kb21pbmlvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkhhc2hjYXQ8L3RleHQ+Cjwvc3ZnPgo=)

```bash
# Kerberoasting: ticket dei servizi, poi la ricerca della password
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: utenti senza preautenticazione
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Attenzione all'encryption type. Se il dominio ha disabilitato RC4 e usa AES, il `-m` cambia: per il TGS-REP AES256 è `19700`, per l'AS-REP AES256 è `32200`, da Hashcat 7. Controlla sempre il prefisso dell'hash (`$krb5tgs` o `$krb5asrep`) e l'etype prima di lanciare, altrimenti Hashcat non troverà mai un match. Le procedure complete stanno nelle pagine su [Kerberoasting, dall'SPN al Domain Admin](/articoli/kerberoasting/) e [AS-REP Roasting senza credenziali](/articoli/as-rep-roasting/).

## Hash da Linux e handshake Wi-Fi

Gli hash di Linux arrivano dal file shadow e hanno il nome utente davanti: `--username` lo salta. Il tipo sha512crypt (che inizia con `$6$`) è `-m 1800`, lento per costruzione. Sui sistemi recenti l'hash inizia con `$y$`: è yescrypt, ancora più lento, e richiede Hashcat 8 con `-m 36100`.

```bash
# Hash dal file shadow, con il nome utente davanti
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Per il Wi-Fi WPA e WPA2 il tipo è `-m 22000`. La cattura va prima convertita in hash con `hcxpcapngtool`, del pacchetto hcxtools. La password WPA va da 8 a 63 caratteri, quindi la forza bruta pura è raramente praticabile: contano le liste mirate.

```bash
# Dalla cattura all'hash, poi la ricerca della password
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Craccare ZIP, PDF, Office e KeePass

Un file protetto non si passa direttamente a Hashcat: prima si estrae il suo hash, poi si cerca la password. Gli strumenti che lo estraggono arrivano con John the Ripper, già presente su Kali.

```bash
# Estrai l'hash dal file protetto
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Documento Office 2013, con il nome del file davanti all'hash
hashcat -m 9600 --username office.txt rockyou.txt
```

Il risultato inizia con il nome del file e due punti: `--username` salta quella parte. Il numero di `-m` cambia con la versione del formato, quindi confronta l'inizio dell'hash con gli esempi ufficiali. Negli ZIP vecchi il formato è PKZIP (`-m 17200` e vicini), in quelli con AES è `-m 13600`.

## Usare le password trovate: password spray

Una volta craccate, le password servono per il passo dopo: provarle sugli account del dominio (password spray). Estrai le password dal potfile e le riusi contro i servizi.

```bash
# Estrai solo le password dagli hash craccati
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Gli account si bloccano dopo pochi errori: prova **una sola password per volta** su tutti gli utenti, poi aspetta prima della successiva. NetExec lo fa con un comando:

```bash
# Una password craccata, provata una volta su ogni utente
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Dove compare `[+]` la coppia è valida; se accanto c'è `Pwn3d!`, l'utente è anche amministratore di quella macchina. Per aprire le cartelle condivise con l'account trovato usa [Smbclient](/articoli/smbclient/). Serve un'autorizzazione scritta: provare password su account altrui è reato.

## Errori di Hashcat: Token length exception e gli altri

Alcuni messaggi di Hashcat ti dicono dove sei, non che qualcosa è rotto. Leggili così:

- `Exhausted`: provate tutte le combinazioni senza trovare tutto. Cambia lista, maschera o regole.
- `Approaching final keyspace`: restano poche parole e la velocità cala. È normale, sei alla fine.
- `No hashes loaded` o `Token length exception`: il `-m` è sbagliato o l'hash è tagliato o ha spazi e prefissi di troppo.
- `Separator unmatched`: manca o è sbagliato il carattere che divide le parti dell'hash, di solito i due punti fra hash e sale. Confronta la riga con gli esempi ufficiali.
- `Temperature abort trigger`: la scheda ha toccato i 90 gradi e si è fermata. Abbassa il carico con `-w 2`.

E c'è il limite di fondo: Hashcat indovina, non inverte. Una password lunga e davvero casuale, fuori da ogni lista e da ogni pattern ragionevole, non cade. Nella nostra prova `k9$Tz!q7Lw2` è rimasta in piedi contro lista, regole e ibridi. Questo è anche il punto di partenza della difesa.

## Come ci si difende dal cracking

Hashcat gira sul computer di chi attacca: la ricerca della password non lascia traccia nei log della rete. La difesa agisce prima (quando l'hash viene preso) e sul rendere l'hash difficile da craccare.

Se gestisci un sito, non salvare mai le password con MD5 o SHA-256: una scheda video ne prova troppe al secondo. OWASP, il progetto di riferimento per la sicurezza web, consiglia funzioni lente apposta, per prima Argon2id, e poi scrypt, bcrypt o PBKDF2. Ogni utente deve avere anche un sale (un valore casuale aggiunto alla password), così due password uguali non danno lo stesso hash. Alza la difficoltà ogni tanto: le schede di chi attacca migliorano.

In un dominio Windows proteggi prima i bersagli di questa pagina. Gli account di servizio vogliono password molto lunghe, meglio se gestite da Windows (gMSA, account che cambiano password da soli). Spegni RC4 e lascia solo AES. Controlla che nessun utente abbia la preautenticazione Kerberos disattivata e vieta le password più comuni. Il furto dell'hash, invece, si vede: sul controller di dominio l'evento 4769 con cifratura `0x17` indica un ticket chiesto in RC4, il segno tipico del Kerberoasting.

La regola che riassume tutto: la difesa non rende impossibile il cracking, lo rende così lento da non valere la pena. Servono insieme una password lunga e unica e una funzione di salvataggio lenta. Nella nostra prova gli hash erano NTLM, veloci da provare: ha resistito solo la password casuale.

## Domande frequenti

### Hashcat o John the Ripper: quale scegliere?

Hashcat quando hai una scheda video e hash comuni: è pensato per quello. [John the Ripper](/articoli/john-the-ripper/) quando lavori con il solo processore, quando hai un formato raro o quando devi estrarre l'hash da un file. Molti usano tutti e due: John estrae, Hashcat cerca.

### Hashcat è legale?

Il programma è libero e lo puoi installare. Lo usi senza problemi sulle tue password, in laboratorio o in un test con autorizzazione scritta. Craccare hash presi a qualcun altro non è permesso.

### Esiste Hashcat online, su Android o con un'interfaccia grafica?

Il progetto ufficiale è un programma da terminale per computer. Evita i siti che promettono di craccare hash: affidi a sconosciuti una password vera, magari di un cliente. Sul telefono mancano potenza e driver, quindi conviene usarlo su un computer.

### Hashcat funziona senza scheda video?

Sì, con il solo processore usando Intel CPU Runtime o PoCL, ma è molto più lento. La nostra prova è stata fatta proprio così, su CPU: funziona per pochi hash e password deboli, mentre per campagne serie la GPU fa la differenza.

### Come faccio a sapere che tipo di hash ho?

Non c'è un modo certo guardandolo: MD5 e NTLM hanno la stessa forma. `hashcat --identify` elenca i tipi possibili, ma la scelta la fai sapendo da dove viene l'hash (un dump di database, Windows, una cattura Wi-Fi).

### Posso scaricare Hashcat per Windows?

Sì. Dalla pagina ufficiale scarichi l'archivio dei binari, lo estrai e lanci `hashcat.exe` dal Prompt dei comandi dentro quella cartella. Per andare veloce su Windows servono anche i driver della tua scheda (NVIDIA CUDA o AMD HIP SDK).

### Quanto tempo serve per una password casuale di 8 caratteri?

Dipende dal tipo di hash. Con tutti i 95 caratteri della tastiera le combinazioni sono 95 elevato a 8, circa 6,6 milioni di miliardi. A 100 miliardi di tentativi al secondo, un'ipotesi da più schede video su un hash veloce come NTLM, bastano circa 18 ore. Su bcrypt, lento apposta, la stessa ricerca diventa impraticabile. Misura la tua velocità con `hashcat -b -m 1000` e fai il conto.

## Fonti

- [Hashcat: pagina ufficiale](https://hashcat.net/hashcat/)
- [Hashcat: opzioni e tipi di hash](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: attacco con maschera](https://hashcat.net/wiki/doku.php?id=mask_attack)
