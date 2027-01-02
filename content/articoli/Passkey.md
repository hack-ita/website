---
title: "Passkey: Cos'è, Come si Crea e Come Viene Aggirata"
slug: passkey
description: Cos'è una passkey, come crearla ed eliminarla su Google, Amazon e iPhone, e come un sito falso può riportarti alla password. Con una prova da rifare in locale.
image: /passkey.webp
draft: false
date: 2027-01-01T12:00:00.000Z
lastmod: 2027-01-01T12:00:00.000Z
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
---
Una **passkey** è una chiave digitale che sostituisce la password. Sta sul tuo telefono, sul computer o in un gestore di password, e la usi con lo stesso gesto con cui sblocchi il dispositivo: impronta, volto o PIN. Non c'è niente da ricordare e niente da scrivere in una pagina, quindi un sito falso non può fartela digitare. Qui trovi come si crea, dove si trova e come si elimina su Google, Amazon, Microsoft, Apple e WhatsApp, e che cosa succede se perdi il telefono. Se cerchi il codice che chiedono cuffie o auto, vai alla passkey Bluetooth: ha lo stesso nome ma è un'altra cosa. Poi c'è la parte offensiva. La passkey resiste bene, quindi chi attacca le gira intorno: ti riporta alla password, ruba la sessione già aperta o passa dal recupero dell'account. Vediamo come, e come si prova in un test autorizzato.

## Cos'è una passkey

Quando crei una passkey, il dispositivo genera due chiavi legate tra loro. Quella **privata** resta nel dispositivo o nel tuo gestore di password. Quella **pubblica** va al sito. Il sito non riceve mai un segreto: se gli rubano l'archivio, con le chiavi pubbliche non si entra da nessuna parte.

Un esempio. Apri un negozio online, tocchi il campo del nome utente, compare il tuo account, appoggi il dito e sei dentro. Nessuna password e, di solito, nessun codice via SMS.

Impronta e volto **non vengono inviati al sito**. Servono solo a dire al dispositivo: «sono io, usa la chiave».

### Differenza tra password e passkey

| Domanda | Password | Passkey |
| --- | --- | --- |
| Chi la conosce | Tu e, in forma protetta, il sito | Nessuno: la chiave privata non si vede |
| Si può scrivere in un sito falso | Sì | No, è legata al dominio vero |
| Si può riusare altrove | Sì, ed è il problema più comune | No, ogni sito ha la sua |
| Se violano il sito | Va cambiata | La chiave pubblica non basta per entrare |
| Se perdi il telefono | Non cambia nulla | Dipende da dove era salvata |
| Punto debole | Furto e riuso | Sblocco del dispositivo e recupero dell'account |

### Passkey sincronizzata o legata al dispositivo

- **Sincronizzata**: sta in un gestore come Password di Apple, Gestore delle password di Google, Microsoft Password Manager o Bitwarden. La ritrovi sugli altri dispositivi collegati allo stesso account.
- **Legata al dispositivo**: resta in un posto solo, per esempio una chiave di sicurezza USB o Windows Hello. È più difficile da copiare, ma se perdi l'oggetto perdi la passkey.

Per quasi tutti va bene la prima. Chi amministra sistemi importanti preferisce la seconda, con una chiave di riserva.

## Come funziona una passkey

Sotto c'è **WebAuthn**, lo standard che permette a un sito di chiedere una firma al browser. L'insieme di WebAuthn e del protocollo che parla con telefoni e chiavi fisiche si chiama FIDO2. A ogni accesso il sito manda una sfida, cioè un numero casuale usato una volta sola. Il dispositivo la firma, il sito controlla la firma con la chiave pubblica.

![Che cosa succede quando entri con una passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IEJyb3dzZXIgfCBEaXNwb3NpdGl2byB8IFNpdG8mcXVvdDssICZxdW90OzEgJmd0OyA0IHwgQXByaSBsYSBwYWdpbmEgZGkgYWNjZXNzbyZxdW90OywgJnF1b3Q7NCAmZ3Q7IDIgfCBTZmlkYSBjYXN1YWxlIGUgbm9tZSBkZWwgZG9taW5pbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBDaGllZGUgbGEgY2hpYXZlIGRpIHF1ZWwgZG9taW5pbyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBJbXByb250YSwgdm9sdG8gbyBQSU4mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgU2ZpZGEgZmlybWF0YSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDQgfCBGaXJtYSBlIGluZGlyaXp6byByZWFsZSBkZWxsYSBwYWdpbmEmcXVvdDssICZxdW90OzQgJmd0OyAxIHwgRmlybWEgdmFsaWRhOiBzZWkgZGVudHJvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNzIwIiBoZWlnaHQ9IjYzNSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSI5OSIgeTE9Ijc1IiB4Mj0iOTkiIHkyPSI2MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjczIiB5MT0iNzUiIHgyPSIyNzMiIHkyPSI2MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNzUiIHgyPSI0NDciIHkyPSI2MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNjIxIiB5MT0iNzUiIHgyPSI2MjEiIHkyPSI2MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIyMjAuNDk5IiB5PSI4OSIgd2lkdGg9IjI3OS4wMDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEFwcmkgbGEgcGFnaW5hIGRpIGFjY2Vzc288L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTM4IiB4Mj0iNjE3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzEuNDgzIiB5PSIxNjIiIHdpZHRoPSIzNTEuMDM1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTZmlkYSBjYXN1YWxlIGUgbm9tZSBkZWwgZG9taW5pbzwvdGV4dD4KICA8bGluZSB4MT0iNjIxIiB5MT0iMjExIiB4Mj0iMjc3IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjguMzk1IiB5PSIyMzUiIHdpZHRoPSIyNjMuMjA5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBDaGllZGUgbGEgY2hpYXZlIGRpIHF1ZWw8L3RleHQ+CiAgPHRleHQgeD0iMzYwIiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRvbWluaW88L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjMwNyIgeDI9IjQ0MyIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTUzLjE0NCIgeT0iMzMxIiB3aWR0aD0iMjM5LjcxMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSW1wcm9udGEsIHZvbHRvIG8gUElOPC90ZXh0PgogIDxsaW5lIHgxPSI5OSIgeTE9IjM4MCIgeDI9IjQ0MyIgeTI9IjM4MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjc3LjMxNiIgeT0iNDA0IiB3aWR0aD0iMTY1LjM2OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjQyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gU2ZpZGEgZmlybWF0YTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDUzIiB4Mj0iMjc3IiB5Mj0iNDUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTcuODA4IiB5PSI0NzciIHdpZHRoPSIzNzguMzg0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNDk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBGaXJtYSBlIGluZGlyaXp6byByZWFsZSBkZWxsYSBwYWdpbmE8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjUyNiIgeDI9IjYxNyIgeTI9IjUyNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjI1LjUwNiIgeT0iNTUwIiB3aWR0aD0iMjY4Ljk4NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjU3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ny4gRmlybWEgdmFsaWRhOiBzZWkgZGVudHJvPC90ZXh0PgogIDxsaW5lIHgxPSI2MjEiIHkxPSI1OTkiIHgyPSIxMDMiIHkyPSI1OTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR1PC90ZXh0PgogIDxyZWN0IHg9IjE5NCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QnJvd3NlcjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRpc3Bvc2l0aXZvPC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2l0bzwvdGV4dD4KPC9zdmc+Cg==)

Due dettagli fanno la differenza. Il browser scrive nei dati da firmare **l'indirizzo reale** della pagina. E una sfida già usata non vale più, quindi registrare il traffico e ripeterlo non serve.

## Passkey generator: esiste un generatore?

No, non ti serve un generatore di passkey. La passkey la crea **il tuo dispositivo** nel momento in cui il sito te la propone, ed è già casuale e diversa per ogni account. Non la vedi, non la copi e non la scegli.

Un sito che promette di «generare una passkey» da incollare altrove sta parlando di qualcos'altro:

- una **password casuale**: in quel caso usa il generatore di un [password manager](/articoli/password-manager/);
- un codice per **Bluetooth** o per una rete Wi-Fi;
- una pagina di prova per sviluppatori, utile solo a loro.

Se una pagina ti chiede di digitare la tua passkey, chiudila. Una passkey vera non si digita.

## Passkey Google: come crearla, trovarla ed eliminarla

Servono almeno Windows 10, macOS Ventura, Android 9 o iOS 16, un browser aggiornato e il blocco dello schermo attivo. Crea la passkey **solo su un dispositivo tuo**: chi riesce a sbloccarlo può entrare nel tuo account Google, anche se sei uscito.

### Creare una passkey Google

1. Apri `myaccount.google.com/signinoptions/passkeys` e accedi.
2. Tocca **Crea una passkey**. Per metterla su una chiave fisica scegli **Usa un altro dispositivo**.
3. Sblocca il dispositivo con impronta, volto o PIN.
4. Ripeti su un secondo dispositivo, così hai una riserva.

Se non funziona subito non è per forza un errore: Google avverte che una passkey nuova può richiedere fino a 7 giorni prima di valere per l'accesso. Nella navigazione in incognito potresti non riuscire a crearla.

### Dove trovo la passkey di Google

Ci sono due elenchi diversi, ed è qui che ci si confonde.

- **La passkey del tuo account Google** è nella pagina indicata sopra: Account Google, **Sicurezza e accesso**, **Passkey e token di sicurezza**.
- **Le passkey degli altri siti** salvate con Google sono nel **Gestore delle password di Google**: in Chrome apri il menu, poi **Password e compilazione automatica**.

La pagina mostra il nome della passkey, mai la chiave. È giusto così.

### Eliminare una passkey Google

1. Apri l'Account Google e tocca **Sicurezza e accesso**.
2. Nella sezione «Come accedi a Google» tocca **Passkey e token di sicurezza**.
3. Scegli la passkey e tocca **Rimuovi**.

Vuoi tenerla ma entrare prima con la password? Nella stessa sezione spegni **Salta la password quando è possibile**. La guida ufficiale è la pagina di Google sulle [passkey dell'account](https://support.google.com/accounts/answer/13548313?hl=it).

Chrome può anche creare passkey da solo quando entri in un sito con una password salvata. Si spegne nelle impostazioni del Gestore delle password, alla voce **Crea automaticamente una passkey per accedere più velocemente**.

### Entrare da un computer con la passkey del telefono

Scrivi il nome utente, scegli **Prova un altro metodo** e poi la passkey. Sul computer compare un codice QR: inquadralo con il telefono e conferma con impronta o PIN. Il **Bluetooth deve essere acceso** su entrambi, perché serve a controllare che siano vicini. La passkey non viene copiata sul computer.

## Passkey Bluetooth: dove si trova il codice

La passkey Bluetooth è il **codice di abbinamento** tra due dispositivi, per esempio telefono e auto. Non ha niente a che fare con le passkey dei siti e non apre nessun account.

- **Un codice sullo schermo**: è un numero di sei cifre, da 000000 a 999999, creato in quel momento. Scrivilo sull'altro dispositivo, oppure conferma se è uguale su entrambi.
- **Nessuno schermo** (cuffie, casse, vecchi accessori): se ti chiede un codice, cercalo nel manuale. Se non lo trovi, [Google suggerisce](https://support.google.com/android/answer/9075925?hl=it) di provare i più comuni, 0000 e 1234.
- **Auto**: avvia l'abbinamento dal menu del telefono dell'auto e guarda lo schermo. Il codice compare lì o sul cellulare.

Se ti chiedono un codice Bluetooth e **non stai abbinando niente**, rifiuta: la richiesta può venire da un dispositivo di altri.

## Creare ed eliminare una passkey su Amazon, Microsoft, iPhone e WhatsApp

La regola vale ovunque: la passkey si cancella **in due posti**. Nel sito, così smette di valere. Nel gestore dove è salvata, così il dispositivo smette di proporla. Se la togli solo dal telefono, il sito continua ad accettarla da un altro dispositivo sincronizzato.

### Passkey Amazon

- **Creare**: Il mio account, **Accesso e sicurezza**, poi **Configura** accanto a Passkey.
- **Eliminare**: stessa pagina, apri **Passkey**, tocca l'icona del cestino e conferma. Poi toglila anche dal gestore.
- **Da sapere**: Amazon ne permette una per ogni gestore di passkey. Su un Amazon di un altro Paese può servirne un'altra. La password continua a funzionare.

### Passkey Microsoft, Outlook e Windows

- **Creare**: apri `account.live.com/proofs/manage`, scegli di aggiungere un nuovo modo per accedere, poi viso, impronta, PIN o chiave di sicurezza. Vale anche per Outlook, perché l'account è lo stesso.
- **Scegliere dove salvarla**: gestore di password, telefono, chiave fisica o Windows Hello. Con **Windows Hello resta solo su quel computer** e non si recupera se lo perdi o reinstalli il sistema.
- **Vedere quelle di Windows 11**: Impostazioni, **Account**, **Passkey**.
- **Account di lavoro o scuola**: `mysignins.microsoft.com/security-info`, se l'organizzazione lo permette.

### Passkey Apple su iPhone

- **Attivare**: servono il portachiavi iCloud e l'autenticazione a due fattori. Non c'è un interruttore «passkey» da accendere.
- **Creare**: entra nel sito o nell'app, apri le impostazioni dell'account e, quando ti propone di salvare una passkey, tocca **Continua**.
- **Trovare**: app **Password**, voce **Passkey**.
- **Eliminare**: app Password, **Passkey**, scegli l'account, **Modifica**, **Elimina**, **Elimina passkey**.

### Passkey WhatsApp

WhatsApp usa le passkey per due cose diverse.

- **Accedere al tuo account**: cerca «passkey» nelle impostazioni dell'app. Se la voce c'è, da lì la crei e la gestisci. Nomi e posizione possono cambiare con la versione.
- **Proteggere il backup delle chat**: Impostazioni, **Chat**, **Backup delle chat**, **Backup crittografato end-to-end**. È stata annunciata il 30 ottobre 2025 e sostituisce la password o la chiave di 64 cifre.

La passkey **non ferma** chi ti convince a collegare un suo dispositivo al tuo account con un QR. Se è già successo, segui la guida a [WhatsApp hackerato](/articoli/whatsapp-hackerato/).

### Passkey Facebook, Android e Samsung

Su **Facebook** la passkey si crea e si gestisce dal Centro gestione account, e vale anche per Messenger. Su **Android** le passkey finiscono di norma nel Gestore delle password di Google; sui telefoni **Samsung** il gestore può essere Samsung Pass. Guarda il nome che compare nella finestra di salvataggio: è il posto in cui la ritroverai.

## Spostare una passkey su un telefono nuovo

Non si copia un file. Hai tre strade:

1. **Stesso ecosistema**: accedi sul telefono nuovo con lo stesso account Apple o Google. Le passkey sincronizzate arrivano da sole. Google può chiederti il PIN del Gestore delle password o il blocco schermo del vecchio Android.
2. **Da iPhone ad Android o viceversa**: entra nel sito con la passkey vecchia, usando il QR, e **creane una nuova** sul telefono nuovo. Va bene tra marche diverse.
3. **Trasferimento tra gestori**: esiste uno standard della FIDO Alliance per passare passkey e password da un gestore all'altro in modo protetto. Funziona solo se entrambi i gestori lo hanno adottato.

Cancella il vecchio telefono **dopo** aver provato l'accesso da quello nuovo.

## Ho perso il telefono con le passkey: cosa fare

Chi lo trova deve prima sbloccarlo, quindi un PIN lungo conta più di prima. Fai così:

1. **Blocca o cancella il telefono** da un altro dispositivo, con Dov'è di Apple o Trova il mio dispositivo di Google.
2. **Entra nell'account principale** da un dispositivo che hai ancora, oppure con password e secondo fattore.
3. **Togli la passkey del telefono perso** da Google, Microsoft, Amazon e dagli altri siti importanti.
4. **Recupera le altre** collegando il telefono nuovo allo stesso gestore.

Con il portachiavi iCloud il recupero richiede account e password Apple, un SMS al tuo numero e il codice del dispositivo. I tentativi sono al massimo dieci: dopo, la copia viene distrutta.

Se la passkey era solo su quel dispositivo, non si recupera. Entri con un altro metodo e ne crei una nuova. Per questo ne servono **due in posti diversi** per gli account che contano.

## Perché il phishing non funziona contro una passkey

Ogni passkey appartiene a un nome di dominio, chiamato **RP ID** (l'identificativo del sito). È il browser a confrontarlo con la pagina aperta, non tu. Un indirizzo che somiglia a quello vero inganna una persona, ma per il browser è un altro nome e basta.

![Una pagina falsa prova a usare la passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaXR0aW1hIHwgQnJvd3NlciB8IFNpdG8gZmFsc28gfCBTaXRvIHZlcm8mcXVvdDssICZxdW90OyEgMyAmZ3Q7IDQgfCBBcHJlIHVuIGFjY2Vzc28gZSByaWNldmUgdW5hIHNmaWRhIHZlcmEmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCBDaGllZGUgdW5hIGZpcm1hIHBlciBpbCBzaXRvIHZlcm8mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgUmlmaXV0bzogaWwgZG9taW5pbyBub24gY29ycmlzcG9uZGUmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCBNb3N0cmEgdW4gZXJyb3JlIGUgcHJvcG9uZSBsYSBwYXNzd29yZCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI0NjIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzkyLjM4IiB5PSI4OSIgd2lkdGg9IjI4My4yNCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI1MzQiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQXByZSB1biBhY2Nlc3NvIGUgcmljZXZlPC90ZXh0PgogIDx0ZXh0IHg9IjUzNCIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj51bmEgc2ZpZGEgdmVyYTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMTYxIiB4Mj0iNjE3IiB5Mj0iMTYxIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMTEuNDQ3IiB5PSIxODUiIHdpZHRoPSIyOTcuMTA3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBDaGllZGUgdW5hIGZpcm1hIHBlciBpbCBzaXRvPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj52ZXJvPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSIyNTciIHgyPSIyNzciIHkyPSIyNTciIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIzOC40MTEiIHk9IjI4MSIgd2lkdGg9IjI0My4xNzkiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFJpZml1dG86IGlsIGRvbWluaW8gbm9uPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMzI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jb3JyaXNwb25kZTwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMzUzIiB4Mj0iNDQzIiB5Mj0iMzUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1OS4xNTUyIiB5PSIzNzciIHdpZHRoPSI0MjcuNjkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIE1vc3RyYSB1biBlcnJvcmUgZSBwcm9wb25lIGxhIHBhc3N3b3JkPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0MjYiIHgyPSIxMDMiIHkyPSI0MjYiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZpdHRpbWE8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ccm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2l0byBmYWxzbzwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdG8gdmVybzwvdGV4dD4KPC9zdmc+Cg==)

Per questo cade anche il phishing in tempo reale, quello in cui un proxy come [Evilginx](/articoli/evilginx2/) sta in mezzo e inoltra tutto al sito vero. Password e codici passano, la firma no. Guarda però l'ultima riga del diagramma: l'attacco non finisce lì, cambia porta.

## Passkey hackerata: come si entra lo stesso in un account

Quasi nessuno attacca la crittografia. Si attacca quello che le sta intorno. Questi sono i percorsi da conoscere e da mettere in un [test di account takeover](/articoli/account-takeover/).

| Percorso | Che cosa serve a chi attacca | Che cosa lo ferma |
| --- | --- | --- |
| Ritorno a password o SMS | Un metodo debole ancora attivo | Togliere quel metodo |
| Cookie di sessione | Malware o una falla nel sito | Sessioni brevi e legate al dispositivo |
| Estensione malevola | Un'estensione con accesso alle pagine | Elenco di estensioni permesse |
| Codice dispositivo | Che tu scriva un codice in una pagina vera | Bloccare quel flusso |
| Recupero dell'account | Email, SIM o assistenza clienti | Recupero forte quanto l'accesso |
| Passkey aggiunta di nascosto | Una sessione già aperta | Nuova verifica prima di aggiungerla |

### Downgrade: riportarti alla password o all'SMS

È la via più diretta. La pagina falsa dice che la passkey «non è disponibile» e offre un altro metodo. Se scegli password e codice, il proxy li prende insieme al cookie.

Proofpoint lo ha mostrato nell'agosto 2025 contro Microsoft Entra ID. Il proxy dichiarava un browser che per quel servizio non supporta FIDO, come Safari su Windows, e la pagina di accesso proponeva i metodi deboli. I ricercatori precisavano di **non averlo visto usare** in attacchi reali fino a quel momento.

Come si prova, su un account di test con passkey e codice via app entrambi attivi:

1. Apri l'accesso con il browser normale e annota i metodi offerti.
2. In [Burp Suite](/articoli/burp-suite/) aggiungi una regola che sostituisce l'intestazione `User-Agent` con quella di un browser non supportato.
3. Ripeti e confronta. Se la passkey sparisce e compare un codice, il ripiego esiste.
4. Completa l'accesso con il metodo debole. La prova è la sessione ottenuta **senza passkey**, non la schermata.
5. Annulla la richiesta della passkey e guarda che cosa propone il sito: spesso basta quello.

### Furto del cookie di sessione

La passkey protegge il momento dell'accesso. Dopo, il sito ti riconosce da un **cookie** (un piccolo file che dice «questo browser è già entrato»). Chi lo copia entra senza impronta e senza passkey.

Lo rubano i programmi che svuotano i browser, oppure una falla della pagina. Nel test apri una sessione con la passkey, copia il cookie in un secondo browser e verifica se funziona. Poi esci dal primo e riprova: se il secondo resta dentro, l'uscita non chiude la sessione sul server. Tecniche e payload sono in [session hijacking](/articoli/session-hijacking/).

### Estensioni del browser malevole

Un'estensione che può leggere e modificare le pagine lavora **dentro il sito vero**, dove il dominio è giusto. Può sostituire le funzioni che la pagina usa per chiedere la passkey, mostrare un errore falso e spingerti alla password, oppure agire nella sessione già aperta.

Chrome ha anche un permesso dedicato, `webAuthenticationProxy`, nato per i programmi di desktop remoto: l'estensione che lo usa riceve le richieste WebAuthn al posto del browser. In un controllo aziendale è una delle prime voci da cercare:

```bash
# Cerca le estensioni di Chrome che chiedono il permesso sulle passkey (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Un risultato non è una prova di malware: può essere uno strumento di assistenza remota. Va confrontato con l'elenco di quelle approvate.

### Phishing del codice dispositivo

Qui la passkey **funziona e viene usata davvero**, ma per conto di un altro. Chi attacca avvia un accesso pensato per TV e terminali, riceve un codice e te lo manda con una scusa: una riunione, un documento. Tu apri la pagina autentica di Microsoft, scrivi il codice, confermi con la passkey. I token (le chiavi temporanee della sessione) vanno a lui.

Microsoft ha descritto una campagna così, attiva da agosto 2024, attribuita al gruppo Storm-2372, con falsi inviti a riunioni Teams. Il dominio è vero, quindi il controllo del browser non può aiutarti. Regola semplice: **non scrivere mai un codice che ti ha mandato qualcun altro**. Le altre esche sono nella guida al [phishing](/articoli/phishing/).

### Recupero dell'account e assistenza

Un account vale quanto il suo recupero più debole. Se «non ho più la passkey» porta a un SMS, chi ottiene il tuo numero con uno scambio di SIM entra da lì. Se porta a una email, si attacca quella. In azienda si telefona all'assistenza fingendosi un collega che ha cambiato telefono.

Nel test percorri ogni «non riesco ad accedere» e scrivi quale prova chiede. I casi classici sono in [password reset attack](/articoli/password-reset-attack/).

### Aggiungere una passkey dell'attaccante

Chi ha una sessione aperta prova a registrare **la propria** passkey. Da quel momento il cambio della password non lo butta fuori. Da verificare: il sito chiede una nuova verifica prima di aggiungerla? Manda un avviso? La mostra nell'elenco con data e nome?

### Il codice QR e la vicinanza

L'accesso con il QR controlla via Bluetooth che telefono e computer siano vicini, quindi un QR inviato per email da lontano non basta. Una falla, CVE-2024-9956, permetteva a una pagina aperta sul telefono di avviare quella richiesta con un solo tocco, se il dispositivo di chi attacca era nel raggio del Bluetooth. Chrome, Safari e Firefox per cellulari l'hanno corretta. Gli altri inganni con i QR sono nella guida al [quishing](/articoli/quishing/).

## Testare le passkey con un autenticatore virtuale

Non servono impronte né chiavi USB. Chrome ha un **autenticatore virtuale**, cioè un dispositivo finto che crea e firma passkey di prova. Usalo solo su siti tuoi o inclusi in un incarico scritto.

### Dal browser, con DevTools

1. Apri gli strumenti per sviluppatori, menu **More tools**, poi **WebAuthn**.
2. Spunta **Enable virtual authenticator environment**.
3. Aggiungi un autenticatore: protocollo `ctap2`, trasporto `internal`, con chiavi residenti e verifica dell'utente.
4. Registra una passkey sul sito. Compare nella tabella, con il contatore delle firme.

Da lì puoi anche esportare la credenziale e cancellarla per provare il percorso «ho perso il dispositivo».

### Vedere che cosa chiede davvero il sito

Incolla questo nella console prima di accedere. Scrive le opzioni chieste dal sito e i bit della risposta:

```javascript
// Avvolge la funzione originale e registra richiesta e risposta
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** vale 1 se qualcuno era presente. **UV** vale 1 se impronta o PIN sono stati controllati. **BE** e **BS** dicono se la passkey può essere sincronizzata e se lo è.
- Con un autenticatore senza verifica dell'utente, nella nostra prova `preferred` ha risposto `UP: 1 | UV: 0`, mentre `required` è stato rifiutato dal browser.
- Se il sito presenta la passkey come accesso a due fattori ma accetta UV a 0, hai trovato un problema: basta il possesso del dispositivo.

La stessa prova mostra il rischio delle estensioni: poche righe dentro la pagina vedono e possono cambiare ogni richiesta.

### Provare il sito falso in locale

Questo script crea una passkey su un sito di prova e poi la chiede da un sito con un altro nome. Ti servono:

- **Node.js** e **Python 3**;
- **Google Chrome**: lo script lo cerca in `/usr/bin/google-chrome`, cambia il percorso se il tuo è altrove;
- un **utente normale**: non avviarlo da root.

Prepara una cartella vuota:

```bash
# Installa la libreria che guida Chrome
npm install playwright-core
# Serve la cartella corrente sulla porta 8000, solo su questo computer
python3 -m http.server 8000 --bind 127.0.0.1
```

Salva il codice in `passkey-lab.js` e avvialo da un altro terminale con `node passkey-lab.js`. I nomi che finiscono in `.localhost` puntano al tuo computer.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Accende l'autenticatore virtuale: nessuna impronta vera, nessuna chiave fisica
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Chiede al browser una firma per il dominio indicato
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Sito vero: crea la passkey, ML-DSA-44 per prima e P-384 come riserva
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Sito falso: prima chiede la passkey del sito vero, poi una per il proprio nome
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Ecco il risultato con Chrome 158 e playwright-core 1.66.1. La sfida cambia a ogni avvio:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Sito vero**: la firma contiene `origin`, l'indirizzo scritto dal browser.
- **Sito falso che chiede il nome vero**: rifiuto immediato, prima ancora di cercare la chiave.
- **Sito falso che chiede il proprio nome**: nessuna passkey corrisponde.

L'errore cita anche `.well-known/webauthn`. È il file con cui un'azienda autorizza altri suoi domini a usare la stessa passkey. Nel test leggilo sul bersaglio: un dominio dimenticato o scaduto in quell'elenco **vanifica la protezione**.

### Che cosa deve controllare il server

Il browser fa metà del lavoro. L'altra metà è del server, ed è lì che si trovano gli errori. Ripeti la richiesta di accesso in Burp e cambia un elemento alla volta:

| Prova | Risposta corretta | Se la accetta |
| --- | --- | --- |
| Rimandare la stessa risposta due volte | Rifiuto, la sfida è già usata | Si entra ripetendo una richiesta registrata |
| Usare una sfida di un'altra sessione | Rifiuto | La sfida non è legata a chi accede |
| Risposta ottenuta da un'altra origine | Rifiuto | Cade la difesa dal phishing |
| Verifica dell'utente assente | Rifiuto, se è richiesta | Il secondo fattore non c'è |
| Identificativo di una passkey di un altro account | Rifiuto | Possibile accesso all'account sbagliato |
| Aggiungere una passkey con una sessione vecchia | Nuova verifica | Un cookie rubato diventa accesso stabile |
| Usare una passkey appena eliminata | Rifiuto | La rimozione è solo grafica |

Cambiare `origin` nel testo rompe la firma, quindi un rifiuto in quel caso non dice quale controllo è scattato. Per provare davvero l'origine serve una risposta firmata su un altro indirizzo, in laboratorio.

## Passkey e P-256: che cosa cambia nel 2027

Molte passkey di oggi usano una firma su curva ellittica chiamata **P-256** (nel codice ES256, numero -7). Il 30 dicembre 2026 il NIST, l'ente americano degli standard, l'ha messa tra gli algoritmi **da abbandonare**, insieme a Ed25519. Consiglia di migrare subito e non la ammetterà più dopo il 31 dicembre 2027, salvo verificare firme già esistenti. Queste date valgono per chi deve seguire gli standard americani: per tutti gli altri sono un'indicazione forte, non un blocco. La [tabella del NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) ammette ancora P-256 dentro una firma doppia, accanto a un algoritmo approvato. Le nuove date nascono dai progressi dei computer quantistici e da ricerche recenti sulla crittografia.

**Se usi le passkey**, continua: restano molto meglio di una password. L'algoritmo si decide alla creazione, quindi una passkey vecchia non si aggiorna. Quando un sito ti propone di crearne una nuova, accetta, prova l'accesso e poi elimina la precedente.

**Se gestisci un sito**:

1. Registra l'algoritmo di ogni passkey salvata, con `getPublicKeyAlgorithm()`.
2. Metti per prima ML-DSA, la firma resistente ai computer quantistici (-48, -49, -50), poi ES384 (-35).
3. Togli P-256 ed Ed25519 dalle nuove registrazioni appena gli utenti hanno un'alternativa provata. OWASP indica il 30 giugno 2027.
4. Fai registrare la sostituta prima di revocare la vecchia.

Attenzione alla compatibilità: ci sono chiavi fisiche che conoscono solo ES256 e che, con un elenco senza quel valore, non si registrano. Nella nostra prova l'autenticatore virtuale di Chrome 158 ha accettato ML-DSA-44 e rifiutato ES384 da solo.

## Come accorgersi che qualcuno aggira la passkey

Gli eventi utili non sono gli errori di firma. Sono i cambi di abitudine:

- un account che usa sempre la passkey entra con password e SMS;
- una **passkey nuova** aggiunta poco dopo un accesso da un luogo o da un dispositivo insolito;
- un accesso con codice dispositivo da chi non usa TV, terminali o sale riunioni;
- la stessa sessione usata da due reti o due browser diversi;
- un recupero dell'account seguito dalla rimozione delle passkey esistenti;
- un contatore di firme che torna indietro: può indicare una copia, ma con le passkey sincronizzate succede anche senza attacco.

## Come difendere un account con la passkey

### Per te

1. **Crea due passkey** in posti diversi per email, banca e gestore di password.
2. **Togli i metodi deboli** che il sito ti lascia togliere, a partire dagli SMS. La passkey aggiunta accanto a una password debole non la cancella.
3. **Proteggi l'account che sincronizza** (Apple, Google, Microsoft o il gestore) e usa un codice di sblocco lungo.
4. **Se la passkey non compare, fermati.** Controlla l'indirizzo prima di scegliere la password, perché può essere una pagina falsa.
5. **Tieni poche estensioni** e non scrivere codici ricevuti da altri.
6. **Controlla ogni tanto l'elenco** delle passkey e delle sessioni aperte.

### Per un sito o un'azienda

- **Niente ripiego silenzioso**: se la passkey fallisce, non proporre da solo un metodo più debole.
- **Su Microsoft Entra ID** imponi con l'accesso condizionale la forza di autenticazione «Phishing-resistant MFA» per amministratori e dati sensibili. Così il trucco del browser non supportato finisce in un blocco.
- **Blocca il codice dispositivo**: nelle condizioni del criterio apri **Authentication Flows**, scegli **Device code flow** e poi **Block access**. Parti in modalità di solo report per vedere chi lo usa.
- **Chiedi una nuova verifica** prima di aggiungere o togliere una passkey e avvisa l'utente su un canale già noto.
- **Accorcia le sessioni** e revoca quelle aperte dopo un recupero. In Chrome le Device Bound Session Credentials legano la sessione a una chiave del dispositivo, così il cookie copiato scade presto.
- **Usa una libreria mantenuta** per WebAuthn e un RP ID stretto: un sottodominio compromesso dentro quel nome può chiedere le stesse passkey.

## Domande frequenti sulle passkey

### La passkey è sicura?

Sì, per quasi tutti è più sicura di una password con codice via SMS, perché non si può consegnare a un sito falso. Non protegge da un dispositivo infetto, da una sessione rubata o da un recupero debole.

### La passkey sostituisce la verifica in due passaggi?

Spesso sì. Unisce una cosa che hai, il dispositivo, e una cosa che sei o sai, impronta o PIN. Google salta il secondo passaggio quando entri con una passkey. Nei siti che la offrono solo come secondo fattore, invece, la password resta.

### Posso condividere una passkey?

Con Apple sì, tramite i gruppi di password condivise nell'app Password. Chi è nel gruppo entra nel tuo account, quindi vale solo per persone fidate. Se cambi idea, toglila dal gruppo e crea una passkey nuova.

### Perché il sito non mi propone la passkey, o dice che non ce n'è nessuna?

Il messaggio «nessuna passkey disponibile» vuol dire che **questo dispositivo** non ne trova una per quel sito. Controlla in ordine:

1. **Account**: il telefono usa lo stesso account Google o Apple con cui l'hai creata?
2. **Gestore**: può stare in un altro gestore di password, che va attivato per la compilazione automatica.
3. **Blocco schermo e incognito**: il primo deve essere acceso, il secondo spento.
4. **Bluetooth**: serve acceso su entrambi se entri con il QR.
5. **Sistema e browser**: aggiornali. Google chiede almeno Android 9 o iOS 16.

Se non la trovi, entra con un altro metodo e creane una nuova. Se invece prima compariva e ora no, **guarda l'indirizzo**: può essere un sito falso.

### Quali sono gli svantaggi delle passkey?

- **Dipendi dal gestore**: le passkey sincronizzate seguono l'account Apple o Google. Se lo perdi, perdi anche quelle.
- **Chi sblocca il dispositivo entra**: chi conosce il PIN del telefono può usare le tue passkey. Non crearle su un dispositivo condiviso.
- **Ogni servizio fa a modo suo**: su Amazon, per esempio, puoi crearne una sola per gestore e la password continua a funzionare.

### La passkey è obbligatoria? Quanto costa?

Non devi comprare niente se il telefono o il computer la supporta: basta il blocco schermo. La chiave fisica è facoltativa e si compra a parte. Di solito è una scelta: se non la imposti continui con password e secondo fattore, e resti esposto al phishing. Alcuni servizi, però, la stanno rendendo obbligatoria.

### Le passkey si possono rubare dal computer?

Un programma malevolo che gira con i tuoi permessi è un problema serio anche con le passkey: può attendere lo sblocco o usare la sessione aperta. Le chiavi custodite da un chip o da una chiave fisica sono molto più difficili da copiare. Dopo un'infezione, pulisci il computer, chiudi tutte le sessioni e ricrea le passkey.

## Fonti

- [Microsoft: creare e salvare una passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: transizione accelerata degli algoritmi](https://csrc.nist.gov/projects/crypto-transitions/timelines)
