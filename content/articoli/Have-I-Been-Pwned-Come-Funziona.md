---
title: "Have I Been Pwned: è Sicuro? Come Funziona e Cosa Fare"
slug: have-i-been-pwned
description: Have I Been Pwned ti dice se la tua email è finita in un furto di dati. Come riconoscere il sito vero, leggere il risultato e cosa fare se sei nella lista.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01T12:00:00.000Z
lastmod: 2027-01-01T12:00:00.000Z
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
---
**Have I Been Pwned** è un sito gratuito che ti dice se la tua email compare in un furto di dati già noto. Apri `haveibeenpwned.com`, scrivi l'indirizzo e leggi l'elenco dei servizi violati: non serve registrarsi e nessuno ti chiede la password della posta. Qui trovi come leggere il risultato, che cosa fare se sei nella lista e come si usa lo stesso archivio in un penetration test.

## Cos'è Have I Been Pwned

È un archivio di violazioni creato nel 2013 dall'esperto di sicurezza australiano Troy Hunt, che lo gestisce ancora. Quando un sito viene bucato e i dati finiscono in giro, Have I Been Pwned (spesso scritto HIBP) registra quali indirizzi email c'erano dentro. Il 1° gennaio 2027 contava **1.068 violazioni** e oltre **18 miliardi** di indirizzi. La stessa persona può comparire molte volte.

Il nome vuol dire «sono stato bucato?». *Pwned* viene dal gergo dei videogiocatori: è *owned*, cioè sconfitto o posseduto, scritto con un errore di battitura diventato famoso. Si legge come *owned* con una p davanti, più o meno «pond».

## Have I Been Pwned è sicuro?

Sì, se sei sul sito vero. Cerchi un indirizzo email, che non è un segreto, e il sito risponde con i nomi delle violazioni. Non mostra le password rubate e non te le manda.

Due cose da sapere prima di usarlo:

- Chiunque può cercare il tuo indirizzo. Per questo le violazioni delicate, come i siti di incontri, non appaiono nella ricerca pubblica: le vede solo chi dimostra di possedere quella casella.
- Puoi farti togliere dalla ricerca pubblica con la pagina **Opt-out**, confermando l'email.

Il sito in sé non risulta violato. Nel marzo 2025 però è caduto in un phishing proprio Troy Hunt: gli hanno preso l'elenco di circa 16.000 iscritti alla newsletter del suo blog. Lo ha raccontato lui [lo stesso giorno](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) e ha caricato quegli indirizzi nel suo archivio. Morale: può capitare a tutti.

### Come riconoscere il sito vero

L'indirizzo è `https://haveibeenpwned.com`, con la finale `.com`. Nel 2022 ESET ha descritto una copia con lo stesso nome e una finale diversa, che chiedeva anche la password per rubarla. La regola è semplice: la ricerca dell'email non chiede **mai** la password della casella. Scrivi l'indirizzo a mano e diffida dei link arrivati per posta.

### Have I Been Pwned è in italiano?

No, il sito è in inglese. Per usarlo bastano poche parole, che trovi tradotte nella tabella più sotto. Il traduttore del browser funziona, ma cambia anche i nomi dei servizi: se un nome ti sembra strano, guarda la versione originale.

## Come controllare se la tua email è stata violata

1. Apri `haveibeenpwned.com` scrivendo l'indirizzo nel browser.
2. Inserisci la tua email e premi il pulsante di ricerca.
3. Leggi l'elenco: per ogni violazione trovi nome del servizio, data e tipi di dati usciti.
4. Ripeti con tutti i tuoi indirizzi, anche quelli vecchi.
5. Attiva **Notify me**: ti arriva un avviso se l'indirizzo compare in una violazione futura.

### Come leggere il risultato

| Che cosa leggi | Che cosa vuol dire | Che cosa fare |
| --- | --- | --- |
| Nessuna violazione | Non sei negli archivi che il sito conosce | Tieni attivi gli avvisi: non è una garanzia |
| Breach | Un servizio è stato violato e c'era la tua email | Cambia la password di quel servizio |
| Compromised data | I tipi di dati usciti: password, telefono, indirizzo | Decidi in base a questi |
| Stealer logs | La tua email era nei dati rubati da un malware su un computer | Controlla e ripulisci il computer, poi cambia tutto |
| Unverified | I dati sembrano in parte veri, ma l'origine non è provata | Prudenza, senza panico |
| Paste | L'indirizzo era in un testo pubblicato online | Può non essere una violazione |
| Spam list | L'indirizzo era in un elenco usato per lo spam | Aspettati più email truffa |

### «Oh no, pwned»: mi hanno hackerato?

Non per forza. Significa che un **servizio** dove avevi un account ha perso i dati, non che qualcuno è entrato nella tua posta. Il pericolo nasce se usavi la stessa password altrove. Chi attacca prova in automatico le coppie email e password su molti siti: si chiama [credential stuffing](/articoli/credential-stuffing/).

Fa eccezione la voce *stealer logs*. In quel caso i dati arrivano da un infostealer, cioè un malware che copia password e cookie dal computer di una persona. Se l'indirizzo è tuo, il dispositivo infetto può essere il tuo.

### Si può cercare il numero di telefono?

Dal sito non più. La ricerca per telefono e per nome utente è stata tolta a maggio 2025, con la versione 2.0. Serviva solo per due casi: i numeri usciti da Facebook nel 2021 e i nomi utente di Snapchat. È rimasta nelle API (le porte che usano i programmi), ma Troy Hunt avvisa di non aspettarsi dati nuovi di questo tipo. Lì il numero si scrive in formato internazionale: prefisso del Paese e numero, senza lo zero iniziale.

Se temi per il tuo numero, guarda la voce **Phone numbers** fra i dati usciti nelle violazioni della tua email.

## Cosa fare se sei stato «pwned»

Parti dai tipi di dati usciti, non dal numero di violazioni:

1. **Password**: cambiala su quel servizio e ovunque l'avevi riusata. Comincia dalla posta, perché con quella si reimpostano tutte le altre.
2. **Email**: aspettati phishing che cita quel servizio. Non cliccare: apri il sito da solo.
3. **Telefono**: attento a SMS e chiamate di finti operatori della banca.
4. **Documenti o codice fiscale**: conserva la prova e controlla che nessuno apra contratti a tuo nome.
5. **Carta di pagamento**: chiama la banca e falla sostituire.

Poi attiva la verifica in due passaggi, a partire dalla posta, e usa un gestore di password. Avere una password diversa per ogni sito trasforma una violazione in un fastidio. Nella guida al [data breach](/articoli/data-breach/) trovi i tuoi diritti e che cosa deve fare l'azienda che ha perso i dati.

> Se ricevi un'email di ricatto con una tua vecchia password, quasi sempre arriva da una di queste violazioni. Non prova che qualcuno ti stia spiando. Non pagare.

### Si può cancellare la propria email dalle violazioni?

Dall'archivio di Have I Been Pwned sì, con l'opt-out. Dai file che girano fra i criminali no: nessun servizio può richiamarli. Chi ti promette di «cancellarti dal dark web» a pagamento vende una cosa che non può fare.

## Pwned Passwords: controllare una password senza rivelarla

La pagina **Passwords** dice quante volte una password è comparsa nei furti. Scrivere una password in un sito sembra una pessima idea, ma qui il sito non la riceve. Il browser ne calcola l'impronta (hash SHA-1) e manda solo i primi **5 caratteri**. Il server risponde con tutte le impronte che iniziano così, e il confronto avviene sul tuo computer. Il metodo si chiama *k-anonymity*.

![Come si controlla una password senza inviarla](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUdSB8IElsIHR1byBicm93c2VyIHwgUHduZWQgUGFzc3dvcmRzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNjcml2aSBsYSBwYXNzd29yZCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBTb2xvIGkgcHJpbWkgNSBjYXJhdHRlcmkgZGVsbCYjeDI3O2ltcHJvbnRhJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFR1dHRlIGxlIGltcHJvbnRlIGNoZSBpbml6aWFubyBjb3PDrCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBDb25mcm9udG8gZmF0dG8gaW4gbG9jYWxlLCBlY2NvIGlsIHJpc3VsdGF0byZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0ODciIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNzguNTE0NyIgeT0iMTE0IiB3aWR0aD0iMjI0LjMwNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNjcml2aSBsYSBwYXNzd29yZDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM5Ljg0NyIgeT0iMTg3IiB3aWR0aD0iMjU4Ljk3MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFNvbG8gaSBwcmltaSA1IGNhcmF0dGVyaTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRlbGwnaW1wcm9udGE8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwOS45OTQiIHk9IjI4MyIgd2lkdGg9IjMxOC42NzgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUdXR0ZSBsZSBpbXByb250ZSBjaGUgaW5pemlhbm88L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jb3PDrDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzEuMzI3NyIgeT0iMzc5IiB3aWR0aD0iMzE4LjY3OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbmZyb250byBmYXR0byBpbiBsb2NhbGUsIGVjY288L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5pbCByaXN1bHRhdG88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1MSIgeDI9IjEwNS4zMzMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5UdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+SWwgdHVvPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+YnJvd3NlcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlB3bmVkPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBhc3N3b3JkczwvdGV4dD4KPC9zdmc+Cg==)

Puoi farlo anche dal terminale, senza account e senza chiave. Questo script chiede la password senza mostrarla:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# Impronta SHA-1 in maiuscolo, calcolata sul tuo computer
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Parte solo il prefisso di 5 caratteri
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Con la password `Password1`, il 1° gennaio 2027, rispondeva così:

```text
Password:
Found in breaches: 3462096
```

L'intestazione `Add-Padding: true` aggiunge righe finte con conteggio 0: chi osserva la rete non può indovinare il prefisso dalla lunghezza della risposta.

### Le password più rubate

Ecco quante volte comparivano alcune password il 1° gennaio 2027. Sono le prime che prova chi attacca, quindi non usarle mai:

| Password | Volte nei furti |
| --- | --- |
| `123456` | oltre 210 milioni |
| `12345678` | oltre 70 milioni |
| `password` | oltre 52 milioni |
| `qwerty` | oltre 30 milioni |
| `juventus` | 1,2 milioni |
| `francesco` | 583 mila |
| `ciaociao` | 530 mila |

Uno **zero** non vuol dire password forte. Vuol dire che non è ancora uscita: nome, anno e città si indovinano lo stesso con le regole di [Hashcat](/articoli/hashcat/).

## Have I Been Pwned in un penetration test

Le violazioni pubbliche sono una delle prime cose che guarda chi attacca un'azienda. In un test autorizzato lo stesso archivio serve a tre cose: capire quali indirizzi sono esposti, scegliere i nomi utente più promettenti e misurare quante password interne sono già note.

> Le ricerche su indirizzi di altri vanno fatte solo se rientrano nell'incarico scritto. Sono dati personali anche quando sono pubblici.

### Cercare le violazioni legate a un'azienda

L'elenco delle violazioni è pubblico e non chiede una chiave:

```bash
# Scarica l'elenco completo delle violazioni
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Siti italiani violati: data, dominio, account
jq -r '.[] | select(.Domain | endswith(".it")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort
# Le cinque violazioni aggiunte per ultime
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Solo gli archivi che arrivano da infostealer
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

Il secondo comando, il 1° gennaio 2027, dava questi siti con dominio `.it`:

```text
2018-09-01	multiplayer.it	503957
2018-11-03	siae.it	14609
2019-05-07	ordineavvocatiroma.it	41960
2020-08-19	unicocampania.it	166031
```

Sono pochi perché l'archivio raccoglie solo i furti arrivati a Troy Hunt. L'assenza di un'azienda non dimostra che non sia mai stata violata.

### Cercare un indirizzo con le API

La ricerca per email dalle API è a pagamento: serve una chiave, da 4,39 dollari al mese con il pagamento annuale per 10 richieste al minuto. Per provare i tuoi script c'è una chiave di test, con indirizzi finti:

```bash
# Chiave di test ufficiale: funziona solo con gli indirizzi di prova
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Codice | Significato |
| --- | --- |
| 200 | Trovato: la risposta elenca le violazioni |
| 401 | Chiave mancante o non valida |
| 403 | Manca l'intestazione `user-agent` |
| 404 | Nessun risultato pubblico |
| 429 | Troppe richieste: aspetta i secondi indicati in `Retry-After` |

Un `404` non prova che l'indirizzo sia pulito: le violazioni delicate restano nascoste.

Nella pratica si raccolgono gli indirizzi con [theHarvester](/articoli/theharvester/), si guardano le violazioni e si dà la precedenza a chi compare negli *stealer logs*. Le password non arrivano da Have I Been Pwned, che non le fornisce. L'elenco però dice su chi ha senso provare un [password spraying](/articoli/password-spraying/) lento e concordato, o una simulazione di phishing.

### Controllare tutto il dominio della tua azienda

Se gestisci un dominio puoi vedere tutti gli indirizzi aziendali coinvolti. Entri nella dashboard, aggiungi il dominio e dimostri che è tuo con un record DNS, un file sul sito, un meta tag o un'email a un indirizzo come `security@`. Fino a 10 indirizzi violati il controllo è gratuito.

### Trovare password già note negli hash NTLM

Dopo un dump autorizzato con [secretsdump](/articoli/secretsdump/) puoi dire al cliente quante password del dominio sono già in giro, senza craccarne nessuna. Pwned Passwords accetta anche le impronte NTLM, quelle usate da Windows:

```bash
# hashes.txt: righe utente:rid:lm:nt::: prodotte da secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Con due account di laboratorio, il primo con la password `password`, il risultato è:

```text
LAB\alice 52373976
LAB\bob 0
```

Anche qui escono solo 5 caratteri per volta. Per un cliente è comunque meglio lavorare senza rete: lo strumento ufficiale scarica gli intervalli NTLM sul tuo computer. Richiede .NET SDK 10 o superiore.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

Nel report scrivi solo i numeri, mai le password in chiaro: quanti account, quanti amministratori, quanti account di servizio. È una prova che anche la direzione capisce.

## Come difendere un'azienda con questi dati

- **Blocca le password già uscite** quando vengono scelte, con la stessa API o con le funzioni del tuo sistema di identità. Le [linee guida del NIST](https://pages.nist.gov/800-63-4/sp800-63b.html) chiedono proprio questo confronto.
- **Attiva gli avvisi sul dominio**, così sai di una violazione prima che arrivi il phishing.
- **Reagisci agli stealer logs** come a un computer infetto: isola la macchina, chiudi le sessioni, poi cambia le password. Cambiarle prima sulla macchina infetta le regala di nuovo.
- **Usa passkey o chiavi fisiche** per gli account importanti: una password rubata da sola non basta più.
- **Limita i tentativi di accesso** e controlla i login falliti su molti account dallo stesso indirizzo.

## Alternative a Have I Been Pwned

| Servizio | Che cosa fa in più | Da sapere |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Interfaccia semplice e avvisi | Usa i dati di Have I Been Pwned |
| Identity Leak Checker (HPI) | Archivio raccolto da un istituto universitario tedesco | Il sito è pensato per chi legge il tedesco |
| Controllo password di Chrome, Apple e Firefox | Confronta tutte le password salvate | Funziona solo su quelle salvate lì |
| Servizi a pagamento che mostrano le password | Dati più grezzi | Trattare dati rubati può essere reato: solo con incarico e parere legale |

Per una persona bastano Have I Been Pwned e il controllo del proprio gestore di password. Se cerchi che cosa succede ai dati dopo il furto, leggi la guida al [dark web](/articoli/dark-web/).

## Domande frequenti su Have I Been Pwned

### Have I Been Pwned è gratis?

Sì per la ricerca dal sito, gli avvisi, il controllo delle password e i domini piccoli. Si pagano le ricerche via API e i domini con molti indirizzi violati.

### Perché compaio in un sito dove non mi sono mai iscritto?

Può essere una raccolta di più furti, un elenco di spam, un servizio che ha cambiato nome o un'azienda che ha comprato i tuoi dati. A volte qualcuno ha scritto la tua email per errore.

### Ho cambiato password, perché risulto ancora violato?

Perché l'elenco racconta il passato. La violazione resta anche dopo che hai risolto, e non c'è niente da «spuntare».

### C'è un'app ufficiale?

Si usa dal browser, anche sul telefono. Non scaricare app che ne copiano il nome e chiedono password o pagamenti.

### Ogni quanto conviene controllare?

Basta una volta, se attivi gli avvisi. Senza avvisi, ogni tre o quattro mesi.

## Fonti

- [NIST SP 800-63B: password](https://pages.nist.gov/800-63-4/sp800-63b.html)
