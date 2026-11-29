---
title: "Volatility 3: guida alla memory forensics su Windows e Linux"
description: "Volatility 3 per la memory forensics: installazione, simboli e plugin per analizzare processi, rete e artefatti sospetti nei dump RAM Windows e Linux."
image: "/images/volatility-3-memory-forensics-hackita.webp"
date: 2026-11-29T00:00:00.000Z
draft: false
slug: volatility-3-guida-memory-forensics
categories:
  - tools
subcategories:
  - tecniche
featured: false
tags:
  - Volatility 3
  - Memory Forensics
  - Digital Forensics
  - Incident Response
  - Malware Analysis
---

Volatility 3 è un framework per l'analisi forense della memoria volatile. Permette di esaminare un'acquisizione della RAM e ricavare artefatti relativi allo stato del sistema al momento del dump: processi, relazioni tra processi, moduli caricati, oggetti di rete e regioni di memoria che meritano un approfondimento.

Questa guida illustra l'installazione, la preparazione del reperto e l'uso dei principali plugin per Windows e Linux. Gli esempi presuppongono che tu disponga già di un'acquisizione autorizzata e che lavori su una copia verificata del file originale.

## A cosa serve e quali sono i suoi limiti

L'analisi della memoria può aiutare a ricostruire attività che non sono più visibili nei file presenti sul disco. Durante un'indagine, Volatility 3 può essere utilizzato per verificare, per esempio:

- quali processi e thread risultano ricostruibili dall'immagine;
- quali relazioni padre-figlio esistono tra i processi;
- quali argomenti della riga di comando sono ancora disponibili;
- quali moduli e oggetti di rete sono individuabili;
- quali aree di memoria presentano caratteristiche da approfondire;
- quali riferimenti a file e strutture del kernel possono contribuire alla ricostruzione degli eventi.

Volatility 3 **non acquisisce direttamente la RAM**: analizza un file prodotto da uno strumento di acquisizione. Non è un antivirus e non determina automaticamente se un sistema è compromesso. La qualità dei risultati dipende dall'integrità e dal formato del reperto, dal sistema operativo acquisito e dalla disponibilità di simboli compatibili.

La documentazione della Volatility Foundation descrive Volatility 3 come **open source**, ma il progetto è distribuito con una licenza personalizzata: la **Volatility Software License (VSL) 1.0**. La licenza contiene una sezione denominata *Copyleft*: quando rendi disponibili a terzi le *Additions* definite dal testo, possono scattare obblighi di pubblicazione del codice e dei materiali interessati. La definizione include, tra gli altri casi, modifiche, wrapper, traduzioni e materiali formativi che contengono parti del software. Non trattare la VSL come se fosse automaticamente equivalente a una licenza permissiva MIT o BSD: prima di distribuire integrazioni o opere derivate, leggi il testo integrale e valuta il caso con un consulente legale.

## Versione e requisiti

Alla data di questa revisione, **29 novembre 2026**, la release pubblicata più recente su PyPI e GitHub è **Volatility 3 2.28.2**, rilasciata il 17 settembre 2026. Il pacchetto richiede **Python 3.8 o successivo**. Negli esempi viene fissata la versione 2.28.2 per rendere l'installazione riproducibile; prima di usare questa guida in futuro, controlla se sono state pubblicate release successive.

Alla data indicata, la documentazione `/stable` è riferita alla 2.28.2, mentre `/latest` mostra la documentazione 2.28.3. Quest'ultimo numero identifica la documentazione generata più recente e non una release 2.28.3 pubblicata su PyPI o GitHub. Per replicare gli esempi con il pacchetto 2.28.2 installato in questa guida, usa la documentazione `/stable` e controlla il changelog prima di trasferire comandi da `/latest`.

## Differenze rispetto a Volatility 2

Volatility 3 è una riscrittura del framework e utilizza un'architettura basata su *memory layer*, oggetti e tabelle dei simboli. Non usa i profili di Volatility 2.

Per Windows, Volatility 3 utilizza i simboli PDB; per Linux utilizza tabelle ISF (*Intermediate Symbol Format*). La gestione dei simboli e la sintassi dei plugin differiscono quindi dalla versione precedente. Il supporto macOS segue un percorso specifico, non trattato in questa guida.

In Volatility 3 i plugin hanno nomi qualificati, per esempio `windows.pslist` e `linux.pstree`. Non trasferire automaticamente comandi, profili o opzioni trovati in guide per Volatility 2: verifica sempre il nome del plugin e il relativo help nella versione installata.

## Installazione

È consigliabile installare Volatility 3 in un ambiente virtuale Python. In questo modo le sue dipendenze rimangono separate da quelle degli altri strumenti presenti sul sistema.

### Linux

Crea e attiva un ambiente virtuale, aggiorna `pip` e installa la release indicata:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "volatility3==2.28.2"
```

Verifica che il comando sia disponibile e controlla la versione installata:

```bash
vol -h
python -m pip show volatility3
```

Se la creazione dell'ambiente virtuale non riesce, verifica che il componente `venv` per la tua versione di Python sia installato tramite il gestore pacchetti della distribuzione.

### Windows

Apri PowerShell e crea un ambiente virtuale:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install "volatility3==2.28.2"
```

Verifica l'installazione:

```powershell
vol -h
python -m pip show volatility3
```

Se PowerShell blocca lo script di attivazione, verifica la policy di esecuzione applicata al tuo ambiente e segui le procedure previste dall'amministratore. Non è necessario installare il pacchetto con privilegi amministrativi quando lavori nel tuo ambiente virtuale.

## Preparare e verificare il dump RAM

Prima di analizzare un reperto, documenta almeno il sistema sorgente, la data e l'ora dell'acquisizione con il relativo fuso orario, lo strumento e la versione utilizzati, l'operatore e il percorso del file. Conserva l'originale senza modificarlo ed esegui le analisi su una copia.

Calcola l'hash SHA-256 del dump. Su Linux:

```bash
sha256sum memory.raw
```

Su Windows PowerShell:

```powershell
Get-FileHash .\memory.raw -Algorithm SHA256
```

L'hash permette di rilevare modifiche al file tra le diverse fasi del lavoro, ma da solo non dimostra che l'acquisizione sia stata eseguita correttamente e non sostituisce la documentazione della catena di custodia.

Per acquisire la memoria di un sistema Windows puoi utilizzare strumenti dedicati come [WinPmem](https://github.com/Velocidex/WinPmem) o [FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager). Per Linux, la documentazione di Volatility indica [AVML](https://github.com/microsoft/avml) come esempio di strumento di acquisizione. Verifica sempre compatibilità e stato di manutenzione dello strumento scelto.

Se stai esaminando un disco Windows e non un'acquisizione RAM già pronta, ricorda che file come `pagefile.sys`, `hiberfil.sys` e `MEMORY.DMP` hanno caratteristiche e formati diversi. Per una panoramica dei file Windows legati alla memoria e ai dump di sistema, consulta la guida HackITA al [filesystem Windows](/articoli/windows/). Non assumere che ogni file di paging o ibernazione sia direttamente intercambiabile con un dump RAM: verifica il formato e il supporto dello strumento.

Negli esempi seguenti `memory.raw` è un nome segnaposto. Sostituiscilo con il percorso e il nome effettivi del file acquisito; l'estensione, da sola, non determina il formato del contenuto.

## Verificare l'installazione con un campione pubblico

Per esercitarti su un reperto noto puoi utilizzare `cridex.vmem`, un'immagine pubblica di **536.870.912 byte (512 MiB)**, acquisita da un sistema **Windows XP SP3 x86** infetto dal trojan bancario Cridex. La scheda del dataset pubblica un hash SHA-256 e alcuni artefatti di riferimento. Il campione è adatto a un laboratorio isolato; non avviare il sistema né eseguire file eventualmente estratti dalla memoria.

> **Attenzione:** il dump contiene la memoria di un sistema infetto. Trattalo come un reperto potenzialmente malevolo, conservalo in un ambiente di laboratorio e non eseguire i programmi recuperati.

### Download e verifica dell'integrità

Su Linux:

```bash
mkdir -p volatility-lab
cd volatility-lab
curl -L --fail --retry 3 \
  -o cridex.vmem \
  'https://huggingface.co/datasets/jhenning/dfir-validation-data/resolve/main/cridex.vmem'

echo '02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d  cridex.vmem' \
  | sha256sum --check
```

Su Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force .\volatility-lab | Out-Null
Set-Location .\volatility-lab
Invoke-WebRequest `
  -Uri 'https://huggingface.co/datasets/jhenning/dfir-validation-data/resolve/main/cridex.vmem' `
  -OutFile '.\cridex.vmem'
```

Confronta l'hash calcolato con il valore pubblicato nella scheda del dataset:

```powershell
$expected = '02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d'
$actual = (Get-FileHash .\cridex.vmem -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) {
    throw "SHA-256 non corrispondente: $actual"
}
Write-Host "SHA-256 OK: $actual"
```

Procedi soltanto se il controllo dell'hash termina senza errori. Il download è di circa 512 MiB: verifica di avere spazio sufficiente.

### Comandi di verifica

Dalla directory che contiene `cridex.vmem`, esegui:

```bash
vol -f cridex.vmem windows.info
vol -f cridex.vmem windows.psscan
```

La scheda del dataset riporta come *known ground truth* per quel campione:

| Plugin | Riferimento dichiarato dal dataset |
|---|---|
| `windows.info` | Windows XP; `NtMajorVersion` 5; `NtMinorVersion` 1; `NTBuildLab` con prefisso `2600.xpsp` |
| `windows.psscan` | 16 strutture di processo; tra quelle indicate, `explorer.exe` con PID 1484 e `reader_sl.exe` con PID 1640 e PPID 1484 |

Questi sono i dati di riferimento pubblicati dal maintainer del dataset, **non un output prodotto durante la stesura di questa guida e non una garanzia che ogni versione del framework restituisca un output identico**. Confronta l'esecuzione effettiva con la scheda del campione e conserva l'output integrale. Se i risultati differiscono, registra versione di Volatility, versione di Python, messaggi relativi ai simboli e comandi eseguiti: non modificare il reperto per forzare una corrispondenza.

Il campione permette di esercitarsi su un'acquisizione Windows XP x86. Non dimostra la compatibilità con Windows 10/11, con i kernel Linux o con ogni plugin. Per verificare questi ambienti servono immagini di test rappresentative e simboli corrispondenti.

## Primo controllo su un'immagine Windows

Per ottenere informazioni sul sistema rappresentato nel dump, esegui `windows.info`:

```bash
vol -f memory.raw windows.info
```

Il plugin restituisce informazioni sul sistema individuato nell'immagine. Se il comando fallisce, non concludere subito che il dump sia inutilizzabile: controlla formato, integrità, architettura e disponibilità dei simboli richiesti.

La forma generale di un comando è:

```bash
vol -f <percorso_dump> <nome_plugin>
```

Per visualizzare le opzioni di un plugin specifico:

```bash
vol windows.pslist -h
```

Per consultare l'elenco dei plugin riconosciuti dall'installazione corrente:

```bash
vol -h
```

L'elenco effettivo dipende dalla versione e dai plugin disponibili nell'ambiente. Usa l'help locale come riferimento per la sintassi.

## Plugin principali per Windows

I plugin estraggono categorie differenti di artefatti. Per interpretare un reperto è importante confrontare più viste dello stesso sistema, non basarsi su un singolo risultato.

Dalla release 2.26.2, alcuni plugin dedicati all'analisi di attività malevole sono stati spostati nel namespace `malware`. Per esempio, `windows.malfind` è stato sostituito da `windows.malware.malfind` e `linux.malfind` da `linux.malware.malfind`. I vecchi nomi sono deprecati; negli esempi seguenti utilizziamo i percorsi aggiornati.

### `windows.pslist`: elencare i processi

```bash
vol -f memory.raw windows.pslist
```

`windows.pslist` elenca i processi ricostruiti attraverso le strutture di gestione del sistema operativo. Tra i campi utili ci sono PID, PPID, nome del processo e informazioni temporali, quando disponibili.

È un buon punto di partenza, ma non rappresenta necessariamente ogni processo che sia transitato sul sistema: un processo terminato o una struttura non più collegata agli elenchi attivi può richiedere tecniche di scansione differenti.

### `windows.pstree`: visualizzare le relazioni tra processi

```bash
vol -f memory.raw windows.pstree
```

`windows.pstree` rappresenta i processi in una struttura ad albero e facilita l'esame delle relazioni padre-figlio. Un interprete di comandi avviato da un'applicazione insolita o una catena di esecuzione inattesa possono essere spunti per ulteriori verifiche.

Una relazione anomala non dimostra da sola un'attività malevola: va confrontata con il contesto della macchina e con gli altri artefatti.

### `windows.psscan`: cercare strutture di processo nella memoria

```bash
vol -f memory.raw windows.psscan
```

`windows.psscan` esegue una scansione della memoria alla ricerca di strutture riconducibili a processi. Il confronto con `windows.pslist` può evidenziare oggetti non presenti nell'elenco dei processi attivi, inclusi possibili processi terminati o strutture residue.

Una differenza tra i risultati non equivale automaticamente a un processo nascosto. Il riutilizzo della memoria e gli artefatti lasciati da processi terminati possono influire sull'output: verifica gli elementi discordanti prima di formulare una conclusione.

### `windows.cmdline`: esaminare le righe di comando

```bash
vol -f memory.raw windows.cmdline
```

Questo plugin recupera le righe di comando associate ai processi, quando le relative informazioni sono ancora disponibili nel dump. Può mostrare argomenti utili per capire come è stato avviato un eseguibile, per esempio un percorso insolito o parametri che meritano un controllo.

Non va confuso con il recupero completo della cronologia del terminale: la disponibilità dei dati dipende da ciò che è rimasto in memoria al momento dell'acquisizione.

### `windows.dlllist`: esaminare le DLL caricate

```bash
vol -f memory.raw windows.dlllist
```

`windows.dlllist` elenca le DLL associate ai processi attraverso le strutture che il plugin riesce a ricostruire. Percorsi inattesi o moduli insoliti possono fornire indizi utili, soprattutto se correlati al processo proprietario e al relativo spazio di memoria.

L'output non garantisce che ogni immagine o modulo mappato sia necessariamente presente nell'elenco.

### `windows.netscan`: analizzare gli artefatti di rete

```bash
vol -f memory.raw windows.netscan
```

`windows.netscan` cerca nella memoria strutture relative a oggetti di rete. I risultati possono includere protocollo, indirizzi e porte locali e remote, stato, PID e processo proprietario, quando queste informazioni sono ricostruibili.

**Compatibilità:** nella release 2.28.2 il codice include mappature per alcune versioni di Windows a partire da Vista, ma non per XP e non per ogni build successiva. Non presumere che il plugin supporti qualsiasi versione di Windows: verifica la build acquisita e le mappature presenti nel codice della release utilizzata.

Non interpretare ogni voce come una connessione sicuramente attiva al momento dell'acquisizione: la memoria può contenere anche oggetti residui. Per approfondire il traffico di rete correlato, puoi usare [tcpdump](/articoli/tcpdump/) per le catture da terminale e [Wireshark](/articoli/wireshark/) per esaminare PCAP e stream.

### `windows.malware.malfind`: individuare regioni di memoria sospette

```bash
vol -f memory.raw windows.malware.malfind
```

`windows.malware.malfind` individua regioni di memoria di processo che presentano caratteristiche potenzialmente associate a codice iniettato. È un punto di partenza utile nell'analisi di possibili tecniche di *process injection* e di malware che opera in memoria.

Un risultato di `malfind` non conferma automaticamente la presenza di malware. Anche software legittimo può utilizzare regioni di memoria con caratteristiche particolari. Esamina protezioni, contenuto, processo proprietario e altri artefatti prima di classificare un reperto.

### `windows.filescan`: cercare oggetti file

```bash
vol -f memory.raw windows.filescan
```

`windows.filescan` cerca nella memoria strutture riconducibili a oggetti file. Può individuare riferimenti interessanti che non emergono dalla normale enumerazione del filesystem. La presenza di un riferimento non garantisce che il contenuto completo del file sia ancora recuperabile.

## Plugin principali per Linux

La sintassi dei plugin Linux segue lo stesso schema, ma utilizza il prefisso `linux.`. Il plugin `banners`, invece, è generico e si esegue senza quel prefisso.

Negli esempi `linux-memory.raw` è il nome segnaposto del dump. Esegui prima `banners` per identificare il kernel; prima di lanciare i plugin che ne interpretano le strutture, assicurati che Volatility disponga della tabella ISF corrispondente.

```bash
vol -f linux-memory.raw banners
vol -f linux-memory.raw linux.pslist
vol -f linux-memory.raw linux.pstree
vol -f linux-memory.raw linux.bash
vol -f linux-memory.raw linux.lsmod
vol -f linux-memory.raw linux.malware.malfind
```

- `banners` cerca nell'immagine le stringhe identificative del kernel Linux.
- `linux.pslist` elenca i processi che il plugin riesce a ricostruire.
- `linux.pstree` mostra le relazioni gerarchiche tra processi.
- `linux.bash` tenta di recuperare dalla memoria i comandi associati alle sessioni Bash.
- `linux.lsmod` elenca i moduli del kernel individuati.
- `linux.malware.malfind` esamina regioni di memoria dei processi che possono richiedere ulteriori verifiche.

Per alcune informazioni sulla configurazione delle interfacce di rete puoi utilizzare anche:

```bash
vol -f linux-memory.raw linux.ip.Addr
vol -f linux-memory.raw linux.ip.Link
```

`linux.ip.Addr` mostra informazioni sugli indirizzi associati alle interfacce; `linux.ip.Link` restituisce dettagli di livello link, come MTU, stato e flag dell'interfaccia. Questi plugin aiutano a ricostruire la configurazione di rete presente nel reperto, ma non sostituiscono una cattura del traffico.

L'analisi dei processi e dei moduli può essere affiancata alla verifica di meccanismi di persistenza. Per approfondire questo aspetto su Linux, consulta la guida HackITA alla [Linux persistence](/articoli/linux-persistence/).

## Simboli Linux: ISF e `dwarf2json`

Per analizzare un dump Linux, Volatility deve disporre di una tabella ISF (*Intermediate Symbol Format*) compatibile con il kernel da cui proviene l'immagine. Il primo passaggio consiste nell'eseguire `banners` e annotare il banner individuato.

Non scegliere una tabella soltanto perché riporta lo stesso numero di versione del kernel. Il banner può includere dettagli di compilazione e deve corrispondere al kernel acquisito. Se non è disponibile una tabella compatibile, i plugin che dipendono da quelle strutture possono fallire o produrre risultati incompleti.

### Utilizzare l'indice remoto di `volatility3-symbols`

Prima di generare una tabella manualmente, controlla il repository community [volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols), raccomandato anche dal tutorial Linux ufficiale. È un progetto indipendente, non gestito dalla Volatility Foundation, e non copre necessariamente ogni kernel. Verifica che il banner del campione corrisponda esattamente alla tabella scelta.

Il repository ha spostato le ISF su GitHub Releases il **20 ottobre 2026**. I vecchi percorsi diretti `raw/master/<Distro>/...` hanno cessato di funzionare dal **21 novembre 2026**. Per cercare automaticamente una tabella, Volatility 3 dalla versione 2.11.0 supporta `--remote-isf-url`. Con la release 2.28.2 puoi utilizzare l'indice `banners/banners.json`:

```bash
vol --remote-isf-url 'https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners.json' \
  -f linux-memory.raw linux.pslist
```

L'indice è il riferimento stabile da configurare; gli URL dei singoli file ISF possono cambiare. Se Volatility non individua il kernel dopo la migrazione, il repository suggerisce di ripetere una volta la ricerca dopo aver svuotato la cache temporanea:

```bash
vol --clear-cache \
  --remote-isf-url 'https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners.json' \
  -f linux-memory.raw linux.pslist
```

In ambienti protetti da firewall potrebbe essere necessario consentire anche `release-assets.githubusercontent.com`, utilizzato per distribuire gli asset delle release GitHub.

### Generare una ISF con `dwarf2json`

Se l'indice remoto non contiene una tabella adatta, puoi generare una ISF a partire dai simboli di debug del kernel. [`dwarf2json`](https://github.com/volatilityfoundation/dwarf2json) è lo strumento mantenuto dalla Volatility Foundation per convertire informazioni DWARF e simboli in un file compatibile con Volatility. Per compilarlo è richiesto Go 1.18 o successivo. Nelle distribuzioni Linux il kernel standard è spesso privo delle informazioni DWARF: può quindi essere necessario installare o recuperare il pacchetto di debug corrispondente esattamente alla build acquisita.

Clona il repository e compila il programma:

```bash
git clone https://github.com/volatilityfoundation/dwarf2json.git
cd dwarf2json
go build
```

Genera il file JSON utilizzando il file ELF del kernel che contiene le informazioni DWARF:

```bash
./dwarf2json linux --elf /percorso/al/kernel-con-simboli > linux-kernel.json
```

Se disponi del `System.map` corrispondente allo stesso build del kernel, puoi includerlo:

```bash
./dwarf2json linux \
  --elf /percorso/al/kernel-con-simboli \
  --system-map /percorso/al/System.map \
  > linux-kernel.json
```

Il file ELF e il `System.map` devono appartenere al kernel acquisito: non combinare file provenienti da build differenti. Colloca il JSON sotto la directory dei simboli riconosciuta da Volatility, che per impostazione predefinita è `volatility3/symbols`. Puoi organizzare i file in sottocartelle, per esempio `volatility3/symbols/linux`: il framework cerca le tabelle nelle gerarchie presenti sotto la directory configurata.

## Workflow di analisi

Un flusso di lavoro iniziale per un'immagine Windows può essere organizzato così:

1. **Preservazione:** registra i dettagli dell'acquisizione, calcola SHA-256 e lavora su una copia verificata.
2. **Identificazione:** esegui `windows.info` per un dump Windows; per Linux usa `banners` per individuare il kernel.
3. **Simboli:** controlla che i simboli siano compatibili e annota eventuali errori o avvisi.
4. **Processi:** confronta `windows.pslist`, `windows.pstree` e `windows.psscan`.
5. **Esecuzione:** esamina `windows.cmdline` e `windows.dlllist` per i processi rilevanti.
6. **Rete e memoria:** utilizza `windows.netscan` soltanto su versioni Windows supportate e approfondisci le regioni sospette con `windows.malware.malfind`.
7. **Documentazione:** conserva versione del framework, versione di Python, hash, comandi, output e motivazioni delle conclusioni.

Per un reperto Linux, applica gli stessi principi, scegliendo i plugin `linux.*` appropriati e verificando prima la tabella ISF del kernel.

L'obiettivo non è accumulare output, ma costruire una ricostruzione verificabile. Un processo sospetto diventa più significativo quando nome, genitore, riga di comando, moduli e artefatti di rete sono coerenti con la stessa ipotesi investigativa.

## Errori comuni

**I simboli Windows non vengono trovati.** Volatility può cercare il PDB corrispondente sui server Microsoft e convertirlo nel formato usato dal framework. La procedura può non riuscire in ambienti offline o con restrizioni di rete. Controlla i messaggi del plugin e la disponibilità dei simboli prima di concludere che il dump sia danneggiato.

**I simboli Linux non vengono trovati.** Controlla il banner, verifica che l'ISF appartenga al kernel corretto e consulta l'indice remoto o la procedura manuale con `dwarf2json`. Una tabella di una release apparentemente simile non è necessariamente compatibile.

**Un plugin non è disponibile.** Esegui `vol -h` per controllare i plugin riconosciuti dall'installazione. Le guide riferite a Volatility 2 o a release precedenti possono utilizzare nomi ormai deprecati o non più presenti.

**Un plugin restituisce pochi risultati o nessun risultato.** Non significa necessariamente che il sistema fosse pulito. Il dump potrebbe essere incompleto, l'artefatto potrebbe non essere più presente oppure il plugin potrebbe non disporre dei simboli e delle informazioni richiesti.

**Un risultato sembra malevolo.** Un singolo indicatore non dimostra una compromissione. Confronta i risultati di più plugin e fonti indipendenti, tenendo conto dei falsi positivi e dei limiti dell'acquisizione.

## Conclusioni

Volatility 3 permette di estrarre da un dump RAM informazioni utili per ricostruire lo stato di un sistema al momento dell'acquisizione. I plugin per processi, moduli, rete e memoria sospetta offrono punti di osservazione differenti; la loro efficacia dipende però dalla qualità del reperto e dalla corretta gestione dei simboli.

La parte decisiva resta l'interpretazione: documentare le operazioni, verificare gli artefatti e correlare i risultati con altre evidenze è ciò che rende un'analisi riproducibile e tecnicamente difendibile.

## Documentazione e risorse

- [Volatility 3 su PyPI: release, requisiti e installazione](https://pypi.org/project/volatility3/)
- [Metadati del pacchetto 2.28.2: requisiti Python, entry point e dipendenze](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/pyproject.toml)
- [Release Volatility 3 2.28.2](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2)
- [Documentazione stabile: tutorial Windows](https://volatility3.readthedocs.io/en/stable/getting-started-windows-tutorial.html)
- [Documentazione stabile: tutorial Linux](https://volatility3.readthedocs.io/en/stable/getting-started-linux-tutorial.html)
- [Documentazione: gestione delle symbol table](https://volatility3.readthedocs.io/en/stable/symbol-tables.html)
- [Release 2.26.2: rinomina dei plugin malware](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.26.2)
- [Plugin Windows `windows.malware.malfind`](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.malware.html)
- [Plugin Linux `linux.malware.malfind`](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.linux.malware.html)
- [Testo della Volatility Software License (VSL), versione inclusa nella release 2.28.2](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/LICENSE.txt)
- [Repository community volatility3-symbols e istruzioni per l'indice remoto](https://github.com/Abyss-W4tcher/volatility3-symbols)
- [Codice di `windows.netscan` nella release 2.28.2](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/volatility3/framework/plugins/windows/netscan.py)
- [Repository ufficiale dwarf2json](https://github.com/volatilityfoundation/dwarf2json)
- [Dataset DFIR Validation Data: campione `cridex.vmem` e dati di riferimento](https://huggingface.co/datasets/jhenning/dfir-validation-data)

## Uso difensivo e buone pratiche

Utilizza Volatility 3 nell'ambito di attività autorizzate e documentate. Preserva l'immagine originale, registra gli hash e conserva i dettagli dell'acquisizione. Durante l'analisi distingui sempre tra **artefatto osservato**, **ipotesi investigativa** e **conclusione verificata**.

Un processo insolito, una regione segnalata da `windows.malware.malfind` o `linux.malware.malfind`, oppure una voce restituita da `windows.netscan` sono punti di partenza, non prove automatiche di compromissione. Correlali con log, telemetria EDR, dati di rete e reperti su disco. Questa disciplina riduce i falsi positivi e rende le conclusioni più riproducibili e difendibili.