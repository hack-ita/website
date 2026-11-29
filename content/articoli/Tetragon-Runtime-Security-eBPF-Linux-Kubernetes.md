---
title: "Tetragon: Runtime Security con eBPF su Linux e Kubernetes"
slug: "tetragon"
description: "Scopri Cilium Tetragon: installazione Linux e Kubernetes, TracingPolicy, monitoraggio di processi e file, runtime enforcement con eBPF ed esempi pratici."
image: "/images/tetragon-ebpf-runtime-security-hackita.webp"
draft: false
date: "2026-11-29"
lastmod: "2026-11-29"
categories:
  - tools
subcategories:
  - comandi
  - concetti
tags:
  - Tetragon
  - eBPF
  - Kubernetes
  - Runtime Security
  - TracingPolicy
---

# Cilium Tetragon: installazione e TracingPolicy con eBPF

Quando un'applicazione viene compromessa, l'accesso iniziale è spesso solo il primo passaggio. Il processo vulnerabile può avviare una shell, cercare credenziali, leggere file sensibili o aprire connessioni verso l'esterno. I log applicativi, da soli, non sempre permettono di ricostruire queste attività: serve visibilità su ciò che i processi fanno nel sistema operativo.

**Cilium Tetragon** è un progetto open source per l'osservabilità di sicurezza e l'applicazione di controlli durante l'esecuzione (*runtime enforcement*). Sfrutta **eBPF (Extended Berkeley Packet Filter)** per osservare operazioni selezionate nel kernel Linux e applicare policy mentre vengono eseguite. Gli eventi possono essere associati al processo responsabile e, in Kubernetes, arricchiti con informazioni su Pod, container e namespace.

In questa guida vedrai come funziona Tetragon, come si definiscono le `TracingPolicy` e come installarlo su Linux e Kubernetes. La parte pratica comprende due esempi: il monitoraggio dei controlli di accesso in lettura su `/etc/shadow` e l'osservazione delle connessioni TCP in uscita.

## Che cos'è Cilium Tetragon

Tetragon è un agente di sicurezza che osserva processi e workload durante l'esecuzione. Può collegarsi a funzioni del kernel o a punti di tracciamento nello spazio utente per raccogliere argomenti, metadati e, quando richiesto, il valore restituito dalle operazioni monitorate.

Gli utilizzi principali comprendono:

- **Monitoraggio dei processi:** avvio, terminazione, argomenti e relazioni tra processi padre e figli.
- **Monitoraggio dei file:** controlli di accesso e operazioni su percorsi selezionati.
- **Osservabilità di rete:** connessioni e attività sui socket associate ai processi.
- **Monitoraggio dei privilegi:** controlli sulle Linux Capabilities e altre operazioni privilegiate, tramite policy dedicate.
- **Contesto Kubernetes:** associazione degli eventi a Pod, container, namespace e label, quando queste informazioni sono disponibili.

Questa correlazione è utile durante un'indagine: se un servizio web avvia una shell e da quella shell parte `curl`, puoi ricostruire la gerarchia dei processi e collegare l'attività di rete al container da cui è partita.

Tetragon non è un antivirus, un SIEM o un packet sniffer. Raccoglie telemetria e applica controlli a livello kernel; gli eventi possono essere inoltrati a un SIEM, ma la correlazione e l'analisi restano a carico della piattaforma che li riceve. Tetragon non acquisisce il contenuto completo dei pacchetti.

## Come funziona: eBPF, hook e raccolta degli eventi

eBPF consente di caricare nel kernel Linux programmi che vengono verificati dal **BPF verifier** prima dell'esecuzione. Questi programmi possono essere collegati a punti specifici del kernel oppure, tramite uprobes e USDT, a punti di osservazione di programmi nello spazio utente.

Il funzionamento può essere riassunto in quattro passaggi:

1. **Collegamento dell'hook:** il programma eBPF viene associato alla funzione o al punto di tracciamento scelto.
2. **Raccolta:** vengono acquisiti gli argomenti e i metadati previsti dalla policy.
3. **Filtraggio:** i selector verificano le condizioni direttamente nel kernel, prima che l'evento venga pubblicato.
4. **Esportazione o enforcement:** l'evento selezionato viene inviato allo spazio utente oppure viene eseguita un'azione supportata dalla policy.

Il filtraggio nel kernel riduce gli eventi trasferiti allo spazio utente, ma non azzera il costo del monitoraggio. Hook troppo ampi o workload molto attivi possono aumentare il carico e generare più eventi di quanti la pipeline riesca a elaborare.

### Tipi di hook

Le `TracingPolicy` supportano diversi punti di osservazione. La scelta dipende dalla funzione da monitorare, dalla versione del kernel e dal tipo di dato necessario.

| Hook | Funzione | Requisiti e note |
|---|---|---|
| `kprobes` | Si collegano dinamicamente a funzioni del kernel. | La disponibilità dipende dai simboli e dalla versione del kernel. |
| `fentry` / `fexit` | Si collegano all'ingresso o all'uscita di funzioni del kernel tramite BTF e trampoline. | Le specifiche `fentries` richiedono Linux 6.1 o successivo con BTF e non supportano le azioni `Override` e `Signal`. |
| `tracepoints` | Osservano eventi definiti dal sistema di tracing del kernel. | Sono in genere più stabili dei kprobe tra versioni del kernel; quelli disponibili dipendono dalla configurazione. |
| `raw tracepoints` | Si collegano ai tracepoint e rendono accessibili gli argomenti originali. | Si abilitano con `raw: true`; sono utili quando la policy deve leggere direttamente gli argomenti raw del tracepoint. |
| `uprobes` | Si collegano a funzioni di eseguibili e librerie nello spazio utente. | Utili per osservare funzioni applicative specifiche. |
| `USDT` | Si collegano a probe statici definiti nelle applicazioni. | Il binario deve contenere probe USDT; `tetra tracingpolicy generate usdts --binary <percorso-binario>` può generare una policy a partire dai probe presenti. |
| `LSM BPF` | Si collegano agli hook del Linux Security Module per audit e controlli MAC. | Richiedono `CONFIG_BPF_LSM=y` e che `bpf` sia presente nella lista degli LSM attivi. |

Fentry e Fexit usano BTF (*BPF Type Format*) e l'infrastruttura ftrace: un trampoline richiama direttamente il programma BPF, rendendo questi hook un'alternativa ai kprobe. Fentry osserva l'ingresso nella funzione; impostando `return: true` nella specifica `fentries`, Tetragon collega anche Fexit e può raccogliere il valore restituito. Sono richiesti Linux 6.1 o successivo e BTF abilitato (`CONFIG_DEBUG_INFO_BTF=y`). Le specifiche `fentries` non supportano le azioni `Override` e `Signal` e ciascuna si collega a una sola funzione.

Per verificare la configurazione BPF LSM, la guida ufficiale suggerisce di controllare la configurazione del kernel e l'elenco degli LSM attivi:

```bash
grep CONFIG_BPF_LSM /boot/config-$(uname -r)
cat /sys/kernel/security/lsm
```

Il percorso del file di configurazione può variare in base alla distribuzione. Nell'output del secondo comando deve comparire `bpf`: la sola presenza di `CONFIG_BPF_LSM=y` non dimostra che BPF LSM sia stato abilitato all'avvio.

## Quali attività può osservare

### Ciclo di vita dei processi

Con la configurazione standard, l'agente genera eventi relativi alla creazione e alla terminazione dei processi:

- `process_exec`: descrive l'avvio di un processo;
- `process_exit`: descrive la sua terminazione e il relativo esito.

Gli eventi possono includere il percorso del binario, gli argomenti, PID, UID, processo padre, orario di avvio e metadati del container o del Pod. Le informazioni disponibili dipendono dal tipo di evento e dal contesto in cui il processo viene eseguito.

Questa telemetria aiuta a ricostruire una catena di esecuzione. Un servizio web che avvia una shell, seguita da `curl` e da un eseguibile appena creato in `/tmp`, può rappresentare un comportamento da approfondire. La sequenza, da sola, non dimostra una compromissione: va valutata rispetto al ruolo del workload e al comportamento atteso.

### Accesso ai file

Le policy possono osservare i controlli di accesso a file e directory. La guida ufficiale usa, tra gli altri, l'hook `security_file_permission` per osservare i controlli di accesso in lettura e scrittura sui percorsi selezionati.

Percorsi come `/etc/shadow`, `/etc/sudoers`, `/root/.ssh/` e `/etc/ssh/` possono essere interessanti in un'attività di detection, ma il significato dell'evento va interpretato con precisione: `security_file_permission` intercetta un controllo dei permessi richiesto dal kernel. Non prova, da solo, che l'intero file sia stato letto, copiato o esfiltrato.

La copertura dipende dall'operazione osservata e dall'hook scelto. Per i file mappati in memoria si usa, per esempio, `security_mmap_file`; per il troncamento servono hook dedicati. I filtri basati sul nome del percorso hanno inoltre un limite: possono non riconoscere lo stesso file se l'applicazione lo raggiunge tramite un hard link o un bind mount differente.

**Compatibilità degli hook di truncate:** nell'esempio upstream `file_monitoring.yaml` è presente `security_path_truncate`. Su Linux 6.2 e successivi questo punto di aggancio non è più disponibile come kprobe e il progetto documenta l'uso di `security_file_truncate`. Se una policy contiene un hook inesistente, il caricamento dell'intera policy può fallire: anche gli altri hook contenuti nella stessa policy smettono quindi di produrre eventi. Per una policy compatibile tra versioni, la documentazione mostra come includere le due varianti con `ignore.callNotFound: true`. L'esempio ridotto di questa guida non usa hook di truncate.

### Connessioni e attività di rete

Con una `TracingPolicy` dedicata, Tetragon può osservare i tentativi di connessione TCP e associarli al processo che li genera. L'esempio di network monitoring usato nella guida ufficiale si aggancia a `tcp_connect` e filtra gli indirizzi di destinazione in base ai CIDR del cluster. La sezione pratica più avanti mostra come applicare questa policy e distinguere il traffico esterno da quello interno.

Questi eventi aiutano a investigare connessioni in uscita non previste o attività di rete avviate da processi sospetti. Non equivalgono però a una cattura completa dei pacchetti: non forniscono automaticamente il contenuto integrale della comunicazione e non sostituiscono un packet analyzer.

### Linux Capabilities e operazioni privilegiate

Le Linux Capabilities suddividono alcuni privilegi tradizionalmente associati a `root` in autorizzazioni più granulari. Quando il kernel deve verificare se un processo può eseguire un'operazione privilegiata, può effettuare un controllo di capability.

Una `TracingPolicy` dedicata può osservare questi controlli, per esempio attraverso la funzione kernel `cap_capable`, e associare gli eventi al processo e al workload. Questo consente di costruire un profilo dei privilegi effettivamente richiesti durante il funzionamento dell'applicazione.

È importante distinguere due informazioni: gli eventi di processo possono includere metadati sulle capability raccolti al momento di `exec`; la policy dedicata, invece, registra i controlli di capability osservati durante l'esecuzione. Non si tratta di una fotografia automatica e costantemente aggiornata di tutti i privilegi del processo.

Per l'enumerazione delle capability assegnate ai file eseguibili, consulta anche le guide HackITA su [Linux Enumeration](https://hackita.it/articoli/linux-enumeration/) e [Getcap](https://hackita.it/articoli/getcap/): l'enumerazione statica con `getcap` e il monitoraggio runtime dei controlli `cap_capable` rispondono a domande diverse.

**Credenziali del processo:** il campo `process_credentials` è disabilitato per impostazione predefinita. Per abilitarlo, imposta `enable-process-cred: true` nella ConfigMap `tetragon-config` in `kube-system` e riavvia il DaemonSet. Su un host Linux gestito da systemd, crea il drop-in `/etc/tetragon/tetragon.conf.d/enable-process-cred` con valore `true`, quindi riavvia il servizio con `sudo systemctl restart tetragon`. Se l'agente gira in un container, la directory `/etc/tetragon` deve essere montata nel container e la configurazione va riletta riavviando o ricreando il container. Questi dati comprendono UID, GID e capabilities. Il threat model specifica che vengono registrati al momento della creazione del processo (`exec`) e soltanto per il thread principale: non rappresentano necessariamente i privilegi effettivi al momento di un evento successivo.

Tra le capability da valutare in fase di hardening troviamo `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE` e `CAP_DAC_OVERRIDE`. La loro presenza non dimostra automaticamente un abuso: contano il processo, l'operazione richiesta e il contesto del workload.

## TracingPolicy: definire cosa osservare

Le **TracingPolicy** descrivono gli hook da attivare, gli argomenti da raccogliere e le condizioni che un evento deve soddisfare. In Kubernetes sono risorse Custom Resource gestite con `kubectl`; in modalità standalone possono essere caricate tramite la CLI o la configurazione del demone.

Una policy contiene quattro elementi principali:

- **Hook point:** la funzione, il tracepoint o il probe da monitorare.
- **Arguments:** gli argomenti e i dati da interpretare.
- **Selectors:** i filtri che determinano quali eventi corrispondono alla regola.
- **Actions:** le azioni da eseguire quando un selector corrisponde.

I filtri all'interno dello stesso selector sono combinati con logica **AND**: devono essere soddisfatti tutti. Selector differenti sono combinati con logica **OR**; se più selector corrispondono, viene applicata l'azione del primo selector corrispondente. Se un selector non specifica un'azione, l'azione predefinita è `Post`, che pubblica l'evento.

Le policy possono essere caricate e rimosse senza ricompilare il kernel. Questo rende semplice iterare sulle regole, ma aumenta l'importanza dei controlli di accesso: chi può modificare una policy può cambiare ciò che il nodo osserva o applica.

### Esempio: rilevare i controlli di lettura su `/etc/shadow`

L'esempio seguente monitora i controlli di accesso in lettura sul percorso `/etc/shadow`. Usa un kprobe sulla funzione kernel `security_file_permission`, che riceve il file e la maschera dei permessi richiesti.

Salva il contenuto in `monitor-shadow-read.yaml`:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: monitor-shadow-read
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    return: true
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/etc/shadow"
      - index: 1
        operator: "Equal"
        values:
        - "4"
```

I campi più importanti sono:

1. `call` identifica la funzione kernel intercettata. `syscall: false` indica che la funzione osservata non viene interpretata con l'ABI di una system call.
2. `args` dichiara gli argomenti: al primo indice Tetragon interpreta un `struct file` come tipo `file`; al secondo legge la maschera dei permessi come intero.
3. Il primo `matchArgs` usa `Equal` per selezionare il percorso esatto `/etc/shadow`.
4. Il secondo `matchArgs` richiede il valore `4`, cioè `MAY_READ` (`0x04`). `MAY_WRITE` vale invece `2` (`0x02`). Le due condizioni sono in AND: devono quindi corrispondere sia il percorso sia la maschera. Il confronto `Equal 4` è esatto; se il valore può contenere anche altri flag, usa l'operatore `Mask` con `4` per verificare la presenza del bit di lettura.
5. `return: true` e `returnArg` richiedono anche il valore restituito dalla funzione. Per `security_file_permission`, `0` indica che il controllo dei permessi è stato superato; un valore diverso segnala un esito negativo.

La policy è una versione didattica dell'esempio ufficiale `file_monitoring.yaml`: mantiene lo stesso hook e gli stessi tipi di argomento, ma limita il filtro a `/etc/shadow` e alle richieste di lettura. `Equal` confronta il percorso per intero; `Prefix` e `Postfix`, usati anche negli esempi upstream, permettono invece di selezionare insiemi di percorsi. La regola non blocca l'accesso: pubblica gli eventi che soddisfano i filtri. Anche quando il controllo restituisce `0`, l'evento dimostra che il controllo dei permessi è stato superato, non che l'intero file sia stato letto o esfiltrato.

#### Applicare la policy e osservare gli eventi

Questi passaggi presuppongono che Tetragon sia già installato e che nel namespace `default` sia presente il Pod `xwing`, distribuito insieme alla demo application Cilium. Se non hai ancora creato il workload dimostrativo, segui prima i passaggi nella sezione [Installare Tetragon su Kubernetes](#installare-tetragon-su-kubernetes).

Applica la policy:

```bash
kubectl apply -f monitor-shadow-read.yaml
```

In un terminale, avvia la visualizzazione degli eventi generati dal Pod `xwing`:

```bash
kubectl exec -ti -n kube-system ds/tetragon \
  -c tetragon -- tetra getevents -o compact --pods xwing
```

In un secondo terminale, genera il tentativo di lettura dal Pod dimostrativo nel namespace `default`:

```bash
kubectl exec -ti -n default xwing -- \
  bash -c 'cat /etc/shadow >/dev/null'
```

La documentazione ufficiale mostra una sequenza simile alla seguente:

```text
🚀 process default/xwing /bin/bash -c "cat /etc/shadow"
🚀 process default/xwing /bin/cat /etc/shadow
📚 read    default/xwing /bin/cat /etc/shadow
💥 exit    default/xwing /bin/cat /etc/shadow 0
```

Le righe sono un esempio illustrativo: il contenuto effettivo dipende dal processo, dal container e dagli eventi raccolti. Il comando presuppone che il Pod contenga `bash` e `cat` e che `/etc/shadow` sia presente nel suo filesystem. Se usi un altro workload, sostituisci `xwing` e verifica questi prerequisiti.

In un cluster multi-nodo, interroga l'agente Tetragon presente sullo stesso nodo del Pod monitorato. Il comando seguente recupera il nodo del Pod `xwing`, individua il Pod Tetragon schedulato sullo stesso nodo e avvia il filtro degli eventi. Presuppone che il nome del Pod sia `xwing` e che Tetragon usi la label `app.kubernetes.io/name=tetragon`, come nel deployment documentato.

```bash
NODE=$(kubectl get pod -n default xwing -o jsonpath='{.spec.nodeName}')
TETRAGON_POD=$(kubectl get pods -n kube-system \
  -l app.kubernetes.io/name=tetragon \
  --field-selector "spec.nodeName=${NODE}" -o name)
test -n "${TETRAGON_POD}" || { echo "Pod Tetragon non trovato sul nodo ${NODE}" >&2; exit 1; }
kubectl exec -ti -n kube-system "${TETRAGON_POD}" \
  -c tetragon -- tetra getevents -o compact --pods xwing
```

Rimuovi la policy quando hai terminato il test:

```bash
kubectl delete -f monitor-shadow-read.yaml
```

## Installare Tetragon su Linux con Docker

È possibile eseguire l'agente anche fuori da Kubernetes, direttamente su un host Linux. La documentazione ufficiale propone Docker come metodo rapido per la prova locale.

### Requisiti del kernel

La FAQ del progetto indica Linux **4.19 o successivo** come requisito minimo. Non tutte le funzionalità sono disponibili su ogni versione: è preferibile usare un kernel LTS recente. Su ARM64, la FAQ segnala limitazioni nella lettura degli argomenti di esecuzione con kernel 4.19 e 5.4 e raccomanda almeno 5.10 per la piena funzionalità in questo ambito.

È inoltre necessario il supporto BTF, usato da Tetragon per caricare i programmi eBPF tramite CO-RE. Controlla se il file BTF del kernel è disponibile nella posizione standard:

```bash
ls -l /sys/kernel/btf/vmlinux
```

Sui kernel che lo supportano, la relativa opzione di configurazione è `CONFIG_DEBUG_INFO_BTF=y`. Se il file non è presente, l'installazione non è automaticamente impossibile: la FAQ ufficiale descrive come recuperare il BTF corrispondente al kernel o generarlo dai simboli di debug, quindi renderlo disponibile in `/var/lib/tetragon/btf` oppure indicarne il percorso con `--btf`. Senza un BTF compatibile, l'avvio dell'agente può fallire.

Per verificare quali funzionalità siano disponibili sul sistema, dopo l'avvio puoi usare `tetra probe config`; `tetra probe` esegue invece verifiche runtime e richiede i privilegi necessari per caricare i probe.

### Avviare il container

Al **29 novembre 2026**, il repository ufficiale indica `v1.8.0` come ultima release stabile. Il comando documentato per avviarla è:

```bash
docker run -d --name tetragon --rm --pull always \
  --pid=host --cgroupns=host --privileged \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
  quay.io/cilium/tetragon:v1.8.0
```

Le opzioni principali:

- `--pid=host` condivide il PID namespace dell'host;
- `--cgroupns=host` utilizza il namespace cgroup dell'host;
- `--privileged` assegna al container i privilegi elevati necessari alla configurazione e al caricamento dei programmi eBPF;
- il bind mount rende disponibile all'agente il file BTF del kernel host.

`--privileged` concede permessi molto ampi. È la modalità usata dalla guida rapida, ma non va trasferita automaticamente in produzione senza valutare il modello di isolamento e i privilegi effettivamente necessari.

Per controllare la configurazione rilevata:

```bash
docker exec -ti tetragon tetra probe config
```

Per eseguire i probe di verifica:

```bash
docker exec -ti tetragon tetra probe
```

Per osservare gli eventi in formato compatto:

```bash
docker exec -ti tetragon tetra getevents -o compact
```

Per generare eventi senza dipendere da processi casuali dell'host, avvia anche la demo application usata dalla guida ufficiale. Scarica il Compose file della stessa release e avvia i container:

```bash
curl -LO https://raw.githubusercontent.com/cilium/tetragon/v1.8.0/examples/quickstart/docker-compose.yaml
docker compose -f docker-compose.yaml up -d
```

In un terminale osserva gli eventi:

```bash
docker exec -ti tetragon tetra getevents -o compact
```

In un secondo terminale esegui `curl` nel container `xwing`. Con la configurazione standard, l'agente registra l'avvio e la terminazione del processo (`process_exec` e `process_exit`). **Non aspettarti un evento `connect` in questa fase:** per osservare le connessioni TCP devi caricare una `TracingPolicy` di rete, come quella descritta più avanti:

```bash
docker exec -ti starwars-xwing-1 curl https://ebpf.io/applications/#tetragon
```

La configurazione standard registra gli eventi del ciclo di vita dei processi. Per file, connessioni o altre attività specifiche occorre caricare le `TracingPolicy` corrispondenti. Al termine, arresta la demo e Tetragon:

```bash
docker compose -f docker-compose.yaml down
docker stop tetragon
```

**Docker Desktop su macOS:** la guida rapida segnala limitazioni della VM Linux inclusa in Docker Desktop; la FAQ del progetto specifica che versioni recenti possono funzionare quando la VM espone BTF. Non dare per scontata la compatibilità: controlla `/sys/kernel/btf/vmlinux` all'interno della VM e segui le verifiche della [FAQ ufficiale](https://tetragon.io/docs/installation/faq/). Un host o una VM Linux supportati rimangono il percorso più prevedibile.

## Installare Tetragon su Kubernetes

Per Kubernetes il progetto raccomanda il chart Helm ufficiale, da distribuire come DaemonSet sui nodi che devono essere monitorati. La procedura riportata qui utilizza Helm 3.

Il chart usa `/proc` come percorso dell'host per impostazione predefinita. Con `kind` su Linux, il nodo Kubernetes gira in un container e il suo `/proc` non coincide con quello dell'host. La configurazione seguente monta il `/proc` dell'host nel nodo `kind` con il percorso `/procHost`; il comando Helm userà poi `tetragon.hostProcPath=/procHost`. È una configurazione per il laboratorio locale, non un'impostazione da copiare automaticamente in produzione.

```bash
cat <<'EOF' > kind-config.yaml
apiVersion: kind.x-k8s.io/v1alpha4
kind: Cluster
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: /proc
        containerPath: /procHost
EOF

kind create cluster --config kind-config.yaml
```

Aggiungi il repository Helm e aggiorna l'indice:

```bash
helm repo add cilium https://helm.cilium.io
helm repo update
```

Installa Tetragon nel namespace `kube-system`. La chart è fissata alla versione `1.8.0` e il relativo `appVersion` distribuisce l'immagine dell'agente `v1.8.0`. Esegui **uno solo** dei due comandi, in base al cluster:

Cluster esistente:

```bash
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system
```

Cluster `kind` creato con il mount `/procHost` del passaggio precedente:

```bash
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system \
  --set tetragon.hostProcPath=/procHost
```

Attendi il completamento del rollout:

```bash
kubectl rollout status -n kube-system ds/tetragon -w
```

Controlla i Pod creati:

```bash
kubectl get pods -n kube-system \
  -l app.kubernetes.io/name=tetragon
```

### Distribuire il workload dimostrativo

Gli esempi successivi usano il Pod `xwing` della demo application Cilium. Il chart dell'agente non crea questo Pod: distribuiscilo separatamente nel namespace `default` con il manifest dimostrativo indicato dalla guida ufficiale. È un workload di laboratorio, non una configurazione da portare in produzione.

```bash
kubectl create -f https://raw.githubusercontent.com/cilium/cilium/v1.15.3/examples/minikube/http-sw-app.yaml
kubectl wait --for=condition=Ready pod/xwing -n default --timeout=180s
kubectl get pods -n default
```

Il manifest crea anche gli altri workload della demo (`deathstar` e `tiefighter`). Se la demo è già presente, non eseguire di nuovo `kubectl create`: controlla lo stato dei Pod con `kubectl get pods -n default`.

Per visualizzare gli eventi in un cluster a singolo nodo:

```bash
kubectl exec -ti -n kube-system ds/tetragon \
  -c tetragon -- tetra getevents -o compact
```

Il comando che seleziona direttamente il DaemonSet è una scorciatoia pratica per i test a singolo nodo. In un cluster multi-nodo, per osservare un workload specifico scegli l'agente Tetragon sullo stesso nodo del Pod. Per impostazione predefinita, gli eventi del namespace `kube-system` vengono filtrati per ridurre il rumore.

Prima di usare il chart in produzione, verifica nella [guida ufficiale per Kubernetes](https://tetragon.io/docs/installation/kubernetes/) le opzioni di configurazione, gli upgrade e la procedura di disinstallazione.

## Esempio: monitorare le connessioni TCP in uscita

La guida ufficiale usa una `TracingPolicy` che osserva `tcp_connect` e filtra gli indirizzi di destinazione appartenenti al cluster. In questo modo è possibile concentrarsi sulle connessioni verso destinazioni esterne, evitando gli eventi diretti ai Pod e ai Service interni.

L'esempio presuppone che Tetragon sia già operativo e che sia stata distribuita la demo application Cilium descritta nella sezione precedente. Per il test più semplice usa un cluster a singolo nodo. Nei cluster multi-nodo devi includere tutti i CIDR Pod pertinenti, come spiegato più avanti.

### Recuperare i CIDR del cluster

La policy riceve due variabili: `PODCIDR`, cioè il CIDR assegnato alla rete dei Pod, e `SERVICECIDR`, cioè quello dei Service. L'esempio seguente è pensato per un cluster **IPv4 single-stack a singolo nodo**: ricava quindi il Pod CIDR dal nodo che ospita `xwing`.

```bash
NODE="$(kubectl get pod -n default xwing -o jsonpath='{.spec.nodeName}')"
export PODCIDR="$(kubectl get node "$NODE" -o jsonpath='{.spec.podCIDR}')"
```

Il Service CIDR dipende dalla configurazione del cluster. In un cluster self-managed in cui il Pod `kube-apiserver` è visibile, puoi ricavarlo dagli argomenti del server API:

```bash
export SERVICECIDR="$(kubectl describe pod -n kube-system \
  -l component=kube-apiserver | \
  awk -F= '/--service-cluster-ip-range/ {print $2; exit}')"
```

Nei servizi Kubernetes gestiti, come GKE, EKS o AKS, il Pod del server API potrebbe non essere visibile: in quel caso recupera il Service CIDR dalla configurazione del cluster tramite la console o la CLI del provider. Non usare un valore d'esempio: deve corrispondere alla rete effettiva del cluster.

Verifica che entrambe le variabili siano valorizzate prima di procedere:

```bash
printf 'PODCIDR=%s\nSERVICECIDR=%s\n' "$PODCIDR" "$SERVICECIDR"
test -n "$PODCIDR" && test -n "$SERVICECIDR" || {
  echo "Impostare PODCIDR e SERVICECIDR prima di applicare la policy" >&2
  exit 1
}
```

`envsubst`, fornito dal pacchetto `gettext` su molte distribuzioni, sostituisce le variabili nel manifest. Il comando seguente scarica l'esempio associato alla release `v1.8.0` e lo applica al cluster:

```bash
curl -LO https://raw.githubusercontent.com/cilium/tetragon/v1.8.0/examples/quickstart/network_egress_cluster.yaml
envsubst < network_egress_cluster.yaml | kubectl apply -f -
```

La policy si aggancia alla funzione kernel `tcp_connect` e usa il selettore `NotDAddr` per escludere loopback, Pod CIDR e Service CIDR. Non contiene un'azione esplicita di blocco: in assenza di un'azione differente, il comportamento predefinito è pubblicare l'evento (`Post`).

### Generare e leggere gli eventi

In un terminale avvia la raccolta degli eventi per il Pod `xwing` e il processo `curl`:

```bash
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- \
  tetra getevents -o compact --pods xwing --processes curl
```

In un secondo terminale esegui una richiesta HTTPS verso una destinazione esterna:

```bash
kubectl exec -ti -n default xwing -- \
  bash -c 'curl https://ebpf.io/applications/#tetragon'
```

Dovresti osservare un evento `connect` associato a `curl`, insieme all'indirizzo e alla porta di destinazione. Gli indirizzi IP e le porte effettivi dipendono dalla risoluzione DNS e dalla rete del cluster: non vanno copiati come valori fissi in una policy.

Puoi confrontare il risultato con una richiesta al servizio interno della demo:

```bash
kubectl exec -ti -n default xwing -- \
  bash -c 'curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing'
```

La richiesta raggiunge il Service `deathstar` all'interno del cluster. Con i CIDR corretti nella policy, non dovrebbe generare un evento `connect` per la connessione interna; gli eventi `process` ed `exit` di `curl` possono comunque comparire perché il monitoraggio del ciclo di vita dei processi è attivo indipendentemente da questa policy.

In un cluster multi-nodo, il singolo `PODCIDR` ricavato sopra non è sufficiente: devi aggiungere al selettore `NotDAddr` ogni Pod CIDR assegnato ai nodi, come valori distinti, oltre al Service CIDR. Nei cluster dual-stack, includi anche i CIDR IPv6 effettivamente usati. Per leggere gli eventi, interroga l'agente Tetragon sullo stesso nodo del Pod `xwing`, come nella procedura multi-nodo precedente.

Rimuovi la policy al termine del test. Mantieni le stesse variabili d'ambiente usate per applicarla:

```bash
envsubst < network_egress_cluster.yaml | kubectl delete -f -
```

Il repository include anche una policy distinta di enforcement, [`network_egress_cluster_enforce.yaml`](https://github.com/cilium/tetragon/blob/v1.8.0/examples/quickstart/network_egress_cluster_enforce.yaml). Questa risorsa è di tipo `TracingPolicyNamespaced` e aggiunge l'azione `Sigkill` alle connessioni dirette fuori dai CIDR configurati. È un esempio di blocco, non la policy di osservabilità appena applicata: prima di provarla occorre adattare i CIDR, verificare il namespace e testare l'impatto in un ambiente isolato. Non applicarla direttamente in produzione.

Quando hai terminato, puoi rimuovere anche la demo application:

```bash
kubectl delete -f https://raw.githubusercontent.com/cilium/cilium/v1.15.3/examples/minikube/http-sw-app.yaml
```

## Runtime enforcement: cosa può bloccare

Le azioni di enforcement vengono applicate durante l'operazione osservata. È importante distinguere i due meccanismi principali documentati dal progetto: l'invio di un segnale al processo e la modifica del valore restituito da una funzione.

### `Sigkill` e `Signal`

`Sigkill` termina sincronicamente il processo che ha generato la chiamata corrispondente. `Signal` invia invece al processo il segnale numerico specificato in `argSig`: per esempio, `9` corrisponde a `SIGKILL`.

Entrambe le azioni richiedono il supporto ai *large BPF programs*, normalmente disponibile con Linux 5.3 o successivo. La terminazione del processo non garantisce sempre che l'operazione che ha attivato la policy sia stata annullata. Un `SIGKILL` durante una `write()`, per esempio, non assicura che i dati non siano già stati scritti.

### `Override`

`Override` modifica il valore restituito da una funzione supportata. Con kprobe e LSM hook, la funzione originale non viene eseguita: al chiamante viene restituito il valore specificato con `argError`. Il codice chiamante decide poi come gestire il valore restituito: un errore può interrompere il percorso, ma l'effetto dipende dalla funzione e dal codice che la invoca.

Per gli override su kprobe è necessario che il kernel sia compilato con `CONFIG_BPF_KPROBE_OVERRIDE`; per le funzioni kernel diverse dalle system call è inoltre necessario che siano ammesse dal meccanismo di error injection (annotazione `ALLOW_ERROR_INJECTION`). La documentazione indica che l'override degli hook `security_` è possibile a partire da Linux 5.7.

Gli override Uprobe hanno parametri e vincoli differenti. In particolare, la sostituzione del valore di ritorno tramite `argError` richiede che il probe sia all'inizio della funzione, che questa venga invocata tramite un'istruzione `call`, che ritorni un intero e che il kernel supporti la manipolazione dei registri richiesta (Linux 6.18 o successivo). La redirezione verso un altro simbolo o indirizzo ha ulteriori prerequisiti; l'opzione `sopath`, che carica una shared library per risolvere il simbolo alternativo, è indicata come sperimentale. Queste modalità possono causare il crash o un comportamento anomalo dell'applicazione osservata e non vanno considerate una forma generica e sicura di hooking.

Le specifiche `fentries` non supportano le azioni `Override` e `Signal`. Prima di introdurre enforcement è quindi necessario verificare hook, versione del kernel, configurazione e conseguenze sul processo. Un percorso prudente consiste nel partire dal monitoraggio, validare i selector e solo dopo sperimentare il blocco in un ambiente isolato.

## Limiti e hardening

### Compatibilità e dipendenze dal kernel

Il requisito minimo documentato è Linux 4.19, ma le funzionalità dipendono dalla versione, dall'architettura e dalle opzioni abilitate nel kernel. BTF è necessario per le funzionalità che lo utilizzano; Fentry richiede almeno Linux 6.1 con BTF. Per questo motivo non basta verificare che l'agente si avvii: vanno controllati anche gli hook richiesti dalle policy.

### Eventi persi e sovraccarico

Un workload molto attivo o una policy troppo ampia può generare più eventi di quanti l'agente riesca a trasferire o esportare. La documentazione espone metriche utili per monitorare la pipeline, tra cui:

- `tetragon_observer_ringbuf_events_lost_total`;
- `tetragon_bpf_missed_events_total`;
- `tetragon_events_export_failed_total`;
- `tetragon_export_ratelimit_events_dropped_total`.

Sono inoltre disponibili meccanismi di rate limiting e throttling. Un evento perso o scartato, tuttavia, non può essere trattato come se fosse stato osservato: in produzione occorre monitorare la salute della pipeline insieme agli alert di sicurezza.

### Proteggere socket, policy e log

In Kubernetes, applica RBAC con il principio del minimo privilegio: chi può creare o modificare una `TracingPolicy` può cambiare ciò che viene monitorato o sottoposto a enforcement. Per approfondire token, ServiceAccount, permessi RBAC e workload compromessi, consulta la guida HackITA su [Kubernetes Pentesting: RBAC, Secrets e Privilege Escalation](https://hackita.it/articoli/kubernetes-privilege-escalation/).

Proteggi anche il socket Unix dell'agente, normalmente disponibile in `/var/run/tetragon/tetragon.sock`. Il threat model del progetto indica permessi predefiniti `0660` e avverte che un processo con accesso al socket può interagire con l'API gRPC, leggere le policy e modificarle. Non concedere accesso al socket a container non fidati. Esporre gRPC su una rete amplia la superficie d'attacco e richiede controlli di autenticazione e trasporto adeguati.

In Kubernetes, considera anche l'identità dell'agente: il token del ServiceAccount montato nel Pod Tetragon può essere raggiungibile da un attaccante che abbia compromesso il nodo con privilegi elevati. Le operazioni possibili sull'API dipendono dai permessi RBAC assegnati a quel ServiceAccount. Il progetto raccomanda inoltre di non collocare il Tetragon Operator su nodi che ospitano workload non fidati; quando l'architettura lo consente, isolalo sui nodi control plane con node selector, taint e toleration appropriati.

I log possono contenere informazioni sensibili su processi, percorsi e connessioni. La documentazione indica `0600` come permessi appropriati per i file JSON di esportazione. Proteggi anche il canale usato per inoltrare gli eventi a sistemi esterni.

### Cosa succede se il nodo è compromesso

Un attaccante con privilegi `root` sull'host può manipolare l'agente, modificare la configurazione, rimuovere i programmi eBPF o alterare gli eventi locali. Dopo una compromissione root del nodo, la telemetria raccolta localmente non deve essere considerata una fonte indipendente e affidabile.

Inoltre, i metadati UID e capabilities associati agli eventi di processo rappresentano i valori raccolti al momento di `exec` e per il main thread: non sono una fotografia aggiornata di ogni thread a ogni evento. Per questo i dati di processo vanno correlati con le policy dedicate e con altre fonti di telemetria.

Tetragon è quindi un componente di una strategia più ampia: non sostituisce hardening Linux e Kubernetes, Kubernetes NetworkPolicy, vulnerability assessment, protezione del control plane o procedure di incident response. La separazione tra container e host resta un tema centrale anche nelle tecniche di [Container Escape in Docker e Kubernetes](https://hackita.it/articoli/container-escape/).

## Novità di Tetragon v1.8.0

Al **29 novembre 2026**, il repository ufficiale indica `v1.8.0` come ultima release stabile. Tra le funzionalità messe in evidenza nelle note di rilascio ci sono:

- **`matchCmdArgs`:** filtra gli eventi in base ai singoli argomenti della command line del processo;
- **filtro sulla funzione chiamante per Uprobe:** aggiunge un criterio relativo alla funzione da cui proviene la chiamata osservata;
- **risoluzione dei simboli nelle librerie condivise:** consente di risolvere il simbolo di override nella shared library indicata da `sopath`;
- **TracingPolicy con stato:** introduce policy che mantengono stato tra eventi, utili per condizioni che dipendono da più passaggi.

Per l'elenco completo di modifiche e correzioni consulta le [release ufficiali](https://github.com/cilium/tetragon/releases). Il tag `v1.8.0` fissa la versione dell'agente Tetragon, del chart Helm e degli esempi di tracing policy nel repository del progetto. Il manifest del workload Kubernetes dimostrativo è invece un esempio separato del repository Cilium, fissato a `v1.15.3`: non indica la versione di Tetragon e non installa Cilium CNI. Serve soltanto a creare i Pod e il Service usati nei test.

## FAQ

### Tetragon funziona soltanto su Kubernetes?

No. Può essere eseguito anche in modalità standalone su Linux, per esempio tramite container o pacchetti. Kubernetes aggiunge la correlazione degli eventi con Pod, container, namespace e workload.

### Qual è la versione minima del kernel?

La FAQ ufficiale indica Linux 4.19 o successivo come requisito minimo. Non tutte le funzionalità sono però disponibili su ogni versione: alcuni hook richiedono kernel più recenti, BTF o specifiche opzioni di configurazione.

### Tetragon può bloccare una system call?

Può terminare il processo che l'ha generata tramite `Sigkill` o `Signal`; con `Override` può modificare il valore restituito da alcune funzioni supportate. La possibilità di impedire l'operazione dipende dall'hook, dal kernel e dalla funzione osservata: non tutte le combinazioni consentono enforcement.

### Tetragon è un SIEM o un packet sniffer?

No. Esporta eventi di sicurezza e può attribuire connessioni e operazioni di socket ai processi, ma non sostituisce un SIEM né un sistema di cattura e analisi completa dei pacchetti.

### Può monitorare le Linux Capabilities?

Sì, tramite policy dedicate che osservano i controlli di capability eseguiti dal kernel, per esempio su `cap_capable`. I dati così raccolti sono diversi dall'elenco delle capability assegnate a un file eseguibile o dai metadati acquisiti al momento dell'avvio del processo.

## Conclusioni

Tetragon aggiunge visibilità e controlli runtime al sistema Linux sfruttando eBPF. La correlazione tra processi, file, connessioni e contesto Kubernetes aiuta i team di sicurezza a capire quale processo ha generato un'attività e in quale ambiente è avvenuta.

Il punto centrale sono le `TracingPolicy`: permettono di scegliere gli hook, definire i filtri e, quando kernel e hook lo consentono, applicare azioni di enforcement. Per ottenere risultati affidabili servono policy precise, controllo dei privilegi, attenzione agli eventi persi e test delle regole prima di abilitarle in produzione.

## Riferimenti e documentazione

- [Tetragon – Documentazione ufficiale](https://tetragon.io/docs/)
- [Tetragon – Overview e architettura](https://tetragon.io/docs/overview/)
- [Tetragon – Installazione rapida con Docker](https://tetragon.io/docs/getting-started/install-docker/)
- [Tetragon – Process lifecycle ed eventi exec/exit](https://tetragon.io/docs/use-cases/process-lifecycle/)
- [Tetragon – TracingPolicy reference](https://tetragon.io/docs/reference/tracing-policy/)
- [Tetragon – Hook points](https://tetragon.io/docs/concepts/tracing-policy/hooks/)
- [Tetragon – Selector e semantica delle policy](https://tetragon.io/docs/concepts/tracing-policy/selectors/)
- [Tetragon – File Access Monitoring](https://tetragon.io/docs/getting-started/file-events/)
- [Tetragon – Filename Access e compatibilità degli hook](https://tetragon.io/docs/use-cases/filename-access/)
- [Tetragon – Network Monitoring](https://tetragon.io/docs/getting-started/network/)
- [Tetragon – Configurazione e raccolta delle credenziali di processo](https://tetragon.io/docs/installation/configuration/)
- [Tetragon – Runtime Enforcement](https://tetragon.io/docs/concepts/enforcement/)
- [Tetragon – Installazione su Kubernetes](https://tetragon.io/docs/installation/kubernetes/)
- [Tetragon – FAQ e requisiti del kernel](https://tetragon.io/docs/installation/faq/)
- [Tetragon – Threat Model](https://tetragon.io/docs/threat-model/)
- [Tetragon – Monitoraggio delle Linux Capabilities](https://tetragon.io/docs/use-cases/security-profiles/record-linux-capabilities/)
- [Tetragon – Metrics reference](https://tetragon.io/docs/reference/metrics/)
- [Tetragon – Release notes](https://github.com/cilium/tetragon/releases)
- [Esempio ufficiale `file_monitoring.yaml` per v1.8.0](https://github.com/cilium/tetragon/blob/v1.8.0/examples/quickstart/file_monitoring.yaml)
- [Esempio ufficiale `network_egress_cluster.yaml` per v1.8.0](https://github.com/cilium/tetragon/blob/v1.8.0/examples/quickstart/network_egress_cluster.yaml)
- [Esempio ufficiale di enforcement egress per v1.8.0](https://github.com/cilium/tetragon/blob/v1.8.0/examples/quickstart/network_egress_cluster_enforce.yaml)