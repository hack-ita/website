---
title: "Nmap : c'est quoi, commandes et comment scanner les ports"
description: "Nmap expliqué simplement : téléchargement, commandes prêtes à l'emploi et scan de tous les ports. Puis scripts NSE, UDP, pare-feu et détection des scans."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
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
slug: nmap
keyword: nmap
ai_label: translated
---
**Nmap est le programme gratuit qui vous dit quelles machines sont présentes sur un réseau et quels ports sont ouverts.** Vous apprenez ici à l'installer et à lancer votre premier scan, avec des commandes prêtes à copier. Viennent ensuite le parcours complet d'un pentest, les scripts les plus utiles et les traces laissées par un scan.

## Nmap, c'est quoi et à quoi ça sert ?

Nmap sert à savoir quelles machines sont allumées sur un réseau et ce qu'elles exposent. Son nom complet est **Network Mapper** : c'est un programme gratuit et open source qui envoie des paquets à un ordinateur et observe sa réponse. À partir de là, il déduit quatre choses :

- quelles machines sont allumées ;
- quels **ports** sont ouverts, c'est-à-dire quels services acceptent des connexions ;
- quel programme répond sur chaque port, et souvent sa version ;
- quel système d'exploitation se trouve probablement derrière.

Un attaquant s'en sert pour choisir par où entrer. Un défenseur s'en sert pour savoir ce qu'il a laissé ouvert. La commande est la même, ce qui change, c'est l'autorisation que vous avez reçue.

## Nmap download : Windows, Linux, Mac et Android

| Système | Comment l'installer |
| --- | --- |
| Windows | Téléchargez le fichier `setup.exe` sur **nmap.org**. Il inclut aussi Zenmap et Npcap |
| Kali Linux | Déjà installé |
| Ubuntu et Debian | `sudo apt install nmap` |
| Mac | Paquet `.dmg` depuis nmap.org |
| Android | Dans l'application Termux : `pkg install nmap`. Sans root, certains scans ne fonctionnent pas |

Sous Linux, mettez à jour la liste, installez, puis vérifiez la version :

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

Sous Windows, lancez l'installateur téléchargé sur nmap.org, puis ouvrez l'invite de commandes ou PowerShell. Les commandes Nmap de ce guide sont les mêmes, sans `sudo`. Les scans avancés demandent une fenêtre ouverte en tant qu'administrateur.

### Zenmap et Nmap online (en ligne)

**Zenmap** est l'interface graphique officielle : vous choisissez un profil, saisissez l'adresse et voyez la commande qu'il utilise. C'est une bonne façon de commencer.

**Nmap en ligne** désigne des sites qui lancent le scan depuis leurs serveurs. Ils conviennent pour voir les ports ouverts de votre adresse publique. Ils ne voient pas votre réseau interne et connaissent à la fois la cible et le résultat : ne les utilisez donc pas avec les systèmes d'un client.

## Comment scanner un réseau avec Nmap ?

Pour scanner un réseau avec Nmap, commencez ici. Dans les exemples, la cible est `192.168.56.20`, une machine de laboratoire :

```bash
nmap 192.168.56.20
```

Sans autre option, Nmap vérifie les 1 000 ports TCP les plus utilisés. Si vous ne savez pas quelles machines sont présentes, cherchez d'abord celles qui sont allumées :

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` trouve les appareils sans regarder leurs ports. La deuxième commande enregistre seulement les adresses actives, la troisième les scanne toutes. Sur le réseau local, Nmap utilise l'ARP, qui fonctionne même quand le ping est bloqué.

## Nmap command et options : le tableau à garder sous la main

| Option | Ce qu'elle fait | Quand l'utiliser |
| --- | --- | --- |
| `-p 22,80` | Ne contrôle que ces ports | Vous savez déjà ce que vous cherchez |
| `-p-` | Contrôle les 65 535 ports TCP | Toujours, dans un test sérieux |
| `-F` | Seulement les 100 ports les plus courants | Vous êtes pressé |
| `-sS` | Scan SYN, rapide ; demande `sudo` | C'est le choix par défaut en root |
| `-sT` | Connexion complète, sans privilèges | Vous n'êtes pas root ou passez par un proxy |
| `-sU` | Ports UDP | DNS, SNMP, TFTP |
| `-sV` | Programme et version | Port ouvert, vous ne savez pas ce qui répond |
| `-sC` | Scripts de base | Premières informations sans risque particulier |
| `-O` | Système d'exploitation | Vous devez savoir si c'est Windows, Linux ou autre |
| `-A` | `-O`, `-sV`, `-sC` et traceroute ensemble | Laboratoire : ça fait beaucoup de bruit |
| `-Pn` | Saute le contrôle « est-ce allumé ? » | Le ping est bloqué |
| `-n` | Ne cherche pas les noms DNS | Vous voulez aller plus vite |
| `-T4` | Accélère | Réseau stable |
| `--open` | Affiche seulement les ports ouverts | Trop de résultats |
| `--reason` | Indique pourquoi un port a cet état | Un résultat ne vous convainc pas |
| `-oA scan` | Enregistre dans trois formats | Toujours |

## Nmap port scan : voir quels ports sont ouverts

Voici les cas les plus fréquents : un port, plusieurs ports, une plage, tous.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Pour chercher le même port sur tout le réseau, par exemple SSH :

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed et filtered : ce que ça veut dire

| État | Ce qui s'est passé |
| --- | --- |
| `open` | Un programme a accepté la connexion |
| `closed` | La machine répond, mais aucun programme n'écoute sur ce port |
| `filtered` | Pas de réponse : en général, il y a un pare-feu |
| `open / filtered` | Nmap ne parvient pas à trancher. Cela arrive souvent avec UDP |
| `unfiltered` | Le port est accessible, mais ce scan ne dit pas s'il est ouvert |

Avec `--reason`, vous voyez la preuve. Dans ce scan de laboratoire, le port 8888 était bloqué exprès par un pare-feu :

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

Le nom dans la colonne **SERVICE** sans `-sV` est seulement celui habituel de ce port : ici `sun-answerbook` n'a rien à voir.

### SYN scan et connect scan : la différence

![Dans le scan SYN, la connexion n'est jamais complétée](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgQ2libGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU1lOIDogamUgcGV1eCBtZSBjb25uZWN0ZXIgPyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBTWU4gQUNLIDogcG9ydCBvdXZlcnQmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUlNUIDogbGFpc3NlIHRvbWJlciZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzMjAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMjAuODU0IiB5PSI4OSIgd2lkdGg9IjMxOC4yOTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNZTiA6IGplIHBldXggbWUgY29ubmVjdGVyID88L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTUxLjg2MiIgeT0iMTYyIiB3aWR0aD0iMjU2LjI3NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gU1lOIEFDSyA6IHBvcnQgb3V2ZXJ0PC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE2NC4zODEiIHk9IjIzNSIgd2lkdGg9IjIzMS4yMzgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFJTVCA6IGxhaXNzZSB0b21iZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjI4NCIgeDI9IjQxMCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5tYXA8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5DaWJsZTwvdGV4dD4KPC9zdmc+Cg==)

`-sS` s'arrête à mi-chemin : il est plus rapide et beaucoup de programmes n'enregistrent pas la connexion. `-sT` la termine, donc elle finit plus facilement dans les logs. Dans les deux cas, un pare-feu ou un IDS voit les paquets : « furtif » est un nom, pas une garantie.

## Le scan complet pour un pentest

Tout scanner d'emblée, avec les scripts et la détection des versions, est lent. Mieux vaut le faire en deux temps : d'abord trouver tous les ports TCP, puis approfondir seulement ceux qui sont ouverts.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

La deuxième ligne met les ports ouverts dans une variable. Voici un extrait du résultat sur une machine de test :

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

Voici comment le lire : le site liste les fichiers du dossier, donc il vaut la peine de l'ouvrir. Sur SMB, la signature n'est pas obligatoire, donc cette machine peut être une cible pour le relais NTLM.

> `--min-rate 1000` convient à un laboratoire. Sur un réseau lent, il peut rater des ports : si le résultat vous semble bizarre, relancez sans.

### Nmap UDP : scanner les ports UDP

Beaucoup s'arrêtent au TCP et ratent SNMP, DNS et TFTP. L'UDP est lent, parce que les ports ouverts ne répondent souvent pas. Commencez par les ports utiles :

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Ajouter `-sV` aide à savoir si un port douteux est vraiment ouvert.

## Nmap script (NSE) pour chaque service

Les scripts, appelés **NSE**, posent des questions précises à un service : si le FTP accepte les utilisateurs anonymes, quels fichiers se trouvent sur un site, quel domaine Windows est derrière. Voici la correspondance entre le port et l'étape suivante :

| Port | Commande | Ensuite |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Port 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/fr/articles/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Port 25 |
| 80 et 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf et [Burp Suite](/fr/articles/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB et NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Port 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Monter le dossier partagé |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Port 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Port 3389](/fr/articles/rdp-port-3389/) |

Trois autres contrôles utiles : le transfert de zone DNS, les suites de chiffrement TLS faibles et les informations SNMP.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Pour trouver un script et lire ce qu'il fait avant de l'utiliser :

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Chercher des vulnérabilités avec Nmap

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` vérifie les anciens problèmes de SMB, y compris MS17-010, celui d'EternalBlue. La catégorie `vuln` teste vraiment certaines faiblesses et peut faire tomber un service fragile : en production, convenez-en d'abord.

`vulners`, lui, compare la version avec une base en ligne de CVE. Attention aux fausses alertes : beaucoup de distributions corrigent le défaut sans changer le numéro de version. Gardez aussi à l'esprit que le script envoie les noms et les versions des programmes à un service externe.

### Trouver les contrôleurs de domaine

Dans un réseau Windows, cherchez les machines qui ont ces ports ouverts ensemble : Kerberos, LDAP, SMB et Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap à travers un tunnel

Si vous atteignez le réseau interne seulement en passant par une machine déjà compromise, utilisez proxychains. Il faut `-sT`, parce que le proxy transporte des connexions complètes et non des paquets construits à la main. Le ping ne passe pas, donc ajoutez `-Pn` :

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Pare-feu et IDS : ce qui marche vraiment

Avant d'essayer des astuces, vérifiez si un filtre existe. Le scan ACK ne cherche pas les ports ouverts : il indique quels ports le pare-feu laisse passer.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Technique | Commande | Utilité |
| --- | --- | --- |
| Ralentir | `nmap -T2 --max-rate 10 192.168.56.20` | La plus utile : reste sous les seuils de beaucoup d'alertes |
| Port source | `sudo nmap --source-port 53 192.168.56.20` | Seulement contre les pare-feu mal configurés |
| Fragmenter | `sudo nmap -f 192.168.56.20` | Peu : les pare-feu modernes recomposent les paquets |
| Leurres | `sudo nmap -D RND:5 192.168.56.20` | Brouille les logs, mais votre adresse figure dans la liste |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Cache votre IP, mais il faut une machine intermédiaire aux caractéristiques désormais rares |

Il y a aussi un détail qui trahit presque tout le monde : les scripts web se présentent avec le nom de Nmap. En laboratoire, un seul scan avec `-sV`, `http-title` et `http-enum` a laissé **2 212 requêtes signées « Nmap »** dans le journal du serveur. Voici comment changer ce nom :

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

Le nombre de requêtes reste le même, et on le remarque quand même.

## Sauvegarder les résultats et les comparer

Nmap ne sauvegarde rien tout seul. Avec `-oA`, vous obtenez trois fichiers : du texte, du XML et une version pratique pour `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` reprend un scan interrompu. `xsltproc` transforme le XML en une page à ouvrir dans le navigateur. `ndiff` compare deux scans et montre ce qui a changé : c'est le moyen le plus simple de repérer un nouveau port.

### myNmap : tout le parcours en une commande

Pour les CTF et les laboratoires, nous avons écrit **myNmap**, un script open source qui enchaîne dans l'ordre le scan complet, les versions, les scripts, le système d'exploitation et l'UDP. Le moteur reste Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Comment repérer un scan Nmap

Voici ce que voit celui qui se trouve de l'autre côté :

- **Sur le pare-feu** : une seule adresse qui touche des dizaines de ports ou de machines en peu de temps.
- **Sur le serveur web** : une rafale d'erreurs 404 et la mention `Nmap Scripting Engine`.
- **Dans Wireshark** : beaucoup de paquets SYN sans connexion complète.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Pour vous défendre :

- **Fermez ce qui ne sert pas.** Un port fermé ne s'attaque pas.
- **Installez un pare-feu** qui bloque tout et n'ouvre que le nécessaire, y compris entre les réseaux internes.
- **Scannez vos propres machines** une fois par semaine et comparez les résultats avec `ndiff`.
- **Ne comptez pas sur un changement de port** : déplacer SSH sur un autre port réduit le bruit, mais `-p-` le trouve quand même.

## Nmap est-il légal ?

Le logiciel lui-même, oui. Vous pouvez l'utiliser sur vos propres machines, en laboratoire et là où vous avez une autorisation écrite. Scanner les systèmes d'autrui sans permission est un terrain glissant : les lois changent d'un pays à l'autre, le fournisseur d'accès peut vous bloquer et, si vous entrez dans un système après le scan, l'infraction est caractérisée.

Les auteurs de Nmap eux-mêmes conseillent d'avoir toujours une autorisation écrite. Pour essayer sans risque, il existe **scanme.nmap.org**, une machine que le projet met à disposition pour quelques scans de test.

## Erreurs courantes

| Problème | Cause probable | Solution |
| --- | --- | --- |
| `Host seems down` | Le ping est bloqué | Ajoutez `-Pn` |
| Tous les ports `filtered` | Pare-feu, ou VPN déconnecté | Vérifiez le réseau, puis essayez `--reason` |
| Le scan ne se termine jamais | `-p-` avec scripts et versions ensemble | Divisez en deux temps |
| Un service que vous savez présent manque | Il est sur un port haut ou en UDP | `-p-`, puis `-sU` |
| Erreur de permissions | `-sS`, `-sU` et `-O` demandent des privilèges élevés | Utilisez `sudo`, ou `-sT` |

## Questions fréquentes

**Nmap est-il un risque pour la sécurité ?** L'avoir sur son PC, non. Il peut poser problème aux appareils anciens et industriels, qui se bloquent parfois même avec un scan simple.

**Nmap ou Masscan ?** Masscan est plus rapide sur les très grands réseaux, Nmap est plus précis et reconnaît les services. On les utilise souvent l'un après l'autre.

**Combien de temps dure un scan ?** De quelques secondes à plusieurs heures : cela dépend du nombre de ports, de machines et du pare-feu. Appuyez sur Entrée pendant le scan pour voir où il en est.

**Nmap remplace-t-il un scanner de vulnérabilités ?** Non. Il trouve les services et quelques défauts connus ; pour un contrôle complet, il faut un outil dédié.

## Sources

- [Nmap Reference Guide : toutes les options](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide : états des ports, découverte des hôtes et techniques](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap : téléchargement et Zenmap](https://nmap.org/download.html)
