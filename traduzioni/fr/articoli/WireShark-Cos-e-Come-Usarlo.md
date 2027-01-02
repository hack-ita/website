---
title: "Wireshark : c'est quoi, télécharger, filtres et utilisation"
description: "Wireshark expliqué : téléchargement, première capture et filtres par IP, port et protocole. Mots de passe en clair, hash NTLM, HTTPS et signes d'attaque."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wireshark est le logiciel gratuit qui affiche tout ce qui circule sur votre réseau, paquet par paquet.** Ici, vous l'installez, faites votre première capture et apprenez les filtres qui servent vraiment. Ensuite, vous voyez comment il s'utilise lors d'un test d'intrusion pour trouver mots de passe, fichiers et hash, et comment repérer une attaque en cours.

## Qu'est-ce que Wireshark et à quoi sert-il ?

Wireshark est un **sniffer**, c'est-à-dire un logiciel qui enregistre les paquets qui passent par la carte réseau et vous les montre en clair, un par un. Il est gratuit, open source, et la version que vous téléchargez ne vous prive de rien. Il s'appelait autrefois Ethereal.

Il sert à trois choses :

- **Comprendre une panne** : vous voyez quel paquet se perd et qui ne répond pas.
- **Attaquer dans un test autorisé** : vous trouvez mots de passe en clair, hash et fichiers qui circulent sur le réseau.
- **Défendre** : vous repérez les scans, l'ARP spoofing et les malwares qui contactent leur serveur.

Les hackers s'en servent pour la deuxième : sur un réseau où ils ont déjà mis les pieds, ils écoutent et collectent des identifiants sans faire de bruit.

Une chose que Wireshark ne fait pas : il n'entre nulle part tout seul. Il lit seulement ce qui arrive sur votre carte.

## Télécharger Wireshark : Windows, Mac, Linux et Portable

Téléchargez-le uniquement depuis le site officiel, **wireshark.org**. Actuellement, la version stable est la 5.0.1.

| Système | Ce qu'il faut télécharger |
| --- | --- |
| Windows | Windows x64 Installer, ou Arm64 si vous avez un processeur ARM |
| Mac | macOS Universal Disk Image |
| Linux | Le paquet de votre distribution |
| Clé USB | Windows x64 PortableApps |

Sous Windows, acceptez aussi **Npcap** pendant l'installation : c'est le composant qui capture les paquets. Sans lui, vous pouvez ouvrir des fichiers déjà enregistrés mais pas capturer en direct.

### Installer Wireshark sur Ubuntu, Debian et Kali Linux

Sur Kali, il est en général déjà installé. Sur Ubuntu et Debian, ces commandes suffisent :

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

La deuxième commande demande si les utilisateurs normaux peuvent aussi capturer : répondez **Oui**. La troisième vous ajoute au bon groupe. Ensuite, déconnectez-vous puis reconnectez-vous à la session, sinon vous ne verrez pas les interfaces.

### Wireshark Portable, Android, iPhone et en ligne

| Ce que vous cherchez | Comment faire |
| --- | --- |
| Wireshark Portable | C'est la version PortableApps pour Windows. Pour capturer en direct, il faut quand même Npcap |
| Wireshark pour Android | Il n'existe pas d'application officielle. PCAPdroid capture le trafic du téléphone sans root et enregistre un fichier à ouvrir sur le PC |
| Wireshark pour iPhone | Il faut un Mac : vous branchez le téléphone en USB et créez l'interface `rvi0` avec `rvictl` |
| Wireshark en ligne | Il existe des sites qui analysent un fichier que vous leur envoyez. Évitez-les avec du trafic réel : il peut contenir des mots de passe |

Sur Mac, avec l'iPhone branché :

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Méfiez-vous des APK nommés « Wireshark » : ils ne viennent pas du projet.

## Comment utiliser Wireshark : tuto de la première capture

1. Ouvrez Wireshark et double-cliquez sur l'interface qui affiche du trafic : Wi-Fi, `eth0` ou `tun0` si vous utilisez un VPN de laboratoire.
2. Ouvrez un site ou lancez la commande que vous voulez observer.
3. Cliquez sur le carré rouge pour arrêter la capture.
4. Saisissez un filtre en haut, par exemple `dns`, puis appuyez sur Entrée.
5. Enregistrez avec **File**, **Save As** : vous obtenez un fichier `.pcapng` à rouvrir quand vous voulez.

La fenêtre comporte trois parties. En haut, la liste des paquets. Dessous, le paquet choisi, découpé par couches : Ethernet, IP, TCP, application. En bas, les octets bruts.

Avant de lire les paquets un par un, regardez la vue d'ensemble, dans le menu **Statistics** :

- **Protocol Hierarchy** indique les protocoles présents. Si vous voyez FTP ou Telnet, commencez par là.
- **Conversations** montre qui parle à qui et combien.
- **Endpoints** liste toutes les machines vues.

## Pourquoi ne voyez-vous que votre trafic ?

Parce que le switch ne livre à chaque port que les paquets destinés à cette machine. Depuis un ordinateur quelconque, vous voyez votre trafic plus les messages envoyés à tous, comme ARP et LLMNR. Le **mode promiscuous**, qui accepte aussi les paquets destinés à d'autres, ne suffit pas : ces paquets n'arrivent tout simplement pas.

Pour voir le reste, vous avez trois possibilités :

| Méthode | Quand l'utiliser |
| --- | --- |
| Port miroir du switch | Vous gérez le réseau : le switch copie le trafic sur un port |
| Capture sur la bonne machine | Vous avez déjà accès au serveur ou au PC qui vous intéresse |
| ARP spoofing | Dans un test autorisé : vous convainquez la victime que le routeur, c'est vous |

![Avec l'ARP spoofing, le trafic passe d'abord par vous](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUxNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW1lIHwgVm91cyBhdmVjIFdpcmVzaGFyayB8IFJvdXRldXImcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVm91cyB2b3VzIGZhaXRlcyBwYXNzZXIgcG91ciBsZSByb3V0ZXVyJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IElsIHZvdXMgZW52b2llIHNvbiB0cmFmaWMmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVm91cyBsZSB0cmFuc21ldHRleiZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBSw6lwb25zZSBkdSBzZXJ2ZXVyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFZvdXMgbGEgbGl2cmV6JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjUxNCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1MDIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1MDIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzMi40ODMzIiB5PSIxMTQiIHdpZHRoPSIzMTYuMzY3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gVm91cyB2b3VzIGZhaXRlcyBwYXNzZXIgcG91cjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmxlIHJvdXRldXI8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjE4NiIgeDI9IjEwNS4zMzMiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU3LjcxMzkiIHk9IjIxMCIgd2lkdGg9IjI2NS45MDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBJbCB2b3VzIGVudm9pZSBzb24gdHJhZmljPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjU5IiB4Mj0iMjc2IiB5Mj0iMjU5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTQuMjkyIiB5PSIyODMiIHdpZHRoPSIyMzAuMDgyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gVm91cyBsZSB0cmFuc21ldHRlejwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzMyIiB4Mj0iNDU0LjY2NyIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUyLjU1OSIgeT0iMzU2IiB3aWR0aD0iMjMzLjU0OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFLDqXBvbnNlIGR1IHNlcnZldXI8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MDUiIHgyPSIyODQiIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEwMi45NzUiIHk9IjQyOSIgd2lkdGg9IjE3NS4zODQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBWb3VzIGxhIGxpdnJlejwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDc4IiB4Mj0iMTA1LjMzMyIgeTI9IjQ3OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZpY3RpbWU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdXMgYXZlYzwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldpcmVzaGFyazwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Sb3V0ZXVyPC90ZXh0Pgo8L3N2Zz4K)

La première commande fait transiter les paquets vers le routeur, pour que la victime ne reste pas sans réseau. La seconde lance la supercherie : ici `192.168.56.20` désigne la victime et `192.168.56.1` le routeur.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

Les autres techniques sont détaillées dans le guide sur le sniffing réseau.

## Filtres Wireshark : capture et affichage

Wireshark a deux types de filtres, avec deux syntaxes différentes. Les confondre est l'erreur la plus courante.

| Type | Quand il agit | Exemple |
| --- | --- | --- |
| Filtre de capture | Avant : ce que vous excluez n'est pas enregistré | `host 192.168.56.20 and port 80` |
| Filtre d'affichage | Après : il masque, mais les paquets restent dans le fichier | `ip.addr == 192.168.56.20 && tcp.port == 80` |

Dans le doute, capturez tout et filtrez après. Le filtre de capture sert quand le réseau est très chargé, ou quand vous voulez retirer votre session [SSH](/fr/articles/ssh/) avec `not port 22`.

### Filtrer par adresse IP

| Ce que vous voulez voir | Filtre |
| --- | --- |
| Tout le trafic d'une IP | `ip.addr == 192.168.56.20` |
| Seulement l'IP source | `ip.src == 192.168.56.20` |
| Seulement l'IP de destination | `ip.dst == 192.168.56.20` |
| Un sous-réseau entier | `ip.addr == 192.168.56.0/24` |
| Le dialogue entre deux machines | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Filtrer par port et par protocole

| Ce que vous voulez voir | Filtre |
| --- | --- |
| Un port TCP | `tcp.port == 443` |
| Port source | `tcp.srcport == 443` |
| Port de destination | `tcp.dstport == 80` |
| Un port UDP | `udp.port == 53` |
| Plusieurs ports ensemble | `tcp.port in {80, 443, 8080}` |
| Un protocole | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Si vous cherchez HTTPS, le nom du filtre est `tls`. Une partie des sites utilise pourtant HTTP/3, qui passe par UDP : ajoutez `quic`, sinon vous ne le verrez pas.

### Filtrer par adresse MAC, par texte et avec AND, OR, NOT

| Ce que vous voulez voir | Filtre |
| --- | --- |
| Une adresse MAC | `eth.addr == 02:00:00:00:00:01` |
| Un fabricant de cartes | `eth.addr[0:3] == 02:00:00` |
| Un mot dans le paquet | `frame contains "password"` |
| Un mot, majuscules ou minuscules | `frame matches "(?i)passw"` |
| Deux conditions ensemble (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| L'une des deux (OR) | `tcp.port == 80 or tcp.port == 443` |
| Tout sauf le bruit (NOT) | `!(arp or dns)` |

Les trois premiers octets de la MAC s'appellent **OUI** et indiquent qui a fabriqué la carte. Wireshark affiche déjà le nom du fabricant ; pour une seule adresse, il y a l'outil OUI Lookup sur wireshark.org. Une MAC peut être falsifiée : prenez-la comme un indice.

> **Attention à `!=`** : depuis la version 3.6, `ip.addr != 192.168.56.20` exclut vraiment cette adresse. Dans les anciens guides, vous lirez le contraire.

## Trouver des mots de passe en clair avec Wireshark

Certains protocoles envoient nom d'utilisateur et mot de passe sans les chiffrer. Ces filtres vous mènent directement au bon paquet :

| Protocole | Filtre | Ce que vous trouvez |
| --- | --- | --- |
| HTTP, formulaire de connexion | `http.request.method == "POST"` | Les champs du formulaire |
| HTTP Basic | `http.authbasic` | Utilisateur et mot de passe déjà décodés |
| Cookie | `http.cookie or http.set_cookie` | La session à réutiliser |
| FTP | `ftp.request.command in {"USER", "PASS"}` | Les identifiants |
| Telnet | `telnet` | Tout ce qui est tapé |
| POP3 | `pop.request.command == "PASS"` | Le mot de passe de la messagerie |
| IMAP | `imap.request contains "LOGIN"` | Utilisateur et mot de passe |
| SMTP | `smtp.req.command == "AUTH"` | Identifiants en Base64 |
| SNMP | `snmp.community` | La community string, qui vaut un mot de passe |
| LDAP | `ldap.simple` | Mot de passe du bind simple |

Une fois le paquet trouvé, clic droit, **Follow**, **TCP Stream** : Wireshark reconstitue toute la conversation. Voici une session FTP de laboratoire :

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Avec un gros fichier, mieux vaut TShark, la version en ligne de commande. La première commande liste les identifiants trouvés, la seconde extrait les formulaires de connexion :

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

La première colonne est le numéro du paquet : ouvrez-le dans Wireshark et lisez le mot de passe.

## Extraire des fichiers d'une capture

Si un fichier est passé sans chiffrement, Wireshark le reconstitue. Allez dans **File**, **Export Objects** et choisissez HTTP, SMB, FTP-DATA ou TFTP. En ligne de commande :

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Cherchez scripts, configurations et sauvegardes : ils contiennent souvent d'autres mots de passe. Le filtre `smb2.filename` affiche les noms des fichiers ouverts sur les partages SMB. Ouvrez ce que vous extrayez dans une machine virtuelle : ça peut être un malware.

## Récupérer un hash NTLMv2 depuis Wireshark

Quand Windows s'authentifie avec NTLM, le mot de passe ne passe pas en clair, mais une réponse calculée à partir de celui-ci circule bel et bien, et on peut l'attaquer hors ligne. Il faut deux paquets : le défi du serveur et la réponse du client, que vous trouvez avec `ntlmssp.messagetype == 0x00000003`.

Ces commandes assemblent les éléments au format [Hashcat](/fr/articles/hashcat/). Elles conviennent pour un fichier avec **une seule** authentification ; s'il y en a plusieurs, isolez d'abord la conversation.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

En laboratoire, avec TShark 4.2.2, le hash obtenu ainsi a été cracké avec Hashcat et a donné le mot de passe utilisé pour le test. En revanche, si le mot de passe est long et aléatoire, il restera introuvable.

Deux filtres proches, utiles dans Active Directory :

- `kerberos.msg_type == 13 && kerberos.etype == 23` affiche les tickets de service chiffrés en RC4, ceux recherchés lors du Kerberoasting. Le reste est dans le guide sur Kerberos.
- `llmnr or nbns or mdns` affiche les PC qui demandent un nom à tout le réseau : c'est là que Responder peut répondre à la place du vrai serveur.

## Wireshark peut-il voir le trafic HTTPS ?

Il voit quels sites vous contactez, mais pas les pages que vous ouvrez ni ce que vous saisissez. Même sans clés, vous apprenez beaucoup :

| Filtre | Ce que ça dit |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | Le nom du site demandé, s'il n'est pas masqué par ECH |
| `tls.handshake.ja4` | L'empreinte du programme qui se connecte : utile pour repérer un malware |
| `dns.qry.name contains "example"` | Le nom recherché juste avant, si le DNS n'est pas chiffré |

Pour lire le contenu, il faut les clés de session. Firefox, Chrome et curl les enregistrent dans un fichier quand la variable `SSLKEYLOGFILE` existe. Fermez le navigateur, puis :

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Lancez la capture et visitez le site depuis le navigateur que vous venez d'ouvrir.
2. Allez dans **Edit**, **Preferences**, **Protocols**, **TLS**.
3. Dans **(Pre)-Master-Secret log filename**, choisissez le fichier `keys.log`.
4. Filtrez avec `http or http2` : vous lisez maintenant requêtes et réponses.

Ça fonctionne sur votre navigateur ou sur une machine que vous contrôlez. Les clés d'un autre ordinateur ne se devinent pas en capturant le trafic. Supprimez le fichier quand vous avez fini : celui qui l'a peut tout déchiffrer.

## Wireshark et Wi-Fi : ce qu'il faut pour capturer

Pour écouter les autres, il faut une carte en **mode moniteur**, qui reçoit tout ce qui passe sur le canal. Sans ce mode, vous ne voyez normalement que votre propre trafic. Sous Linux, beaucoup de cartes le supportent ; sous Windows, peu.

Un réseau WPA2 reste de toute façon chiffré. Wireshark ne le déchiffre que si vous avez le mot de passe et si vous avez capturé les quatre paquets initiaux, le **handshake**, que vous trouvez avec `eapol`. La clé se saisit dans **Preferences**, **Protocols**, **IEEE 802.11** : entrez le mot de passe, suivi de deux-points et du nom du réseau. Avec WPA3, avoir le mot de passe ne suffit pas à lire le trafic des autres.

Le filtre `wlan.fc.type_subtype == 0x0c` affiche les paquets de déconnexion : s'il y en a énormément, quelqu'un est peut-être en train d'éjecter les clients.

## Capturer sur un ordinateur distant

Lors d'un test, vous avez souvent un shell sur un serveur sans interface graphique. Avec SSH, vous capturez là-bas et vous regardez en temps réel sur votre PC :

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` est important : sans lui, vous captureriez aussi la connexion qui transporte la capture. Si vous voulez la laisser active longtemps, `dumpcap` ne garde que les dix derniers fichiers d'environ 100 Mo et ne remplit pas le disque :

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Reconnaître une attaque avec Wireshark

Voici les mêmes outils, du point de vue de celui qui défend. Chaque filtre donne un indice, qu'il faut ensuite vérifier.

| Soupçon | Filtre | Ce qu'il faut regarder |
| --- | --- | --- |
| Scan de ports | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Une seule IP vers énormément de ports |
| ARP spoofing | `arp.duplicate-address-detected` | Deux MAC pour la même IP, souvent celle du routeur |
| DNS tunneling | `dns.qry.name.len > 50` | Des noms longs et aléatoires sous le même domaine |
| Malware qui appelle son serveur | `tls.handshake.type == 1` | Des connexions vers le même site à intervalles réguliers |
| Brute force sur le web | `http.response.code >= 400` | Une rafale d'erreurs sur la page de connexion |
| Réseau qui dysfonctionne | `tcp.analysis.retransmission` | Paquets renvoyés : en général une panne, pas une attaque |

Pour le malware, ouvrez **Statistics**, **I/O Graph** : un pic exactement toutes les 60 secondes saute aux yeux, alors qu'il ne se voit pas dans une liste de paquets. Pour les noms DNS suspects, vous trouverez davantage dans le guide sur le DNS tunneling.

## Comment se protéger de ceux qui utilisent Wireshark

- **Chiffrez tout** : HTTPS, SSH, SFTP et LDAPS à la place de HTTP, Telnet, FTP et LDAP simple.
- **Utilisez SNMPv3** avec chiffrement à la place de SNMP v1 et v2c.
- **Activez Dynamic ARP Inspection et DHCP Snooping** sur les switchs : ils bloquent l'ARP spoofing.
- **Désactivez LLMNR et NetBIOS** et rendez obligatoire la signature SMB.
- **Utilisez WPA3** sur le Wi-Fi, et un VPN sur les réseaux publics.

Celui qui se contente d'écouter n'envoie aucun paquet, il est donc presque impossible à repérer. [Nmap](/fr/articles/nmap/) peut tenter de savoir si une carte du même réseau est en mode promiscuous, mais le résultat est un indice, pas une preuve :

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wireshark ou tcpdump : lequel choisir ?

Tout dépend de ce que vous voulez faire.

| Programme | Utilisez-le quand |
| --- | --- |
| Wireshark | Vous devez comprendre et suivre une conversation à la souris |
| TShark | Vous voulez les mêmes filtres dans un script |
| tcpdump | Vous êtes sur un serveur distant et voulez seulement enregistrer |
| dumpcap | Vous devez capturer pendant des heures avec peu de mémoire |

La combinaison la plus pratique : vous enregistrez avec tcpdump sur le serveur, puis vous ouvrez le fichier avec Wireshark sur votre PC.

## Est-il légal d'utiliser Wireshark ?

Oui, le logiciel est légal, et vous pouvez l'utiliser sur votre propre réseau et sur les machines que vous administrez. Tout change si vous interceptez les communications d'autrui sans autorisation : en France, l'**article 226-15** du code pénal prévoit un an d'emprisonnement et 45 000 euros d'amende.

Ça vaut aussi pour le Wi-Fi d'un bar ou d'un hôtel : qu'un réseau soit ouvert ne vous autorise pas à lire le trafic des clients. Dans une entreprise, il faut un mandat écrit qui indique quels réseaux vous pouvez capturer et combien de temps vous conservez les fichiers.

## Erreurs courantes

| Problème | Cause probable | Solution |
| --- | --- | --- |
| Aucune interface sous Windows | Npcap absent | Réinstallez Wireshark et laissez cochée l'option Npcap |
| Aucune interface sous Linux | Vous n'êtes pas dans le groupe `wireshark` | Répétez les commandes d'installation, puis déconnectez-vous et reconnectez-vous |
| Barre de filtre rouge | Vous avez écrit un filtre de capture à la place d'un filtre d'affichage | Utilisez `tcp.port == 80`, pas `port 80` |
| Aucun paquet HTTP | Le site utilise HTTPS | Filtrez avec `tls` ou `quic` |
| Vous ne voyez que votre PC | Il y a un switch au milieu | Port miroir, ou capture sur la bonne machine |

## Où s'entraîner

Commencez par votre propre réseau : capturez pendant que vous ouvrez un site et cherchez la requête DNS, le handshake TCP et celui de TLS. Passez ensuite aux fichiers déjà prêts : la page **SampleCaptures** du wiki de Wireshark en propose pour presque chaque protocole, tandis que **malware-traffic-analysis.net** présente de vraies infections avec des exercices. Les fichiers du second site peuvent contenir des malwares : utilisez une machine virtuelle isolée.

## Questions fréquentes

**Wireshark est-il gratuit ?** Oui, y compris en usage professionnel. Il n'existe pas de version payante avec plus de fonctions.

**Est-il difficile à apprendre ?** Pas pour les bases : avec cinq filtres (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`), vous résolvez déjà beaucoup de cas. Le temps sert à connaître les protocoles.

**ChatGPT peut-il analyser une capture Wireshark ?** Oui, il peut vous aider à lire une partie exportée en texte ou à écrire un filtre, mais il peut se tromper sur les noms des champs : Wireshark colore en rouge un filtre mal écrit. Ne lui envoyez pas de trafic réel, car il peut contenir des mots de passe et des données personnelles.

**Wireshark peut-il être détecté ?** Non, la seule capture ne laisse aucune trace sur le réseau. En revanche, l'ARP spoofing et le programme installé sur un ordinateur d'entreprise surveillé en laissent.

## Sources

- [Wireshark User Guide : installation, filtres de capture et d'affichage](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark : FAQ, téléchargement et version stable](https://www.wireshark.org/faq.html)
- [Wireshark Wiki : TLS et Wi-Fi, comment déchiffrer](https://wiki.wireshark.org/TLS)
