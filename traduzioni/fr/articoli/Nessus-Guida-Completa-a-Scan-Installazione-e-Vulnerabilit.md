---
title: "Nessus : c'est quoi, comment l'utiliser et l'installer"
description: "Nessus : téléchargement, installation sur Kali et Windows, limites de la version gratuite, scans avec identifiants, rapports et confirmation des failles."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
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
slug: nessus
keyword: nessus
ai_label: translated
---
**Tenable Nessus est le programme qui cherche les failles connues sur les ordinateurs, les serveurs et les équipements réseau.** La version gratuite, Nessus Essentials, couvre aujourd'hui 5 adresses IP. Ici, vous l'installez, lancez votre premier scan et apprenez à repérer les résultats qui comptent, à les confirmer et à empêcher que quelqu'un vole le compte utilisé pour scanner.

## Qu'est-ce que Nessus et à quoi sert-il ?

Nessus est un **vulnerability scanner** (un programme qui cherche les failles connues) développé par **Tenable**. Il se connecte aux machines que vous lui indiquez, repère les ports, les services et leurs versions, puis les compare à des milliers de contrôles prêts à l'emploi, appelés **plugins**. Au final, il donne une liste triée par gravité, avec l'explication et la correction.

Ceux qui défendent un système l'utilisent pour savoir quoi mettre à jour en premier. Ceux qui réalisent un vulnerability assessment ou un test d'intrusion s'en servent pour ne rien oublier sur un grand réseau. Nessus trouve les failles sans les exploiter : la suite reste votre travail.

## Comment fonctionne un scan Nessus

![D'un scan Nessus au contrôle final](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBNYWNoaW5lIHwgVm91cyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBDaGVyY2hlIGxlcyBwb3J0cyBldCBzZXJ2aWNlcyBvdXZlcnRzJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFLDqXBvbmQgYXZlYyBsZXMgbm9tcyBldCB2ZXJzaW9ucyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBUZXN0ZSBsZXMgcGx1Z2lucyBhZGFwdMOpcyDDoCBjZXMgc2VydmljZXMmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgUmFwcG9ydCB0cmnDqSBwYXIgZ3Jhdml0w6kmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgVm91cyBjb25maXJtZXogbGEgZmFpbGxlIMOgIGxhIG1haW4mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTU4IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjczLjEyMTkiIHk9Ijg5IiB3aWR0aD0iMjM1LjA5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQ2hlcmNoZSBsZXMgcG9ydHMgZXQ8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zZXJ2aWNlcyBvdXZlcnRzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYxIiB4Mj0iMjc2IiB5Mj0iMTYxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1NC4wNTQ1IiB5PSIxODUiIHdpZHRoPSIyNzMuMjI0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUsOpcG9uZCBhdmVjIGxlcyBub21zIGV0PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dmVyc2lvbnM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1NyIgeDI9IjEwNS4zMzMiIHkyPSIyNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQyLjg4MzciIHk9IjI4MSIgd2lkdGg9IjI5NS41NjYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUZXN0ZSBsZXMgcGx1Z2lucyBhZGFwdMOpcyDDoDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNlcyBzZXJ2aWNlczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1MyIgeDI9IjI3NiIgeTI9IjM1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTQ1Ljg5MiIgeT0iMzc3IiB3aWR0aD0iMjY4LjIxNyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmFwcG9ydCB0cmnDqSBwYXIgZ3Jhdml0w6k8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0MjYiIHgyPSI0NTQuNjY3IiB5Mj0iNDI2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTcuODkxIiB5PSI0NTAiIHdpZHRoPSIzMDIuODg1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gVm91cyBjb25maXJtZXogbGEgZmFpbGxlIMOgIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ5NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+bWFpbjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjUyMiIgeDI9IjI4NCIgeTI9IjUyMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+TmVzc3VzPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWNoaW5lPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm91czwvdGV4dD4KPC9zdmc+Cg==)

Les plugins sont écrits en **NASL**, le langage de Nessus. Chaque résultat en indique le numéro : gardez-le, il sert à retrouver la fiche officielle et à relancer ce seul contrôle.

## Nessus est-il gratuit ? Essentials, Professional, Expert et prix

Oui, **Nessus Essentials est gratuit**, mais il ne couvre aujourd'hui que **5 adresses IP**. Beaucoup de guides parlent encore de 16 : c'était l'ancienne limite. Ses plugins arrivent avec 30 jours de retard, donc il ne voit pas les failles tout juste publiées.

| Version | Adresses IP | Prix | Pour qui |
| --- | --- | --- | --- |
| Essentials | 5 | Gratuit | Étude et réseau domestique |
| Essentials Plus | 20 | 199 dollars par an, gratuit pour les étudiants et enseignants vérifiés | Laboratoire, plugins en temps réel |
| Professional | Illimitées | 4 790 dollars par an | Consultants et testeurs d'intrusion |
| Expert | Illimitées | Sur le site de Tenable | Ceux qui contrôlent aussi sites web, cloud et domaines exposés |

La limite de 5 adresses vaut au total, et non par scan. Une adresse est retirée du décompte si vous ne la scannez pas pendant 90 jours. Les scans qui cherchent seulement les hôtes actifs ne consomment pas la licence : servez-vous-en pour choisir les cinq qui comptent.

## Nessus download : où le télécharger

Téléchargez-le uniquement depuis la page officielle `tenable.com/downloads/nessus`. Le bon paquet dépend du système :

| Système | Fichier à choisir |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Évitez les copies craquées et les sites qui promettent Nessus Professional gratuit : c'est un programme qui tourne avec les droits d'administrateur et qui connaît toutes vos failles.

## Installation de Nessus sur Kali Linux, Debian et Ubuntu

Pour l'installation de Nessus, les exemples utilisent la version 10.12.7 : remplacez ce numéro par celui de votre téléchargement. Comparez d'abord l'empreinte SHA256 avec celle de la page de téléchargement.

```bash
# Installez le paquet téléchargé
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Lancez Nessus et vérifiez qu'il est actif
sudo systemctl start nessusd
systemctl status nessusd

# Lancez-le aussi à chaque démarrage
sudo systemctl enable nessusd
```

1. Ouvrez `localhost:8834` dans le navigateur, en commençant par https. **8834** est le port par défaut de Nessus.
2. Acceptez l'avertissement sur le certificat : c'est le programme lui-même qui le crée.
3. Choisissez Nessus Essentials et inscrivez-vous pour recevoir par e-mail le **code d'activation**.
4. Créez un utilisateur et un mot de passe, puis attendez la fin de la préparation des plugins. Tant que ce n'est pas terminé, vous ne pouvez pas lancer de scans.

Si vous voulez saisir le code depuis le terminal ou vérifier la licence :

```bash
# Code d'activation et état de la licence
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus sur Windows et macOS

Ouvrez l'installateur, acceptez la licence et gardez le dossier proposé. À la fin, le navigateur s'ouvre sur la page de Nessus. Sous Windows, le service s'appelle **Tenable Nessus** : si la page ne répond pas, redémarrez-le depuis Services.

### Nessus avec Docker

L'image officielle est prévue pour Nessus Professional ou pour un scanner relié aux autres plateformes Tenable :

```bash
# Image officielle pour Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

Le conteneur ne conserve pas les données : si vous le remplacez, vous perdez scans et réglages. Pour apprendre, l'installation classique est plus pratique.

## Nessus scan : comment lancer le premier scan

Pour votre premier Nessus scan, procédez en cinq étapes :

1. **Repérez les hôtes actifs.** Cliquez sur **New Scan**, choisissez **Host Discovery**, puis saisissez le réseau, par exemple `192.168.56.0/24`.
2. **Choisissez les cibles.** Ouvrez le résultat et cochez les adresses qui vous intéressent.
3. **Créez le vrai scan.** Choisissez **Basic Network Scan** et saisissez ces adresses.
4. **Réglez les ports.** Dans Discovery, vous pouvez passer des ports courants à tous les ports.
5. **Lancez et lisez.** Appuyez sur **Launch** et ouvrez l'onglet Vulnerabilities.

Par défaut, Nessus teste environ 4 790 ports TCP courants. Le scan des ports UDP est désactivé : si vous cherchez SNMP ou DNS, activez-le. Avant de lancer le scan, vous pouvez aussi regarder le réseau avec [Nmap](/fr/articles/nmap/).

### Quel modèle de scan choisir

| Modèle | Quand l'utiliser |
| --- | --- |
| Host Discovery | Savoir quelles machines sont allumées |
| Basic Network Scan | Premier passage sur n'importe quelle machine |
| Advanced Scan | Choisir vous-même ports, vitesse et plugins |
| Advanced Dynamic Scan | Chercher une faille précise, en filtrant par CVE |
| Credential Validation | Tester les identifiants avant le scan long |
| Credentialed Patch Audit | Lister les mises à jour manquantes |
| Active Directory Starter Scan | Chercher Kerberoasting, mots de passe vides et délégations dangereuses |

Pour une faille tout juste publiée, créez un **Advanced Dynamic Scan** et filtrez sur le numéro CVE : vous contrôlez tout le réseau pour ce seul problème.

## Scan avec identifiants : pourquoi il trouve beaucoup plus

Sans identifiants, Nessus voit ce que verrait un inconnu : ports et versions. Avec un compte, il entre dans la machine et lit les mises à jour réellement installées. Il trouve davantage et se trompe moins.

| Scan | Ce qu'il voit | Quand c'est utile |
| --- | --- | --- |
| Sans identifiants | Services accessibles depuis le réseau | Comprendre ce que voit un attaquant |
| Avec identifiants | Mises à jour, programmes et configurations | Savoir quoi corriger |

Lors d'une mission interne, faites les deux scans : la différence montre ce qui est exposé tout de suite et ce qui aide quelqu'un déjà entré.

### Linux : accès par clé SSH

Créez un utilisateur réservé à Nessus, sans mot de passe utilisable, qui se connecte avec une clé. Répétez la seconde partie sur chaque serveur :

```bash
# Clés dédiées à Nessus
ssh-keygen -t ed25519 -f nessus_key

# Sur le serveur Linux à contrôler
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

Dans Nessus, ouvrez **Credentials**, choisissez **SSH** et chargez la clé privée `nessus_key`. Pour les contrôles complets, il faut les droits root : on les accorde avec `sudo`, choisi comme méthode d'élévation. Si vous ne maîtrisez pas bien les clés, commencez par le guide sur [SSH](/fr/articles/ssh/).

### Windows : ce qui doit être ouvert

- Un compte administrateur de la machine, de préférence un compte de domaine utilisé uniquement pour les scans.
- Ports **139** et **445** accessibles depuis Nessus.
- Le service **Registre à distance** actif : Nessus peut le démarrer tout seul pendant le scan.

Si le compte est local, Windows retire les privilèges d'administrateur à ceux qui se connectent depuis l'extérieur. Tenable recommande cette clé de registre :

```bash
:: Seulement pour les comptes locaux, pas pour ceux du domaine
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: À la fin, remettez tout comme avant
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Tant qu'elle reste active, elle aide aussi l'attaquant : avec un hash volé, il peut utiliser les comptes locaux via SMB. Supprimez-la dès que vous avez fini, ou utilisez un compte de domaine.

### Comment savoir si les identifiants ont fonctionné

C'est l'erreur la plus courante : le scan se termine, le rapport semble propre, mais Nessus n'est jamais entré. Cherchez ces plugins parmi les résultats :

| Plugin | Ce qu'il vous indique |
| --- | --- |
| 19506 | Résumé du scan : ports testés et contrôles avec identifiants oui ou non |
| 141118 | Les identifiants sont valides |
| 110095 | Connexion réussie, pas de problème de droits |
| 104410 | Échec de la connexion |
| 117887 | A lu les mises à jour du système |

## Lire les résultats et écarter les faux positifs

Ne partez pas du nombre de lignes rouges. Quatre questions mettent presque tout en ordre :

- **Existe-t-il un exploit public ?** Le rapport l'indique pour chaque faille.
- **Quelle est la probabilité qu'elle soit utilisée ?** Regardez le **VPR**, la note de Tenable qui tient compte des attaques réelles, en plus du CVSS qui ne mesure que la gravité.
- **Par où peut-on l'atteindre ?** Un service exposé sur Internet passe avant un service interne.
- **Que trouve-t-on sur cette machine ?** Un contrôleur de domaine pèse plus qu'une imprimante.

Un faux positif vient souvent d'une version lue dans la bannière : la distribution Linux a corrigé la faille sans changer de numéro. Lisez **Plugin Output**, c'est-à-dire la preuve recueillie, puis confirmez. Si vous voulez masquer un résultat erroné, utilisez les **Plugin Rules** : elles ne changent que le rapport, le contrôle est quand même exécuté.

## Du rapport Nessus aux cibles d'un test d'intrusion

Depuis **Export**, choisissez le format `.nessus` : c'est un fichier XML avec tous les détails. Ce script ne garde que les failles élevées et critiques et place en tête celles qui ont un exploit public :

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = élevée, 4 = critique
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

# D'abord les failles avec un exploit public
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Créez un tableau trié à partir du rapport
python3 report.py scan.nessus > findings.csv
```

Enregistrez-le sous `report.py`. Si le fichier `.nessus` vient de quelqu'un d'autre, traitez-le comme non fiable, car vous ouvrez un XML écrit par un tiers.

### Confirmer les failles à la main

Dans le rapport final, n'écrivez que ce que vous avez confirmé. Certains résultats fréquents se vérifient en quelques secondes :

```bash
# Confirmez les failles SMB
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Confirmez les chiffrements faibles
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Résultat de Nessus | Ce que ça permet |
| --- | --- |
| MS17-010 (plugin 97833) | Exécuter des commandes sur Windows sans connaître d'identifiants (la faille EternalBlue) |
| SMB Signing not required (57608) | Relayer une authentification d'un tiers vers cette machine, c'est-à-dire le NTLM relay |
| SWEET32 (42873) | Chiffrement faible : difficile à exploiter, en général en bas de la liste |

Le deuxième n'est noté que de gravité moyenne, et pourtant, sur un réseau Windows, il ouvre souvent la voie à l'administrateur. La couleur ne suffit pas : ce qui compte, c'est ce que vous pouvez enchaîner. La démarche complète est dans le guide sur SMB.

### Importer les résultats dans Metasploit

```bash
# Importez le rapport dans Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Après `msfconsole`, les commandes s'écrivent dans Metasploit, avec sa base de données active. `vulns` liste les failles importées, `services -p 445 -R` définit les hôtes où ce port est ouvert comme cibles du prochain module.

## Nessus comme cible : voler les identifiants du scan

Nessus entre dans toutes les machines avec un compte puissant. Pour un attaquant, c'est un cadeau, et il y a deux voies.

**Une machine compromise attend le scan.** Si Nessus se connecte en SSH avec un mot de passe, un serveur contrôlé par l'attaquant peut l'enregistrer. Sous Windows, il peut capturer la tentative de connexion, comme le fait Responder. Le même compte ouvre ensuite toutes les autres.

**Le serveur Nessus.** Il garde les identifiants, les rapports et la liste des failles non encore corrigées. Un mot de passe faible sur le port 8834 vaut une carte du réseau.

| Risque | Défense |
| --- | --- |
| Mot de passe SSH enregistré par un serveur compromis | Clés SSH protégées par une phrase secrète, jamais de mot de passe |
| Compte Windows réutilisé ailleurs | Compte dédié, actif seulement pendant le scan, avec Kerberos à la place de NTLM |
| Un seul compte pour tout | Comptes distincts pour serveurs, PC et contrôleurs de domaine |
| Interface accessible à tous | Écoute en local seulement et accès par tunnel SSH |
| Rapports copiés dans des dossiers partagés | Fichiers chiffrés et accès réservé à ceux qui corrigent |

```bash
# Nessus ne répond qu'en local
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# Depuis votre ordinateur, ouvrez un tunnel vers le serveur
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Les deux dernières étapes ne rendent la page accessible que depuis le serveur : vous l'ouvrez depuis votre ordinateur, à travers le tunnel, sur `localhost:8834`.

### Repérer un scan Nessus sur son propre réseau

Un scan fait du bruit : une seule adresse teste des milliers de ports sur plusieurs machines et enchaîne les tentatives de connexion. Notez l'adresse et les horaires de votre scanner. Si vous voyez le même comportement depuis une autre adresse ou en dehors des horaires, traitez-le comme une attaque.

## Nessus Agent : ce que c'est et quand il est utile

**Nessus Agent** (aujourd'hui Tenable Agent) est un petit programme installé sur l'ordinateur à contrôler. Il fait les contrôles de l'intérieur et envoie les résultats au gestionnaire quand le réseau revient.

| Situation | Quoi utiliser |
| --- | --- |
| Ordinateurs portables souvent hors du réseau | Nessus Agent |
| Serveurs toujours allumés, avec un compte disponible | Scan avec identifiants |
| Routeurs, imprimantes, caméras | Scan réseau : l'agent ne s'y installe pas |
| Voir ce que voit un attaquant depuis l'extérieur | Scan sans identifiants |

L'agent ne fonctionne pas seul : il se relie à **Nessus Manager** ou à Tenable Vulnerability Management, donc pas à Nessus Essentials. La clé de liaison se récupère depuis le gestionnaire :

```bash
# Reliez l'agent au gestionnaire
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# Vérifiez qu'il est connecté
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

Sous Windows, la même commande se trouve dans `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`. Gardez la clé confidentielle, comme un mot de passe.

## Nessus vs OpenVAS, Nmap ou Nuclei ?

| Outil | Points forts | Limite |
| --- | --- | --- |
| Nessus | Beaucoup de failles connues, contrôles avec identifiants, rapport prêt à l'emploi | 5 IP dans la version gratuite |
| Nmap | Ports, services et tests ciblés | Ce n'est pas une base complète de failles |
| OpenVAS (Greenbone) | Alternative libre, issue du code de Nessus 2 | Plus de travail pour l'installer et le maintenir |
| Nuclei | Failles web et expositions récentes, très rapide | Voit peu de choses à l'intérieur du système |

Pour apprendre, Nessus Essentials et Nmap suffisent. Pour un site, ajoutez Nuclei ; pour un grand réseau sans budget, essayez OpenVAS. Nessus était libre jusqu'en 2005 : OpenVAS reprend le développement à partir de cette version.

## Problèmes courants avec Nessus

| Problème | Solution |
| --- | --- |
| La page sur le port 8834 ne s'ouvre pas | Vérifiez le service `nessusd` et utilisez `https`, pas `http` |
| New Scan n'est pas disponible | Les plugins sont encore en préparation : attendez |
| Hôtes actifs signalés comme éteints | Désactivez **Ping the remote host** dans Host Discovery |
| Limite d'hôtes atteinte | Vous avez déjà scanné 5 adresses : attendez 90 jours ou changez de licence |
| Scan Linux très lent | L'invite `PS1` de l'utilisateur doit avoir au moins quatre caractères |

Vous avez oublié le mot de passe ? Il se change depuis le terminal, sans réinstaller :

```bash
# Trouvez votre utilisateur et changez le mot de passe
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus met à jour les plugins tout seul chaque jour. Pour le faire tout de suite :

```bash
# Mettez seulement les plugins à jour
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Questions fréquentes sur Nessus

### Quelle est la différence entre Nessus et Tenable ?

Tenable est l'entreprise, Nessus son scanner. Tenable Vulnerability Management est en revanche la plateforme cloud qui rassemble les résultats de plusieurs scanners.

### Nessus peut-il bloquer un serveur ?

C'est rare, mais cela peut arriver avec des équipements anciens ou industriels. Gardez les contrôles sûrs activés, n'augmentez pas la vitesse et convenez d'un créneau.

### Nessus fonctionne-t-il sans Internet ?

Oui, avec Professional et Expert, qui proposent l'enregistrement hors ligne. Nessus Essentials ne le prend pas en charge.

### Puis-je scanner n'importe quelle adresse ?

Non. Seulement des machines qui vous appartiennent ou dont le propriétaire vous a autorisé par écrit : un scan non demandé peut bloquer un service et vous attirer des ennuis juridiques.

### Qui est Nessus dans la mythologie grecque ?

Nessus est le nom du centaure tué par Hercule dans la mythologie grecque.

## Sources

- [Tenable Nessus : éditions, limites, modèles de scan](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Installer Tenable Nessus : Linux, Windows, Docker, hors ligne](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus : créer un scan, discovery, plugins, gravité](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
