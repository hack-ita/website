---
title: "Hashcat : comment craquer un hash, avec exemple"
description: "Utiliser Hashcat sur Kali et Windows : types de hash, dictionnaire, règles, masques, avec exemples pour NTLM, Kerberos, Wi-Fi, ZIP et Office, et la défense."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
Hashcat retrouve un mot de passe à partir de son hash : il calcule l'empreinte de millions de mots de passe candidats et la compare à celle que vous avez capturée, jusqu'à trouver la bonne. Il n'inverse pas le hash (l'empreinte irréversible avec laquelle un mot de passe est enregistré) : il devine en essayant. Il tourne sous Linux, Windows et macOS, avec une carte graphique ou avec le seul processeur, et c'est l'outil qui, dans un test autorisé, transforme un hash récupéré dans une base de données, sous Windows ou sur le Wi-Fi, en mot de passe en clair. Il vous faut d'abord le hash à casser et une liste de mots comme rockyou.

## Télécharger Hashcat, l'installer et vérifier la carte graphique

Sur Kali, Debian et Ubuntu, vous l'installez depuis les paquets. Sous Windows, vous téléchargez l'archive des binaires depuis la page officielle, vous l'extrayez et vous lancez `hashcat.exe` depuis l'invite de commandes dans ce dossier. Sur Mac, rien d'autre n'est nécessaire.

```bash
# Installation sur Kali, Debian et Ubuntu
sudo apt install hashcat
```

Pour aller vite, il faut le pilote adapté à votre carte : NVIDIA demande le pilote NVIDIA et le CUDA Toolkit ; AMD, ROCm sous Linux, Adrenalin Edition et HIP SDK sous Windows ; Intel, le Compute Runtime ; avec le seul processeur, vous utilisez Intel CPU Runtime ou PoCL. Sans pilote, Hashcat tourne uniquement sur le processeur, beaucoup plus lentement.

```bash
# Version et cartes reconnues
hashcat --version
hashcat -I
```

`hashcat -I` liste les cartes que Hashcat voit. Si votre GPU apparaît, vous êtes prêt. Si cela renvoie `No devices found`, le pilote manque : réinstallez-le et redémarrez. La version actuelle est la 8.1.0, du 30 novembre 2026.

```bash
# Vitesse pour un seul type de hash, ici NTLM
hashcat -b -m 1000
```

Le benchmark (`-b`) mesure le nombre de hash par seconde que votre carte teste pour un type précis. C'est le cas idéal : en réalité la vitesse dépend du nombre de hash et du type d'attaque. Si la carte chauffe, elle ralentit ; à 90 degrés, Hashcat s'arrête tout seul.

## Comment écrire une commande hashcat : -m et -a

Chaque commande suit toujours le même ordre : avec `-m` vous choisissez le type de hash, avec `-a` le type d'attaque, puis vous indiquez le fichier contenant les hash et, en dernier, la liste de mots ou le masque. Un mauvais `-m` est l'erreur la plus fréquente : Hashcat ne charge pas le hash ou ne trouve jamais le mot de passe.

- `-a 0` dictionnaire : teste une liste de mots, un par un
- `-a 1` combinaison : assemble les mots de deux listes
- `-a 3` masque ou force brute : teste toutes les combinaisons d'un motif
- `-a 6` mot plus masque : ajoute des caractères à la fin de chaque mot
- `-a 7` masque plus mot : ajoute des caractères au début

Quelques options utiles : `--show` réaffiche les mots de passe déjà trouvés, `--left` les hash encore à trouver, `-o` enregistre le résultat dans un fichier, `-O` utilise les kernels optimisés (plus rapides, mais limités aux mots de passe courts), `-w` règle la charge de la carte graphique. `--session` donne un nom au travail pour pouvoir l'arrêter et le reprendre.

```bash
# Longue session nommée, puis reprise
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Appuyez sur `q` pour arrêter et sauvegarder l'état, puis `--restore` repart exactement d'où il s'était arrêté : pratique pour les campagnes longues.

## Quel type de hash avez-vous : les -m les plus fréquents

Il n'existe pas de moyen sûr de reconnaître un hash à l'œil : le type se devine d'après son origine. Un MD5 et un NTLM font tous deux 32 caractères hexadécimaux et se ressemblent. Voici les types que vous rencontrez le plus souvent lors d'un test, avec leur numéro de `-m`.

| Type | -m | Où on le trouve |
| --- | --- | --- |
| MD5 | 0 | Anciennes bases web |
| SHA1 | 100 | Git, systèmes anciens |
| SHA2-256 | 1400 | Fichiers téléchargés, applis web |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Capture réseau, Responder |
| sha512crypt ($6$) | 1800 | Fichiers shadow de Linux |
| yescrypt ($y$) | 36100 | Fichiers shadow de Debian, Ubuntu et Kali récents, depuis Hashcat 8 |
| bcrypt ($2) | 3200 | Applis web récentes |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA et WPA2 | 22000 | Handshakes Wi-Fi |
| 7-Zip | 11600 | Archives 7z |
| Office 2013 | 9600 | Documents protégés |
| ZIP (WinZip AES) | 13600 | Archives zip protégées |
| PDF 1.4-1.6 | 10500 | Documents PDF protégés par mot de passe |
| KeePass | 13400 | Base de mots de passe |
| DCC2 | 2100 | Comptes de domaine mis en cache sous Windows |

Si vous vous trompez de type, Hashcat répond `Token length exception` ou `No hashes loaded`. Un hash NTLM, par exemple, doit faire 32 caractères hexadécimaux, sans espaces ni préfixes devant.

> Notre essai, Hashcat 6.2.6 : sur un hash de 32 caractères, la commande `hashcat --identify hash.txt` a listé 11 types possibles, dont MD4, MD5 et NTLM. `--identify` réduit le champ, mais le choix final vous revient, selon l'origine du hash.

## Attaque par dictionnaire : le premier test à faire

L'attaque par dictionnaire (`-a 0`) essaie chaque mot d'une liste. Elle est rapide et attrape les mots de passe faibles ou réutilisés : on commence donc toujours par là, avant la force brute. La liste classique est rockyou : 14,3 millions de vrais mots de passe ayant fuité par le passé.

```bash
# Sur Kali, rockyou est compressée : il faut la décompresser une fois
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Cherche le mot de passe d'un hash MD5 avec rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Quand il trouve, Hashcat marque l'état comme craqué et affiche le hash suivi du mot de passe après les deux-points. Si au contraire il épuise la liste sans tout trouver, il vous faut une liste plus grande, un masque ou des règles. En plus de rockyou, les collections de SecLists et de CrackStation sont utiles.

Dans notre essai (Hashcat 6.2.6, processeur seul), avec une liste de huit mots, le mot `password` est tombé tout de suite. Les autres ont demandé des règles et des hybrides, voir plus bas. Si vous préférez le CPU ou si vous avez besoin d'un format rare, il existe une alternative historique, John the Ripper, qui reconnaît le format tout seul.

```bash
# Mots de passe déjà trouvés et hash encore ouverts
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat mémorise dans un fichier appelé potfile les mots de passe déjà trouvés. Si vous relancez la même commande, il saute les hash déjà connus, que vous pouvez réafficher avec `--show`.

## Règles : d'un mot à des dizaines de variantes

Une règle transforme chaque mot de la liste à la volée : `password` devient `Password`, `PASSWORD`, `password123`, `Password!`. Vous couvrez ainsi les variantes que les gens construisent vraiment, sans allonger la liste. C'est l'étape à suivre quand le dictionnaire simple échoue.

- `c` force la majuscule initiale, `u` met tout en majuscules
- `$1` ajoute un 1 à la fin du mot, `^1` le place au début
- `r` écrit le mot à l'envers, `d` le double, `:` ne le modifie pas

```bash
# Liste de mots plus règles déjà prêtes
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Les règles prêtes à l'emploi se trouvent dans `/usr/share/hashcat/rules`. La collection courte s'appelle désormais `best66.rule` ; dans la 6.2.6 elle s'appelait `best64.rule`. Une petite collection multiplie la liste par quelques dizaines ; les grandes collections (`dive.rule`) la multiplient par des milliers, mais ralentissent l'attaque.

```bash
# Une règle à vous : majuscule initiale, année et point d'exclamation
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Voir ce que produit une règle, sans attaquer quoi que ce soit
hashcat --stdout -r year.rule words.txt
```

`--stdout` affiche les mots transformés au lieu d'attaquer : pratique pour vérifier que la règle fait ce que vous pensez avant de la lancer pour de bon.

> Dans notre essai, avec la règle best64 de 77 transformations, `admin123` est tombé ; avec une règle personnelle (majuscule, année et `!`), `Summer2026!` et `Juventus1` sont tombés. Cinq mots de passe sur six avec seulement huit mots de départ. Le sixième, `k9$Tz!q7Lw2`, aléatoire de 11 caractères, a résisté : aucune liste ni aucune règle ne le produit.

## Attaque par masque et brute force avec Hashcat

Quand les listes échouent, l'attaque par masque (`-a 3`) teste toutes les combinaisons d'un motif que vous décrivez. Chaque position est décrite par un marqueur : `?l` minuscules, `?u` majuscules, `?d` chiffres, `?s` symboles, `?a` tout, `?h` chiffres hexadécimaux. Une lettre écrite normalement reste fixe.

```bash
# Une majuscule, cinq minuscules et deux chiffres
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Bien décrire le motif réduit énormément le temps. Exemple officiel sur le mot de passe `Julia1984` : en force brute pure sur 9 caractères (majuscules, minuscules et chiffres), cela fait 62 à la puissance 9 combinaisons, soit plus de 4 ans à 100 millions par seconde. Avec le bon masque (une lettre, quatre minuscules, quatre chiffres), on passe à 40 minutes.

```bash
# De 6 à 8 caractères, minuscules et chiffres
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Avec `-1` vous définissez un groupe à vous (ici minuscules plus chiffres) et vous l'appelez avec `?1`. `--increment` teste d'abord les longueurs courtes puis passe aux plus longues : utile quand vous ne savez pas combien de caractères compte le mot de passe. Plus vous ajoutez de caractères et de symboles, plus le temps croît vite : un long mot de passe aléatoire reste hors de portée.

## Attaques hybrides : mot plus chiffres

Beaucoup de mots de passe d'entreprise sont un mot courant suivi de quelques chiffres ou d'un symbole, pour respecter la politique. L'attaque hybride combine liste et masque : `-a 6` ajoute les caractères après le mot, `-a 7` avant.

```bash
# Chaque mot de la liste suivi de deux chiffres
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

Cette commande prend chaque mot et ajoute à la fin toutes les paires de chiffres, de `00` à `99`. Avec `-a 7` et `?s?d` devant, vous obtenez à la place un symbole et un chiffre avant le mot. Dans notre essai, l'hybride `-a 6` avec deux chiffres a trouvé `azienda26`, qu'aucune liste ne contenait.

## Craquer les hash Windows NTLM et NetNTLMv2

Dans un test sur Active Directory, vous rencontrez deux hash qui se ressemblent par leur nom mais sont différents. Le NTLM (`-m 1000`) est l'empreinte statique du mot de passe sous Windows, très rapide à tester. Le NetNTLMv2 (`-m 5600`) est une réponse de type challenge-response (un aller-retour d'authentification qui change à chaque fois), plus lent à craquer.

```bash
# Hash NTLM avec une liste
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# Hash NetNTLMv2 capturé sur le réseau
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

La différence compte aussi après : avec un hash NTLM, vous pouvez entrer sans même trouver le mot de passe (Pass-the-Hash, c'est-à-dire réutiliser le hash comme s'il était le mot de passe). Avec un NetNTLMv2, non : soit vous le craquez, soit vous le relayez. Le hash NetNTLMv2 se capture sur le réseau avec Responder, qui récupère les hash NTLM sous Linux, et la technique complète se trouve sur la page « NTLM, Pass-the-Hash et relais dans Active Directory ».

## Hash Kerberos : Kerberoasting et AS-REP Roasting

Deux attaques sur Active Directory vous donnent des hash Kerberos à craquer hors ligne. Le Kerberoasting demande les tickets de service et produit des hash `-m 13100` (RC4). L'AS-REP Roasting vise les utilisateurs sans préauthentification et produit des hash `-m 18200`. Vous les extrayez avec [Impacket, le toolkit Python pour SMB, Kerberos et AD](https://github.com/fortra/impacket).

![Kerberoasting, du ticket au mot de passe](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgQ29udHLDtGxldXIgZGUgZG9tYWluZSB8IEhhc2hjYXQmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRGVtYW5kZSBkZSB0aWNrZXQgZCYjeDI3O3VuIHNlcnZpY2UmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVGlja2V0IGNoaWZmcsOpIGF2ZWMgbGUgbW90IGRlIHBhc3NlIGR1IHNlcnZpY2UmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgSGFzaCBkYW5zIHRncy50eHQmcXVvdDssICZxdW90OzMgJmd0OyAxIHwgTW90IGRlIHBhc3NlIHRyb3V2w6ksIHNhbnMgYXV0cmUgY29udGFjdCBhdmVjIGxlIHLDqXNlYXUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDg3IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjYxLjk1MTEiIHk9IjExNCIgd2lkdGg9IjI1Ny40MzEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBEZW1hbmRlIGRlIHRpY2tldCBkJ3VuPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c2VydmljZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzYuNzIwNSIgeT0iMjEwIiB3aWR0aD0iMzA3Ljg5MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFRpY2tldCBjaGlmZnLDqSBhdmVjIGxlIG1vdCBkZTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnBhc3NlIGR1IHNlcnZpY2U8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjEwNS4zMzMiIHkyPSIyODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE3OC42MzQiIHk9IjMwNiIgd2lkdGg9IjIwMi43MzMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggZGFucyB0Z3MudHh0PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzU1IiB4Mj0iNDU0LjY2NyIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDkuMjA2NCIgeT0iMzc5IiB3aWR0aD0iNDYxLjU4NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gTW90IGRlIHBhc3NlIHRyb3V2w6ksIHNhbnMgYXV0cmUgY29udGFjdCBhdmVjPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5sZSByw6lzZWF1PC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUxIiB4Mj0iMTA1LjMzMyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkthbGk8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbnRyw7RsZXVyIGRlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+ZG9tYWluZTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5IYXNoY2F0PC90ZXh0Pgo8L3N2Zz4K)

```bash
# Kerberoasting : tickets de service, puis recherche du mot de passe
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting : utilisateurs sans préauthentification
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Attention au type de chiffrement (encryption type). Si le domaine a désactivé RC4 et utilise AES, le `-m` change : pour le TGS-REP AES256 c'est `19700`, pour l'AS-REP AES256 c'est `32200`, depuis Hashcat 7. Vérifiez toujours le préfixe du hash (`$krb5tgs` ou `$krb5asrep`) et l'etype avant de lancer, sinon Hashcat ne trouvera jamais de correspondance. Les procédures complètes se trouvent dans les pages « Kerberoasting, du SPN au Domain Admin » et « AS-REP Roasting sans identifiants ».

## Hash Linux et handshake Wi-Fi

Les hash de Linux proviennent du fichier shadow et ont le nom d'utilisateur devant : `--username` permet de l'ignorer. Le type sha512crypt (qui commence par `$6$`) est `-m 1800`, lent par construction. Sur les systèmes récents le hash commence par `$y$` : c'est du yescrypt, encore plus lent, et il faut Hashcat 8 avec `-m 36100`.

```bash
# Hash du fichier shadow, avec le nom d'utilisateur devant
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Pour le Wi-Fi WPA et WPA2, le type est `-m 22000`. La capture doit d'abord être convertie en hash avec `hcxpcapngtool`, du paquet hcxtools. Le mot de passe WPA fait de 8 à 63 caractères : la force brute pure est donc rarement praticable, ce sont les listes ciblées qui comptent.

```bash
# De la capture au hash, puis recherche du mot de passe
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Craquer ZIP, PDF, Office et KeePass

On ne fournit pas directement un fichier protégé à Hashcat : il faut d'abord extraire son hash, puis chercher le mot de passe. Les outils qui l'extraient sont fournis avec John the Ripper, déjà présent sur Kali.

```bash
# Extrayez le hash du fichier protégé
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Document Office 2013, avec le nom du fichier devant le hash
hashcat -m 9600 --username office.txt rockyou.txt
```

Le résultat commence par le nom du fichier et deux-points : `--username` ignore cette partie. Le numéro de `-m` change avec la version du format, donc comparez le début du hash avec les exemples officiels. Pour les anciens ZIP, le format est PKZIP (`-m 17200` et modes voisins), pour ceux avec AES c'est `-m 13600`.

## Utiliser les mots de passe trouvés : password spray

Une fois craqués, les mots de passe servent à l'étape suivante : les essayer sur les comptes du domaine (password spray). Extrayez les mots de passe du potfile et réutilisez-les contre les services.

```bash
# Extrayez seulement les mots de passe des hash craqués
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Les comptes se bloquent après quelques erreurs : essayez **un seul mot de passe à la fois** sur tous les utilisateurs, puis attendez avant le suivant. NetExec le fait avec une commande :

```bash
# Un mot de passe craqué, essayé une fois sur chaque utilisateur
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Là où apparaît `[+]`, le couple est valide ; si `Pwn3d!` apparaît à côté, l'utilisateur est aussi administrateur de cette machine. Pour ouvrir les dossiers partagés avec le compte trouvé, utilisez Smbclient. Il faut une autorisation écrite : essayer des mots de passe sur des comptes d'autrui est un délit.

## Erreurs de Hashcat : Token length exception et les autres

Certains messages de Hashcat vous indiquent où vous en êtes, et non qu'il y a une panne. Lisez-les ainsi :

- `Exhausted` : tout a été testé sans tout trouver. Changez la liste, le masque ou les règles.
- `Approaching final keyspace` : il reste peu de mots et la vitesse baisse. C'est normal, vous êtes presque au bout.
- `No hashes loaded` ou `Token length exception` : le `-m` est erroné, ou le hash est tronqué, ou il contient des espaces et des préfixes en trop.
- `Separator unmatched` : le caractère qui sépare les parties du hash manque ou est faux, en général les deux-points entre le hash et le sel. Comparez la ligne aux exemples officiels.
- `Temperature abort trigger` : la carte a atteint 90 degrés et s'est arrêtée. Réduisez la charge avec `-w 2`.

Et il y a la limite de fond : Hashcat devine, il n'inverse pas. Un mot de passe long et vraiment aléatoire, hors de toute liste et de tout motif raisonnable, ne tombe pas. Dans notre essai, `k9$Tz!q7Lw2` a résisté aux listes, aux règles et aux hybrides. C'est aussi le point de départ de la défense.

## Comment se protéger du craquage de mots de passe

Hashcat tourne sur l'ordinateur de celui qui attaque : la recherche du mot de passe ne laisse aucune trace dans les journaux du réseau. La défense agit en amont, au moment où le hash est récupéré, et sur la difficulté à le craquer.

Si vous gérez un site, ne stockez jamais les mots de passe en MD5 ou en SHA-256 : une carte graphique en teste trop par seconde. L'OWASP, le projet de référence pour la sécurité web, recommande des fonctions lentes exprès, d'abord Argon2id, puis scrypt, bcrypt ou PBKDF2. Chaque utilisateur doit aussi avoir un sel (une valeur aléatoire ajoutée au mot de passe), pour que deux mots de passe identiques ne donnent pas le même hash. Relevez la difficulté régulièrement : les cartes de ceux qui attaquent s'améliorent.

Dans un domaine Windows, protégez d'abord les cibles de cette page. Les comptes de service doivent avoir des mots de passe très longs, idéalement gérés par Windows (gMSA, des comptes qui changent leur mot de passe seuls). Désactivez RC4 et ne gardez qu'AES. Vérifiez qu'aucun utilisateur n'a la préauthentification Kerberos désactivée et interdisez les mots de passe les plus courants. Le vol de hash, lui, se voit : sur le contrôleur de domaine, l'événement 4769 avec un chiffrement `0x17` indique un ticket demandé en RC4, la signature typique du Kerberoasting.

La règle qui résume tout : la défense ne rend pas le craquage impossible, elle le rend si lent qu'il n'en vaut plus la peine. Il faut à la fois un mot de passe long et unique et une fonction de stockage lente. Dans notre essai, les hash étaient des NTLM, rapides à tester : seul le mot de passe aléatoire a résisté.

## Questions fréquentes

### Hashcat ou John the Ripper : lequel choisir ?

Hashcat si vous avez une carte graphique et des hash courants : il est conçu pour cela. John the Ripper quand vous travaillez avec le seul processeur, quand vous avez un format rare ou quand vous devez extraire le hash d'un fichier. Beaucoup utilisent les deux : John extrait, Hashcat cherche.

### Hashcat est-il légal ?

Oui : le programme est libre et vous pouvez l'installer. Vous l'utilisez sans problème sur vos propres mots de passe, en laboratoire ou dans un test avec autorisation écrite. En France, l'accès frauduleux à un système est puni par l'article 323-1 du code pénal. Casser des hash pris à quelqu'un d'autre n'est pas permis.

### Existe-t-il un Hashcat en ligne, sur Android ou avec une interface graphique ?

Non : le projet officiel est un programme en ligne de commande pour ordinateur. Évitez les sites qui promettent de craquer des hash : vous confiez à des inconnus un vrai mot de passe, peut-être celui d'un client. Sur téléphone, la puissance et les pilotes manquent : mieux vaut l'utiliser sur un ordinateur.

### Hashcat fonctionne-t-il sans carte graphique ?

Oui, avec le seul processeur en utilisant Intel CPU Runtime ou PoCL, mais c'est beaucoup plus lent. Notre essai a été fait justement ainsi, sur CPU : cela marche pour peu de hash et des mots de passe faibles, alors que pour des campagnes sérieuses la GPU fait la différence.

### Comment identifier le type d'un hash ?

Il n'y a pas de moyen sûr de le voir à l'œil : MD5 et NTLM ont la même forme. `hashcat --identify` liste les types possibles, mais c'est à vous de choisir, en sachant d'où vient le hash (un export de base de données, Windows, une capture Wi-Fi).

### Puis-je télécharger Hashcat pour Windows ?

Oui. Sur la page officielle, vous téléchargez l'archive des binaires, vous l'extrayez et vous lancez `hashcat.exe` depuis l'invite de commandes dans ce dossier. Pour aller vite sous Windows, il faut aussi les pilotes de votre carte (NVIDIA CUDA ou AMD HIP SDK).

### Combien de temps faut-il pour casser un mot de passe aléatoire de 8 caractères ?

Ça dépend du type de hash. Avec les 95 caractères du clavier, les combinaisons sont 95 à la puissance 8, soit environ 6,6 millions de milliards. À 100 milliards d'essais par seconde, ce qui suppose plusieurs cartes graphiques sur un hash rapide comme NTLM, il faut environ 18 heures. Sur bcrypt, lent exprès, la même recherche devient impraticable. Mesurez votre vitesse avec `hashcat -b -m 1000` et faites le calcul.

## Sources

- [Hashcat : page officielle](https://hashcat.net/hashcat/)
- [Hashcat : options et types de hash](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat : attaque par masque](https://hashcat.net/wiki/doku.php?id=mask_attack)
