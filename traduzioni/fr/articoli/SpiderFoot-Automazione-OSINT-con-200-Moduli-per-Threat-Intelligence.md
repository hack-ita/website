---
title: "SpiderFoot : installation, usage et OSINT en pratique"
description: SpiderFoot collecte des infos publiques sur domaines, emails et IP. Installation, site officiel, commandes, scan passif et lecture des résultats OSINT.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
slug: spiderfoot
keyword: spiderfoot
ai_label: translated
---
Avec SpiderFoot, l'OSINT (la collecte d'informations publiques) devient automatique : vous lui donnez un domaine, un email ou une IP, et il interroge des dizaines de sources en reliant ce qu'il trouve. Le programme tourne sur votre ordinateur, avec une page web locale ou depuis le terminal. Les commandes ci-dessous valent pour la version 4.0, sur Kali ou depuis les sources avec Python 3. Utilisez-les en laboratoire ou sur des cibles pour lesquelles vous avez une autorisation écrite.

## C'est quoi SpiderFoot ?

SpiderFoot est un outil qui part d'une seule donnée et en déduit d'autres : **chaque résultat d'un module devient le point de départ des suivants**. Un module est un composant qui interroge une source ou effectue une opération. La donnée qu'il produit s'appelle un événement.

![D'un domaine aux ports](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgU3BpZGVyRm9vdCB8IFNvdXJjZXMgcHVibGlxdWVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IERvbWFpbmUgZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgQ2VydGlmaWNhdHMgZXQgRE5TJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFNvdXMtZG9tYWluZSBkZXYuZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgQWRyZXNzZSBJUCBkdSBzb3VzLWRvbWFpbmUmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUG9ydHMgY29ubnVzIGRlIFNob2RhbiZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBSw6lzdWx0YXRzIGV0IGNvcnLDqWxhdGlvbnMmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTg3IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjU3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjU3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjY0Ljg0MDEiIHk9IjExNCIgd2lkdGg9IjI1MS42NTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBEb21haW5lIGV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjIuOTU5IiB5PSIxODciIHdpZHRoPSIyMTIuNzQ4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gQ2VydGlmaWNhdHMgZXQgRE5TPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzguMTc1IiB5PSIyNjAiIHdpZHRoPSIxODIuMzE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU291cy1kb21haW5lPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZGV2LmV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzMyIiB4Mj0iMjg0IiB5Mj0iMzMyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTUuMDAyIiB5PSIzNTYiIHdpZHRoPSIzMDguNjYzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM3OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gQWRyZXNzZSBJUCBkdSBzb3VzLWRvbWFpbmU8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQwNSIgeDI9IjQ1NC42NjciIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzNC40NTUiIHk9IjQyOSIgd2lkdGg9IjI2OS43NTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQb3J0cyBjb25udXMgZGUgU2hvZGFuPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDc4IiB4Mj0iMjg0IiB5Mj0iNDc4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1My42NjkzIiB5PSI1MDIiIHdpZHRoPSIyNzMuOTk1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjUyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gUsOpc3VsdGF0cyBldCBjb3Jyw6lsYXRpb25zPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1NTEiIHgyPSIxMDUuMzMzIiB5Mj0iNTUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm91czwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNwaWRlckZvb3Q8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Tb3VyY2VzPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnB1YmxpcXVlczwvdGV4dD4KPC9zdmc+Cg==)

- **Ce que vous pouvez chercher :** domaine ou sous-domaine, nom d'hôte, adresse IP, réseau au format CIDR (un bloc d'adresses), ASN (le numéro qui identifie le réseau d'un opérateur), email, téléphone, pseudo, nom de personne, adresse Bitcoin.
- **Ce qu'il peut trouver :** sous-domaines, emails, profils sur les réseaux sociaux, buckets cloud (espaces de stockage en ligne), fuites de données, ports, métadonnées des documents et résultats sur le [dark web](/fr/articles/dark-web/) via TOR.
- **À qui ça sert :** aux pentesters, qui réalisent un test d'intrusion (attaque simulée et autorisée) et doivent collecter des informations sur la cible, et aux défenseurs d'une entreprise, qui veulent savoir ce qu'elle laisse traîner.

Lors de notre test en laboratoire, la version 4.0.0 liste 232 modules. Parmi eux, 85 demandent une clé API (un code personnel pour utiliser un service externe). Vous pouvez commencer sans : la plupart des modules fonctionnent quand même, et beaucoup de services qui demandent la clé proposent une offre gratuite.

SpiderFoot n'exploite aucune vulnérabilité. Il produit une liste d'indices à vérifier.

## Comment télécharger et installer SpiderFoot

Pour télécharger SpiderFoot sur Kali, utilisez le paquet : c'est le chemin le plus court. Sur un autre système avec Python 3, utilisez les sources. Le nom de la commande change : `spiderfoot` sous Kali et `python3 ./sf.py` depuis les sources, mais les options restent les mêmes.

### Kali Linux

```bash
# Installation sur Kali
sudo apt install spiderfoot

# Page web, accessible seulement depuis votre ordinateur
spiderfoot -l 127.0.0.1:5001
```

Laissez le terminal ouvert et ouvrez dans votre navigateur l'adresse `http://127.0.0.1:5001`. Le paquet installe aussi `spiderfoot-cli`, qui se connecte à un SpiderFoot déjà lancé : pour lancer des scans depuis le terminal, il vous suffit de `spiderfoot`.

### Depuis les sources

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

La commande `pip3` installe les bibliothèques nécessaires. Si au démarrage un module ne se charge pas, vérifiez d'abord que cette étape s'est terminée sans erreur.

### Docker

Sur Docker Hub, il n'existe pas d'image officielle du projet : les guides qui indiquent `docker pull spiderfoot/spiderfoot` renvoient à un nom qui n'existe pas aujourd'hui. L'image (le paquet à partir duquel le conteneur démarre) se construit depuis les sources, avec le fichier déjà prêt dans le dossier :

```bash
# Dans le dossier spiderfoot-4.0
docker build -t spiderfoot .

# Port ouvert seulement sur votre ordinateur, résultats enregistrés dans un volume
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Ne retirez pas `127.0.0.1` de `-p` : avec le seul `5001:5001`, Docker ouvre le port sur toutes les interfaces, et quiconque est sur votre réseau peut atteindre une page qui démarre sans mot de passe.

### Windows et Android

Sous Windows, la solution la plus simple est Kali dans une machine virtuelle ou le conteneur Docker. Pour le téléphone, le projet ne distribue ni application ni fichier APK : si vous en trouvez un portant ce nom, il ne vient pas de lui. Vous pouvez en revanche ouvrir depuis le navigateur du téléphone un SpiderFoot lancé sur votre ordinateur, après lui avoir mis un mot de passe.

## Site officiel, SpiderFoot en ligne et SpiderFoot HX

Le code officiel est sur [GitHub, sur la page de smicallef](https://github.com/smicallef/spiderfoot), et pour une installation sûre et pratique, le paquet de Kali reste le plus simple. Sur Google, le premier résultat est souvent un autre site : vérifiez donc où vous êtes.

| Adresse | Ce que c'est |
| --- | --- |
| github.com/smicallef/spiderfoot | Le code original, à télécharger |
| spiderfoot.net | L'ancien site : aujourd'hui il renvoie vers Intel 471, la société qui a racheté SpiderFoot |
| spiderfoot.tools | Un service en ligne qui déclare ne pas être affilié au projet |
| spiderfoot.xyz | Un guide indépendant |

**SpiderFoot HX** était la version en ligne gérée par l'entreprise : ses pages n'existent plus. Aujourd'hui, la version originale gratuite s'installe, elle ne s'utilise pas depuis un site. Avant de saisir le domaine d'un client ou un email dans un service en ligne qui porte le même nom, rappelez-vous que la recherche reste dans ses systèmes.

## Premier scan depuis l'interface : quel mode choisir

Pour le premier scan, choisissez **Passive** : il collecte des données sans toucher la cible ni ses affiliés.

1. Ouvrez `New Scan` et donnez un nom au scan.
2. Saisissez la cible, par exemple `example.com`.
3. Choisissez le mode, ou sélectionnez les modules un à un.
4. Cliquez sur `Run Scan Now`.
5. Ouvrez `Browse` pour lire les résultats classés par type de donnée.

| Mode | Ce qu'il fait | Touche la cible ? | Quand l'utiliser |
| --- | --- | --- | --- |
| Passive | Active seulement les modules qui ne la contactent pas | Non | Première passe ou règles qui interdisent le contact direct |
| Footprint | Cherche ce que la cible montre sur Internet | Oui, il visite beaucoup ses pages web | Cartographie d'une entreprise que vous avez le droit de contacter |
| Investigate | Fait un peu de collecte et interroge des listes noires et des sources sur les sites malveillants | Possible : vérifiez les modules | Domaine ou IP suspect |
| All | Active tous les modules | Oui | Collecte complète, quand vous pouvez attendre |

Footprint a un nom qui paraît anodin, mais il génère des visites que la cible peut voir dans ses journaux. Même avec Passive, une trace reste ailleurs : les services externes reçoivent vos requêtes et peuvent les associer à votre clé API. Dans une mission, utilisez des clés dédiées à ce client et révoquez-les à la fin.

La durée dépend des modules activés, de la taille de la cible et des limites des API.

## Connexion à SpiderFoot : comment mettre un mot de passe

SpiderFoot n'a pas d'identifiants par défaut : **la page web de base s'ouvre sans mot de passe**. Pour activer l'authentification, créez un fichier nommé `passwd` dans le dossier des données de SpiderFoot, avec une ligne dans ce format :

`user:password`

Quand le fichier existe, SpiderFoot demande identifiant et mot de passe. Le mot de passe est en clair dans le fichier : choisissez-en un que vous n'utilisez nulle part ailleurs. Si vous travaillez seul, laissez le programme écouter sur `127.0.0.1` : quiconque atteint une page sans mot de passe peut lire les résultats.

## Utiliser SpiderFoot depuis le terminal et sauvegarder les résultats

Pour sauvegarder un scan, utilisez `>` suivi du nom du fichier. **L'option `-f` ne désigne pas un fichier** : elle affiche seulement les types de données demandés avec `-t`.

```bash
# Scan passif depuis le terminal, résultat en CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Seulement les modules choisis : certificats, WHOIS et emails
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Liste des modules et des types de données
spiderfoot -M
spiderfoot -T
```

| Option | Effet |
| --- | --- |
| `-s` | La cible |
| `-u` | Choisit les modules par usage : `all`, `footprint`, `investigate`, `passive` |
| `-m` | Utilise seulement les modules que vous listez |
| `-t` | Demande certains types de données, les modules sont choisis automatiquement |
| `-f` | Affiche seulement les types demandés avec `-t` |
| `-x` | Utilise seulement les modules qui acceptent directement la cible |
| `-o` | Format : `tab`, `csv` ou `json` |
| `-q` | Masque les messages, **erreurs comprises** |
| `-max-threads` | Nombre de modules qui travaillent ensemble |

Un fichier vide ne prouve pas que la cible soit propre. Relancez la commande sans `-q` : s'il y avait une erreur, vous la verrez maintenant.

## Trouver des sous-domaines : de la reconnaissance passive au bruteforce DNS

Les sous-domaines montrent à un attaquant quels systèmes existent. Des noms comme `dev`, `staging`, `admin` ou `vpn` méritent un premier contrôle, car ils peuvent indiquer des environnements de test ou des points d'accès.

Parmi les trois commandes ci-dessous, **seule la première est passive**. La deuxième peut aussi activer des modules qui contactent la cible, la troisième la contacte à coup sûr.

```bash
# Première passe : seulement les modules qui ne touchent pas la cible
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Seulement les sous-domaines, via les modules qui partent directement du domaine : peut toucher la cible
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Teste des noms courants : ce module touche la cible
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

La première commande enregistre tous les types de données. Dans la deuxième, c'est `-f` qui n'affiche que les noms, tandis que `-t` choisit les modules selon le type de donnée, sans regarder s'ils touchent la cible. L'option `-x` réduit le bruit, mais arrête aussi la chaîne : elle n'utilise pas les modules qui travaillent seulement sur les données découvertes en cours de route. Si le contact est interdit, arrêtez-vous à la première.

Chaque ligne du CSV a quatre parties : module, type de donnée, donnée de départ et donnée trouvée. Cette commande ne garde que les sous-domaines, sans doublons :

```bash
# Du CSV à une liste propre de sous-domaines
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Module | Ce que vous obtenez | Touche la cible ? |
| --- | --- | --- |
| `sfp_crt` | Noms présents dans les anciens certificats de crt.sh | Non |
| `sfp_certspotter` | Noms issus des certificats de CertSpotter | Non |
| `sfp_dnsbrute` | Sous-domaines aux noms courants | Oui |
| `sfp_dnszonexfer` | La liste DNS complète, si le serveur autorise le transfert de zone | Oui |
| `sfp_spider` | Données contenues dans les pages web | Oui |
| `sfp_subdomain_takeover` | Sous-domaines que quelqu'un d'autre pourrait s'approprier | Oui |
| `sfp_s3bucket` | Espaces Amazon S3 portant le nom de la cible, et tentative d'en lister le contenu | Non, il contacte Amazon |
| `sfp_archiveorg` | Anciennes versions de fichiers et pages intéressantes via la Wayback Machine | Non |

Un nom trouvé dans un ancien certificat peut ne plus exister. Pour élargir la recherche, comparez la liste avec celle d'Amass, dédié à l'énumération des sous-domaines.

## Recherche d'email avec SpiderFoot : adresses, pseudos et fuites de données

Pour rechercher un email avec SpiderFoot, saisissez-le comme cible, dans la page web ou après `-s`. Si vous partez d'un domaine, ce sont en revanche les adresses de l'entreprise que vous cherchez.

- `sfp_email` collecte les adresses email.
- `sfp_hunter` demande à hunter.io les emails d'un domaine.
- `sfp_accounts` cherche le même pseudo sur près de 200 sites.
- `sfp_github` cherche les dépôts publics liés.
- L'intégration de [Have I Been Pwned](/fr/articles/have-i-been-pwned/) signale la présence d'un email dans des fuites de données connues.

Un attaquant utilise ces données pour reconstituer le format des adresses de l'entreprise et choisir les personnes à cibler. MITRE ATT&CK, le catalogue public des techniques d'attaque, appelle cette collecte d'identités T1589.

Un email dans une fuite de données **ne signifie pas que le mot de passe fonctionne encore**. Vérifiez la date et si la donnée est en clair ou s'il s'agit d'un hash (une empreinte du mot de passe). Un hash ne se déchiffre pas : on retrouve le mot de passe en le craquant, c'est-à-dire en essayant des mots de passe possibles jusqu'à ce que l'un produise la même empreinte. La réutilisation ne se teste que si la mission le prévoit. Même un pseudo identique sur deux sites peut appartenir à des personnes différentes.

## Lire les résultats : une corrélation n'est pas une preuve

Partez des corrélations, puis revenez à la donnée qui les a générées. Depuis la version 4.0, 37 règles prêtes à l'emploi lisent les résultats et signalent ce qui mérite attention. Chaque signalement est un indice à confirmer à la main.

| Règle | Ce qu'elle suggère | Quoi vérifier |
| --- | --- | --- |
| `database_exposed` | Base de données ouverte sur Internet | Si elle répond encore et à qui elle appartient |
| `remote_desktop_exposed` | Bureau à distance accessible | Si le port est ouvert aujourd'hui |
| `cloud_bucket_open` | Espace cloud ouvert | S'il appartient vraiment à la cible |
| `dns_zone_transfer_possible` | Le DNS livre la liste des noms | Si le serveur accepte la requête |
| `dev_or_test_system` | Système de test | S'il est actif et contient des données réelles |
| `outlier_webserver` | Serveur différent des autres | S'il s'agit d'un système oublié |
| `open_port_version` | Le port révèle la version | Si la version déclarée est vraie |
| `email_in_multiple_breaches` | Email présent dans plusieurs fuites de données | Dates et type de données qui ont fuité |

Le niveau de risque est écrit dans la règle, il n'est pas mesuré sur la cible. INFO n'indique pas une faille.

Deux types de données trompent souvent :

- `WEBSERVER_BANNER` est le texte avec lequel le serveur se présente. Lire « Apache 2.4 » indique ce qu'il faut contrôler, pas que le serveur soit vulnérable.
- `CO_HOSTED_SITE` indique un autre site sur la même IP. Il peut s'agir d'un client du même hébergeur : sans confirmation, ce site reste hors du périmètre du test.

## SpiderFoot dans le pentest : vérifier hôtes et ports

Après SpiderFoot, contrôlez quels sous-domaines répondent, puis quels ports et services sont ouverts. À partir de là, vous contactez la cible : c'est un scan actif (T1595) qui peut apparaître dans ses journaux.

Partez de `subdomains.txt`, créé plus haut, et retirez les noms hors autorisation.

```bash
# Quels sous-domaines répondent, avec titre et technologies
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Ports et versions sur un hôte autorisé
nmap -sV -Pn 192.168.56.20 -oA host
```

Dans `live.txt`, vous trouvez les hôtes qui répondent en HTTP, avec code d'état, titre et technologies. Un nom absent peut quand même avoir d'autres services actifs. Pour filtrer de longues listes, consultez le guide sur httpx pour le probing HTTP.

Dans le résultat de Nmap, regardez les ports `open` et la colonne de la version. Avec `-Pn`, le scan démarre même si l'hôte semble éteint, donc il peut durer plus longtemps. Les autres options se trouvent dans la page sur les [commandes de Nmap pour scanner les ports](/fr/articles/nmap/).

## Répéter le scan chaque jour

Un scan planifié fait apparaître de nouveaux sous-domaines et de nouvelles expositions. Ce script crée un dossier pour chaque jour et y enregistre le CSV :

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Enregistrez-le sous `/opt/scripts/daily_osint_scan.sh`, rendez-le exécutable et ajoutez cette ligne avec `crontab -e` pour le lancer chaque nuit à 2 h :

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

L'utilisateur qui l'exécute doit pouvoir écrire dans `/var/scans`. Comparez les fichiers de deux jours : un nouveau nom doit être contrôlé, un nom disparu peut s'expliquer par une source qui n'a pas répondu.

## Créer des modules et des règles personnalisés

Écrivez un module pour interroger une source que SpiderFoot ne connaît pas. Écrivez une règle pour signaler une combinaison de données déjà collectées.

### Module personnalisé en Python

Enregistrez ce code dans le dossier `modules` de SpiderFoot, dans un fichier Python qui porte le même nom que la classe : `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` indique quelles données activent le module.
- `producedEvents` indique celles qu'il peut renvoyer.
- `handleEvent` fait le travail et ignore les valeurs déjà vues.
- `notifyListeners` transmet le résultat aux autres modules.

Le code est un squelette : si la source répond, il crée toujours le nom `subdomain` suivi du domaine. Remplacez cette partie par la lecture de la vraie réponse, sinon vous générez une donnée fausse que les autres modules utiliseront. Puis redémarrez SpiderFoot et cherchez `sfp_custom_example` dans la liste de `-M`. S'il n'y est pas, revérifiez le dossier et le nom du fichier.

### Règles de corrélation en YAML

Une règle est une question posée à la base de résultats, écrite en YAML (un format de texte à champs). Elle a quatre sections principales :

| Section | À quoi elle sert | Exemple en mots |
| --- | --- | --- |
| `collections` | Choisit les données | Prenez les ports ouverts |
| `aggregation` | Les regroupe | Réunissez-les par hôte |
| `analysis` | Les juge | Gardez seulement les groupes qui intéressent |
| `headline` | Écrit la phrase affichée | Service à vérifier sur cet hôte |

Le moyen le plus sûr pour commencer est de copier une règle toute faite similaire et d'en changer une partie à la fois. Certains exemples qui circulent utilisent en revanche les clés `trigger` et `action` : ils ne suivent pas cette structure et ne fonctionnent pas, donc ne partez pas de ceux-là.

Avec `-C`, vous appliquez les règles à un scan déjà fait, sans recollecter les données. Si la règle trouve quelque chose, lisez la phrase de `headline` et remontez aux données qui l'ont déclenchée. La limite est la collecte : si aucun module n'a cherché les ports, une règle sur les ports ne signale rien, même s'ils sont ouverts.

## Alternatives à SpiderFoot : quel outil choisir

Choisissez SpiderFoot quand vous voulez couvrir beaucoup de sources avec peu de configuration. Les autres outils conviennent mieux quand il vous faut plus de contrôle ou une recherche plus ciblée.

| Outil | Fonctionnement | Quand le préférer |
| --- | --- | --- |
| SpiderFoot | Collecte et corrélation automatiques | Cartographie large et contrôles répétés |
| Maltego | Graphe guidé à la main | Suivre les liens entre personnes, domaines et entreprises |
| Recon-ng | Modules en terminal, adaptés aux scripts | Contrôler chaque étape |
| theHarvester | Collecte rapide et ciblée | Une première passe sur les emails et les sous-domaines |

Vous pouvez aussi les combiner : collectez avec SpiderFoot, puis suivez une relation précise dans le [graphe de Maltego](/fr/articles/maltego/). Si vous voulez un flux reproductible en terminal, regardez Recon-ng, tandis que pour une liste rapide d'adresses, theHarvester suffit.

## Problèmes courants

- **Le scan reste à 0 % :** les modules choisis n'acceptent peut-être pas ce type de cible. Un module pour les domaines ne démarre pas à partir d'une IP.
- **Aucun résultat :** vérifiez que vous avez bien écrit le domaine, retirez `-q` et lisez les erreurs.
- **Limite de requêtes dépassée :** la source a bloqué les interrogations. Ajoutez la clé API dans les paramètres ou vérifiez votre offre.
- **Un module ne se charge pas :** il manque peut-être une bibliothèque Python. Relancez l'installation de `requirements.txt`.
- **Résultats non enregistrés :** vérifiez l'espace disque et les permissions du dossier des données.

## Comment détecter SpiderFoot et réduire ce qu'il trouve

Un scan passif est difficile à détecter, car il se produit en dehors de votre réseau. La défense la plus utile consiste à réduire les données publiques : lancez SpiderFoot sur votre domaine et corrigez ce qui apparaît, dans cet ordre.

1. **Fermez les services exposés.** Retirez d'Internet les bases de données et le bureau à distance, et placez l'accès distant derrière un VPN. Rendez privés les buckets cloud.
2. **Éteignez les systèmes oubliés.** Désaffectez les environnements de test et supprimez leurs enregistrements DNS. Un enregistrement qui pointe vers un service abandonné peut permettre un subdomain takeover (quelqu'un d'autre prend le contrôle du sous-domaine).
3. **Bloquez le transfert de zone.** Autorisez-le seulement à vos serveurs DNS secondaires.
4. **Rendez inutilisables les mots de passe exposés.** Activez l'authentification à plusieurs facteurs, changez les mots de passe apparus dans une fuite de données et empêchez leur réutilisation.
5. **Contrôlez les nouveaux certificats.** Les registres sont publics : un nom interne inscrit dans un certificat devient visible de tous.
6. **Nettoyez les documents.** Retirez les métadonnées avant publication et limitez les détails techniques dans les offres d'emploi.

Les modules actifs, eux, laissent des traces. Dans les journaux DNS, cherchez beaucoup de requêtes pour des noms inexistants en peu de temps, et des tentatives de transfert de zone. Dans les journaux web, cherchez une seule adresse qui visite beaucoup de pages à la suite. Limitez la fréquence des requêtes et créez une alerte sur ces signaux : ils révèlent qu'un scan a eu lieu, pas quel programme l'a fait.

Certaines données ne se retirent pas : l'historique WHOIS, les anciens certificats et les fuites déjà publiées. Considérez-les comme connues de l'attaquant.

Protégez aussi votre SpiderFoot. Sa base de données rassemble des emails, des failles et des données clients : gardez la page web en local, définissez un mot de passe et supprimez les scans qui ne servent plus.

## Questions fréquentes sur SpiderFoot

### SpiderFoot est-il gratuit ?

Oui, SpiderFoot 4.0 est un logiciel libre sous licence MIT. Certains services externes qu'il interroge peuvent coûter : beaucoup proposent une offre gratuite, avec des limites sur le nombre de requêtes.

### Utiliser SpiderFoot est-il légal ?

Cela dépend de ce que vous cherchez, sur qui et avec quels modules. Consulter des sources publiques n'est pas la même chose que contacter les systèmes d'autrui, et les données personnelles publiques ont aussi leurs propres règles. Pour un test, il faut une autorisation écrite qui indique les cibles et les activités permises. En France, l'accès frauduleux à un système est puni par l'article 323-1 du code pénal.

### Peut-on installer SpiderFoot sans risque ?

Le code est ouvert et Kali le distribue sous forme de paquet : téléchargez-le par ce biais ou depuis le projet officiel. Le risque pratique est la configuration, car la page web démarre sans mot de passe. Laissez-la accessible uniquement depuis votre ordinateur.

### Peut-on utiliser SpiderFoot en ligne ?

Non, pas dans la version originale : on l'utilise depuis le navigateur, mais le programme tourne sur votre machine. Les sites qui proposent SpiderFoot en ligne ne font pas partie du projet. Si vous voulez l'atteindre depuis l'extérieur, placez-le sur votre propre serveur avec un mot de passe et restreignez les accès.

## Sources

- [SpiderFoot sur Kali Linux : paquet et options](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK : collecte d'informations sur la cible](https://attack.mitre.org/tactics/TA0043/)
