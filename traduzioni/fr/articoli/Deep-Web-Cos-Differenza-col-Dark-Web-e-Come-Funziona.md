---
title: "Deep Web : définition, accès et différence avec le dark web"
description: "Deep web : ce que c'est, comment y accéder, quels moteurs de recherche utiliser et la différence avec le dark web. Trouver et protéger les pages cachées."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
Le **deep web** est tout ce qui se trouve en ligne mais que Google ne montre pas : votre messagerie, la banque en ligne, les dossiers médicaux, les archives avec recherche interne. On y entre tous les jours avec un navigateur classique, presque toujours après une connexion. Le **dark web** est tout autre chose : une petite partie volontairement cachée, qui ne s'ouvre qu'avec des logiciels comme Tor. Vous trouverez ici la différence, comment accéder au deep web, quels moteurs de recherche utiliser et comment un hacker éthique découvre les pages qu'une entreprise croyait invisibles.

## Qu'est-ce que le deep web et que contient-il ?

Le deep web regroupe les pages hors de l'index des moteurs. Un moteur de recherche travaille en trois étapes : il trouve une page, la lit et l'inscrit dans son index, c'est-à-dire la liste dans laquelle il puise ses résultats. Si l'une de ces étapes manque, la page existe mais n'apparaît pas dans les recherches. Elle se trouve alors dans le deep web.

Cela arrive pour des raisons tout à fait banales :

| Pourquoi elle n'apparaît pas | Exemple |
| --- | --- |
| Une connexion est requise | Messagerie, banque en ligne, espace client, chats privés |
| La page n'existe qu'après une recherche | Horaires des trains, catalogue d'une bibliothèque |
| Un abonnement est nécessaire | Articles payants, revues scientifiques |
| Le site demande de ne pas l'afficher | Pages avec la règle `noindex` |
| Personne ne l'a jamais reliée à d'autres pages | Un fichier chargé puis oublié sur le serveur |

Les quatre premières lignes sont des choix. La dernière est souvent une erreur, et c'est celle qui intéresse ceux qui pratiquent l'[OSINT](/fr/articles/maltego/) (recherche d'informations à partir de sources ouvertes) et les tests d'intrusion.

> « Ne pas apparaître sur Google » ne veut pas dire « protégé ». Si une page s'ouvre sans connexion, n'importe qui connaissant son adresse peut la lire.

## Quelle est la différence entre deep web et dark web ?

Le web de surface, c'est ce que Google indexe ; le deep web, tout le reste ; le dark web, une petite partie de ce reste, cachée exprès.

| Critère | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| Ce que c'est | Les pages que l'on trouve avec Google | Les pages hors de l'index | Une petite partie cachée volontairement |
| Comment on y accède | Navigateur classique | Navigateur classique, souvent avec connexion | Tor Browser ou logiciels similaires |
| Adresses | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Exemple | Un journal en ligne | Votre boîte mail | Un forum accessible uniquement avec Tor |
| Est-ce légal ? | Oui | Oui | Y aller, oui ; acheter de la drogue ou des données volées, non |

Tout le dark web est hors de Google, donc il fait partie du deep web. L'inverse n'est pas vrai : votre messagerie fait partie du deep web, mais n'a rien à voir avec le dark web. Pour la partie cachée, consultez le guide sur le [dark web](/fr/articles/dark-web/).

### Iceberg du deep web : 90 % d'Internet, est-ce vrai ?

Personne ne le sait vraiment. Le chiffre circule avec la célèbre image de l'iceberg, et presque toutes les estimations remontent à une étude de Michael Bergman publiée en 2001, à une époque où le web était tout autre. Que la partie non indexée soit bien plus grande est plausible. En revanche, il n'existe pas de chiffre précis et à jour.

## Comment accéder au deep web

Il n'existe pas de porte d'entrée unique. Tout dépend de ce que vous cherchez :

1. Pour vos données, ouvrez le site et connectez-vous : messagerie, banque, Mon espace santé.
2. Pour les documents et les recherches, utilisez les moteurs spécialisés de la section suivante.
3. Pour une page supprimée, cherchez la copie dans la Wayback Machine.
4. Pour une archive publique, allez sur le site et utilisez son champ de recherche : Google voit le champ, pas tous les résultats.

Aucune de ces étapes ne nécessite de logiciel spécial.

### Faut-il Tor ?

Non. Tor Browser sert à accéder aux sites `.onion`, c'est-à-dire au dark web. C'est une version de Firefox qui fait passer le trafic par plusieurs ordinateurs de volontaires. L'utiliser pour lire votre messagerie ne vous donne accès à rien de nouveau.

### Comment accéder au deep web depuis un téléphone

De la même façon : navigateur ou application, et connexion. Dans les boutiques d'applications, on trouve des applis avec « Deep Web » dans le nom qui promettent des accès secrets. Ce sont des navigateurs à l'étiquette accrocheuse : avant d'en installer un, vérifiez qui l'édite et quelles autorisations il demande. Pour les sites `.onion` sous Android, il existe la version officielle de Tor Browser.

### Existe-t-il des liens deep web pour y entrer ?

Non, et méfiez-vous de ceux qui les vendent. Les listes de « deep web links » contiennent presque toujours des adresses `.onion`, donc du dark web, et beaucoup sont mortes ou sont des copies frauduleuses d'autres sites.

## Moteur de recherche deep web : les outils à connaître

Ces outils fouillent là où Google a du mal à aller. Ils sont légaux, gratuits à consulter et s'ouvrent avec le navigateur que vous avez déjà.

| Outil | Ce que l'on y trouve |
| --- | --- |
| Wayback Machine | Anciennes versions de sites, y compris de sites disparus |
| Google Scholar et BASE | Articles scientifiques et thèses |
| PubMed | Recherches médicales |
| WorldCat et Sudoc | Catalogues de bibliothèques, dans le monde entier et dans les universités françaises |
| crt.sh | Les certificats des sites, et donc leurs sous-domaines |
| [Shodan](/fr/articles/shodan/) | Appareils et services connectés à Internet |
| Ahmia | Sites `.onion`, c'est-à-dire du dark web |

## Comment les hackers trouvent les pages cachées

Pour un attaquant, le deep web qui intéresse est celui qui résulte d'une erreur : sauvegardes, vieux panneaux d'administration, documents internes. Dans les tests d'intrusion, cette phase s'appelle la reconnaissance (collecte d'informations avant l'attaque). Dans les exemples, `example.com` est un nom fictif : à sa place, mettez uniquement un domaine à vous ou pour lequel vous avez une autorisation écrite.

![D'une page oubliée aux données](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhcXVhbnQgfCBTb3VyY2VzIHB1YmxpcXVlcyB8IFNpdGUgZGUgbCYjeDI3O2VudHJlcHJpc2UmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQ2hlcmNoZSBsZXMgYW5jaWVubmVzIGFkcmVzc2VzIGV0IHNvdXMtZG9tYWluZXMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVW4gY2hlbWluIHF1ZSBHb29nbGUgbmUgbW9udHJlIHBhcyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBPdXZyZSBsYSBwYWdlIHNhbnMgY29ubmV4aW9uJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgTGUgc2VydmV1ciByw6lwb25kIGF2ZWMgbGVzIGRvbm7DqWVzJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1My40NzY3IiB5PSIxMTQiIHdpZHRoPSIyNzQuMzgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBDaGVyY2hlIGxlcyBhbmNpZW5uZXM8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5hZHJlc3NlcyBldCBzb3VzLWRvbWFpbmVzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Mi41MTM3IiB5PSIyMTAiIHdpZHRoPSIyNzYuMzA2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gVW4gY2hlbWluIHF1ZSBHb29nbGUgbmU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5tb250cmUgcGFzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMTkuMzEzIiB5PSIzMDYiIHdpZHRoPSIzMjEuMzc0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBPdXZyZSBsYSBwYWdlIHNhbnMgY29ubmV4aW9uPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzU1IiB4Mj0iNDU0LjY2NyIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODYuOTU2IiB5PSIzNzkiIHdpZHRoPSIzODYuMDg4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBMZSBzZXJ2ZXVyIHLDqXBvbmQgYXZlYyBsZXMgZG9ubsOpZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MjgiIHgyPSIxMDUuMzMzIiB5Mj0iNDI4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QXR0YXF1YW50PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Tb3VyY2VzPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cHVibGlxdWVzPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2l0ZSBkZTwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5sJ2VudHJlcHJpc2U8L3RleHQ+Cjwvc3ZnPgo=)

### Google dork : ce que l'index a déjà récupéré

Un dork est une recherche avec des opérateurs qui restreignent les résultats. Il trouve les fichiers arrivés dans l'index par erreur.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

La dernière ligne affiche les sous-domaines différents du domaine principal. Des milliers de recherches toutes prêtes figurent dans la [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), maintenue par OffSec. Les documents trouvés révèlent aussi d'autres choses : avec FOCA, vous lisez les noms d'utilisateur et les logiciels restés dans les métadonnées (les informations cachées dans un fichier).

### robots.txt et sitemap : la liste que le site publie lui-même

Le fichier `robots.txt` indique aux moteurs quels dossiers ne pas visiter. Il est public : il signale donc parfois exactement ce que l'on voulait cacher.

```bash
# Dossiers que le site demande de ne pas visiter
curl -s https://example.com/robots.txt | grep -i disallow
# Adresses déclarées dans le sitemap
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine : les adresses d'hier

Un panneau d'administration retiré du menu peut être encore en service. L'archive conserve les adresses repérées au fil des années :

```bash
# Toutes les adresses archivées du domaine, sans doublons
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Seulement les fichiers qui ne devraient normalement pas être publics
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certificats : les sous-domaines que personne n'a annoncés

Presque tous les certificats HTTPS finissent dans un registre public. On y trouve des noms comme `dev`, `vpn` ou `staging`.

```bash
# Noms présents dans les certificats du domaine
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Pour élargir la recherche à d'autres sources, il existe Subfinder et Amass.

### Fichiers JavaScript : les adresses écrites dans le code

Le code qui s'exécute dans le navigateur contient souvent les chemins des API (les points d'accès par lesquels les applications échangent des données).

```bash
# Chemins écrits entre guillemets dans un fichier JavaScript
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf : tester les noms un par un

Si aucune source n'aide, on essaie une liste de noms courants et on observe la réponse du serveur.

```bash
# Teste les noms de la liste et n'affiche que les réponses utiles
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Même chose pour les fichiers de sauvegarde
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` choisit les codes à afficher, `-rate` limite le nombre de requêtes par seconde pour ne pas mettre le serveur en difficulté. Filtres, sous-domaines et paramètres sont expliqués dans le guide d'utilisation de ffuf ; autre option : Gobuster.

### De la page trouvée à l'accès aux données

Trouver une adresse n'est que la moitié du travail. Le test sérieux consiste à vérifier si elle est réellement protégée :

| Ce que vous trouvez | Ce que vous essayez | Si ça marche |
| --- | --- | --- |
| Une page interne | L'ouvrir sans connexion | Le contrôle d'accès est absent |
| `/api/invoices?id=10` | Remplacer 10 par 11 avec un utilisateur de test à vous | C'est un IDOR : vous voyez les données d'autrui |
| Un dossier `/.git/` | Lire `/.git/HEAD` | Le code source peut être reconstitué |
| Un stockage cloud | Lister les fichiers sans identifiants | Le bucket (le dossier dans le cloud) est public |
| Un vieux panneau | Chercher la version et les identifiants par défaut | Point d'entrée dans le réseau |

```bash
# Code de réponse de chaque adresse trouvée : 200 sans connexion mérite attention
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Dépôt Git exposé : si la réponse contient « ref: », le problème est là
curl -s https://example.com/.git/HEAD
# Bucket S3 lisible par tout le monde
aws s3 ls s3://example-bucket --no-sign-request
```

Dans un test autorisé, on s'arrête à la preuve minimale : un seul document, aucune copie en masse. Pour le stockage cloud, il existe S3Scanner.

## Laboratoire : cachez une page et retrouvez-la

Cinq minutes et votre ordinateur suffisent. Ce site de test contient un dossier « secret » mentionné uniquement dans `robots.txt`.

```bash
# Crée le site de test
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Lancez-le, accessible uniquement depuis votre ordinateur
python3 -m http.server 8080 --bind 127.0.0.1
```

Depuis un second terminal, jouez le rôle de l'attaquant :

```bash
# Le site lui-même indique le dossier
curl -s http://127.0.0.1:8080/robots.txt
# La réponse est 200 : le fichier s'ouvre sans connexion
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Une liste de quatre noms suffit à retrouver le dossier, même sans robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

La première commande affiche `Disallow: /old-backup/`, la deuxième `200`, la dernière `old-backup` et `js`. Aucune de ces pages n'est sur Google, et pourtant elles sont toutes accessibles.

## Comment protéger les pages qui ne doivent pas être trouvées

Une règle suffit : **cacher n'est pas protéger**. Chaque page réservée doit demander qui vous êtes, même si personne ne connaît son adresse.

| Mesure | Ce qu'elle fait | Suffit-elle seule ? |
| --- | --- | --- |
| Connexion et droits contrôlés par le serveur | Bloque ceux qui ne doivent pas entrer | Oui, c'est la base |
| `noindex` | Retire la page des résultats de Google | Non, la page reste ouverte |
| `robots.txt` | Demande aux moteurs de ne pas la visiter | Non, et c'est public |
| Adresse longue et aléatoire | La rend difficile à deviner | Non, elle peut finir dans un chat ou dans les logs |

Un détail que beaucoup oublient : si vous bloquez une page dans `robots.txt`, Google ne peut pas lire son `noindex`, et l'adresse peut tout de même apparaître. La [documentation de Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing) l'explique : pour retirer une page de l'index, il faut soit un `noindex` accessible, sans blocage, soit un mot de passe.

Sur Nginx, on ferme un dossier ainsi :

```nginx
# Mot de passe obligatoire et aucune présence dans les moteurs
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Fichiers cachés comme .git et .env jamais servis
location ~ /\.(?!well-known) {
    deny all;
}
```

Celui qui cherche des pages cachées laisse des traces : des centaines d'erreurs 404 venant de la même adresse en quelques minutes. Pour les voir :

```bash
# Adresses IP qui demandent le plus de pages inexistantes
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Ensuite, refaites chaque mois sur votre propre domaine les recherches de ce guide : dorks, certificats et archive. Ce que vous trouvez, quelqu'un d'autre peut le trouver aussi.

## Le deep web est-il légal ? Est-il dangereux ?

Oui, il est légal : vous l'utilisez quand vous lisez votre messagerie. En revanche, entrer dans une zone protégée sans autorisation est un délit : en France, c'est l'article 323-1 du code pénal qui s'applique. Une adresse devinée n'est pas une invitation : si vous trouvez des données d'autrui exposées, arrêtez-vous et prévenez l'exploitant du site.

Les virus n'ont rien à voir avec le fait qu'une page figure ou non sur Google. Il y a deux vrais risques : le phishing, c'est-à-dire de fausses pages de connexion qui volent le mot de passe, et la fuite de vos données depuis un service piraté. Dans ce second cas, lisez ce qu'il faut faire après une fuite de données.

## Les niveaux du deep web et la légende de Mariana's Web

Un schéma circule en ligne avec cinq, sept ou huit niveaux, jusqu'à **Mariana's Web**, un fond secret accessible uniquement avec des ordinateurs quantiques. Aucun réseau documenté ne porte ce nom, et il n'existe pas de classification technique par niveaux. Les distinctions réelles sont au nombre de trois : indexé, non indexé, accessible uniquement avec des réseaux comme Tor.

### Vidéos inquiétantes et red rooms du deep web

Les **red rooms**, ces prétendues retransmissions de violences payantes, sont considérées comme une rumeur : aucune n'a jamais été démontrée. Les « vidéos du deep web » que l'on trouve sur YouTube sont, justement, sur YouTube. Ce sont en général des fictions ou des jeux d'énigmes avec un titre accrocheur. Les sites qui vendent l'accès à une red room veulent votre argent.

Il en va de même pour les « expériences humaines » et les « poupées humaines » : ce sont des récits d'horreur écrits comme s'ils étaient vrais, recopiés d'un site à l'autre sans source vérifiable.

### Fausse monnaie et autres annonces

Les annonces de faux billets circulent sur le dark web, sur Telegram et même sur les réseaux sociaux classiques. Ce sont souvent des arnaques visant les acheteurs, et acheter de la fausse monnaie pour s'en servir reste de toute façon un délit.

## Deep web et Telegram

Telegram n'est pas le deep web. Les discussions privées, en revanche, n'apparaissent pas sur Google, donc la définition technique les inclut. Les canaux et groupes « deep web » proposent souvent des archives de mots de passe volés ou des liens : on y trouve des malwares, des arnaques et les données de personnes réelles. Les équipes de cyberdéfense les surveillent pour savoir si leur entreprise est citée, sans rien acheter ni télécharger.

## Film deep web : le documentaire et l'album

« Deep Web » est aussi le titre d'un documentaire de 2015 d'Alex Winter. Il raconte Silk Road, le marché caché, et le procès de Ross Ulbricht. Malgré son titre, il parle donc du dark web. « No Love Deep Web » est en revanche un album du groupe Death Grips, sorti en 2012.

## Questions fréquentes sur le deep web

### Quelle différence entre deep web et dark web ?

Le deep web est tout ce que les moteurs de recherche ne montrent pas, comme votre messagerie. Le dark web est la petite partie qui ne s'ouvre qu'avec des réseaux comme Tor.

### Comment accéder au deep web ?

Avec un navigateur classique : ouvrez le site et connectez-vous, ou utilisez son moteur de recherche interne. Tor ne sert qu'aux adresses `.onion`.

### Puis-je trouver le deep web avec Google ?

Par définition, non, mais Google peut vous mener au bon site. Ensuite, utilisez la connexion ou le champ de recherche interne. Les dorks, eux, trouvent des pages qui sont dans l'index alors qu'elles ne devraient pas l'être.

### Quel est le meilleur moteur de recherche deep web ?

Tout dépend de ce que vous cherchez : Google Scholar ou BASE pour les études, WorldCat pour les livres, Wayback Machine pour les sites disparus, Ahmia pour les sites `.onion`.

### La police peut-elle voir ce que je fais sur le deep web ?

Consulter votre messagerie ou votre compte bancaire est une activité normale. Lors d'une enquête, les gestionnaires de services peuvent devoir remettre les données qu'ils conservent, comme pour n'importe quel site.

## Sources

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG : reconnaissance, metafiles ; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Laboratoire local testé le 1/1/2027 : python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
