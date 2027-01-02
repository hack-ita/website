---
title: "Wappalyzer : à quoi ça sert et comment l'utiliser"
description: "Wappalyzer détecte les technologies d'un site : CMS, serveur, frameworks. Installation sur Chrome et Firefox, ligne de commande et passage au test de faille."
image: /wappalyzer.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
slug: wappalyzer
keyword: wappalyzer
ai_label: translated
---
**Wappalyzer** est une extension gratuite qui affiche les technologies d'un site : CMS, serveur, bibliothèques. Ici, vous apprenez à l'utiliser dans le navigateur et en ligne de commande, à repérer les résultats erronés et à choisir le bon contrôle pour chaque technologie trouvée.

## À quoi sert Wappalyzer ?

**Wappalyzer** est une extension gratuite pour le navigateur qui vous dit **de quoi est fait un site**. Ouvrez une page, cliquez sur l'icône et lisez le CMS (le logiciel qui gère les contenus, comme WordPress), le serveur web, les bibliothèques JavaScript et les outils de statistiques.

Développeurs, agences et professionnels de la sécurité l'utilisent. Dans un test d'intrusion, c'est l'une des premières étapes : si vous savez ce qui tourne derrière, vous savez quelles failles chercher. Cette phase s'appelle le **fingerprinting**, c'est-à-dire relever l'empreinte du site.

## Comment installer Wappalyzer sur Chrome, Firefox et mobile

| Où vous l'utilisez | Comment l'installer |
| --- | --- |
| Chrome, Brave et Opera | Depuis le Chrome Web Store |
| Firefox | Depuis les modules complémentaires de Mozilla |
| Edge | Depuis le store d'Edge |
| Android | Avec Firefox, depuis ses modules complémentaires : Chrome pour Android n'accepte pas les extensions |
| Safari, iPhone et iPad | Depuis l'App Store, avec l'app Wappalyzer |

Partez de la [page officielle des applications](https://www.wappalyzer.com/apps/) : elle vous mène au bon store et évite les copies. Inutile de vous inscrire.

### Comment utiliser Wappalyzer

1. Ouvrez le site que vous voulez contrôler et attendez la fin du chargement.
2. Cliquez sur l'icône de Wappalyzer. Si vous ne la voyez pas, cherchez-la dans le menu en forme de puzzle et épinglez-la à la barre.
3. Lisez les technologies, classées par catégorie. À côté de certaines, il y a la version.
4. Ouvrez d'autres pages : connexion, panier et espace client peuvent utiliser des programmes différents de ceux de la page d'accueil.

La dernière étape est celle que presque tout le monde oublie. Un blog WordPress et une boutique sur un autre logiciel peuvent se trouver sous le même nom.

## Wappalyzer est-il gratuit ? Formules et prix

Oui, l'extension est gratuite et n'expire pas. Vous ne payez que si vous voulez des données sur les entreprises ou de grands volumes de sites.

| Formule | Prix | Ce qu'elle ajoute |
| --- | --- | --- |
| Gratuite | 0 $ | Extension et recherches à l'unité. Avec un compte gratuit, vous voyez aussi l'historique de 12 mois |
| Plus | 15 $ par mois, paiement annuel | Contacts et données de l'entreprise |
| Pro | 200 $ par mois | Listes de sites pour les commerciaux |
| Business | 375 $ par mois | Plus de volume et plus d'utilisateurs |
| API | À partir de 49 $ pour 500 crédits | Recherches faites par un programme |

Pour un test d'intrusion, la version gratuite suffit, avec les outils en ligne de commande présentés plus bas.

## Wappalyzer est-il sûr ? Quelles données il envoie

L'analyse se fait **dans votre navigateur**. Si le partage est activé, en revanche, l'extension envoie de temps en temps à Wappalyzer le **nom du site** et les **technologies trouvées**. Elle n'envoie ni le contenu des pages ni l'adresse complète. C'est ce qu'indique la [politique de confidentialité](https://www.wappalyzer.com/privacy/), qui prévoit aussi la vente de ces données.

> Vous travaillez sur le site privé d'un client ? Désactivez d'abord le partage dans les paramètres de l'extension. Sinon, le nom d'un serveur interne peut fuiter.

## Comment Wappalyzer reconnaît les technologies

Chaque logiciel laisse des traces. Wappalyzer les compare à un catalogue d'empreintes : en-têtes du serveur, cookies, noms de fichiers, textes dans le code de la page.

![Des traces de la page à la prochaine vérification](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgV2FwcGFseXplciB8IFNpdGUmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgT3V2cmlyIGxhIHBhZ2UmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgRW4tdMOqdGVzLCBjb29raWVzLCBmaWNoaWVycyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBXb3JkUHJlc3MsIG5naW54LCBQSFAmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgQ29udHLDtGxlcyBjaWJsw6lzJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxODkuODA0IiB5PSI4OSIgd2lkdGg9IjE4MC4zOTEiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIE91dnJpciBsYSBwYWdlPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iNDU0LjY2NyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjI2LjU1OCIgeT0iMTYyIiB3aWR0aD0iMjg1LjU1MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEVuLXTDqnRlcywgY29va2llcywgZmljaGllcnM8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIyMTEiIHgyPSIyODQiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU3LjcxMzkiIHk9IjIzNSIgd2lkdGg9IjI2NS45MDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBXb3JkUHJlc3MsIG5naW54LCBQSFA8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4NCIgeDI9IjEwNS4zMzMiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE4MS41MjMiIHk9IjMwOCIgd2lkdGg9IjE5Ni45NTUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbnRyw7RsZXMgY2libMOpczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1NyIgeDI9IjQ1NC42NjciIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldhcHBhbHl6ZXI8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaXRlPC90ZXh0Pgo8L3N2Zz4K)

Beaucoup de ces traces, vous pouvez les repérer vous-même :

| Trace | Ce qu'elle indique |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, c'est-à-dire Node.js |
| Chemin `/wp-json/` | WordPress |
| Chemin `/_next/static/` | Next.js |
| Chemin `/administrator/` | Joomla |

### Vérifier à la main avec curl

Deux commandes suffisent pour voir les mêmes indices que lit l'extension :

```bash
# En-têtes et cookies
curl -sI http://192.168.56.20
```

```bash
# Traces de WordPress dans le code de la page
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

Sur notre site de test, elles répondent ainsi :

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## Wappalyzer est-il fiable ? Le test avec quatre outils

Nous avons préparé une page qui déclare WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 et jQuery 3.6.4, **sans aucune base de données**. Nous l'avons ensuite contrôlée avec quatre outils.

| Outil | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer en ligne de commande | Sans version | Sans version | Indiqué, mais absent |
| httpx | 7.4.33 | Sans version | Indiqué, mais absent |
| WhatWeb | 7.4.33 | 3.6.4 | Non indiqué |
| curl à la main | 7.4.33 | 3.6.4 | Non indiqué |

Le programme a signalé **MySQL avec une confiance de 100**, alors que rien ne prouvait sa présence : il le déduit parce que WordPress l'utilise en général. Dans le rapport, n'écrivez que ce que vous avez vérifié.

La version est elle aussi à prendre avec prudence. Un serveur peut en annoncer une fausse, et certaines distributions Linux corrigent les failles sans changer le numéro.

## Wappalyzer en ligne de commande

Beaucoup de guides vous font installer le paquet `wappalyzer` depuis npm : **il n'est plus maintenu**. Aujourd'hui, il existe [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), un projet libre qui utilise les empreintes de l'extension :

```bash
# Installation sur Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Analyse rapide, sans ouvrir de navigateur
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Sans `--scan-type`, c'est le mode `full` qui démarre : il ouvre un navigateur caché, donc c'est plus lent, mais il voit aussi les pages construites avec JavaScript. Pour beaucoup de sites, utilisez un fichier :

```bash
# Plusieurs sites : une adresse par ligne, résultat en CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Beaucoup d'applications ne dévoilent l'essentiel qu'après connexion. Avec le cookie de votre session, vous contrôlez aussi ces pages :

```bash
# Page derrière une connexion : utilise le cookie de votre session
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer dans un test d'intrusion

L'extension suffit pour un seul site. Avec cent sous-domaines, il faut httpx, qui utilise le même catalogue que Wappalyzer avec l'option `-td` :

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Avec Subfinder, vous passez du nom d'un domaine à la carte de tous les sites actifs :

```bash
# Du domaine aux sites actifs, avec les technologies de chacun
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Interrogez maintenant le fichier. La première commande isole les sites WordPress, la seconde compte les technologies :

```bash
# Seulement les sites faits avec WordPress
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Liste des technologies, de la plus utilisée
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Regardez surtout **les cas uniques**. Si quatre-vingt-dix sites utilisent le même programme et qu'un seul fait exception, c'est souvent le serveur oublié, donc le moins à jour.

### De la technologie à la faille : quoi tester

Le nom d'une technologie vaut peu s'il ne mène pas à un test. Ce tableau vous donne le premier réflexe :

| Vous avez trouvé | Tester tout de suite | Ce que vous pouvez obtenir |
| --- | --- | --- |
| WordPress | WPScan sur les plugins et les utilisateurs | Plugins avec failles connues, noms d'utilisateur |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Utilisateur et mot de passe de la base de données |
| Drupal avant 7.58 ou 8.5.1 | CVE-2018-7600 | Exécution de commandes |
| Spring Boot | `/actuator/env` et `/actuator/heapdump` | Configuration et copie de la mémoire |
| Laravel | `/.env` | Mots de passe et clé de l'application |
| Next.js | CVE-2025-29927 | Pages protégées sans authentification |
| GraphQL | Introspection | Liste des types et des champs |
| Twig, Jinja2 et similaires | SSTI | Exécution de code depuis le modèle de la page |
| JavaScript avec fichier `.map` | Ouvrir les fichiers `.map` | Code d'origine, adresses cachées |

Avec Nuclei, vous pouvez laisser la technologie trouvée choisir les contrôles, ou les limiter vous-même :

```bash
# Nuclei choisit les contrôles selon les technologies trouvées
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Seulement les contrôles WordPress, sur la liste précédente
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` limite le nombre de requêtes par seconde : moins de risque de ralentir le site.

### Les commandes prêtes à l'emploi pour chaque technologie

**WordPress.** Cherchez les plugins vulnérables (`vp`) et les noms d'utilisateur (`u`) :

```bash
# WordPress : plugins vulnérables et noms d'utilisateur
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Si la réponse contient `password`, la faille existe :

```bash
# Joomla : configuration lisible sans mot de passe (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** La première réponse liste les pages ouvertes, la seconde la configuration :

```bash
# Spring Boot : variables et pages de contrôle
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Un `200` avec le mot de passe de la base de données est déjà un résultat grave :

```bash
# Laravel : fichiers avec mots de passe et clés
curl -s http://192.168.56.20/.env
```

**Next.js.** Si la première réponse vous renvoie vers la page de connexion et que la seconde donne `200`, le contrôle d'accès peut être contourné. Les anciennes versions utilisent une valeur différente, donc un résultat négatif ne règle pas la question :

```bash
# Next.js : compare les deux réponses (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Si vous recevez la liste des types, vous avez la carte de l'API :

```bash
# GraphQL : demande la liste des types
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Utilisez ces commandes seulement sur vos systèmes ou avec une autorisation écrite. Si vous trouvez de vrais mots de passe, arrêtez-vous, gardez la preuve minimale et prévenez le client.

## Alternatives à Wappalyzer : BuiltWith, WhatRuns et WhatWeb

| Outil | Fonctionnement | Quand le choisir |
| --- | --- | --- |
| **BuiltWith** | Site web avec recherches et historique | Voir ce qu'un site utilisait par le passé |
| **WhatRuns** | Extension pour le navigateur | Un second avis pendant la navigation |
| WhatWeb | Terminal, avec des sondes plus ou moins agressives | Lire précisément les versions |
| **httpx** | Terminal, utilise le catalogue de Wappalyzer | Contrôler des centaines de sites |

Le meilleur duo est **Wappalyzer pendant la navigation et WhatWeb pour confirmer** : ils lisent des traces différentes et se corrigent mutuellement.

## Wappalyzer ne trouve rien : pourquoi

| Ce que vous voyez | Cause probable | Que faire |
| --- | --- | --- |
| Seulement Cloudflare ou un autre CDN | Un service se trouve devant le serveur | Regardez les sous-domaines : souvent l'un répond directement |
| Aucune version | Le site la cache | Cherchez `ver=` dans le code de la page ou comparez les fichiers publics |
| Moins de résultats que dans le navigateur | La page est générée avec JavaScript | Passez au mode `full` |
| L'icône reste vide | La page était déjà ouverte | Rechargez-la |

## Comment cacher les technologies de votre site

Commencez par retirer les numéros de version, la donnée la plus utile à qui attaque :

```bash
# nginx, dans le bloc http
server_tokens off;
```

```bash
# PHP, dans le fichier php.ini
expose_php = Off
```

```bash
# WordPress, dans le fichier functions.php du thème enfant
remove_action('wp_head', 'wp_generator');
```

Vérifiez ensuite le résultat avec les deux commandes `curl` vues plus haut. Rappelez-vous toutefois que **cacher n'est pas réparer** : un vieux plugin reste attaquable même sans numéro.

- **Mettez à jour** le logiciel, les plugins et les bibliothèques, et retirez ceux que vous n'utilisez pas.
- **Fermez** `/actuator`, `/.env` et les fichiers `.map` sur le serveur web.
- **Bloquez le robot** de Wappalyzer avec une règle pour `WappalyzerBot` dans robots.txt. Un visiteur qui utilise l'extension verra de toute façon les technologies.
- **Tenez une liste** de ce que vous utilisez : quand sort une faille, vous savez tout de suite si elle vous concerne.

### Repérer qui étudie le site

Celui qui utilise seulement l'extension ressemble à un visiteur normal : **dans les journaux, on ne le distingue pas**. On le voit en revanche à l'étape suivante, quand partent les sondes sur beaucoup d'adresses. Cette commande compte les pages inexistantes demandées par chaque IP :

```bash
# Adresses qui demandent beaucoup de pages inexistantes
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Une IP avec des centaines d'erreurs 404 en quelques minutes cherche quelque chose. Si parmi les requêtes vous voyez `/.env`, `/actuator/env` ou `/wp-json/` sur un site qui ne les utilise pas, c'est un scan automatique.

## Questions fréquentes

**Utiliser Wappalyzer est-il légal ?** Oui : il lit ce que le site envoie à n'importe quel visiteur. Les tests suivants, comme WPScan ou Nuclei, demandent en revanche une autorisation.

**Le site remarque-t-il que j'utilise Wappalyzer ?** Avec l'extension, non, car elle travaille dans votre navigateur. Les outils en ligne de commande envoient en revanche des requêtes qui restent dans les journaux.

**Wappalyzer trouve-t-il les vulnérabilités ?** Non. Il indique quels programmes sont présents. À vous de chercher si cette version a des failles connues.

**Puis-je voir quel thème WordPress utilise un site ?** Souvent oui. Dans le code de la page, le nom vient après `wp-content/themes/`.

## Sources

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei et WPScan : de la technologie aux contrôles](https://github.com/projectdiscovery/nuclei)
- [NVD : failles liées à la technologie trouvée](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
