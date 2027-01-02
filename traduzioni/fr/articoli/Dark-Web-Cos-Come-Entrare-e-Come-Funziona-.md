---
title: "Dark web : définition, accès et fonctionnement de Tor"
description: Qu'est-ce que le dark web ? Vous apprenez la différence avec le deep web et Tor, l'économie criminelle qui y circule et ce qu'il y a de vrai dans les Red Room.
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
slug: dark-web
keyword: dark web
ai_label: translated
---
# Dark web : deep web, légalité et sécurité

Le dark web regroupe des services et des contenus hébergés sur des réseaux conçus pour ne pas être joignables directement depuis le web classique, comme les services .onion du réseau Tor, et accessibles uniquement avec des logiciels spécifiques. Ce n'est pas en soi un repaire de criminels, ni simplement « la partie dangereuse d'internet » : c'est une couche de réseau aux propriétés techniques précises, l'anonymat pour qui publie comme pour qui navigue, qui peut servir aussi bien à protéger un journaliste qu'à vendre des données volées. C'est l'usage qu'on en fait qui détermine la légalité, pas l'accès en lui-même.

**En bref :**

* **[Deep web](/fr/articles/deep-web/)** — tout ce que les moteurs de recherche n'indexent pas (e-mails, intranets, bases de données) : pour l'essentiel légal et quotidien
* **Dark web** — la partie du deep web accessible uniquement avec des logiciels dédiés, conçue pour l'anonymat
* **Darknet** — à proprement parler, le réseau overlay (Tor est le plus répandu) sur lequel tourne le dark web ; dans le langage courant, les deux termes sont pourtant utilisés comme synonymes
* **Tor** — le réseau d'anonymisation le plus utilisé pour y accéder, grâce à l'onion routing
* **.onion** — l'adresse des sites joignables uniquement à l'intérieur du réseau Tor
* **Légalité** — utiliser Tor et accéder au dark web n'est pas un délit ; ce qui l'est, ce sont les activités illicites qu'on peut y mener

## Surface web, deep web et dark web : les différences

Les termes « deep web » et « dark web » sont utilisés comme synonymes presque partout, mais ils désignent des niveaux différents d'un même schéma à trois couches.

| Niveau | Ce qu'il comprend | Comment y accéder |
| ----------- | ----------- | ----------- |
| Surface web | Les pages indexées par Google et les autres moteurs de recherche, ce que vous consultez chaque jour | Navigateur classique |
| Deep web | Tout ce qui n'est PAS indexé : votre boîte mail, la banque en ligne, les dossiers médicaux en ligne, une base de données d'entreprise interne, un article derrière un paywall | Accès direct ou connexion, aucun logiciel spécial |
| Dark web | Une partie précise et bien plus petite du deep web, conçue exprès pour rester injoignable sans logiciel dédié et pour garantir l'anonymat à qui publie et à qui visite | Logiciel spécifique comme Tor Browser |

Le deep web est, dans la grande majorité des cas, un contenu parfaitement légal et quotidien, simplement non public : votre webmail n'est pas « dark web » parce que Google ne l'indexe pas. Tout le dark web fait partie du deep web, mais le deep web, c'est presque entièrement autre chose.

## Comment ça marche : Tor et l'onion routing

Le moyen le plus courant d'atteindre le dark web est **Tor** (The Onion Router), un réseau d'anonymisation né d'un projet de la Marine américaine et aujourd'hui maintenu par le Tor Project, une organisation à but non lucratif. Le mécanisme qui lui donne son nom est l'**onion routing** : le trafic est enveloppé dans plusieurs couches de chiffrement, une par nœud qu'il va traverser. Pour un site internet normal, le circuit passe par trois relais : un nœud d'entrée, un nœud intermédiaire et un nœud de sortie qui donne sur le reste du réseau. Chaque nœud retire une couche de chiffrement et ne connaît que l'étape précédente et la suivante, jamais le chemin complet.

Pour les services .onion, le mécanisme change : le client et le service construisent chacun leur propre circuit de trois relais vers un **point de rendez-vous** choisi au hasard, soit au total environ six sauts. Il n'existe pas de nœud de sortie, car la connexion ne quitte jamais le réseau Tor. C'est pourquoi les services onion restent protégés aussi côté éditeur, et pas seulement côté visiteur.

Tor **ne garantit pas un anonymat parfait**. Pour protéger réellement son identité, il faut ne pas se connecter avec des comptes personnels, ne pas saisir de données identifiantes dans les formulaires, ne pas installer de plugins ou d'extensions dans le navigateur (ils peuvent contourner les protections) et ne pas faire passer par le réseau des services comme les torrents, qui exposent de toute façon l'adresse IP réelle.

Les sites joignables uniquement dans ce réseau utilisent des adresses qui se terminent par **.onion** au lieu de .com ou .fr. Ce sont des chaînes générées à partir de la clé cryptographique du service lui-même, non enregistrées auprès d'une autorité comme les domaines classiques. Elles ne font pas partie du système DNS normal : un navigateur classique ne sait même pas les résoudre, et elles ne sont accessibles qu'en passant par le réseau Tor.

## Comment aller sur le dark web en sécurité

Pour aller sur le dark web, le moyen standard est de télécharger [Tor Browser](https://www.torproject.org/) sur le site officiel du Tor Project, la seule source à utiliser, car les copies modifiées diffusées ailleurs sont un vecteur courant de malware. L'installation est identique à celle de n'importe quel navigateur ; une fois ouvert, il fait passer automatiquement tout le trafic par le réseau Tor et permet de visiter aussi bien les sites .com/.fr classiques (de façon anonyme) que les sites .onion. Sur iPhone, le Tor Project ne publie pas d'application officielle : l'alternative recommandée est **Onion Browser**, développée par un tiers mais explicitement soutenue par le projet Tor pour iOS.

Quelques règles pratiques réduisent la plupart des risques concrets :

* **Ne téléchargez pas de fichiers** depuis des sites .onion inconnus : c'est le vecteur d'infection le plus courant dans ce contexte.
* **N'utilisez pas vos identifiants réels** et ne vous connectez pas à des comptes personnels pendant votre navigation sur le dark web.
* **N'installez pas de plugins ni d'extensions** dans Tor Browser : ils peuvent compromettre l'anonymat que le réseau garantit de base.
* **Ne croyez pas tout ce que vous lisez** : l'absence de tout contrôle sur ceux qui publient fait du dark web un terrain fertile pour les arnaques, bien plus que pour les contenus illégaux à proprement parler.

Sur le VPN, une précision qui dément un conseil très répandu en ligne : le Tor Project lui-même **déconseille** d'associer un VPN à Tor, sauf si vous savez exactement comment configurer les deux, car une combinaison mal faite peut réduire l'anonymat au lieu de l'augmenter. Pour une navigation normale avec Tor Browser, l'utiliser seul est déjà la configuration conçue pour être sûre par défaut.

### Tor vs VPN : ce n'est pas la même chose

| | Tor | VPN |
| ------------------------------- | ------------------------------------------ | ------------------------------------------ |
| Fait passer le trafic par | Trois relais indépendants (ou plus) | Un seul serveur du fournisseur |
| Accède aux sites .onion | Oui | Non |
| À qui faire confiance | Aucun nœud isolé ne voit tout le chemin | Le fournisseur VPN voit tout votre trafic |
| Vitesse | Plus lente | Généralement plus rapide |
| Objectif principal | Anonymat et résistance à la censure | Confidentialité de la connexion vis-à-vis de votre FAI |

Un VPN cache votre trafic à votre fournisseur d'accès, mais le fournisseur VPN lui-même peut le voir ; Tor répartit la confiance sur plusieurs nœuds indépendants, mais il est plus lent et, seul, ne cache pas à votre FAI que vous utilisez Tor. Ce sont des outils aux objectifs différents, et l'un ne remplace pas l'autre.

### Comment aller sur le dark web depuis un téléphone

L'application à utiliser : sur **Android**, c'est le Tor Browser officiel, à installer depuis le Google Play Store ou le site du Tor Project. Sur **iPhone**, on utilise Onion Browser, l'application recommandée par le Tor Project.

Dans les stores, vous trouverez beaucoup d'applications qui s'appellent « dark web browser » et n'ont rien à voir avec Tor : vérifiez toujours qui les publie. Depuis le téléphone, les mêmes règles que sur ordinateur s'appliquent, avec une de plus : n'ouvrez pas les fichiers téléchargés avec d'autres applications, car celles-ci se connectent sans passer par Tor.

### Vérifier que Tor Browser est original

Le Tor Project signe chaque fichier. Avec ces commandes sous Linux, vous récupérez sa clé et vous contrôlez l'installateur. Les noms des fichiers changent à chaque version : utilisez ceux que vous avez téléchargés :

```bash
# Importe la clé des développeurs de Tor Browser
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Enregistre la clé dans un fichier
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Vérifie la signature du fichier téléchargé
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Si vous lisez `Good signature`, le fichier est l'original. Avec tout autre résultat, ne l'installez pas.

### Niveaux de sécurité supplémentaires

Tor Browser dispose d'un curseur de sécurité intégré (Paramètres → Vie privée et sécurité → Niveau de sécurité) qui, au niveau le plus élevé, désactive JavaScript sur tous les sites. Cela réduit beaucoup la surface d'attaque pour les exploits du navigateur, au prix de certaines fonctions interactives des pages. Ceux qui ont des besoins d'anonymat plus élevés vont souvent au-delà du seul Tor Browser : **Whonix** fait passer tout le trafic du système (pas seulement celui du navigateur) par Tor, en utilisant deux machines virtuelles séparées, de sorte qu'une application compromise ne puisse pas révéler l'adresse IP réelle en contournant Tor par erreur. Pour un usage plus occasionnel, **Tails**, un système d'exploitation live démarrable depuis une clé USB qui ne laisse aucune trace sur l'ordinateur utilisé, est l'alternative la plus répandue.

## Que sont les sites .onion

Une adresse .onion est générée automatiquement à partir de la clé publique du service au moment de sa création : c'est pourquoi elle apparaît comme une chaîne de caractères aléatoires (dans la version actuelle du protocole, 56 caractères) plutôt que comme un nom choisi librement. Ce design supprime le besoin d'une autorité centrale qui attribue les adresses : n'importe qui peut créer un service .onion sans l'enregistrer nulle part. Mais il a une conséquence directe sur la façon dont on trouve ces sites : il n'existe pas de registre public consultable, et une adresse doit être partagée directement ou trouvée via un moteur de recherche dédié.

## Comment trouver des sites .onion

Il n'existe pas de registre public consultable des adresses .onion, donc la façon de les trouver varie. La méthode la plus fiable reste la source directe : beaucoup de services publient leur adresse .onion en clair sur leur site officiel, ou la signalent via **Onion-Location**, un en-tête que Tor Browser reconnaît automatiquement et qui propose de vous rediriger vers la version .onion d'un site quand vous le visitez depuis le web classique.

**Les moteurs de recherche du dark web.** Il existe aussi des moteurs de recherche dédiés qui explorent le réseau Tor de l'intérieur. **Ahmia** est l'un des plus connus, car il applique des filtres explicites contre des contenus comme la pédopornographie, un choix de conception que tous les moteurs du dark web ne partagent pas. La limite structurelle reste la même que toujours : un moteur ne peut indexer que ce qu'il atteint en suivant des liens connus, et beaucoup de services .onion restent introuvables précisément parce qu'ils sont conçus pour ne pas l'être.

Un autre nom revient souvent : **The Hidden Wiki**, l'un des annuaires .onion les plus connus et les plus anciens de l'histoire du dark web. Contrairement à Ahmia, il n'applique aucun filtre : il mélange sans distinction des liens vers des services légitimes et vers des contenus illégaux, et il a été plusieurs fois cloné par de fausses versions destinées à voler les données de ses visiteurs. C'est pourquoi ce n'est pas un bon point de départ : un moteur filtré ou la source directe d'un service restent des choix plus sûrs.

## Quel site sur le dark web visiter en sécurité ?

**Il n'existe pas de site officiel du dark web.** Le dark web n'a pas de propriétaire, donc celui qui se présente comme « site officiel » ou « dark web .com » utilise le nom pour attirer des visites. Il existe en revanche des sites connus qui disposent aussi d'une version .onion :

| Site | Ce qu'on y trouve |
| --- | --- |
| BBC News et Deutsche Welle | Des informations, lisibles aussi là où elles sont censurées |
| ProPublica, The Guardian, The New York Times | Journalisme et enquêtes |
| SecureDrop | Les boîtes de dépôt où les rédactions reçoivent des documents anonymes |
| Ahmia | Un moteur de recherche qui filtre les pires contenus |
| Tor Project | Programmes et guides officiels |

Pour y accéder, ouvrez le site normal avec Tor Browser. Si une version .onion existe, un bouton apparaît dans la barre d'adresse pour y passer. C'est plus sûr que de copier une adresse depuis une liste, car les fausses copies changent quelques caractères sur 56.

## Ce qu'on trouve sur le dark web

Le contenu se divise grosso modo en deux catégories. La seconde occupe beaucoup plus d'espace médiatique que la première, alors qu'elle n'est pas forcément la plus répandue :

**Usage légitime.** Plateformes de lanceurs d'alerte comme SecureDrop, utilisées par des rédactions comme le New York Times et The Guardian pour recevoir en toute sécurité des documents de sources anonymes, et **GlobaLeaks**, un framework similaire utilisé aussi dans la lutte contre la corruption ; **OnionShare**, un outil open source pour partager des fichiers de façon anonyme via le réseau Tor sans passer par un serveur tiers ; des miroirs .onion de sites qu'on veut garder accessibles même sous censure : BBC News, ProPublica et même Facebook disposent d'un service .onion pour cette raison ; des forums de militants, de dissidents politiques et de journalistes qui opèrent sous des régimes qui limitent le réseau Tor lui-même (Chine, Russie, Iran, Turquie). Une curiosité technique peu connue : tous les sites .onion ne sont pas publics de la même façon. Un service peut exiger une clé d'authentification en plus de l'adresse, restant invisible et inaccessible à quiconque ne l'a pas reçue directement de son gestionnaire.

**Usage illicite.** Des marchés qui vendent des données volées, des identifiants compromis (souvent l'aboutissement d'une campagne de phishing réussie), des malwares prêts à l'emploi, de la drogue, des armes et des biens contrefaits ; des forums de black hat où l'on achète et vend des exploits et des accès compromis. Les marchés de ce type devenus les plus connus du grand public, Silk Road et AlphaBay en tête, ont été démantelés par des opérations de police internationales, avec arrestation des administrateurs et saisie des fonds. Dream Market a pour sa part cessé son activité en 2019, dans des circonstances moins claires. Ces cas illustrent la nature instable des marchés criminels, qui peuvent cesser brusquement leur activité à la suite d'opérations des forces de l'ordre, de saisies ou de décisions de leurs propres gestionnaires. Le dark web héberge aussi des contenus et des activités d'une extrême gravité, dont du matériel lié à l'exploitation des mineurs, objet d'enquêtes et d'opérations de lutte à l'échelle internationale. Ces phénomènes dépassent l'objet de cet article et ne sont cités que pour compléter le tableau.

## Sites du dark web

**Note :** Les places de marché du dark web mentionnées dans cet article le sont uniquement à des fins d'information, de formation et de recherche en cybersécurité et en Threat Intelligence. L'objectif est de documenter l'évolution des activités criminelles en ligne, d'en analyser les risques et de sensibiliser lecteurs et professionnels aux menaces informatiques. HackITA ne promeut, ne soutient et n'encourage ni l'utilisation de ces plateformes, ni l'achat de biens et de services illégaux. Nous ne fournissons aucun lien d'accès, aucune adresse onion ni aucune indication pour effectuer des transactions.

### Places de marché du dark web surveillées en 2026

Le dark web compte de nombreuses places de marché utilisées pour des activités commerciales illégales. Certaines opèrent à l'échelle internationale, d'autres s'adressent surtout à des zones géographiques ou à des communautés linguistiques précises.

Voici quelques-unes des places de marché les plus citées dans les suivis et les analyses publiés en 2026. Leur présence ici a une finalité exclusivement documentaire et de recherche : elle ne constitue ni une recommandation, ni une évaluation de leur fiabilité, ni une invitation à les utiliser.

### Places de marché occidentales et internationales

| Place de marché | Zone et caractéristiques générales | État signalé |
| --- | --- | --- |
| **TorZon Market** | Place de marché généraliste présente à l'international. | Signalée en ligne dans les suivis de novembre 2026 ; citée par l'UNODC parmi les principaux marchés occidentaux restants. |
| **WeTheNorth** | Place de marché tournée principalement vers le Canada. | Signalée en ligne le 24 novembre 2026. |
| **Black Ops** | Place de marché généraliste, avec une part importante de produits numériques. | Signalée en ligne le 24 novembre 2026. |
| **Catharsis** | Place de marché présente dans l'écosystème international des marchés clandestins. | Signalée en ligne le 24 novembre 2026. |
| **Mars Market** | Place de marché apparue dans l'écosystème né de la fragmentation des grands marchés précédents. | Signalée en ligne le 24 novembre 2026. |
| **Vortex** | Place de marché présente dans plusieurs annuaires de suivi. | Signalée en ligne le 19 novembre 2026. |
| **Omega** | Place de marché présente dans les suivis de l'écosystème clandestin. | Signalée en ligne le 19 novembre 2026. |
| **CannaExpress (CannaEx)** | Place de marché de niche répertoriée dans les annuaires spécialisés. | Signalée en ligne le 19 novembre 2026 ; classification commerciale à vérifier. |
| **Atlas Market** | Place de marché présente dans les systèmes de suivi des plateformes clandestines. | Signalée en ligne le 24 novembre 2026 ; peu d'informations publiques. |
| **Flugsvamp 4.0** | Place de marché suédoise, documentée aussi dans le rapport du CAN, le Conseil suédois d'information sur l'alcool et les autres drogues. | Présence documentée dans un rapport de 2026 et signalement en ligne le 24 novembre 2026. |
| **DrugHub** | Place de marché associée surtout au commerce de substances illégales. | État incertain : certains suivis la signalent en ligne, d'autres la donnaient hors ligne en novembre 2026. |
| **Awazon** | Place de marché apparue en 2025 et encore citée par certains annuaires spécialisés. | Indiquée comme active par DNM Watch, mais peu documentée et sans confirmations indépendantes suffisantes. |

### Places de marché de l'écosystème russophone

Les places de marché clandestines ne se limitent pas aux plateformes occidentales. Une part très importante de l'économie criminelle du dark web repose sur des marchés principalement russophones.

Selon une analyse publiée par TRM Labs en octobre 2026, cet écosystème a représenté environ 95 % du volume économique relevé sur les marchés du darknet analysés entre janvier et septembre 2026, hors transactions en Monero.

| Place de marché | Zone et caractéristiques générales | Activité documentée |
| --- | --- | --- |
| **Kraken Market** | L'une des principales places de marché russophones, très présente dans l'économie souterraine d'Europe de l'Est. | Désignée par TRM Labs comme la plus grande place de marché du darknet en activité dans son analyse d'octobre 2026. |
| **Blacksprut** | Place de marché appartenant à l'écosystème russophone. | Environ 140 millions de dollars de volume de transactions relevés par TRM Labs entre janvier et septembre 2026. |
| **Mega Darknet Market** | Place de marché de l'écosystème russophone, apparue après la fermeture d'Hydra. | Environ 90 millions de dollars de volume de transactions relevés sur la même période. |
| **OMG!OMG!** | Place de marché associée surtout à l'écosystème russophone. | Environ 50 millions de dollars de volume de transactions relevés sur la même période. |

Les données économiques de ces dernières places de marché décrivent des transactions observées sur la période considérée. Elles ne permettent pas de vérifier en temps réel si les plateformes sont joignables.

### Volatilité et fiabilité des places de marché

La présence d'une place de marché dans les annuaires spécialisés ne garantit pas qu'elle fonctionne encore, que ses administrateurs soient authentiques ni que les échanges se poursuivent normalement.

Il faut aussi tenir compte des fermetures soudaines, des saisies et de ce qu'on appelle les *exit scams*, ces situations où les administrateurs cessent leur activité en emportant les fonds des utilisateurs.

Parmi les exemples les plus marquants de ces dernières années :

* **Abacus Market** : arrêt des activités en juillet 2025, probablement un exit scam.
* **Archetyp Market** : démantelé en juin 2025 lors d'une opération menée par la police allemande.
* **DarkMatter** : signalé comme exit scam en 2026.
* **Nexus Market** : signalé comme exit scam en septembre 2026.

Ces cas montrent à quel point cet écosystème est instable et combien les équilibres entre plateformes peuvent changer vite.

Pour les professionnels de la cybersécurité et de la Threat Intelligence, la surveillance de ces environnements peut apporter des informations utiles sur l'évolution des menaces, la circulation des données compromises et les dynamiques de la cybercriminalité organisée.

###### *Note méthodologique : les états indiqués correspondent à des observations et à des signalements disponibles à des dates précises de novembre 2026. Les informations proviennent de sources publiques de suivi et d'analyse, non d'une certification des plateformes. Aucune adresse onion, aucun miroir ni aucune instruction d'accès n'est fourni.*

## L'économie souterraine : pas seulement la drogue

L'image de marchés qui ne vendent que des substances illégales est désormais réductrice. Une part importante de la cybercriminalité moderne tourne autour d'accès et de données, non de biens physiques, et comprendre ce fonctionnement aide à comprendre pourquoi certaines attaques se déroulent en chaîne plutôt que comme l'œuvre isolée d'un seul criminel.

| Ce qui s'échange | Ce que ça signifie |
| ---------------------------- | -------------------------------------------------------------------------------- |
| Identifiants et cookies de session | Nom d'utilisateur, mots de passe et jetons de session volés via malware, phishing ou fuite de données : un cookie de session valide permet de réutiliser un accès déjà authentifié sans même connaître le mot de passe |
| Initial access | Un accès déjà obtenu à un réseau d'entreprise (VPN, RDP, compte privilégié), vendu par celui qui l'a compromis à celui qui l'exploitera plus tard : celui qui entre et celui qui attaque sont souvent des personnes différentes |
| Exploits et vulnérabilités | Code ou informations pour exploiter des failles non encore corrigées (0-day) ou déjà connues (n-day) ; la valeur varie beaucoup selon la gravité et la diffusion du logiciel touché |
| Leak sites de ransomware | Pages .onion où un groupe publie, ou menace de publier, les données volées à une entreprise qui a refusé de payer : le modèle connu sous le nom de double extorsion |

Cette séparation des rôles (qui obtient l'accès, qui l'achète, qui mène l'attaque, qui gère l'extorsion) est l'un des aspects les plus concrets de la façon dont fonctionne aujourd'hui la cybercriminalité organisée : une filière avec des spécialisations différentes, et non le travail d'un hacker isolé dans une pièce sombre.

### Dark web et Telegram

Une partie de ce commerce s'est déplacée sur **Telegram** : des canaux et des bots vendent des cartes bancaires volées, des mots de passe et des malwares à bas prix. Kaspersky a suivi plus de 800 canaux bloqués entre 2021 et 2024 et a constaté une hausse des fermetures. Les ventes de plus grande valeur restent sur les forums du dark web, où la réputation compte. Telegram n'est toutefois pas le dark web : on y accède avec une application normale et il est lié à un numéro de téléphone.

## Comment savoir si vos données se trouvent sur le dark web

Pas besoin d'entrer dans le dark web pour le savoir. Saisissez votre adresse e-mail sur **[Have I Been Pwned](/fr/articles/have-i-been-pwned/)** (`haveibeenpwned.com`), un service gratuit : il vous indique dans quelles fuites de données elle apparaît. Le **rapport sur le dark web de Google n'existe plus** : les analyses se sont arrêtées le 15 janvier 2026 et le service a fermé le 16 février.

Si vous trouvez votre adresse :

1. Changez le mot de passe de ce site et de tous ceux où vous l'aviez réutilisé.
2. Activez la double authentification, en commençant par la messagerie.
3. Fermez les sessions ouvertes sur les autres appareils : un nouveau mot de passe ne les interrompt pas toujours.
4. S'il y a des données de carte bancaire, faites opposition auprès de votre banque.

Supprimer ses données du dark web n'est pas possible, et ceux qui le promettent contre paiement ne peuvent pas le tenir. Vous pouvez seulement les rendre inutiles. Que faire après une fuite ? Le guide consacré à la fuite de données l'explique.

## Le mythe de l'anonymat total : deux choses que presque personne ne sait

Deux idées très répandues sur le dark web sont, en pratique, fausses, et les comprendre est probablement la partie la plus instructive de cet article.

**Payer en bitcoin ne signifie pas être anonyme.** Chaque transaction reste enregistrée pour toujours, en clair, sur la blockchain publique : n'importe qui peut la consulter. Des sociétés d'analyse forensique spécialisées collaborent régulièrement avec les forces de l'ordre pour reconstituer le flux de fonds entre les wallets. Le point faible apparaît presque toujours quand quelqu'un convertit les cryptomonnaies en euros ou en dollars sur une plateforme d'échange réglementée, que la loi oblige à identifier ses utilisateurs. Plusieurs affaires judiciaires importantes, Silk Road compris, ont été résolues en suivant l'argent sur la blockchain, et non en violant Tor.

**Un marché qui fonctionne normalement ne garantit rien.** Le cas le plus frappant est celui de Hansa Market : quand la police néerlandaise en prit le contrôle en juin 2017, elle ne le ferma pas. Elle le maintint actif sous couverture pendant environ un mois, au moment même où des milliers d'utilisateurs d'AlphaBay, qui venait d'être fermé (opération coordonnée sous le nom d'Operation Bayonet), s'y réfugiaient en le croyant sûr. Pendant ces semaines, la police néerlandaise enregistra les mots de passe en clair, intercepta les commandes avant que les messages ne soient chiffrés avec PGP et recueillit plus de 10 000 adresses de livraison réelles, ensuite transmises à Europol. Un site qui accepte la connexion et traite une commande normalement peut donc, à ce moment-là, être géré par ceux qui enquêtent déjà sur ses utilisateurs.

## Laboratoire : créer un site .onion de test

Pour comprendre vraiment comment ça marche, créez-en un vous-même. Il vous faut une machine Linux avec un serveur web qui ne répond qu'en local :

```bash
sudo apt install tor nginx
```

Ajoutez ces deux lignes au fichier `/etc/tor/torrc`. Elles indiquent où conserver les clés et vers quel port envoyer les visites :

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Vérifiez la configuration, redémarrez Tor et lisez l'adresse qu'il a créée :

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

Dans le même dossier se trouve la clé privée : quiconque la copie peut se faire passer pour votre site. Notez aussi que vous n'avez ouvert aucun port sur votre routeur, car Tor n'utilise que des connexions sortantes. C'est pratique pour qui publie, et c'est pourquoi un attaquant peut utiliser le même système pour conserver un accès à un réseau.

## Tor en entreprise : le reconnaître et le limiter

Les attaquants utilisent Tor pour cacher d'où ils arrivent et pour communiquer avec les ordinateurs infectés. Dans [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/), c'est la technique **T1090.003**, [proxy](/fr/articles/proxy/) à plusieurs sauts.

Celui qui **arrive** sur votre site depuis Tor peut être repéré, car les nœuds de sortie sont publics :

```bash
# Télécharge les adresses des nœuds de sortie de Tor
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Compte les visites venues de ces nœuds, adresse par adresse
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

De nombreuses tentatives de connexion depuis ces nœuds méritent un blocage sur la page de connexion. Bloquer tout le site, en revanche, exclut aussi ceux qui utilisent Tor pour leur vie privée.

Pour repérer celui qui **sort** vers Tor depuis le réseau interne, il faut chercher sur les ordinateurs : un programme `tor` ou `proxychains` que personne n'a installé, ou des connexions chiffrées continues vers de nombreuses adresses jamais vues. Sur un serveur, il n'existe presque jamais de raison valable.

## Légendes du dark web : ce qui est vrai et ce qui ne l'est pas

Depuis des années, le dark web est entouré d'histoires qui ont construit sa réputation sinistre, mais qui résistent mal à une vérification des faits.

**Les « Red Room ».** La légende la plus répandue parle de sites cachés où il serait possible d'assister en direct à des violences extrêmes en payant en cryptomonnaie. Malgré des dizaines de récits en ligne, il n'existe aucune preuve publique fiable qu'une Red Room de ce type ait jamais fonctionné comme décrit : la plupart des cas documentés se sont révélés être des arnaques, où la victime est invitée à payer un streaming qui n'existe pas, avant de recevoir de nouvelles demandes d'argent.

**Des tueurs à gages.** Plusieurs sites .onion ont, au fil du temps, affirmé proposer des meurtres sur commande. Les enquêtes menées à leur sujet n'ont jamais documenté un cas où un meurtre aurait été réellement commis par l'un de ces services : presque tous se sont révélés être des escroqueries pour soutirer de l'argent à ceux qui y croyaient. Dans certains cas, ceux qui ont tenté de les commander ont tout de même été poursuivis pour la seule tentative.

**Les « niveaux secrets » d'internet.** Une histoire très populaire sur les forums et dans les vidéos décrit le web comme divisé en niveaux toujours plus cachés et dangereux. Elle ne correspond à aucune structure technique réelle, car internet n'est pas organisé en niveaux, et ce n'était au départ qu'une creepypasta, la même catégorie de légende urbaine d'internet que les Red Room.

Le fil conducteur est toujours le même : la peur et la curiosité sont l'appât parfait pour une arnaque. Celui qui entre dans le dark web en s'attendant au pire découvre souvent que le risque réel est bien plus banal (se faire arnaquer, infecter ou identifier) et non les histoires d'horreur qui circulent en ligne.

## Est-ce légal d'aller sur le dark web ?

Oui, et il vaut la peine d'être clair, car c'est le point le plus mal compris de tout le sujet. Utiliser Tor et accéder au dark web ne constitue pas une infraction en France ni dans la plupart des pays du monde, à l'exception d'États comme la Chine, la Russie, l'Iran et la Turquie, où c'est le réseau Tor lui-même qui est limité ou interdit. Ce qui reste illicite, ce sont les activités précises éventuellement accomplies une fois sur place : acheter des biens ou des services illégaux, accéder à des contenus interdits ou les diffuser, commettre des fraudes ou des accès frauduleux à des systèmes informatiques. Ce sont exactement les mêmes infractions qui restent telles sur le reste d'internet, et non de nouvelles règles créées par le contexte. « Je suis tombé dessus par hasard » n'est pas une défense juridique valable si, une fois tombé sur un contenu illégal, on le télécharge, le conserve ou le redistribue en toute connaissance de cause.

### La police peut-elle vous retrouver ?

Oui, et généralement sans violer Tor. Les enquêtes connues exploitent les erreurs : votre adresse e-mail utilisée une fois de trop, une adresse de livraison, un paiement en bitcoin, ou encore un site géré en secret par la police, comme Hansa. Ouvrir une page .onion légale ne vous met pas en danger. Acheter, vendre ou télécharger du matériel illégal, si.

### Silk Road : le marché le plus célèbre du dark web

Silk Road est le cas qui a fait connaître le dark web à tout le monde. Ross Ulbricht l'a lancé en 2011 et y vendait surtout de la drogue, payée en bitcoins. En 2013, les autorités américaines ont fermé le site et arrêté Ulbricht dans une bibliothèque publique de Californie. En 2015, il a été condamné à la perpétuité et le 21 janvier 2025 il a reçu la grâce du président Trump. Ce qui l'a trahi, ce sont surtout les traces laissées en dehors de Tor : dans les premiers messages sur le projet, il avait utilisé une adresse e-mail avec son nom.

## Le film « Unfriended : Dark Web » dit-il la vérité ?

Non, c'est un film d'horreur de 2018 : un jeune homme prend un ordinateur portable qui n'est pas le sien et se retrouve dans le viseur d'un groupe criminel. Il utilise des noms et des peurs réels, mais les violences en direct payantes appartiennent aux légendes expliquées plus haut.

## FAQ

**Dark web et darknet, c'est quoi ?** Le darknet est le réseau, le dark web est ce qu'on y trouve, mais en France on emploie souvent les deux mots pour la même chose. C'est la partie d'internet accessible uniquement avec des logiciels spécifiques comme Tor, conçue pour garantir l'anonymat à la fois à celui qui publie et à celui qui navigue. C'est une petite partie du deep web, plus large (tout ce que les moteurs de recherche n'indexent pas).

**Quelle est la différence entre deep web et dark web ?** Le deep web regroupe tous les contenus non indexés par Google (e-mails, bases de données, intranets d'entreprise) et il est, pour l'essentiel, parfaitement légal et quotidien. Le dark web en est une partie précise, accessible uniquement avec Tor ou des logiciels similaires et conçue pour un anonymat renforcé.

**Comment accède-t-on au dark web ?** En téléchargeant Tor Browser sur le site officiel du Tor Project, la seule source sûre, puis en naviguant comme avec un navigateur classique vers les adresses .onion.

**Utiliser Tor est-il légal en France ?** Oui, avec le même cadre juridique que tout autre logiciel : utiliser Tor ne rend pas illégale une activité en soi. Ce qui peut devenir un délit, c'est le comportement adopté, pas l'outil utilisé pour l'adopter.

**Que trouve-t-on vraiment sur le dark web ?** Un mélange de services légitimes pour la vie privée et la liberté d'information (lanceurs d'alerte, miroirs de médias censurés ailleurs) et de marchés ou de forums consacrés à des activités illégales. La perception médiatique met l'accent sur la seconde catégorie plus que ne le justifie l'usage réel du réseau.

**Est-il dangereux de naviguer sur le dark web ?** Le risque principal n'est pas juridique mais pratique : des malwares distribués via les téléchargements, des arnaques sur des marchés sans aucune garantie, et l'absence totale de modération ou de contrôle qualité sur les contenus trouvés.

**Faut-il un VPN pour entrer dans le dark web ?** Non. Tor Browser seul est déjà conçu pour être sûr par défaut, et le Tor Project lui-même déconseille d'associer un VPN à moins de savoir le configurer correctement avec Tor.

**Tor masque-t-il complètement l'identité ?** Non. Il réduit énormément la traçabilité du trafic, mais une connexion à un compte personnel, des données saisies dans un formulaire ou un plugin du navigateur peuvent quand même vous identifier. L'anonymat dépend aussi du comportement, pas seulement de l'outil.

**Peut-on utiliser Tor sans entrer dans le dark web ?** Oui. La plupart de ceux qui utilisent Tor Browser s'en servent pour naviguer de façon anonyme sur le web classique, sans jamais visiter un site .onion. Tor et dark web ne sont pas synonymes.

**Google indexe-t-il le dark web ?** Non. Les sites .onion ne font pas partie du système DNS traditionnel et ne sont pas joignables par les robots des moteurs de recherche classiques : il faut des moteurs dédiés qui explorent le réseau Tor de l'intérieur.

**Les Red Room existent-elles vraiment ?** Il n'existe aucune preuve publique fiable démontrant l'existence d'une Red Room fonctionnelle telle que la décrit la légende. La plupart des cas documentés liés à ce nom se sont révélés être des arnaques à visée d'extorsion.

**Quelle est la différence entre Tor et dark web ?** Tor est le logiciel et le réseau utilisés pour atteindre le dark web de façon anonyme ; le dark web est l'ensemble des contenus et services accessibles par ce réseau. On peut utiliser Tor sans jamais toucher au dark web, mais on ne peut pas accéder au dark web sans un logiciel comme Tor.
