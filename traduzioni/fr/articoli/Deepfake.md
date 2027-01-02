---
title: "Deepfake : définition, détection et quand c'est un délit"
description: "Deepfake : définition, cas réels, comment repérer une vidéo ou une voix truquée, quand c'est un délit en France, et comment vérifier un fichier suspect."
image: /deepfake.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - deepfake
  - social engineering
  - vishing
  - intelligenza artificiale
  - truffe online
slug: deepfake
keyword: deepfake
ai_label: translated
---
Un deepfake est une image, une vidéo ou une voix créée ou modifiée avec l'intelligence artificielle pour paraître vraie : une personne réelle semble dire ou faire quelque chose qu'elle n'a jamais dit ni fait. **Si un appel vous semble douteux, raccrochez et rappelez vous-même** un numéro que vous connaissiez déjà. Si le faux vous concerne, sauvegardez les preuves avant de demander le retrait, puis portez plainte : en France, diffuser le deepfake d'une personne sans son consentement est un délit si le caractère artificiel n'est pas évident ou signalé ; s'il est à caractère sexuel, c'est un délit même signalé comme faux.

## Deepfake définition : ce que c'est et les différents types

Le mot associe *deep learning*, l'apprentissage automatique avec des réseaux de neurones à plusieurs couches, et *fake*, faux. Il se traduit à peu près par « faux généré par l'intelligence artificielle ». On le prononce à peu près « dip-fèk ». Le terme est apparu en 2017, à partir du pseudo d'un utilisateur de Reddit qui publiait des vidéos avec les visages d'actrices célèbres.

Un deepfake peut être vu comme une forme de contenu synthétique : une image faite avec l'IA n'est pas forcément un deepfake, elle le devient quand elle imite des personnes, des lieux ou des faits pour qu'on la croie authentique. Un simple faux peut aussi être une vraie photo avec une légende trompeuse ; dans le deepfake, c'est le contenu lui-même qui est fabriqué. Et ce n'est pas une hallucination de l'IA : là, le modèle se trompe tout seul, ici quelqu'un a choisi ce qu'il fallait montrer.

| Type | Ce qui change | Où le rencontrer |
| --- | --- | --- |
| Échange de visage | Le visage d'une personne sur le corps d'une autre | Fausses vidéos, visioconférences |
| Visage piloté | La bouche, les expressions et la tête suivent un autre acteur | Faux discours de responsables politiques et de journalistes |
| Voix à partir d'un texte | Un texte écrit est lu avec une voix imitée | Messages vocaux, publicités frauduleuses |
| Voix convertie | La personne qui parle est transformée en une autre voix | Appels téléphoniques |
| Personne inventée | Un visage qui n'appartient à personne | Faux profils, faux consultants |

### Quelles architectures sont à la base des deepfakes ?

Tout repose sur des réseaux de neurones profonds. On en cite le plus souvent trois :

- **Autoencodeur** : une partie du réseau résume le visage en quelques données (expression, lumière, regard), l'autre le reconstruit avec les traits d'une autre personne. C'est la méthode classique de l'échange de visage.
- **GAN**, réseaux antagonistes génératifs : un réseau crée le faux, un second tente de le démasquer, et le premier s'améliore à chaque erreur.
- **Modèles de diffusion** : ils partent du bruit et le transforment, étape par étape, en image, souvent à partir d'une description écrite.

Quelle quantité de données faut-il ? L'office allemand de la sécurité informatique (BSI) l'a montré avec une vidéo mettant en scène son président de l'époque : environ 10 minutes d'audio de qualité moyenne, tirées de vidéos publiques, ont suffi à imiter sa voix. Quelqu'un qui parle souvent en public a déjà en ligne la matière dont un escroc a besoin.

## Deepfake : exemples et cas réels

| Cas | Ce qui s'est passé | Issue |
| --- | --- | --- |
| Hong Kong, janvier 2024 | Un employé participe à une visioconférence avec le faux directeur financier du siège britannique | Virements sur cinq comptes, environ 200 millions de dollars de Hong Kong perdus |
| Hong Kong, mai 2024 | Contact sur WhatsApp, puis près de 30 minutes de vidéo avec le « patron » | Demande de près de 4 millions de dollars de Hong Kong |
| Hong Kong, août 2023 | Visages échangés pour demander des prêts en ligne avec des identités volées | Neuf arrestations |
| États-Unis, depuis avril 2025 | Messages vocaux générés par IA qui imitent de hauts responsables | Alerte publique du FBI |
| Italie, août 2026 | Deepfakes satiriques du journaliste Enrico Mentana à la télévision | Avertissement du Garante della privacy (l'autorité italienne de protection de la vie privée) |

Le premier cas contient un détail que presque personne ne raconte. Selon la police, **la visioconférence était préenregistrée** : le faux directeur ne répondait à personne, il a donné l'ordre puis a mis fin à l'appel sous un prétexte. Le reste est passé par le chat. Une seule question imprévue aurait suffi à tout faire échouer.

### Le deepfake de Giorgia Meloni

En 2024, l'affaire des fausses vidéos pornographiques au visage de Giorgia Meloni est arrivée devant le tribunal italien de Sassari. Selon l'accusation, un père et son fils les avaient publiées en 2020, avant qu'elle ne devienne présidente du Conseil des ministres italien, c'est-à-dire cheffe du gouvernement. Elle a réclamé 100 000 euros de dommages et intérêts. Les suspects ont été retrouvés en remontant jusqu'au smartphone utilisé pour les mettre en ligne : un profil anonyme ne suffit pas à disparaître.

### La satire est-elle toujours permise ?

Non. Dans l'affaire Mentana, le Garante a écrit qu'un deepfake, même satirique, doit respecter la dignité de la personne et les règles de licéité, de loyauté et de transparence en matière de vie privée.

## Deepfake detection : comment reconnaître un deepfake

La deepfake detection commence par le contexte, pas par les pixels. Qui a publié le contenu en premier ? Existe-t-il une version complète ? Des sources que vous pouvez vérifier en parlent-elles ? On vous demande de l'argent, des codes ou du silence ? Un faux parfait accompagné d'une demande absurde reste une arnaque.

### Signes dans une vidéo ou une photo

- **Bord du visage** : une ligne, un changement de couleur ou de grain de la peau, des sourcils doubles pendant quelques images.
- **Dents et yeux** flous, sans contours nets.
- **Profil** : quand la tête tourne beaucoup, le visage devient flou ou se déforme.
- **Lumières et ombres** qui ne correspondent pas à la pièce, lunettes et bijoux irréels.
- **Lèvres** en retard ou en avance sur la voix.

Regardez la vidéo en plein écran et au ralenti. Un fichier très compressé, comme ceux qui circulent sur les messageries, crée des défauts semblables même dans les vraies vidéos : un seul signe n'est pas une preuve.

### Signes dans une voix clonée

Écoutez avec des écouteurs : son métallique, ton plat, mots étrangers ou noms mal prononcés, bruits non naturels, longues pauses avant chaque réponse. Faites attention aussi à **ce que** la personne dit. Une voix qui sonne juste avec des mots que cette personne n'emploierait pas vaut plus qu'un défaut audio.

### Deepfake en live : le repérer pendant un appel vidéo

Un deepfake en temps réel ne peut pas être retouché avant de vous parvenir, donc les erreurs restent visibles. Testez-le :

1. Demandez à la personne de tourner la tête de profil, lentement, des deux côtés.
2. Demandez-lui de passer une main ou un objet devant le visage.
3. Posez une question sur un fait récent que seule la vraie personne connaît.
4. Si un doute subsiste, raccrochez et rappelez sur le numéro du répertoire.

Les trois premières étapes augmentent les chances de vous en apercevoir, sans donner de certitude. La quatrième déplace la vérification sur un canal que l'autre ne contrôle pas, et c'est elle qui décide.

Une conséquence possible du deepfake en live est justement celle-ci : la victime croit avoir déjà vérifié, parce qu'elle a « vu » la personne, et autorise un paiement ou remet un accès.

## Victime d'un deepfake : que faire tout de suite

1. **Sauvegardez les preuves.** Adresse complète de la page, nom du profil, date et heure, captures d'écran entières et, si possible, le fichier d'origine. Faites-le avant tout retrait.
2. **Ne payez pas et ne négociez pas** si l'on vous fait chanter. Conservez les messages, numéros et comptes indiqués.
3. **Signalez-le à la plateforme** en choisissant la catégorie des images intimes non consenties ou de l'usurpation d'identité. Demandez à vos proches de signaler, et non de partager « pour alerter ».
4. **Demandez à Google de retirer les résultats.** Il existe un formulaire pour les contenus sexuels falsifiés : vous devez être reconnaissable, le contenu doit être faux et diffusé sans consentement. Il faut les URL exactes. Google les retire de la recherche, pas du site qui les héberge : à celui-ci, écrivez séparément.
5. **Portez plainte** au commissariat ou à la gendarmerie, en apportant les preuves.
6. **Écrivez à celui qui publie et au site** pour demander la suppression de votre image. Gardez la demande et sa date : elles servent si vous devez vous adresser à la CNIL, l'autorité française de protection des données.

Si vous venez de faire un virement, appelez d'abord votre banque : chaque minute compte. Si l'un de vos comptes a aussi été piraté, suivez le guide pour un compte [Instagram piraté](/fr/articles/instagram-pirate/) ou [WhatsApp piraté](/fr/articles/whatsapp-pirate/).

### Si la victime est mineure

Ne téléchargez pas et ne transférez pas les images, pas même pour le montrer à l'école : notez adresses et profils et apportez tout à la police. Les contenus sexuels impliquant des mineurs ne doivent être manipulés que par les enquêteurs. Un parent peut accompagner l'enfant et demander le retrait.

### Comment conserver un fichier de façon fiable

Copiez le fichier original, pas une version transmise par message, et calculez tout de suite son empreinte. L'empreinte est un code qui change si ne serait-ce qu'un seul bit est modifié :

```bash
# Calcule l'empreinte du fichier et la sauvegarde à côté de la preuve
sha256sum suspect.mp4 | tee suspect.sha256
# Plus tard, confirme que le fichier n'a pas changé
sha256sum -c suspect.sha256
```

Notez qui a récupéré le fichier, d'où et quand. Travaillez toujours sur une copie.

## Deepfake et loi : quand est-ce un délit ?

Le deepfake peut bel et bien être un délit. En France, l'article 226-8 du code pénal punit celui qui diffuse l'image ou les propos d'une personne générés par un algorithme sans son consentement, si le caractère artificiel n'est pas évident ou signalé : jusqu'à deux ans de prison et 45 000 euros d'amende si c'est fait en ligne. Pour les deepfakes à caractère sexuel, punis même s'ils sont signalés comme faux, l'article 226-8-1 va jusqu'à trois ans et 75 000 euros en ligne.

### Ce que prévoit l'Europe

L'AI Act, le règlement européen sur l'intelligence artificielle, demande que les deepfakes soient étiquetés clairement. Depuis le 2 décembre 2026, il interdit aussi les systèmes qui génèrent des contenus sexuels ou intimes d'une personne sans consentement ou des contenus d'abus sexuels sur mineurs, y compris les applications qui « déshabillent » les personnes photographiées.

## Applications, sites et générateurs de deepfakes : ce qui est légal

Un générateur de deepfakes n'est pas illégal en soi : doublage, effets spéciaux, avatars d'entreprise et reconstitutions historiques utilisent les mêmes techniques. Dans le cadre professionnel, une application de plus en plus courante est la traduction d'une vidéo où la voix et les lèvres de la personne sont adaptées à la nouvelle langue, avec son accord. Trois choses comptent : le consentement de la personne, le but, une étiquette visible.

Ici, vous ne trouverez ni liste d'applications ni instructions pour imiter une personne réelle. Si vous devez travailler avec un visage ou une voix, demandez un consentement écrit qui précise où, pendant combien de temps et pour quel usage, et lisez ce que fait le service des fichiers que vous envoyez : un visage et une voix ne se changent pas comme un mot de passe.

### Deepfakes sur Telegram : bots, groupes et risques

Certains bots promettent de créer des nus à partir d'une photo. Ce n'est pas un jeu : celui qui diffuse ces images commet une infraction et peut être poursuivi. Ceux qui les testent confient en plus à des inconnus la photo d'une autre personne, leur propre compte et peut-être un paiement.

Si vous trouvez votre image dans un groupe, sauvegardez le lien du message, le nom du groupe et celui de la personne qui a publié, utilisez le signalement de l'application et apportez tout dans la plainte. N'entrez pas en négociation avec celui qui promet d'effacer contre paiement.

## Comment les escrocs utilisent la voix et la vidéo

Le faux n'est pas l'attaque : c'est la pièce qui rend une histoire crédible. D'abord la collecte d'informations, puis un contact, puis la voix ou la vidéo, enfin une demande urgente. C'est du phishing avec un visage par-dessus.

### Le faux patron en visioconférence

C'est l'arnaque au président, mise à jour. La séquence ci-dessous reprend le cas de Hong Kong raconté par la police :

![L'arnaque du faux patron en vidéo](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDY1NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtFc2Nyb2MgfCBFbXBsb3nDqSB8IEJhbnF1ZSZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEUtbWFpbCBkdSBmYXV4IGRpcmVjdGV1ciA6IG9ww6lyYXRpb24gY29uZmlkZW50aWVsbGUmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmVqb2ludCBsYSB2aXNpb2NvbmbDqXJlbmNlJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAyIHwgVmlkw6lvIHByw6llbnJlZ2lzdHLDqWUgOiBvcmRvbm5lIGxlcyBwYWllbWVudHMmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDIgfCBDb3VwZSBhdmVjIHVuIHByw6l0ZXh0ZSBldCBjb250aW51ZSBwYXIgbGUgY2hhdCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBBdXRvcmlzZSBsZXMgdmlyZW1lbnRzIHN1ciBjaW5xIGNvbXB0ZXMmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCBMJiN4Mjc7YXJnZW50IGFycml2ZSBzdXIgbGVzIGNvbXB0ZXMgZGVzIGNvbXBsaWNlcyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI2NTQiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjY0MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjY0MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNjQyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTAuMzk1MSIgeT0iODkiIHdpZHRoPSIyODAuNTQzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gRS1tYWlsIGR1IGZhdXggZGlyZWN0ZXVyIDo8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5vcMOpcmF0aW9uIGNvbmZpZGVudGllbGxlPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYxIiB4Mj0iMjc2IiB5Mj0iMTYxIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI0OC4yNzY1IiB5PSIxODUiIHdpZHRoPSIyODQuNzgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSZWpvaW50IGxhIHZpc2lvY29uZsOpcmVuY2U8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNCIgeDI9IjEwNS4zMzMiIHkyPSIyMzQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjYyLjMzNjMiIHk9IjI1OCIgd2lkdGg9IjI1Ni42NjEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBWaWTDqW8gcHLDqWVucmVnaXN0csOpZSA6PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+b3Jkb25uZSBsZXMgcGFpZW1lbnRzPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzMwIiB4Mj0iMjc2IiB5Mj0iMzMwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI0OC42NjE3IiB5PSIzNTQiIHdpZHRoPSIyODQuMDEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzc2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBDb3VwZSBhdmVjIHVuIHByw6l0ZXh0ZSBldDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmNvbnRpbnVlIHBhciBsZSBjaGF0PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDI2IiB4Mj0iMjc2IiB5Mj0iNDI2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMjEuNTUiIHk9IjQ1MCIgd2lkdGg9IjI5NS41NjYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDcyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBBdXRvcmlzZSBsZXMgdmlyZW1lbnRzIHN1cjwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0OTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNpbnEgY29tcHRlczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTIyIiB4Mj0iNDU0LjY2NyIgeTI9IjUyMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODguNjg5NCIgeT0iNTQ2IiB3aWR0aD0iMzgyLjYyMSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Ni4gTCdhcmdlbnQgYXJyaXZlIHN1ciBsZXMgY29tcHRlcyBkZXM8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI1OTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmNvbXBsaWNlczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjYxOCIgeDI9IjEwNS4zMzMiIHkyPSI2MTgiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkVzY3JvYzwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RW1wbG95w6k8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5CYW5xdWU8L3RleHQ+Cjwvc3ZnPgo=)

À surveiller à chaque étape : un canal inhabituel, le secret demandé à l'employé, de nouveaux comptes, aucune place pour poser des questions, le passage de la vidéo au chat. Le contrôle qui arrête tout se situe entre le quatrième et le cinquième message : **une deuxième personne rappelle le directeur sur son numéro interne**.

### Le faux proche au téléphone

La voix d'un fils ou d'un petit-fils demande de l'aide : un accident, une arrestation, un téléphone cassé. Quelques secondes d'audio suffisent, et la panique fait le reste ; souvent, l'escroc passe aussitôt le relais à un faux avocat ou à un faux policier.

1. Raccrochez, même s'ils insistent.
2. Rappelez la personne sur son numéro habituel, puis un autre proche.
3. Demandez le **mot secret** de la famille, choisi à l'avance et jamais écrit dans un chat.
4. Ne remettez ni espèces ni bijoux à quelqu'un qui passe les récupérer.

Le numéro affiché sur l'écran ne prouve rien, car il peut être falsifié. La technique de l'appel frauduleux est expliquée dans le guide sur le vishing.

### Visages célèbres, faux petits amis et reconnaissance faciale

- **Investissements** : un homme politique ou un journaliste recommande une plateforme dans une vidéo publicitaire. Cherchez la même déclaration sur ses canaux officiels.
- **Relations en ligne** : un court appel vidéo « prouve » que la personne existe. Aujourd'hui, ce n'est plus suffisant.
- **Identification à distance** : le criminel tente de passer la reconnaissance faciale pour ouvrir des comptes ou obtenir des prêts. Il peut présenter le faux à la caméra ou l'injecter dans le flux vidéo à la place de la caméra (*injection attack*).
- **Assistance informatique** : une voix connue demande de réinitialiser un mot de passe ou le second facteur. Celui qui répond doit suivre la procédure, pas la voix.

### Pourquoi le deepfake rend une attaque plus efficace

Parce qu'il s'attaque au contrôle que nous faisons sans y penser : reconnaître un visage ou une voix. Il ajoute autorité, émotion et urgence, et contourne la règle « ne faites pas confiance aux e-mails ». L'effet grandit quand le faux est cohérent avec des faits vrais, arrive par plusieurs canaux à la fois et est de mauvaise qualité : une vidéo floue « à cause de la connexion lente » cache les défauts.

## Vérifier un fichier suspect en ligne de commande

Ces contrôles indiquent **d'où vient** un fichier et s'il a été retravaillé. Aucun ne dit « c'est un deepfake ». Les tests ci-dessous ont été réalisés avec exiftool 12.76, c2patool 0.29.1 et ffmpeg 6.1.1, sur une vidéo et des images créées exprès, sans aucune personne à l'image.

```bash
# Installe exiftool et ffmpeg sur Debian, Ubuntu ou Kali
sudo apt install libimage-exiftool-perl ffmpeg
# Installe c2patool avec Rust ; sur macOS : brew install c2patool
cargo install c2patool
```

### Métadonnées : ce que dit exiftool

```bash
# Affiche toutes les métadonnées, avec le groupe d'où elles viennent
exiftool -a -G1 -s suspect.mp4
# Affiche seulement les dates, le logiciel qui a écrit le fichier et le titre
exiftool -a -G1 -s suspect.mp4 | grep -iE "date|encoder|compressor|title"
```

Regardez `Encoder` et `CompressorName` : ils indiquent quel logiciel a écrit le fichier en dernier. Dans notre test, la vidéo sortie de ffmpeg affichait ceci :

```text
[Track1]        CompressorName                  : Lavc60.31.102 libx264
[ItemList]      Encoder                         : Lavf60.16.100
```

Une vidéo présentée comme « tout droit sortie du téléphone » ne devrait pas porter cette signature. Attention toutefois : un logiciel de montage ordinaire ou un site qui recompresse les vidéos la laisse aussi. Après un nouvel encodage sans métadonnées, le titre et la date de création avaient disparu, et les dates étaient réglées sur `0000:00:00 00:00:00`.

Et la date se falsifie en une seconde :

```bash
# Sur une copie : écrit une date de création inventée
exiftool -overwrite_original "-CreateDate=2020:01:01 10:00:00" copy.mp4
# Relit la date, qui semble maintenant authentique
exiftool -s -CreateDate copy.mp4
```

C'est pourquoi les métadonnées servent à trouver des contradictions, jamais à prouver qu'un fichier est vrai.

### Content Credentials : vérifier la signature C2PA

C2PA est une norme qui rattache au fichier un historique signé : qui l'a produit, avec quel outil, quelles modifications. Le nom qu'on voit dans les applications est **Content Credentials**. Un appareil photo ou un générateur d'images qui la prend en charge peut déclarer l'origine, et si le fichier change après la signature, le contrôle s'en aperçoit.

```bash
# Résumé : indique s'il existe une signature et quels problèmes elle présente
c2patool suspect.jpg --info
# Rapport complet, avec actions, signataire et résultat des contrôles
c2patool suspect.jpg
# Cherche la déclaration « créé par un modèle d'IA »
c2patool suspect.jpg | grep digitalSourceType
```

| Ce que vous lisez | Ce que ça signifie |
| --- | --- |
| `trainedAlgorithmicMedia` | Le fichier déclare avoir été créé par un modèle d'IA |
| `signingCredential.untrusted` | La signature existe, mais le certificat ne figure pas parmi ceux de confiance |
| `assertion.dataHash.mismatch` | Le contenu a été modifié après la signature |
| `Error: No claim found` | Aucun Content Credential : ne prouve rien, ni vrai ni faux |

Les tests montrent trois pièges :

1. **« Valid » ne veut pas dire « de confiance ».** Une image signée avec un certificat de test affichait `Valid`, tandis que parmi les erreurs apparaissait `signingCredential.untrusted`. Vérifiez toujours qui a signé.
2. **La signature disparaît facilement.** Après un passage dans ffmpeg, la même image donnait `No claim found`. La norme elle-même le reconnaît, et prévoit donc des filigranes et des empreintes pour la retrouver en ligne.
3. **Signé ne veut pas dire vrai.** Les Content Credentials racontent l'histoire du fichier, ils ne garantissent pas que la scène soit réelle.

En revanche, quand nous avons modifié un seul bit de l'image signée, le contrôle a fonctionné : statut `Invalid` et `assertion.dataHash.mismatch`.

Pour comparer le certificat à la liste officielle, téléchargez-la une fois ; ensuite le programme l'utilise de lui-même :

```bash
# Télécharge la liste des certificats reconnus par le programme C2PA
c2patool init trust
# Répète la vérification avec cette liste
c2patool suspect.jpg
```

### Images, audio et copies avec ffmpeg

```bash
# Crée le dossier et extrait 5 images par seconde, pendant 2 secondes à partir de la seconde 1
mkdir -p frames
ffmpeg -ss 1 -t 2 -i suspect.mp4 -vf fps=5 frames/f_%03d.png
# Extrait la voix dans un fichier WAV à écouter au casque
ffmpeg -i suspect.mp4 -vn -ac 1 -ar 16000 voice.wav
# Dessine le spectrogramme : le graphique des fréquences dans le temps
ffmpeg -i suspect.mp4 -lavfi showspectrumpic=s=1024x512 spectrum.png
# Empreinte des seules images, sans les métadonnées
ffmpeg -v error -i suspect.mp4 -map 0:v -f md5 -
```

- Sur les **images**, examinez un par un le bord du visage, les dents et les moments où la tête tourne. Lancez ensuite une recherche inversée sur l'une des images : on retrouve souvent la vidéo originale utilisée comme base.
- Sur le **spectrogramme**, cherchez des coupures nettes entre deux phrases et des silences parfaits, typiques d'un montage. Un appel ou un message vocal coupe de toute façon les hautes fréquences ; comparez-le donc avec un autre message du même type.
- L'**empreinte des images** sert à savoir si deux fichiers contiennent la même vidéo. Dans notre test, en changeant seulement le titre, `sha256sum` donnait deux valeurs différentes tandis que celle de ffmpeg restait identique. Après une nouvelle compression, celle-ci change aussi.

## Détecteur de deepfake : quelle fiabilité ?

Un détecteur donne une probabilité, pas un verdict. Le NIST, l'institut américain des normes, a recensé les études publiées :

| Contenu | Précision annoncée dans les études | Ce qui la fait baisser |
| --- | --- | --- |
| Images | 61-70 % dans une étude de 2023, avec des générateurs jamais vus auparavant | Compression et redimensionnement |
| Vidéos | De 62 % à 99 % | Générateur nouveau, bruit ajouté exprès |
| Voix | De 50 % à plus de 90 % | Bruit de fond, langues autres que l'anglais |

Un détecteur se trompe dans les deux sens : il innocente un faux nouveau et accuse une vraie vidéo compressée. De plus, une grande part des recherches sur les voix porte sur l'anglais : un résultat sur un appel en français doit donc être pris avec encore plus de prudence.

Utilisez-le ainsi : deux outils différents, le fichier original et non une copie transférée, et le résultat comme un indice à côté de la source, du contexte et des métadonnées. Ne chargez pas sur un site inconnu des images intimes ou des réunions confidentielles. Pour décider d'un paiement, le détecteur ne sert à rien : il faut rappeler.

## Tester le personnel avec une autorisation écrite

Un test sert à contrôler la **procédure**, pas à humilier celui qui répond. Avant de commencer, il faut les signatures, comme pour tout test d'intrusion :

- autorisation de l'entreprise avec dates, numéros appelés, scénarios admis et personne qui peut tout arrêter ;
- **consentement écrit de la personne imitée**, si l'on utilise une voix ou un visage réels, avec la date à laquelle les fichiers seront supprimés ;
- accord avec les ressources humaines, le délégué à la protection des données et le service juridique sur les enregistrements et les données collectées ;
- interdits clairs : pas de maladies, de proches en danger, de licenciements, pas d'argent réel.

Dans la plupart des cas, vous n'avez à cloner personne. Un collègue qui lit le scénario ou une voix de synthèse neutre mettent à l'épreuve la même chose : face à une demande urgente, celui qui répond rappelle-t-il sur le numéro officiel ?

### Un scénario à tester, étape par étape

1. Choisissez un seul processus : changement d'IBAN, virement urgent ou réinitialisation du MFA (le second facteur d'authentification).
2. Écrivez le scénario : qui appelle, ce qu'il demande, comment répondre aux objections, quand s'arrêter.
3. Prévenez le référent, passez l'appel et arrêtez-vous **avant** l'action réelle.
4. Révélez le test aussitôt après, calmement, et montrez où se trouvait le bon contrôle.
5. Corrigez la procédure et recommencez quelques semaines plus tard avec un autre service.

```text
Caller:   This is the finance office. I need a supplier's bank details changed today.
Expected: I will call you back on the number in the company directory.
Caller:   I'm in a meeting, you can't call me.
Expected: Then the change waits. I am opening a ticket now.
Stop:     End the call if the employee is distressed or is about to act.
```

Mesurez combien de personnes ont rappelé, combien ont signalé et en combien de temps est arrivé le premier signalement. Ne publiez pas les noms : celui qui craint une sanction se taira la fois suivante. Pour la partie par e-mail, vous pouvez utiliser Gophish.

## Comment se protéger des deepfakes

### En entreprise

- **Double confirmation** pour les paiements, les changements d'IBAN et les réinitialisations d'accès : deux personnes et un rappel sur le numéro de l'annuaire interne, jamais celui écrit dans le message.
- **Aucune exception pour les dirigeants.** La direction doit dire par écrit que personne ne sera sanctionné pour avoir retardé un ordre urgent.
- **Des accès qui ne dépendent pas de la voix** : une [passkey](/fr/articles/passkey/) ou une clé physique à la place de la reconnaissance vocale.
- **Identification à distance** : détection du vivant, recherche de caméras virtuelles et d'émulateurs, demandes aléatoires comme déplacer un objet devant le visage.
- **Un canal de signalement** qui répond en quelques minutes, y compris le soir.

Dans les journaux, cherchez l'historique autour de l'appel : un domaine proche du vôtre, une invitation à une réunion venant d'un compte externe, un nouveau bénéficiaire créé peu avant un paiement, une réinitialisation du MFA suivie d'une connexion depuis un appareil jamais vu.

### En famille

Choisissez un mot secret, limitez qui peut voir vos vidéos et vocaux publics, et expliquez aux grands-parents une seule règle : on raccroche et on rappelle. Pour vos comptes, utilisez un mot de passe différent pour chaque site, avec un [gestionnaire de mots de passe](/fr/articles/gestionnaire-de-mot-de-passe/).

## Questions fréquentes

### Quel est le but principal d'un deepfake ?

Faire paraître authentique un contenu qui ne l'est pas. L'intention change tout : divertir, traduire ou faire de la satire d'un côté, escroquer, faire chanter ou manipuler l'opinion publique de l'autre.

### Qu'est-ce qui renforce l'effet manipulateur d'un deepfake ?

Le contexte, plus que la qualité technique : un fait plausible, une personne en qui vous avez confiance, une émotion forte, la précipitation et de nombreux partages en peu de temps. Un faux médiocre qui confirme ce que vous pensez déjà trompe plus qu'un faux parfait.

### Quelle caractéristique d'un deepfake peut renforcer son efficacité ?

Le réalisme du visage et de la voix réunis, combiné à la possibilité de répondre en temps réel. Si le faux a le ton juste et cite des faits vrais, celui qui écoute cesse de chercher des confirmations.

### Existe-t-il des vidéos deepfake qui peuvent être considérées comme parfaites ?

Certaines sont indiscernables à l'œil nu, surtout si elles sont courtes, compressées ou vues sur téléphone. Parfaites dans toutes les conditions, non, mais ne comptez pas sur les défauts : le BSI prévoit que la reconnaissance à l'œil deviendra de plus en plus difficile.

### Pourquoi le deepfake inquiète-t-il autant ?

Parce qu'il frappe des personnes précises avec des escroqueries et de la violence sexuelle numérique, et parce qu'il affaiblit la confiance dans les preuves. Quelqu'un qui a vraiment été filmé peut toujours répondre « c'est un deepfake ».

## Sources

- [Autorité italienne de protection des données : revenge porn et signalement](https://www.garanteprivacy.it/temi/revengeporn)
- [Commission européenne : AI Act](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
- [FBI IC3 : l'IA générative dans les fraudes](https://www.ic3.gov/PSA/2024/PSA241203)
