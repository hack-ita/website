---
title: "Gerenciador de senhas: o que é, como escolher e se é seguro"
description: "Gerenciador de senhas: o que é, como funciona, se é seguro e como escolher. Depois os ataques reais, do KeePass ao Google Chrome, e como começar hoje."
image: /password-manager.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: gerenciador-de-senhas
keyword: gerenciador de senhas
ai_label: translated
---
Um **gerenciador de senhas** (password manager) é um programa que guarda todas as suas senhas em um cofre criptografado, cria senhas novas e as preenche nos sites no seu lugar. Você lembra de uma senha só, a senha mestra, e cada conta tem uma diferente e comprida. É seguro para quase todo mundo, e é muito melhor do que reutilizar a mesma senha. Tem, porém, um ponto fraco evidente: quem pega o cofre aberto pega tudo. Aqui você vê como funciona, como escolher e onde fica o do Google. Depois, a parte que costuma faltar: como ele é atacado em um teste de penetração (pentest, um ataque simulado e autorizado) e o que muda para você.

## O que é um gerenciador de senhas e como funciona

Imagine um cofre com uma ficha para cada site: endereço, nome de usuário, senha. O cofre se chama *vault* (cofre) e é um arquivo criptografado. Ele só abre com a **senha mestra**, também chamada de *master password*.

A senha mestra não abre o cofre diretamente. Uma função de propósito lento, chamada KDF (derivação de chave), a transforma na chave que abre o cofre. Para você a espera dura um instante. Para quem testa milhões de senhas, esse instante se repete a cada tentativa.

![O que acontece quando você entra em um site](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IEdlcmVuY2lhZG9yIGRlIHNlbmhhcyB8IFNpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU2VuaGEgbWVzdHJhIG91IGltcHJlc3PDo28gZGlnaXRhbCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBDb2ZyZSBhYmVydG8gbm8gc2V1IGRpc3Bvc2l0aXZvJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEFicmUgYSBww6FnaW5hIGRlIGxvZ2luJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEVuZGVyZcOnbyBpZ3VhbDogcHJlZW5jaGUgYSBzZW5oYSZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IEVuZGVyZcOnbyBkaWZlcmVudGU6IG5lbmh1bWEgc3VnZXN0w6NvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU4MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU3MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzNy44NzYxIiB5PSIxMTQiIHdpZHRoPSIzMDUuNTgxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU2VuaGEgbWVzdHJhIG91IGltcHJlc3PDo288L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kaWdpdGFsPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3Ni4wMTA5IiB5PSIyMTAiIHdpZHRoPSIyMjkuMzEyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gQ29mcmUgYWJlcnRvIG5vIHNldTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRpc3Bvc2l0aXZvPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNTQuMTczIiB5PSIzMDYiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBYnJlIGEgcMOhZ2luYSBkZSBsb2dpbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1NSIgeDI9IjQ1NC42NjciIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxOS40MzIiIHk9IjM3OSIgd2lkdGg9IjI5OS44MDMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBFbmRlcmXDp28gaWd1YWw6IHByZWVuY2hlIGE8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zZW5oYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDUxIiB4Mj0iNDU0LjY2NyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjU0LjY3OCIgeT0iNDc1IiB3aWR0aD0iMjI5LjMxMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0OTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIEVuZGVyZcOnbyBkaWZlcmVudGU6PC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjUyMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+bmVuaHVtYSBzdWdlc3TDo288L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1NDciIHgyPSIyODQiIHkyPSI1NDciIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Wb2PDqjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+R2VyZW5jaWFkb3I8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5kZSBzZW5oYXM8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2l0ZTwvdGV4dD4KPC9zdmc+Cg==)

A última etapa vale tanto quanto a criptografia. O programa compara o endereço verdadeiro da página com o que está salvo. Se você cair numa cópia bem-feita, pode até se enganar, mas ele normalmente não sugere nada. Esse silêncio é um aviso: não copie a senha na mão.

Além de senhas, ele pode guardar [passkeys](/pt/artigos/passkey/) (chaves de acesso que substituem a senha), cartões, notas e códigos de verificação.

## Um gerenciador de senhas é seguro?

Sim, para a maioria das pessoas. O NCSC, centro britânico de segurança cibernética, recomenda o uso deles e também admite os defeitos: eles são um alvo atraente, já foram atacados com sucesso no passado e isso vai acontecer de novo.

A comparação certa não é com a perfeição, e sim com o que você faz hoje:

| Situação | Sem gerenciador de senhas | Com gerenciador de senhas |
| --- | --- | --- |
| Um site em que você tem conta é invadido | Se reutilizou a senha, testam o mesmo par em todo lugar | Você troca uma senha só |
| Você cai numa página de login falsa | Decide você, no olho | Não preenche a senha, porque o endereço é diferente |
| Um malware roda no seu computador | Rouba o que você digita e o que o navegador salva | Pode roubar tudo quando o cofre está aberto |
| Você esquece a senha | Redefine site por site | Se for a senha mestra, você corre o risco de perder o cofre |

A primeira linha é o motivo para usar. Testar senhas roubadas em outros sites se chama credential stuffing e é um dos ataques mais baratos que existem. Para saber se as suas já circulam por aí, existe o [Have I Been Pwned](/pt/artigos/have-i-been-pwned/).

A terceira linha é o limite de verdade. Nenhum gerenciador de senhas salva você de um computador que já está infectado.

### O roubo dos cofres da LastPass em 2022

É o caso para conhecer antes de escolher. Em 25 de agosto de 2022 a LastPass comunicou uma invasão no ambiente de desenvolvimento. Em 30 de novembro comunicou uma segunda, bem mais grave: os ladrões tinham levado cópias criptografadas dos cofres de alguns clientes e outros dados pessoais.

Um cofre criptografado roubado não se abre sozinho, mas pode ser atacado **sem limite de tentativas e sem que ninguém perceba**. Segundo pesquisadores citados pelo KrebsOnSecurity, muitas vítimas dos furtos de criptomoedas que vieram depois tinham três coisas em comum:

- uma senha mestra fraca;
- uma conta antiga, protegida com menos iterações (as voltas da função lenta);
- a frase de recuperação da carteira salva nas notas.

Em março de 2025 investigadores federais americanos escreveram numa petição judicial que chegaram à mesma conclusão, num roubo de 150 milhões de dólares. A LastPass respondeu que não tem provas definitivas da ligação.

A lição vale para qualquer produto: o cofre pode vazar, então **a senha mestra precisa se sustentar sozinha**.

### E se eu esquecer a senha mestra?

Depende do produto. Onde só você tem a chave, o suporte não consegue reabrir o cofre para você. Antes de começar a usá-lo, procure a opção “recuperação” e prepare o que ela oferece: código de recuperação, contato de emergência, folha impressa. Guarde tudo num lugar trancado, longe do computador.

## Gerenciador de senhas do Google: o que é e onde fica

Ele fica dentro do Chrome e do Android, e você não precisa instalar nada: o gerenciador de senhas do Google já vem nos dois. Se o Chrome perguntou “Quer salvar a senha?” e você disse que sim, já está usando.

| Onde você está | Como abrir |
| --- | --- |
| De qualquer navegador | Vá em `passwords.google.com` e entre na sua conta |
| Chrome no computador | Digite `chrome://password-manager/settings` na barra de endereços |
| Chrome no computador, pelo menu | Mais, depois **Senhas e preenchimento automático**, depois **Gerenciador de senhas do Google** |
| Android | Configurações, Google, depois a opção do gerenciador de senhas. O caminho muda conforme a marca |

Daí você vê as senhas salvas, edita, exporta e roda o **Check-up de senha**, que aponta as que apareceram em algum vazamento.

### O gerenciador de senhas do Google é seguro?

Em parte. As senhas vão criptografadas no trajeto e nos servidores. No modo normal, porém, a chave fica na sua conta Google: é o Google que a usa quando você precisa das senhas. Quem entra na sua conta pode chegar a tudo.

Duas configurações fazem diferença:

1. **Verificação em duas etapas** na conta Google, de preferência com uma passkey ou uma chave física.
2. **Criptografia no dispositivo** (on-device), nas configurações do gerenciador. A chave fica com você e o Google não consegue ler as senhas. Atenção: depois de ativada, [não tem como desfazer](https://support.google.com/accounts/answer/11350823?hl=pt-BR), e se perder a chave, pode perder também as senhas.

### PIN do gerenciador de senhas do Google: para que serve

O PIN do gerenciador de senhas do Google serve para usar passkeys em um dispositivo novo e provar que é você. Ele é pedido quando o Chrome salva a primeira passkey num computador ou num iPhone. Não é o PIN do chip (SIM) nem a senha da sua conta Google.

Se você o esqueceu, abra o Chrome em um dispositivo em que já usou o gerenciador, entre nas configurações dele e escolha **Alterar o PIN do gerenciador de senhas do Google**. Ninguém consegue dizer qual era o antigo. Se não der para recuperar o PIN em nenhum dispositivo, sobra apagar as passkeys e recriá-las depois, site por site.

## Gerenciador de senhas no iPhone, no Android e no Windows

Todo sistema já tem um. Para começar basta, desde que o celular tenha um bloqueio de tela forte.

- **iPhone, iPad e Mac**: a partir do iOS 18 e do macOS Sequoia há o app **Senhas**. Ele guarda senhas, passkeys, Wi-Fi e códigos de verificação, e os sincroniza entre os dispositivos pelo chaveiro do iCloud. Num PC você acessa com o iCloud para Windows.
- **Android**: existe o gerenciador do Google. Nos celulares Galaxy você também tem o **Samsung Pass**, que desbloqueia com dados biométricos.
- **Windows**: o gerenciador de senhas da Microsoft, o Microsoft Password Manager, fica dentro do Edge e usa sua conta Microsoft.

Se você tem um iPhone e um PC com Windows, ou usa navegadores diferentes, vale a pena um programa separado que funcione em todo lugar.

## Como escolher o melhor gerenciador de senhas para você

Não publicamos um ranking: não testamos todos os produtos, e uma lista de “melhores” sem provas seria publicidade. Existem três famílias, e a certa se reconhece rápido.

| Tipo | Exemplos | Serve se | Ponto fraco |
| --- | --- | --- | --- |
| No navegador ou no sistema | Google, Apple, Microsoft | Você quer começar já e fica em um único ecossistema | Tudo depende dessa conta |
| Separado, com cofre online | Bitwarden, 1Password, Proton Pass, Keeper, NordPass | Você usa dispositivos diferentes ou compartilha com família e colegas | O cofre fica nos servidores de uma empresa, que pode ser invadida |
| Arquivo no seu dispositivo | KeePassXC, KeePass | Você quer controle total | As cópias e a sincronização ficam por sua conta |

Depois faça estas perguntas ao site do fabricante. Se a resposta não for encontrada, já é uma informação:

1. A criptografia acontece no meu dispositivo e a empresa **não consegue** ler o cofre?
2. Os endereços dos sites e as notas também são criptografados, ou só as senhas?
3. Qual KDF usa e com quais valores? **Argon2id** ou PBKDF2 com centenas de milhares de iterações são boas respostas. As contas antigas são atualizadas?
4. Tem verificação em duas etapas com passkey ou chave física?
5. Há auditorias de segurança externas publicadas na íntegra?
6. Posso exportar tudo e ir embora?
7. Como contaram o último incidente? Datas e detalhes valem mais do que o rótulo de “seguro”.

As mesmas perguntas valem para Norton, Kaspersky, Avira e Bitdefender. Ter o gerenciador incluído no antivírus é prático, não é prova de segurança.

### Gerenciador de senhas gratuito: quais são

De graça não quer dizer pior. **KeePassXC** e **KeePass** são gratuitos e de código aberto. Os gerenciadores do Google, da Apple e da Microsoft não cobram assinatura. Vários serviços online, entre eles o **Bitwarden**, têm um plano gratuito: confira no site se ele limita o número de dispositivos.

Baixe sempre do site do fabricante ou da loja oficial, digitando o endereço. Um falso gerenciador de senhas é o jeito mais simples de entregar todas as suas senhas de uma vez.

## Como se ataca um gerenciador de senhas em um teste de penetração

Quase nunca se quebra a criptografia. Procura-se um cofre esquecido, uma senha mestra fraca ou um programa que já está aberto. Tudo o que segue é feito só em sistemas seus ou com autorização por escrito.

| O que tenho em mãos | Caminho | O que obtenho |
| --- | --- | --- |
| Só o arquivo `.kdbx` | keepass2john, depois John ou Hashcat | A senha mestra, se for fraca |
| Um dump de memória de um KeePass antigo | CVE-2023-32784 | A senha mestra, exceto o primeiro caractere |
| Acesso de escrita no perfil do usuário | Gatilhos do KeePass antes da 2.54 | Exportação em texto claro na próxima abertura |
| Uma sessão do usuário no Windows | Navegador e DPAPI | Senhas e cookies salvos no navegador |
| Só o endereço de e-mail | Phishing | Senha mestra e sessão |

No catálogo MITRE ATT&CK, isso é a técnica **T1555.005**; a dos navegadores é T1555.003.

### Encontrar os cofres do KeePass

O KeePass é o caso típico nas empresas, porque o cofre é um arquivo comum: acaba em pastas compartilhadas, backups e anexos.

```bash
# Linux ou um compartilhamento montado: cofres e arquivos-chave
find /mnt/share -type f \( -iname '*.kdbx' -o -iname '*.kdb' -o -iname '*.keyx' -o -iname '*.key' \) 2>/dev/null
```

```powershell
# Windows: cofres, arquivos-chave e configurações nas pastas dos usuários
Get-ChildItem C:\Users -Recurse -Force -Include *.kdbx,*.kdb,*.keyx,KeePass.config.xml -ErrorAction SilentlyContinue |
  Select-Object FullName, LastWriteTime
```

Olhe principalmente `KeePass.config.xml`, em `AppData\Roaming\KeePass`: ele lembra dos últimos cofres abertos e do arquivo-chave associado. Ele indica onde procurar mesmo quando o cofre está em um servidor.

Com uma conta de administrador na máquina, o NetExec faz a mesma busca à distância:

```bash
# Procure o processo KeePass.exe e os arquivos ligados a ele
nxc smb "$TARGET" -u "$USER" -p "$PASS" -M keepass_discover
```

Uma data de modificação recente significa cofre em uso. Um parado há anos pode conter senhas que nunca foram trocadas, então também deve ser verificado.

### Quebrar um arquivo do KeePass com keepass2john e Hashcat

O cofre contém o necessário para verificar uma senha. `keepass2john`, incluído na versão Jumbo do John the Ripper, extrai isso em uma linha:

```bash
# Do cofre até a linha a ser quebrada
keepass2john Vault.kdbx > vault.hash
# Se você também encontrou o arquivo-chave, adicione-o
keepass2john -k secret.keyx Vault.kdbx > vault.hash
# Primeira tentativa com uma lista de palavras
john --format=KeePass --wordlist=words.txt vault.hash
# Mostra o resultado
john --show vault.hash
```

Criamos um cofre de teste com o KeePassXC e a senha `autumn2024`. O John a encontrou logo:

```text
Loaded 1 password hash (KeePass [AES/Argon2 512/512 AVX512F])
Cost 1 (t (rounds)) is 1000000 for all loaded hashes
Cost 4 (KDF [0=Argon2d 2=Argon2id 3=AES]) is 3 for all loaded hashes
autumn2024       (Vault)
```

A linha que importa é `Cost 4`. Ela diz qual KDF protege o cofre, e dela depende a ferramenta:

| Início da linha | Formato | Hashcat |
| --- | --- | --- |
| `$keepass$*2*` | KDBX 3, KDF baseada em AES | Tipo 13400 |
| `$keepass$*4*` com Argon2 | KDBX 4 | Tipo 34300, nas versões recentes |
| `$keepass$*4*` com AES | KDBX 4 | Tipo 34301, nas versões recentes |

```bash
# KDBX 3 com uma lista; --username pula o nome colocado pelo keepass2john
hashcat -m 13400 --username vault.hash words.txt
# Palavra mais ano: tente autumn2020, autumn2021 e assim por diante
hashcat -m 13400 --username vault.hash -a 6 base.txt '202?d'
```

O segundo comando encontrou `autumn2024` a partir de um arquivo com apenas duas palavras. Uma estação do ano mais um ano não é senha mestra, mesmo com dez caracteres. Listas, regras e máscaras são explicadas no [guia do Hashcat](/pt/artigos/hashcat/).

O que pode dar errado:

- **`Salt-value exception` no Hashcat**: a 6.2.6 responde assim a um cofre KDBX 4 com Argon2. Precisa de uma versão mais recente, ou do John, que no nosso teste abriu o cofre.
- **Nenhum resultado mesmo com a senha certa**: o cofre usa arquivo-chave. Sem `-k` o nosso teste falhou; com o arquivo-chave, deu certo.
- **`john` não reconhece o formato KeePass**: você tem a versão básica da distribuição; é preciso a Jumbo.

### Ler a senha mestra da memória com CVE-2023-32784

O KeePass 2 até a 2.53.1 deixava na memória um pedaço de texto para cada caractere digitado na caixa da senha. Quem tem um dump (a cópia da memória) reconstrói a senha mestra, exceto o primeiro caractere. Funciona mesmo com o cofre bloqueado e, às vezes, depois de fechar o programa. Servem o dump do processo, `pagefile.sys`, `hiberfil.sys` ou a RAM inteira.

```powershell
# É preciso .NET; o dump do processo também pode ser criado pelo Gerenciador de Tarefas
git clone https://github.com/vdohney/keepass-password-dumper
cd keepass-password-dumper
dotnet run C:\Lab\KeePass.DMP
```

No resultado, veja os caracteres propostos para cada posição: se houver mais de um, o usuário digitou mais de uma senha. O primeiro caractere se testa à mão. Não funciona se a senha foi colada, e o KeePassXC não está envolvido, porque é outro programa. O defeito foi corrigido na versão 2.54. Para obter e ler uma imagem da RAM, há o guia do Volatility 3.

### Abusar dos gatilhos do KeePass

Os *gatilhos* são automatismos: “quando eu abrir o cofre, faça isto”. Antes da 2.54 ficavam na configuração do usuário. Quem podia escrever nesse arquivo acrescentava um gatilho que exporta tudo em texto claro na próxima abertura, sem conhecer a senha. É o caso CVE-2023-24055, que o fabricante contesta: para ele, quem já pode escrever naquele perfil já venceria de qualquer jeito.

```bash
# O caminho vem do keepass_discover; CHECK diz se já existe um gatilho malicioso
nxc smb "$TARGET" -u "$USER" -p "$PASS" -M keepass_trigger -o ACTION=CHECK KEEPASS_CONFIG_PATH="$CONFIG"
# Insere o gatilho de exportação, só se estiver previsto no escopo do trabalho
nxc smb "$TARGET" -u "$USER" -p "$PASS" -M keepass_trigger -o ACTION=ADD KEEPASS_CONFIG_PATH="$CONFIG"
# Remove o gatilho e apaga o arquivo exportado
nxc smb "$TARGET" -u "$USER" -p "$PASS" -M keepass_trigger -o ACTION=CLEAN KEEPASS_CONFIG_PATH="$CONFIG"
```

A exportação é um arquivo `export.xml` com todas as senhas da empresa em texto claro, normalmente em `C:\Users\Public`. Não deixe isso lá nem por um minuto: combine antes onde guardá-lo e feche sempre com `CLEAN`.

A partir da 2.54, os gatilhos só valem se estiverem no arquivo de configuração imposto pelo administrador. Se o usuário não pode escrever na pasta do programa, esse caminho está fechado.

### Senhas salvas no navegador e DPAPI

No Windows, os navegadores baseados em Chromium protegem as senhas com o DPAPI, o serviço do Windows que criptografa segredos com a chave do usuário. O limite está na própria lógica dele: um programa iniciado **por esse usuário** pode pedir ao Windows que os descriptografe.

```bash
# Segredos protegidos pelo DPAPI em uma máquina remota, incluindo os do navegador
nxc smb "$TARGET" -u "$USER" -p "$PASS" --dpapi
```

É preciso ter direitos de administrador local. No resultado, procure primeiro os acessos de VPN, e-mail e painéis de administração. Pela sessão do usuário, o mesmo trabalho é feito com o SharpDPAPI e o seu SharpChrome.

Desde o Chrome 127 há uma proteção extra, o **App-Bound Encryption**: um serviço com privilégios de sistema verifica qual programa pede o dado. Começou pelos cookies. Não torna o furto impossível, mas obriga o malware a conseguir privilégios altos ou a se injetar no Chrome, ou seja, a chamar atenção.

### Infostealer: o roubo mais comum

Um *infostealer* é um malware que em poucos segundos coleta senhas do navegador, cookies, carteiras e arquivos interessantes, e envia para quem o controla. Chega por meio de programas piratas, falsas atualizações e páginas que pedem para você colar um comando.

Com um gerenciador separado e **bloqueado**, ele encontra um cofre criptografado. Com o cofre aberto, ou com um keylogger que registra a senha mestra, a proteção cai. Por isso o bloqueio automático conta tanto quanto a criptografia. E cookies roubados abrem contas sem pedir nada. Depois de uma infecção, as sessões também devem ser encerradas.

### Phishing da senha mestra

Uma página copia a tela de login do serviço e pede senha mestra e código. A isca quase sempre é um alarme: “cofre invadido, verifique agora”. Com um [proxy](/pt/artigos/proxy/) como o Evilginx, o atacante repassa os dados ao site verdadeiro e fica com a sessão, mesmo quando existe o código de seis dígitos.

Num teste autorizado, mede-se quantas pessoas denunciam a mensagem, e as senhas digitadas não são guardadas. Para se proteger, a regra é uma só: a senha mestra só se digita no app ou na extensão, nunca numa página aberta por um link. Passkeys e chaves físicas barram esse ataque, porque são ligadas ao endereço verdadeiro. Os outros esquemas estão no guia de phishing.

### Clickjacking das extensões

Em 2025 o pesquisador Marek Tóth mostrou que uma página maliciosa pode deixar invisível a caixa que a extensão insere no site. Você acha que está fechando um aviso de cookies, mas na verdade confirma o preenchimento dos dados. O boletim VU#516608 do CERT/CC confirma o problema em vários produtos: recomenda atualizar o navegador e a extensão e, se necessário, limitar o preenchimento automático.

A base do ataque é a mesma do clickjacking tradicional. Aqui, porém, a caixa faz parte da página, então as defesas contra iframes não bastam.

## Como detectar um ataque a um gerenciador de senhas

O sinal útil quase sempre é o mesmo: um programa que não tem nada a ver mexe no cofre, na configuração ou no processo.

| O que procurar | Onde | Por quê |
| --- | --- | --- |
| Um processo que abre `KeePass.exe` para ler a memória | Sysmon, evento 10 | Dump ou extração da chave |
| Criação de `.kdbx`, `.dmp` ou `export.xml` em pastas incomuns | Sysmon, evento 11 | Cópia do cofre ou exportação |
| Buscas por `*.kdbx` na linha de comando | Sysmon, evento 1 | Caça aos cofres |
| Falha na descriptografia no Chrome | Log de Aplicativo, origem Chrome, evento 257 | Outro programa tenta ler os dados |
| Acesso ao cofre online a partir de um dispositivo novo | Log do serviço | Senha mestra ou sessão roubada |

```powershell
# Gatilhos que ficaram nas configurações dos usuários
Get-ChildItem C:\Users\*\AppData\Roaming\KeePass\KeePass.config.xml -ErrorAction SilentlyContinue |
  Select-String -Pattern '<Trigger>'
# Verificações que falharam na proteção do Chrome
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Chrome'; Id=257} -ErrorAction SilentlyContinue
```

O primeiro comando deveria ficar vazio. Se encontrar uma linha, confira se esse gatilho foi criado pelo usuário. O evento 257 também pode surgir de um perfil movido para outro computador: é um indício, não uma condenação.

Uma armadilha simples: coloque numa pasta compartilhada um arquivo `.kdbx` falso, com um nome crível, e ative um alerta para quem o abrir. Ninguém tem motivo para abri-lo, então quem abrir não deveria estar ali.

## Como proteger o cofre de senhas

Para você, em ordem de importância:

1. **Senha mestra longa e só sua.** Seis palavras sorteadas por um programa, não uma frase famosa.
2. **Verificação em duas etapas** na conta do gerenciador e no e-mail que o recupera.
3. **Bloqueio automático** depois de poucos minutos e ao fechar o notebook.
4. **Atualizações** do programa, da extensão e do navegador.
5. **Nada de frases de recuperação** de carteiras de criptomoedas dentro do cofre.
6. **Uma cópia de segurança** do cofre, criptografada, em um suporte desconectado.

Para uma empresa, acrescente KeePass 2.54 ou posterior em todo lugar, uma lista de extensões permitidas no navegador, usuários sem direitos de administrador e uma busca periódica por `.kdbx` nos compartilhamentos. Os gatilhos podem ser desligados para todos com o [arquivo de configuração imposto](https://keepass.info/help/kb/config_enf.html), `KeePass.config.enforced.xml`, na pasta do programa:

```xml
<?xml version="1.0" encoding="utf-8"?>
<Configuration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <Application>
    <TriggerSystem>
      <Enabled>false</Enabled>
    </TriggerSystem>
  </Application>
</Configuration>
```

Se um cofre já vazou, trocar a senha mestra **não basta**: quem tem a cópia antiga ataca com a senha antiga. É preciso trocar as senhas que ele contém, começando pelo e-mail, pelo banco e pelos órgãos públicos. O resto do trabalho está no guia de vazamento de dados.

## Como começar a usar um gerenciador de senhas, passo a passo

Você não precisa mudar tudo no primeiro dia: comece pelas contas que importam.

1. **Escolha um** pela tabela acima e baixe no site oficial.
2. **Crie a senha mestra** com seis palavras aleatórias. Anote em um papel e guarde numa gaveta segura até saber de cor.
3. **Prepare a recuperação** e ative a verificação em duas etapas.
4. **Instale o app e a extensão** no celular e no computador e configure o bloqueio automático.
5. **Importe as senhas do navegador.** O arquivo exportado (CSV) fica em texto claro: importe, depois apague e esvazie a lixeira.
6. **Troque as senhas importantes**: e-mail primeiro, depois banco, redes sociais e lojas com cartão salvo. Peça para gerá-las com 20 caracteres.
7. **Desligue o salvamento no navegador**, para não restarem dois cofres diferentes.
8. **Ajuste os outros sites** conforme for acessando.

Com o KeePassXC você também pode dar os primeiros passos pelo terminal:

```bash
# Seis palavras aleatórias para a senha mestra
keepassxc-cli diceware -W 6
# Cria o cofre e pede a senha
keepassxc-cli db-create -p Vault.kdbx
# Adiciona uma conta com senha gerada de 24 caracteres
keepassxc-cli add -u james.miller --url https://intranet.example -g -L 24 Vault.kdbx Intranet
# Mostra o tipo de proteção e o número de senhas fracas
keepassxc-cli db-info Vault.kdbx
```

No nosso teste com a versão 2.7.6, `db-create` usou a KDF baseada em AES com um milhão de iterações. Se quiser Argon2, que resiste melhor às placas de vídeo, crie o cofre pela interface e confira as configurações de criptografia.

## Perguntas frequentes sobre gerenciadores de senhas

### É melhor o navegador ou um programa separado?

O navegador serve muito bem se você o mantém atualizado, bloqueia o dispositivo e usa sempre o mesmo ecossistema. O programa separado é melhor com dispositivos diferentes, senhas para compartilhar, ou num trabalho em que o usuário do Windows é alvo, porque ele tem senha e bloqueio próprios.

### Dá para anotar as senhas em um caderno?

Dá, e é menos absurdo do que parece. Um caderno não é roubado pela internet. Ele se perde, queima, e quem entra em casa pode lê-lo, e ele não avisa se a página é falsa. É aceitável para quem não usa programa, desde que as senhas sejam diferentes e o caderno fique trancado em casa, longe do computador. Não escreva “senha do banco”: use uma pista que só você entende.

### Os códigos de verificação devem ficar no mesmo cofre?

É prático e continua muito melhor do que não tê-los. Mas quem abre o cofre tem senha e código juntos. Para e-mail, banco e o próprio gerenciador, mantenha o segundo fator fora: uma chave física ou um app separado.

## Fontes

- [NCSC: o que pensa dos gerenciadores de senhas](https://www.ncsc.gov.uk/blog-post/what-does-ncsc-think-password-managers)
- [NVD: CVE-2023-32784, senha mestra do KeePass na memória](https://nvd.nist.gov/vuln/detail/CVE-2023-32784)
- [Hashcat: tipos de hash, com o teste da HackITA em cofres inventados](https://hashcat.net/wiki/doku.php?id=example_hashes)
