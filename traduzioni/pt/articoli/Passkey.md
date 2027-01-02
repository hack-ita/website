---
title: "Passkey: o que é, como criar e como um site falso a burla"
description: Saiba o que é passkey, como criar e apagar no Google, Amazon, Microsoft e iPhone, e como um site falso tenta contorná-la. Com teste para refazer localmente.
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: passkey
ai_label: translated
---
Uma **passkey** é uma chave digital que substitui a senha. Ela fica no seu celular, no computador ou em um gerenciador de senhas, e você a usa com o mesmo gesto com que desbloqueia o aparelho: impressão digital, rosto ou PIN. Não há nada para lembrar nem para digitar em uma página, então um site falso não consegue fazer você digitá-la. Aqui você vê como criar, onde encontrar e como apagar no Google, Amazon, Microsoft, Apple e WhatsApp, e o que acontece se você perder o celular. Se você está procurando o código que fones de ouvido ou carros pedem, vá para a passkey Bluetooth: tem o mesmo nome, mas é outra coisa. Depois vem a parte ofensiva. A passkey resiste bem, então quem ataca contorna: leva você de volta para a senha, rouba a sessão já aberta ou passa pela recuperação da conta. Vamos ver como, e como fazer isso em um teste autorizado.

## O que é passkey

Quando você cria uma passkey, o dispositivo gera duas chaves ligadas entre si. A **privada** fica no dispositivo ou no seu gerenciador de senhas. A **pública** vai para o site. O site nunca recebe um segredo: se roubarem o banco de dados dele, com as chaves públicas não dá para entrar em lugar nenhum.

Um exemplo. Você abre uma loja online, toca no campo do nome de usuário, aparece a sua conta, encosta o dedo e pronto, já está dentro. Nenhuma senha e, normalmente, nenhum código por SMS.

A impressão digital e o rosto **não são enviados ao site**. Servem só para dizer ao dispositivo: “sou eu, use a chave”.

### Diferença entre senha e passkey

| Pergunta | Senha | Passkey |
| --- | --- | --- |
| Quem a conhece | Você e, de forma protegida, o site | Ninguém: a chave privada não aparece |
| Pode ser digitada em um site falso | Sim | Não, ela fica presa ao domínio verdadeiro |
| Pode ser reutilizada em outro lugar | Sim, e é o problema mais comum | Não, cada site tem a sua |
| Se invadirem o site | Precisa ser trocada | A chave pública não basta para entrar |
| Se você perder o celular | Não muda nada | Depende de onde estava salva |
| Ponto fraco | Roubo e reuso | Desbloqueio do dispositivo e recuperação da conta |

### O que é uma chave de segurança passkey?

É a passkey guardada em um lugar só, e não em um gerenciador que a espalha pelos seus aparelhos. Na prática, existem duas formas de guardá-la:

- **Sincronizada**: fica em um gerenciador, como o Senhas da Apple, o Gerenciador de senhas do Google, o Microsoft Password Manager ou o Bitwarden. Você a encontra nos outros dispositivos ligados à mesma conta.
- **Presa ao dispositivo**: fica em um lugar só, por exemplo uma chave de segurança USB ou o Windows Hello. É mais difícil de copiar, mas se você perder o objeto, perde a passkey.

Para quase todo mundo a primeira serve bem. Quem administra sistemas importantes prefere a segunda, com uma chave de reserva.

## Como funciona a passkey?

Funciona com um desafio: a cada acesso o site envia um número aleatório usado uma vez só, o dispositivo o assina e o site confere a assinatura com a chave pública. Por baixo disso está o **WebAuthn**, o padrão que permite a um site pedir uma assinatura ao navegador. O conjunto do WebAuthn com o protocolo que conversa com celulares e chaves físicas se chama FIDO2.

![O que acontece quando você entra com uma passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IE5hdmVnYWRvciB8IERpc3Bvc2l0aXZvIHwgU2l0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDQgfCBBYnJlIGEgcMOhZ2luYSBkZSBsb2dpbiZxdW90OywgJnF1b3Q7NCAmZ3Q7IDIgfCBEZXNhZmlvIGFsZWF0w7NyaW8gZSBub21lIGRvIGRvbcOtbmlvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFBlZGUgYSBjaGF2ZSBkYXF1ZWxlIGRvbcOtbmlvJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEltcHJlc3PDo28gZGlnaXRhbCwgcm9zdG8gb3UgUElOJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IERlc2FmaW8gYXNzaW5hZG8mcXVvdDssICZxdW90OzIgJmd0OyA0IHwgQXNzaW5hdHVyYSBlIGVuZGVyZcOnbyByZWFsIGRhIHDDoWdpbmEmcXVvdDssICZxdW90OzQgJmd0OyAxIHwgQXNzaW5hdHVyYSB2w6FsaWRhOiB2b2PDqiBlc3TDoSBkZW50cm8mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI3MjAiIGhlaWdodD0iNjM1IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iNzUiIHgyPSI5OSIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyNzMiIHkxPSI3NSIgeDI9IjI3MyIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NDciIHkxPSI3NSIgeDI9IjQ0NyIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI2MjEiIHkxPSI3NSIgeDI9IjYyMSIgeTI9IjYyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjIzNC4xNzMiIHk9Ijg5IiB3aWR0aD0iMjUxLjY1MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQWJyZSBhIHDDoWdpbmEgZGUgbG9naW48L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTM4IiB4Mj0iNjE3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTUuMzA0IiB5PSIxNjIiIHdpZHRoPSIzODMuMzkyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBEZXNhZmlvIGFsZWF0w7NyaW8gZSBub21lIGRvIGRvbcOtbmlvPC90ZXh0PgogIDxsaW5lIHgxPSI2MjEiIHkxPSIyMTEiIHgyPSIyNzciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzNy40NDgiIHk9IjIzNSIgd2lkdGg9IjI0NS4xMDUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFBlZGUgYSBjaGF2ZSBkYXF1ZWxlPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kb23DrW5pbzwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMzA3IiB4Mj0iNDQzIiB5Mj0iMzA3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDYuNzI3IiB5PSIzMzEiIHdpZHRoPSIzMzIuNTQ1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBJbXByZXNzw6NvIGRpZ2l0YWwsIHJvc3RvIG91IFBJTjwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIzODAiIHgyPSI0NDMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1OS4wMTkiIHk9IjQwNCIgd2lkdGg9IjIwMS45NjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI0MjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIERlc2FmaW8gYXNzaW5hZG88L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjQ1MyIgeDI9IjI3NyIgeTI9IjQ1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUwLjY4MiIgeT0iNDc3IiB3aWR0aD0iMzkyLjYzNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI0NDciIHk9IjQ5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gQXNzaW5hdHVyYSBlIGVuZGVyZcOnbyByZWFsIGRhIHDDoWdpbmE8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjUyNiIgeDI9IjYxNyIgeTI9IjUyNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTc0LjA4MiIgeT0iNTUwIiB3aWR0aD0iMzcxLjgzNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjU3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ny4gQXNzaW5hdHVyYSB2w6FsaWRhOiB2b2PDqiBlc3TDoSBkZW50cm88L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjU5OSIgeDI9IjEwMyIgeTI9IjU5OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm9jw6o8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OYXZlZ2Fkb3I8L3RleHQ+CiAgPHJlY3QgeD0iMzY4IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EaXNwb3NpdGl2bzwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Dois detalhes fazem diferença. O navegador escreve nos dados assinados **o endereço real** da página. E um desafio já usado não vale mais, então gravar o tráfego e repeti-lo não adianta.

## Gerador de passkey: existe um?

Não, você não precisa de um gerador de passkey. A passkey é criada **pelo seu dispositivo** no momento em que o site a propõe, e já é aleatória e diferente para cada conta. Você não a vê, não copia e não escolhe.

Um site que promete “gerar uma passkey” para colar em outro lugar está falando de outra coisa:

- uma **senha aleatória**: nesse caso use o gerador de um [gerenciador de senhas](/pt/artigos/gerenciador-de-senhas/);
- um código para **Bluetooth** ou para uma rede Wi-Fi;
- uma página de teste para desenvolvedores, útil só para eles.

Se uma página pedir que você digite sua passkey, feche. Uma passkey de verdade não se digita.

## Passkey do Google: como criar, encontrar e apagar

Nos menus do Google e da Microsoft, a passkey aparece como “chave de acesso”; nos da Apple, como “chave-senha”. Você precisa de pelo menos Windows 10, macOS Ventura, Android 9 ou iOS 16, um navegador atualizado e o bloqueio de tela ativado. Crie a passkey **só em um dispositivo seu**: quem conseguir desbloqueá-lo pode entrar na sua conta Google, mesmo que você tenha saído.

### Como criar uma passkey do Google?

Na própria conta Google, no menu de segurança, em poucos passos:

1. Abra `myaccount.google.com/signinoptions/passkeys` e entre na sua conta.
2. Toque em **Criar uma chave de acesso**. Para salvá-la em uma chave física, escolha **Usar outro dispositivo**.
3. Desbloqueie o dispositivo com impressão digital, rosto ou PIN.
4. Repita em um segundo dispositivo, para ter uma reserva.

Se não funcionar logo de cara, não quer dizer necessariamente um erro: o Google avisa que uma passkey nova pode levar até 7 dias para valer no acesso. Na navegação anônima talvez você não consiga criá-la.

### Como acessar a passkey do Google?

Você encontra em duas listas diferentes, e é aí que muita gente se confunde.

- **A passkey da sua conta Google** fica na página indicada acima: Conta Google, **Segurança e login**, **Chaves de acesso e de segurança**.
- **As passkeys de outros sites** salvas no Google ficam no **Gerenciador de senhas do Google**: no Chrome, abra o menu e depois **Senhas e preenchimento automático**.

A página mostra o nome da passkey, nunca a chave. Isso é o correto.

### Como tirar a passkey do Google?

Remova pela própria conta Google, na seção de segurança.

1. Abra a Conta Google e toque em **Segurança e login**.
2. Na seção “Como você faz login no Google”, toque em **Chaves de acesso e de segurança**.
3. Escolha a passkey e toque em **Remover**.

Quer mantê-la, mas entrar antes com a senha? Nessa mesma seção desative **Pular a etapa de senha quando possível**. O guia oficial é a página do Google sobre as [passkeys da conta](https://support.google.com/accounts/answer/13548313?hl=pt-BR).

O Chrome também pode criar passkeys sozinho quando você entra em um site com senha salva. Isso se desativa nas configurações do Gerenciador de senhas, na opção **Criar automaticamente uma chave de acesso para fazer login mais rápido**.

### Entrar em um computador com a passkey do celular

Digite o nome de usuário, escolha **Tentar de outro jeito** e depois a passkey. No computador aparece um código QR: aponte a câmera do celular para ele e confirme com impressão digital ou PIN. O **Bluetooth precisa estar ligado** nos dois, porque serve para confirmar que estão perto um do outro. A passkey não é copiada para o computador.

## Passkey Bluetooth: onde fica o código

A passkey Bluetooth é o **código de emparelhamento** entre dois dispositivos, por exemplo celular e carro. Não tem nada a ver com as passkeys dos sites e não abre nenhuma conta.

- **Código na tela**: é um número de seis dígitos, de 000000 a 999999, criado naquele momento. Digite-o no outro aparelho ou confirme se é igual nos dois.
- **Sem tela** (fones, caixas de som, acessórios antigos): se pedir um código, procure no manual. Se não achar, o [Google sugere](https://support.google.com/android/answer/9075925?hl=pt-BR) testar os mais comuns, 0000 e 1234.
- **Carro**: inicie o emparelhamento pelo menu do celular do carro e olhe a tela. O código aparece lá ou no celular.

Se pedirem um código Bluetooth e **você não está emparelhando nada**, recuse: o pedido pode vir do dispositivo de outra pessoa.

## Criar e apagar uma passkey na Amazon, Microsoft, iPhone e WhatsApp

A regra vale em todo lugar: a passkey se apaga em **dois lugares**. No site, para deixar de valer. No gerenciador onde ela está salva, para o dispositivo parar de propô-la. Se você só tirar do celular, o site continua aceitando-a a partir de outro dispositivo sincronizado.

### Passkey Amazon

- **Criar**: Sua conta, **Login e segurança**, depois **Configurar** ao lado de Passkey.
- **Apagar**: na mesma página, abra **Passkey**, toque no ícone da lixeira e confirme. Depois remova também do gerenciador.
- **Bom saber**: a Amazon permite uma por gerenciador de passkeys. Na Amazon de outro país pode ser preciso outra. A senha continua funcionando.

### Passkey Microsoft, Outlook e Windows

- **Criar**: abra `account.live.com/proofs/manage`, escolha adicionar uma nova forma de entrar, depois rosto, impressão digital, PIN ou chave de segurança. Vale também para o Outlook, porque a conta é a mesma.
- **Escolher onde salvar**: gerenciador de senhas, celular, chave física ou Windows Hello. Com o **Windows Hello ela fica só naquele computador** e não se recupera se você perder o aparelho ou reinstalar o sistema.
- **Ver as do Windows 11**: Configurações, **Contas**, **Chaves de acesso**.
- **Contas de trabalho ou escola**: `mysignins.microsoft.com/security-info`, se a organização permitir.

### Passkey Apple no iPhone

- **Ativar**: é preciso ativar as Chaves do iCloud e a autenticação em dois fatores. Não existe uma chave “passkey” para ligar.
- **Criar**: entre no site ou no app, abra as configurações da conta e, quando ele propuser salvar uma passkey, toque em **Continuar**.
- **Encontrar**: app **Senhas**, item **Chaves-senha**.
- **Apagar**: app Senhas, **Chaves-senha**, escolha a conta, **Editar**, **Apagar**, **Apagar Chave-senha**.

### Passkey WhatsApp

O WhatsApp usa passkeys para duas coisas diferentes.

- **Entrar na sua conta**: procure “passkey” nas configurações do app. Se a opção aparecer, é dali que você a cria e gerencia. Nomes e localização podem mudar conforme a versão.
- **Proteger o backup das conversas**: Configurações, **Conversas**, **Backup de conversas**, **Backup criptografado de ponta a ponta**. Foi anunciado em 30 de outubro de 2025 e substitui a senha ou a chave de 64 dígitos.

A passkey **não impede** que alguém convença você a conectar um dispositivo dele à sua conta com um QR. Se isso já aconteceu, siga o guia sobre [WhatsApp invadido](/pt/artigos/whatsapp-clonado/).

### Passkey Facebook, Android e Samsung

No **Facebook** a passkey se cria e se gerencia na Central de Contas, e vale também para o Messenger. No **Android** as passkeys geralmente vão para o Gerenciador de senhas do Google; nos celulares **Samsung** o gerenciador pode ser o Samsung Pass. Veja o nome que aparece na janela de salvamento: é ali que você vai encontrá-la.

## Mover uma passkey para um celular novo

Não se copia um arquivo. Você tem três caminhos:

1. **Mesmo ecossistema**: entre no celular novo com a mesma conta Apple ou Google. As passkeys sincronizadas chegam sozinhas. O Google pode pedir o PIN do Gerenciador de senhas ou o bloqueio de tela do Android antigo.
2. **De iPhone para Android ou o contrário**: entre no site com a passkey antiga, usando o QR, e **crie uma nova** no celular novo. Funciona entre marcas diferentes.
3. **Transferência entre gerenciadores**: existe um padrão da FIDO Alliance para passar passkeys e senhas de um gerenciador para outro de forma protegida. Só funciona se os dois gerenciadores tiverem adotado.

Só apague os dados do celular antigo **depois** de testar o acesso pelo novo.

## Perdi o celular com as passkeys: o que fazer

Quem achar precisa desbloqueá-lo antes, então um PIN longo conta mais do que antes. Faça assim:

1. **Bloqueie ou apague o celular** de outro aparelho, com o app Buscar da Apple ou o Localizador do Google.
2. **Entre na conta principal** em um dispositivo que você ainda tem, ou com senha e segundo fator.
3. **Remova a passkey do celular perdido** no Google, na Microsoft, na Amazon e nos outros sites importantes.
4. **Recupere as outras** conectando o celular novo ao mesmo gerenciador.

Com as Chaves do iCloud, a recuperação pede conta e senha Apple, um SMS para o seu número e o código do dispositivo. As tentativas são no máximo dez: depois disso, a cópia é destruída.

Se a passkey estava só naquele dispositivo, não tem como recuperar. Você entra com outro método e cria uma nova. Por isso, para as contas importantes, vale ter **duas em lugares diferentes**.

## Por que o phishing não funciona contra uma passkey

Cada passkey pertence a um nome de domínio, chamado **RP ID** (o identificador do site). Quem confere isso com a página aberta é o navegador, não você. Um endereço parecido com o verdadeiro engana uma pessoa, mas para o navegador é outro nome, e pronto.

![Uma página falsa tenta usar a passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw610aW1hIHwgTmF2ZWdhZG9yIHwgU2l0ZSBmYWxzbyB8IFNpdGUgdmVyZGFkZWlybyZxdW90OywgJnF1b3Q7ISAzICZndDsgNCB8IEFicmUgdW0gbG9naW4gZSByZWNlYmUgdW0gZGVzYWZpbyB2ZXJkYWRlaXJvJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAyIHwgUGVkZSB1bWEgYXNzaW5hdHVyYSBwYXJhIG8gc2l0ZSB2ZXJkYWRlaXJvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFJlY3VzYTogbyBkb23DrW5pbyBuw6NvIGNvcnJlc3BvbmRlJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgTW9zdHJhIHVtIGVycm8gZSBwcm9ww7VlIGEgc2VuaGEmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI3MjAiIGhlaWdodD0iNDg3IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTAwIiB4Mj0iOTkiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjczIiB5MT0iMTAwIiB4Mj0iMjczIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjEwMCIgeDI9IjQ0NyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI2MjEiIHkxPSIxMDAiIHgyPSI2MjEiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzODYuMjE3IiB5PSIxMTQiIHdpZHRoPSIyOTUuNTY2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjUzNCIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4xLiBBYnJlIHVtIGxvZ2luIGUgcmVjZWJlIHVtPC90ZXh0PgogIDx0ZXh0IHg9IjUzNCIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5kZXNhZmlvIHZlcmRhZGVpcm88L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjE4NiIgeDI9IjYxNyIgeTI9IjE4NiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjE1LjQ5MSIgeT0iMjEwIiB3aWR0aD0iMjg5LjAxOCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUGVkZSB1bWEgYXNzaW5hdHVyYSBwYXJhPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5vIHNpdGUgdmVyZGFkZWlybzwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjgyIiB4Mj0iMjc3IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMzEuNjciIHk9IjMwNiIgd2lkdGg9IjI1Ni42NjEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFJlY3VzYTogbyBkb23DrW5pbyBuw6NvPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMzUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jb3JyZXNwb25kZTwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMzc4IiB4Mj0iNDQzIiB5Mj0iMzc4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5NC40MDEiIHk9IjQwMiIgd2lkdGg9IjM1Ny4xOTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIE1vc3RyYSB1bSBlcnJvIGUgcHJvcMO1ZSBhIHNlbmhhPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0NTEiIHgyPSIxMDMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ww610aW1hPC90ZXh0PgogIDxyZWN0IHg9IjE5NCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5hdmVnYWRvcjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TaXRlIGZhbHNvPC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2l0ZTwvdGV4dD4KICA8dGV4dCB4PSI2MjEiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnZlcmRhZGVpcm88L3RleHQ+Cjwvc3ZnPgo=)

Por isso também cai o phishing em tempo real, aquele em que um proxy como o Evilginx fica no meio e encaminha tudo para o site verdadeiro. Senha e códigos passam, a assinatura não. Mas veja a última linha do diagrama: o ataque não acaba aí, muda de porta de entrada.

## Passkey invadida: como entrar mesmo assim em uma conta

Quase ninguém ataca a criptografia. Ataca-se o que fica em volta dela. Estes são os caminhos que você precisa conhecer e incluir em um teste de account takeover.

| Caminho | O que o atacante precisa | O que o para |
| --- | --- | --- |
| Volta para senha ou SMS | Um método fraco ainda ativo | Remover esse método |
| Cookie de sessão | Malware ou uma falha no site | Sessões curtas e presas ao dispositivo |
| Extensão maliciosa | Uma extensão com acesso às páginas | Lista de extensões permitidas |
| Código do dispositivo | Que você digite um código em uma página verdadeira | Bloquear esse fluxo |
| Recuperação da conta | E-mail, chip ou suporte ao cliente | Recuperação tão forte quanto o acesso |
| Passkey adicionada às escondidas | Uma sessão já aberta | Nova verificação antes de adicionar |

### Downgrade: levar você de volta para a senha ou o SMS

É o caminho mais direto. A página falsa diz que a passkey “não está disponível” e oferece outro método. Se você escolhe senha e código, o proxy pega os dois junto com o cookie.

A Proofpoint mostrou isso em agosto de 2025 contra o Microsoft Entra ID. O proxy se declarava um navegador que, para esse serviço, não suporta FIDO, como o Safari no Windows, e a página de login propunha os métodos fracos. Os pesquisadores esclareciam que **não tinham visto isso sendo usado** em ataques reais até aquele momento.

Como testar, em uma conta de teste com passkey e código por app ambos ativos:

1. Abra o login com o navegador normal e anote os métodos oferecidos.
2. No [Burp Suite](/pt/artigos/burp-suite/) adicione uma regra que substitui o cabeçalho `User-Agent` pelo de um navegador não suportado.
3. Repita e compare. Se a passkey some e aparece um código, o recurso de contingência existe.
4. Conclua o login com o método fraco. A prova é a sessão obtida **sem passkey**, não a tela.
5. Cancele o pedido da passkey e veja o que o site propõe: muitas vezes isso basta.

### Roubo do cookie de sessão

A passkey protege o momento do login. Depois disso, o site reconhece você por um **cookie** (um pequeno arquivo que diz “este navegador já entrou”). Quem copiá-lo entra sem impressão digital e sem passkey.

Ele é roubado por programas que esvaziam navegadores, ou por uma falha da página. No teste, abra uma sessão com a passkey, copie o cookie para um segundo navegador e verifique se ele funciona. Depois saia do primeiro e tente de novo: se o segundo continuar logado, a saída não encerrou a sessão no servidor. Técnicas e payloads estão em session hijacking.

### Extensões maliciosas do navegador

Uma extensão que consegue ler e modificar as páginas trabalha **dentro do site verdadeiro**, onde o domínio está certo. Ela pode substituir as funções que a página usa para pedir a passkey, mostrar um erro falso e empurrar você para a senha, ou agir na sessão já aberta.

O Chrome também tem uma permissão dedicada, `webAuthenticationProxy`, criada para programas de área de trabalho remota: a extensão que a usa recebe os pedidos WebAuthn no lugar do navegador. Em uma verificação corporativa, é um dos primeiros itens a procurar:

```bash
# Procura as extensões do Chrome que pedem a permissão de passkeys (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Um resultado não é prova de malware: pode ser uma ferramenta de assistência remota. Compare com a lista das aprovadas.

### Phishing do código do dispositivo

Aqui a passkey **funciona e é usada de verdade**, mas em nome de outra pessoa. Quem ataca inicia um login pensado para TVs e terminais, recebe um código e te manda com um pretexto: uma reunião, um documento. Você abre a página autêntica da Microsoft, digita o código e confirma com a passkey. Os tokens (as chaves temporárias da sessão) vão para ele.

A Microsoft descreveu uma campanha assim, ativa desde agosto de 2024, atribuída ao grupo Storm-2372, com convites falsos para reuniões no Teams. O domínio é verdadeiro, então o controle do navegador não ajuda. Regra simples: **nunca digite um código que outra pessoa mandou para você**. As outras iscas estão no guia sobre phishing.

### Recuperação da conta e suporte

Uma conta vale o mesmo que a sua recuperação mais fraca. Se “não tenho mais a passkey” leva a um SMS, quem conseguir seu número com uma troca de chip entra por ali. Se leva a um e-mail, ataca-se esse e-mail. Em empresa, liga-se para o suporte fingindo ser um colega que trocou de celular.

No teste, percorra cada “não consigo entrar” e anote qual prova ele pede. Os casos clássicos estão em password reset attack.

### Adicionar uma passkey do atacante

Quem tem uma sessão aberta tenta registrar **a própria** passkey. Daí em diante, a troca da senha não o expulsa. Pontos a verificar: o site pede uma nova verificação antes de adicionar? Envia um aviso? Mostra na lista com data e nome?

### O código QR e a proximidade

O login com QR confere via Bluetooth se o celular e o computador estão perto um do outro, então um QR enviado por e-mail de longe não basta. Uma falha, CVE-2024-9956, permitia que uma página aberta no celular iniciasse esse pedido com um único toque, se o dispositivo de quem ataca estivesse no alcance do Bluetooth. O Chrome, o Safari e o Firefox para celular corrigiram. Outros golpes com QR estão no guia sobre quishing.

## Testar passkeys com um autenticador virtual

Não precisa de impressão digital nem de chave USB. O Chrome tem um **autenticador virtual**, isto é, um dispositivo falso que cria e assina passkeys de teste. Use-o só em sites seus ou incluídos em um escopo de teste por escrito.

### No navegador, com o DevTools

1. Abra as ferramentas do desenvolvedor, menu **More tools**, depois **WebAuthn**.
2. Marque **Enable virtual authenticator environment**.
3. Adicione um autenticador: protocolo `ctap2`, transporte `internal`, com chaves residentes e verificação do usuário.
4. Registre uma passkey no site. Ela aparece na tabela, com o contador de assinaturas.

Daí você também pode exportar a credencial e apagá-la para testar o caminho “perdi o dispositivo”.

### Ver o que o site realmente pede

Cole isto no console antes de entrar. Ele mostra as opções pedidas pelo site e os bits da resposta:

```javascript
// Envolve a função original e registra a requisição e a resposta
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** vale 1 se alguém estava presente. **UV** vale 1 se a impressão digital ou o PIN foram verificados. **BE** e **BS** indicam se a passkey pode ser sincronizada e se de fato está.
- Com um autenticador sem verificação do usuário, no nosso teste `preferred` respondeu `UP: 1 | UV: 0`, enquanto `required` foi recusado pelo navegador.
- Se o site apresenta a passkey como acesso de dois fatores mas aceita UV em 0, você achou um problema: basta a posse do dispositivo.

O mesmo teste mostra o risco das extensões: poucas linhas dentro da página enxergam e podem alterar cada pedido.

### Testar o site falso localmente

Este script cria uma passkey em um site de teste e depois a pede de um site com outro nome. Você precisa de:

- **Node.js** e **Python 3**;
- **Google Chrome**: o script o procura em `/usr/bin/google-chrome`, altere o caminho se o seu estiver em outro lugar;
- um **usuário comum**: não o inicie como root.

Prepare uma pasta vazia:

```bash
# Instala a biblioteca que controla o Chrome
npm install playwright-core
# Serve a pasta atual na porta 8000, só neste computador
python3 -m http.server 8000 --bind 127.0.0.1
```

Salve o código em `passkey-lab.js` e inicie-o de outro terminal com `node passkey-lab.js`. Os nomes que terminam em `.localhost` apontam para o seu computador.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Ativa o autenticador virtual: sem impressão digital real, sem chave física
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Pede ao navegador uma assinatura para o domínio indicado
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Site verdadeiro: cria a passkey, ML-DSA-44 primeiro e P-384 como reserva
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Site falso: primeiro pede a passkey do site verdadeiro, depois uma para o próprio nome
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Este é o resultado com o Chrome 158 e o playwright-core 1.66.1. O desafio muda a cada execução:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Site verdadeiro**: a assinatura contém `origin`, o endereço escrito pelo navegador.
- **Site falso que pede o nome verdadeiro**: recusa imediata, antes mesmo de procurar a chave.
- **Site falso que pede o próprio nome**: nenhuma passkey corresponde.

O erro também cita `.well-known/webauthn`. É o arquivo com o qual uma empresa autoriza outros domínios dela a usar a mesma passkey. No teste, leia-o no alvo: um domínio esquecido ou expirado nessa lista **anula a proteção**.

### O que o servidor precisa verificar

O navegador faz metade do trabalho. A outra metade é do servidor, e é ali que aparecem os erros. Repita o pedido de login no Burp e mude um elemento de cada vez:

| Teste | Resposta correta | Se aceitar |
| --- | --- | --- |
| Reenviar a mesma resposta duas vezes | Recusa, o desafio já foi usado | Entra-se repetindo um pedido gravado |
| Usar um desafio de outra sessão | Recusa | O desafio não está ligado a quem acessa |
| Resposta obtida de outra origem | Recusa | Cai a defesa contra phishing |
| Verificação do usuário ausente | Recusa, se for exigida | O segundo fator não existe |
| Identificador de passkey de outra conta | Recusa | Possível acesso à conta errada |
| Adicionar passkey com sessão antiga | Nova verificação | Um cookie roubado vira acesso estável |
| Usar passkey recém-apagada | Recusa | A remoção é só visual |

Alterar `origin` no texto quebra a assinatura, então uma recusa nesse caso não diz qual controle disparou. Para testar de verdade a origem, é preciso uma resposta assinada em outro endereço, em laboratório.

## Passkey e P-256: o que muda em 2027

Muitas passkeys de hoje usam uma assinatura em curva elíptica chamada **P-256** (no código ES256, número -7). Em 30 de dezembro de 2026 o NIST, o órgão americano de padrões, a colocou entre os algoritmos **a abandonar**, junto com o Ed25519. Recomenda migrar logo e não a aceitará mais depois de 31 de dezembro de 2027, salvo para verificar assinaturas já existentes. Essas datas valem para quem precisa seguir os padrões americanos: para os demais são uma indicação forte, não um bloqueio. A [tabela do NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) ainda admite P-256 dentro de uma assinatura dupla, ao lado de um algoritmo aprovado. As novas datas vêm do avanço dos computadores quânticos e de pesquisas recentes sobre criptografia.

**Se você usa passkeys**, continue: elas continuam muito melhores do que uma senha. O algoritmo é escolhido na criação, então uma passkey antiga não se atualiza sozinha. Quando um site propuser criar uma nova, aceite, teste o acesso e depois apague a anterior.

**Se você administra um site**:

1. Registre o algoritmo de cada passkey salva, com `getPublicKeyAlgorithm()`.
2. Coloque em primeiro lugar o ML-DSA, a assinatura resistente a computadores quânticos (-48, -49, -50), depois ES384 (-35).
3. Tire P-256 e Ed25519 dos novos registros assim que os usuários tiverem uma alternativa testada. A OWASP indica 30 de junho de 2027.
4. Faça o usuário registrar a substituta antes de revogar a antiga.

Atenção à compatibilidade: há chaves físicas que só conhecem ES256 e que, com uma lista sem esse valor, não se registram. Em nosso teste, o autenticador virtual do Chrome 158 aceitou o ML-DSA-44 e recusou o ES384 quando era o único.

## Como perceber que alguém está contornando a passkey

Os eventos úteis não são erros de assinatura. São mudanças de hábito:

- uma conta que sempre usa a passkey entra com senha e SMS;
- uma **passkey nova** adicionada logo após um acesso de um lugar ou dispositivo incomum;
- um acesso com código do dispositivo feito por quem não usa TVs, terminais ou salas de reunião;
- a mesma sessão usada a partir de duas redes ou dois navegadores diferentes;
- uma recuperação de conta seguida da remoção das passkeys existentes;
- um contador de assinaturas que volta para trás: pode indicar uma cópia, mas com passkeys sincronizadas acontece também sem ataque.

## Como proteger uma conta com passkey

### Para você

1. **Crie duas passkeys** em lugares diferentes para e-mail, banco e gerenciador de senhas.
2. **Tire os métodos fracos** que o site deixa você remover, começando pelos SMS. A passkey adicionada ao lado de uma senha fraca não a apaga.
3. **Proteja a conta que sincroniza** (Apple, Google, Microsoft ou o gerenciador) e use um código de desbloqueio longo.
4. **Se a passkey não aparecer, pare.** Confira o endereço antes de escolher a senha, porque pode ser uma página falsa.
5. **Mantenha poucas extensões** e não digite códigos recebidos de outras pessoas.
6. **Confira de vez em quando a lista** de passkeys e sessões abertas.

### Para um site ou uma empresa

- **Nada de recurso silencioso**: se a passkey falhar, não ofereça sozinho um método mais fraco.
- **No Microsoft Entra ID**, imponha com o acesso condicional a força de autenticação “Phishing-resistant MFA” para administradores e dados sensíveis. Assim o truque do navegador não suportado termina em um bloqueio.
- **Bloqueie o código do dispositivo**: nas condições da política, abra **Authentication Flows**, escolha **Device code flow** e depois **Block access**. Comece no modo apenas de relatório para ver quem o usa.
- **Peça uma nova verificação** antes de adicionar ou remover uma passkey, e avise o usuário por um canal já conhecido.
- **Encurte as sessões** e revogue as abertas depois de uma recuperação. No Chrome, as Device Bound Session Credentials prendem a sessão a uma chave do dispositivo, para que o cookie copiado expire logo.
- **Use uma biblioteca mantida** para WebAuthn e um RP ID restrito: um subdomínio comprometido dentro desse nome pode pedir as mesmas passkeys.

## Perguntas frequentes sobre passkeys

### A passkey é segura?

Sim, para quase todo mundo é mais segura do que senha com código por SMS, porque não pode ser entregue a um site falso. Ela não protege contra um dispositivo infectado, uma sessão roubada ou uma recuperação fraca.

### A passkey substitui a verificação em duas etapas?

Muitas vezes, sim. Ela junta algo que você tem, o dispositivo, com algo que você é ou sabe, impressão digital ou PIN. O Google pula a segunda etapa quando você entra com uma passkey. Já nos sites que a oferecem só como segundo fator, a senha continua.

### Posso compartilhar uma passkey?

Com a Apple, sim, pelos grupos de senhas compartilhadas no app Senhas. Quem está no grupo entra na sua conta, então só faça isso com pessoas de confiança. Se mudar de ideia, tire a passkey do grupo e crie uma nova.

### Por que o site não me oferece a passkey, ou diz que não há nenhuma?

A mensagem “nenhuma passkey disponível” quer dizer que **este dispositivo** não encontra uma para aquele site. Confira nesta ordem:

1. **Conta**: o celular usa a mesma conta Google ou Apple com que você a criou?
2. **Gerenciador**: ela pode estar em outro gerenciador de senhas, que precisa estar ativado para o preenchimento automático.
3. **Bloqueio de tela e anônima**: o primeiro precisa estar ligado, a segunda desligada.
4. **Bluetooth**: precisa estar ligado nos dois se você entrar com QR.
5. **Sistema e navegador**: atualize-os. O Google pede pelo menos Android 9 ou iOS 16.

Se não encontrar, entre com outro método e crie uma nova. Se ela apareceu antes e agora não aparece mais, **confira o endereço**: pode ser um site falso.

### Quais são as desvantagens das passkeys?

- **Você depende do gerenciador**: as passkeys sincronizadas seguem a conta Apple ou Google. Se você perder essa conta, perde também elas.
- **Quem desbloqueia o dispositivo entra**: quem souber o PIN do celular pode usar as suas passkeys. Não as crie em um dispositivo compartilhado.
- **Cada serviço faz do seu jeito**: na Amazon, por exemplo, você só pode criar uma por gerenciador, e a senha continua funcionando.

### A passkey é obrigatória? Quanto custa?

Você não precisa comprar nada se o celular ou o computador oferecer suporte: basta o bloqueio de tela. A chave física é opcional e se compra à parte. Em geral é uma escolha: se não a configurar, continua com senha e segundo fator, e fica exposto ao phishing. Alguns serviços, porém, estão tornando-a obrigatória.

### Dá para roubar passkeys do computador?

Um programa malicioso que roda com as suas permissões é um problema sério mesmo com passkeys: pode esperar o desbloqueio ou usar a sessão aberta. As chaves guardadas em um chip ou em uma chave física são bem mais difíceis de copiar. Depois de uma infecção, limpe o computador, encerre todas as sessões e recrie as passkeys.

## Fontes

- [Microsoft: criar e salvar uma passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: transição acelerada dos algoritmos](https://csrc.nist.gov/projects/crypto-transitions/timelines)
