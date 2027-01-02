---
title: "Flipper Zero: o que é, para que serve e é legal no Brasil?"
description: "Flipper Zero: para que serve, preço, alternativas e firmware. Guia prático com crachás NFC e RFID, portões e BadUSB, e a proibição da Anatel no Brasil."
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Flipper Zero
  - NFC
  - RFID
  - Sub-GHz
  - BadUSB
slug: flipper-zero
keyword: flipper zero
ai_label: translated
---
**O Flipper Zero é um dispositivo de bolso que lê, salva e, em alguns casos, copia crachás, controles remotos e outros sinais sem fio.** No Brasil, porém, a Anatel, a agência que regula as telecomunicações no país, não homologou o aparelho: importá-lo e vendê-lo não é permitido. Aqui você encontra preço, alternativas e firmware, depois os testes práticos passo a passo e como se proteger.

## O que é o Flipper Zero?

É um pequeno aparelho com tela, botões e bateria, fabricado pela Flipper Devices. Por dentro tem as antenas e os chips que normalmente ficam em ferramentas separadas. Ele lê um sinal, salva e, quando a tecnologia permite, o reproduz no lugar do original.

Não é uma varinha mágica: funciona bem com tecnologias antigas ou sem criptografia, e pouco com as modernas. Boa parte dos vídeos virais mostra instalações antigas ou cenas preparadas.

## Para que serve o Flipper Zero e o que tem dentro

O Flipper Zero serve para entender e testar objetos que se comunicam a poucos metros. Profissionais de segurança o usam para mostrar a um cliente que um crachá pode ser copiado ou que uma porta USB aceita qualquer coisa.

| Parte | Com o que fala | O que você faz com ela |
| --- | --- | --- |
| Sub-GHz | Controles remotos de portões e garagens, sensores de rádio | Escuta, salva, retransmite onde for permitido |
| NFC (13,56 MHz) | Crachás recentes, cartões de transporte, tags | Lê, salva, emula |
| RFID (125 kHz) | Crachás e chaveiros mais antigos | Lê, emula, copia em um cartão virgem |
| Infravermelho | TVs, aparelhos de ar-condicionado, projetores | Controle remoto universal |
| iButton | Chaves de contato de portões e cancelas | Lê, salva, emula |
| USB e Bluetooth | Computadores | Funciona como teclado e digita comandos (BadUSB) |
| GPIO | Placas eletrônicas e módulos externos | Conecta Wi-Fi, GPS ou um circuito para estudar |

Ele também pode servir como chave de segurança U2F, isto é, o segundo passo para entrar em uma conta na web.

## O Flipper Zero é legal no Brasil?

**Não: no Brasil o aparelho não pode ser importado nem vendido, porque a Anatel não o homologou.** Essa informação é de 2023. Mesmo onde o aparelho é permitido, o que conta é o uso que você faz.

| O que você faz | Pode? |
| --- | --- |
| Lê um crachá, um portão ou um controle remoto seu | Sim |
| Testa os sistemas de um cliente com autorização por escrito | Sim, dentro do que estiver escrito |
| Copia o crachá do escritório sem pedir à empresa | Não, mesmo que o crachá esteja com você |
| Abre um portão ou uma porta que não é sua | Não, pode ser crime |
| Transmite em frequências não permitidas ou interfere em uma comunicação | Não |

Cada país decide quais frequências você pode usar, e no Brasil quem faz isso é a Anatel. O firmware oficial bloqueia sozinho as frequências proibidas na sua região. Um firmware que retira esse bloqueio não muda a lei: quem transmite responde por isso. Antes de viajar, confira as regras do país para onde você vai.

#### Flipper Zero no Brasil: por que a Anatel o proibiu

No Brasil, todo aparelho que emite ondas de rádio precisa ser homologado pela **Anatel**, a agência brasileira de telecomunicações. A Anatel negou a homologação do Flipper Zero, por isso vendê-lo e importá-lo não é permitido. Em março de 2023, a agência já tinha [apreendido mais de 340 unidades](https://convergenciadigital.com.br/telecom/anatel-apreendeu-mais-de-340-flipper-zero-importados-por-suposto-uso-criminoso) na chegada ao país.

- **Comprar no Paraguai** ou no AliExpress não resolve: na entrada no Brasil vale a mesma regra.
- **Os anúncios na OLX e na Amazon** não comprovam que o aparelho é homologado. Uma homologação válida da Anatel pode ser conferida no site da agência, não na foto do vendedor.
- **Órgãos de segurança** podem consultar a Anatel sobre como obter uma autorização: o comunicado da agência prevê esse pedido.

Essas notícias são de 2023: antes de gastar, confira no site da Anatel se algo mudou. Para estudar as mesmas técnicas sem importar o aparelho, servem um smartphone com NFC e um laboratório próprio.

## Quanto custa o Flipper Zero e onde comprar

No site oficial, o Flipper Zero custa **169 dólares mais o frete**. O preço pode variar conforme o país e a época. Na Europa, ele também é vendido por revendedores como a Lab401. Acrescente um cartão microSD, porque ele não vem na caixa.

- **Amazon**: os anúncios costumam ser de terceiros, não da Flipper Devices. Veja quem envia e quanto custa a mais.
- **AliExpress e Temu**: um Flipper Zero com preço muito baixo é quase sempre um **clone**, ou então só uma capa ou um acessório.
- **Usado**: um Flipper Zero de segunda mão custa menos, mas peça ao vendedor que mostre a leitura de uma tag e uma atualização completa, do início ao fim. Depois, reinstale você mesmo o firmware oficial: não dá para saber o que ficou gravado lá dentro.

## Alternativas ao Flipper Zero

A escolha depende do que você quer fazer, não de qual custa menos:

| Dispositivo | Melhor que o Flipper para | Pior para |
| --- | --- | --- |
| LilyGO T-Embed CC1101 com firmware Bruce | Wi-Fi já incluído, além de Sub-GHz e NFC | Menos imediato: o firmware você instala e atualiza |
| Proxmark3 | Crachás: vai muito mais fundo em RFID e NFC | Faz só isso e exige estudo |
| HackRF One | Rádio: recebe e transmite de 1 MHz a 6 GHz e mostra o espectro | Custo, tamanho e conhecimento necessário |
| Smartphone com NFC | Ler as tags mais comuns, de graça | Sem 125 kHz e sem Sub-GHz |

Para aprender um pouco de tudo, o Flipper continua sendo o mais simples. Se você se interessa só por crachás, comece pelo Proxmark3.

### O Flipper Zero 2 e o Flipper One são a mesma coisa?

Não. Não há registro de anúncio de um **Flipper Zero 2**. O **Flipper One**, apresentado em 21 de maio de 2026 e financiado no Kickstarter em novembro, é um computador Linux de bolso. Ele trabalha com redes, Wi-Fi e 5G, não com crachás e controles remotos: é um produto diferente, não o sucessor. Se você precisa de NFC, RFID e Sub-GHz, não faz sentido esperar por ele.

### Montar um Flipper Zero por conta própria compensa?

Um clone completo dá muito trabalho: antenas, bateria e tela precisam ser projetadas juntas. Compensa construir **uma função por vez**. Com uma placa ESP32 e um módulo de rádio CC1101 você estuda controles remotos; com um módulo PN532 lê tags NFC. O firmware livre **Bruce** cuida dos dois e é um bom ponto de partida. Mesmo um aparelho caseiro precisa respeitar as frequências permitidas no seu país.

## Primeiro uso: microSD e atualização

1. **Insira o cartão microSD.** Sem ele, vários apps não conseguem salvar nada.
2. **Conecte o Flipper** ao celular com o Flipper Mobile App, ou ao computador com o qFlipper.
3. **Instale a versão Release**, a estável. As versões Dev e Release Candidate servem para quem faz testes.
4. **Verifique a região.** A atualização reconhece o país e libera as frequências permitidas ali.
5. **Teste com algo seu**, por exemplo o cartão do ônibus com o app NFC.

Se o app Sub-GHz pedir uma atualização, você pulou o terceiro passo.

## Como usar o Flipper Zero: os testes práticos

Os testes a seguir valem para objetos seus ou para um penetration test autorizado. Os nomes dos menus estão em inglês, como aparecem na tela.

### Copiar um crachá RFID de 125 kHz

São os crachás mais fáceis: transmitem um número fixo, sem senha, para qualquer um que se aproxime. Muitos escritórios e academias ainda os usam.

1. Abra **125 kHz RFID**, escolha **Read** e encoste o crachá na parte de trás.
2. Pressione **More**, depois **Save**, e dê um nome.
3. Em **Saved**, escolha **Emulate** para usar o Flipper como crachá.
4. Para fazer uma cópia física, escolha **Write** e encoste um cartão virgem **T5577**.

Se não ler nada, o crachá provavelmente é NFC. Se aparecer `Successfully written` mas a porta não abrir, verifique o cartão: a mensagem também pode aparecer em um cartão só de leitura que já tem os mesmos dados.

### Ler um crachá NFC e encontrar as chaves do MIFARE Classic

Um **MIFARE Classic** é dividido em setores, e cada um é fechado por duas chaves. O Flipper tenta primeiro uma lista de chaves conhecidas. Se alguns setores continuarem fechados, ele explora uma fraqueza da criptografia Crypto-1: se faz passar pelo crachá, coleta as respostas do leitor e deduz a chave a partir delas. O ataque se chama **MFKey32**.

![Como obter a chave de um crachá MIFARE Classic](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM2NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBMZWl0b3IgZGEgcG9ydGEmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU2UgYXByZXNlbnRhIGNvbW8gbyBjcmFjaMOhJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgUmVzcG9uZGUgY29tIG7Dum1lcm9zIGxpZ2Fkb3Mgw6AgY2hhdmUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgVm9sdGEgY29tIGEgY2hhdmUgY2FsY3VsYWRhIGUgYSBjw7NwaWEgZG8gY3JhY2jDoSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzNjYiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzNTQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzNTQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMjQuNzA2IiB5PSI4OSIgd2lkdGg9IjMxMC41ODkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNlIGFwcmVzZW50YSBjb21vIG8gY3JhY2jDoTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDIuNzQ5IiB5PSIxNjIiIHdpZHRoPSIzNTQuNTAyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBSZXNwb25kZSBjb20gbsO6bWVyb3MgbGlnYWRvcyDDoDwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Y2hhdmU8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIzNCIgeDI9IjE1MCIgeTI9IjIzNCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNjkuMjM2OCIgeT0iMjU4IiB3aWR0aD0iNDIxLjUyNiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gVm9sdGEgY29tIGEgY2hhdmUgY2FsY3VsYWRhIGUgYSBjw7NwaWEgZG88L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNyYWNow6E8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjMzMCIgeDI9IjQxMCIgeTI9IjMzMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkZsaXBwZXIgWmVybzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkxlaXRvciBkYSBwb3J0YTwvdGV4dD4KPC9zdmc+Cg==)

1. Leia o crachá com **NFC**, depois **Read**, e salve.
2. Abra o crachá salvo e escolha **Extract MF Keys**.
3. Aproxime o Flipper do leitor várias vezes, até ele coletar 10 respostas.
4. Calcule as chaves com **Mfkey32** no app do celular, ou com o app MFKey no Flipper, que leva alguns minutos.
5. Leia o crachá de novo: com as chaves novas, outros setores se abrem.

Sem acesso ao leitor? Em alguns cartões também funciona o ataque só com o cartão: depois de **Read**, escolha **More** e **Crack nonces in MFKey32**. Para uma cópia física, é preciso um **magic card**, um cartão especial cujo número de série pode ser alterado, gravado com o app NFC Magic.

**Até onde vai.** Crachás com criptografia moderna, como o MIFARE DESFire bem configurado, não se abrem assim. De um cartão de crédito, o Flipper lê alguns dados, mas não cria um cartão que pague.

### Portões e controles remotos: Sub-GHz

Primeira pergunta: o código é fixo ou muda? Com código fixo, a cópia funciona. Com o **rolling code**, que muda a cada aperto, não.

1. Abra **Sub-GHz**, depois **Frequency Analyzer**, e mantenha o controle remoto perto do Flipper para ler a frequência.
2. Volte, escolha **Read** e aperte o controle de novo.
3. Veja o protocolo. Se o menu deixar salvar, é estático: **Save** e depois **Send** na frente do portão.
4. Se o protocolo for desconhecido, use **Read RAW**, que registra o sinal como ele é, como um gravador.

Na Europa, o Flipper transmite apenas entre `433.05 - 434.79` MHz e `868.15 - 868.55` MHz. Se aparecer `Transmission is blocked`, não é defeito: aquela frequência é proibida lá.

> Não grave o controle remoto do seu carro com Read RAW. O controle pode perder a sincronia e parar de funcionar: a documentação oficial explica como resolver, e às vezes é preciso ir à concessionária.

### BadUSB: o Flipper que digita sozinho no computador

Conectado por USB, o Flipper se apresenta como um teclado. O computador confia nos teclados, então aceita tudo o que for digitado. Os comandos ficam em um arquivo de texto escrito em **DuckyScript**. Este exemplo é inofensivo e mostra o problema a um cliente:

```text
REM Teste inofensivo: abre o Bloco de Notas e escreve uma linha
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` pressiona Windows e R juntos, `DELAY` espera em milissegundos, `STRINGLN` escreve e pressiona Enter. Em um teste autorizado, o passo seguinte é coletar uma prova, por exemplo o usuário e as permissões:

```text
REM Salva no PC quem é o usuário e quais permissões tem
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Salve o arquivo como `.txt` e copie-o para a pasta `badusb` do microSD com o qFlipper.
2. Feche o qFlipper, senão a porta fica ocupada.
3. No Flipper, abra **Bad USB**, escolha o arquivo e, com o botão da esquerda, o layout de teclado do computador alvo. Com o layout errado, os símbolos saem diferentes.
4. Conecte o cabo e pressione **Run**.

Funciona só com a tela desbloqueada, e quem está na frente vê as janelas abrindo. É uma técnica parecida com a de um keylogger de hardware: a defesa começa por quem pode mexer no computador.

### Wi-Fi com a placa ESP32 e o Marauder

O Flipper **não tem Wi-Fi**. É preciso uma placa externa com chip ESP32, conectada aos pinos de cima, e o firmware **Marauder**. Na sua própria rede você pode ver os pontos de acesso, escolher um e testar se ele aguenta uma desconexão forçada:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` procura as redes, `list -a` as lista com um número, `select -a 0` escolhe a primeira. `attack -t deauth` desconecta os dispositivos e atrapalha quem usa aquela rede: nunca em redes de outras pessoas. Para trabalhar com a senha, é melhor um computador com [Kali Linux](/pt/artigos/kali-linux-download-instalacao/) e uma placa Wi-Fi adequada.

### O Flipper Zero pode funcionar como jammer?

Um **jammer** cobre as comunicações com ruído. O firmware oficial não tem essa função. Existem módulos e apps de terceiros, mas atrapalhar Bluetooth, alarmes ou telefones é proibido, mesmo como brincadeira. Quem tem um alarme sem fio pode se proteger com um modelo que detecta sozinho a interferência de rádio.

### Controlar o Flipper pelo computador

Também existe uma linha de comando. O jeito mais simples é o site `lab.flipper.net` com o Chrome, na opção CLI. No Linux:

```bash
# Encontra o Flipper entre as portas seriais
ls /dev/serial/by-id/

# Conecta
screen /dev/ttyACM0
```

Digite `help` para ver a lista de comandos. Os pinos também servem para conversar com uma placa eletrônica: o próximo passo é o JTAG, a porta de depuração dos chips.

## Firmware do Flipper Zero: oficial, Momentum, Unleashed ou RogueMaster

O **firmware** é o sistema operacional do Flipper. Para começar, fique com o oficial. Os outros partem dele e acrescentam funções:

| Firmware | O que acrescenta | Para quem |
| --- | --- | --- |
| Oficial | Estabilidade e limites de rádio do seu país | Quem está começando e quem trabalha com clientes |
| Momentum | Aparência e menus personalizáveis, muitos apps. Continua o antigo Xtreme | Quem usa todo dia |
| Unleashed | Bloqueios de região retirados, mais protocolos, gravação de muitos rolling codes | Quem sabe quais frequências pode usar |
| RogueMaster | A coleção mais ampla de apps e animações | Quem quer testar tudo |

O Unleashed avisa que ampliar as frequências pode danificar o hardware. Para voltar atrás, conecte o Flipper ao qFlipper e reinstale a versão oficial: os dados no microSD permanecem.

### Apps para o Flipper Zero e arquivos prontos

Os apps são instalados pelo catálogo dentro do Flipper Mobile App, ou em `lab.flipper.net` com o Flipper conectado. Controles de infravermelho, scripts BadUSB e animações são reunidos em projetos públicos no GitHub. Antes de executar um script escrito por outra pessoa, abra e leia: é um arquivo de texto, e ele digita no seu computador tudo o que estiver escrito nele.

## O que ele não consegue fazer

- **Abrir carros modernos.** Com o rolling code, copiar um sinal já usado não serve para nada.
- **Clonar cartões de crédito** que funcionam nas lojas.
- **Invadir um smartphone.** Notificações em rajada via Bluetooth incomodam, mas não abrem o celular, e iOS e Android as bloqueiam em grande parte.
- **Descobrir a senha do Wi-Fi** sozinho.
- **Abrir qualquer porta.** Depende do crachá, e com os de criptografia moderna ele para.

## Como se defender do Flipper Zero

O Flipper não cria os problemas: ele mostra os que já existem. Comece pelo que você realmente usa:

| O que você usa | O risco | O que fazer |
| --- | --- | --- |
| Crachá de 125 kHz | Copia-se em poucos segundos | Substitua, não há como corrigir |
| MIFARE Classic | As chaves podem ser descobertas | Migre para crachás com criptografia moderna e chaves próprias, não as de fábrica |
| Leitor que verifica só o número do crachá | Basta copiar o número | Ative a verificação criptografada no leitor: não basta que o crachá a suporte |
| Portão com código fixo | Pode ser gravado e repetido | Receptor e controles com rolling code |
| Computador com portas USB abertas | Comandos digitados por um falso teclado | Bloqueie a tela quando se afastar e autorize só periféricos conhecidos |

Na empresa, acrescente um controle que custa pouco: procure nos registros de acesso o mesmo crachá usado em dois lugares muito distantes ou em horários estranhos. É o sinal típico de uma cópia.

## Perguntas frequentes sobre o Flipper Zero

### O Flipper Zero consegue abrir um portão?

Sim, se o controle usa código fixo e a frequência é permitida. Com rolling code, a simples cópia não funciona.

### O Flipper Zero consegue copiar um cartão de crédito?

Não. Ele lê alguns dados expostos pelo contactless, mas a cópia não consegue pagar.

### Vale a pena comprar o Flipper Zero?

Sim, se você quer aprender como funcionam crachás, controles remotos e rádios com um só aparelho, ou se faz testes de segurança física. Não, se espera abrir qualquer porta ou se o seu interesse é principalmente o Wi-Fi: depois de uma semana ele fica guardado na gaveta.

### Dá para levar o Flipper Zero no avião?

Geralmente sim, na bagagem de mão, porque ele tem bateria de lítio. Nenhuma regra da TSA, a agência de segurança dos aeroportos dos Estados Unidos, menciona o aparelho. Mas quem decide é a equipe do aeroporto, caso a caso: em setembro de 2023, no aeroporto de Gatwick, um passageiro teve o aparelho confiscado e entregue à polícia. Viaje com o dispositivo desligado e confira se ele é permitido no país de chegada.

### Dá para rastrear um Flipper Zero?

Sozinho, ele não revela quem você é: não tem chip SIM e um sinal copiado não carrega o seu nome. Os rastros ficam ao redor: o registro de acessos mostra crachá e horário, as câmeras mostram quem estava lá, e uma transmissão de rádio pode ser localizada enquanto está acontecendo.

### Preciso saber programar?

Não é preciso para ler crachás, controles remotos e infravermelho. Um pouco de prática é necessário para BadUSB, linha de comando e placas externas.

### Qual é o melhor firmware para o Flipper Zero?

O oficial para começar, e o Momentum se você quer mais apps e personalização.

### De qual microSD preciso?

Um cartão normal de marca, classe 10. Compre separado, porque ele não vem na embalagem.

## Fontes

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
