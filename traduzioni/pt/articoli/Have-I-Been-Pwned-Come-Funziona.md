---
title: Have I Been Pwned é seguro? Como funciona e o que fazer
description: Have I Been Pwned mostra se seu e-mail apareceu num vazamento de dados. Veja como achar o site verdadeiro, ler o resultado e agir se você estiver na lista.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned** é um site gratuito que informa se o seu e-mail aparece em um vazamento de dados já conhecido. Abra `haveibeenpwned.com`, digite o endereço e veja a lista de serviços vazados: não precisa se cadastrar e ninguém pede a senha do seu e-mail. Aqui você vê como ler o resultado, o que fazer se estiver na lista e como usar a mesma base de dados em um teste de invasão (pentest).

## O que é Have I Been Pwned

É uma base de dados de vazamentos criada em 2013 pelo especialista em segurança australiano Troy Hunt, que ainda a mantém. Quando um site é invadido e os dados vão parar por aí, o Have I Been Pwned (muitas vezes escrito HIBP) registra quais e-mails estavam lá dentro. Em 1º de janeiro de 2027 ele tinha **1.068 vazamentos** e mais de **18 bilhões** de endereços. A mesma pessoa pode aparecer muitas vezes.

O nome quer dizer “fui invadido?”. *Pwned* vem da gíria dos jogadores: é *owned*, ou seja, derrotado ou dominado, escrito com um erro de digitação que ficou famoso. Lê-se como *owned* com um P na frente, mais ou menos “pond”.

## Have I Been Pwned é seguro?

Sim, se você estiver no site certo. Você pesquisa um endereço de e-mail, que não é segredo, e o site responde com os nomes dos vazamentos. Ele não mostra as senhas roubadas nem envia para você.

Duas coisas para saber antes de usar:

- Qualquer pessoa pode pesquisar o seu endereço. Por isso os vazamentos delicados, como os de sites de encontros, não aparecem na busca pública: só vê quem comprova que é dono daquela caixa de e-mail.
- Você pode sair da busca pública pela página **Opt-out**, confirmando o e-mail.

O próprio site não consta como violado. Em março de 2025, porém, o próprio Troy Hunt caiu num phishing: roubaram a lista de cerca de 16.000 inscritos na newsletter do blog dele. Ele contou isso [no mesmo dia](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) e colocou esses endereços no arquivo. Moral da história: pode acontecer com qualquer um.

### Como reconhecer o site verdadeiro

O endereço é `https://haveibeenpwned.com`, com a terminação `.com`. Em 2022 a ESET descreveu uma cópia com o mesmo nome e outra terminação, que também pedia a senha para roubá-la. Ou seja: a pesquisa de e-mail **nunca** pede a senha da sua caixa de e-mail. Digite o endereço na mão e desconfie de links que chegaram por e-mail.

### Have I Been Pwned em português?

Não, o site está só em inglês. Para usar, basta conhecer algumas palavras, que você encontra traduzidas para o português na tabela mais abaixo. O tradutor do navegador funciona, mas também troca os nomes dos serviços: se algum nome parecer estranho, confira a versão original.

## Como usar o Have I Been Pwned para checar seu e-mail

1. Para usar o Have I Been Pwned, abra o site, digitando `haveibeenpwned.com` no navegador.
2. Digite seu e-mail e clique no botão de pesquisa.
3. Leia a lista: para cada vazamento aparecem nome do serviço, data e tipos de dados que vazaram.
4. Repita com todos os seus endereços, inclusive os antigos.
5. Ative **Notify me**: você recebe um aviso se o endereço aparecer em um vazamento futuro.

### Como ler o resultado

| O que você lê | O que significa | O que fazer |
| --- | --- | --- |
| Nenhum vazamento | Você não está nas bases que o site conhece | Mantenha os avisos ativos: não é garantia |
| Breach | Um serviço foi violado e o seu e-mail estava lá | Troque a senha desse serviço |
| Compromised data | Os tipos de dados que vazaram: senha, telefone, endereço | Decida com base nisso |
| Stealer logs | Seu e-mail estava nos dados roubados por um malware em um computador | Verifique e limpe o computador, depois troque tudo |
| Unverified | Os dados parecem em parte verdadeiros, mas a origem não foi comprovada | Cautela, sem pânico |
| Paste | O endereço estava em um texto publicado na internet | Pode não ser uma violação |
| Spam list | O endereço estava em uma lista usada para spam | Espere mais golpes por e-mail |

### “Oh no, pwned”: fui hackeado?

Não necessariamente. Significa que um **serviço** em que você tinha conta perdeu os dados, e não que alguém entrou no seu e-mail. O perigo surge se você usava a mesma senha em outro lugar. Quem ataca testa automaticamente pares de e-mail e senha em muitos sites: isso se chama credential stuffing.

A exceção é a entrada *stealer logs*. Nesse caso os dados vêm de um infostealer, ou seja, um malware que copia senhas e cookies do computador de alguém. Se o endereço é seu, o dispositivo infectado pode ser o seu.

### Have I Been Pwned pesquisa número de telefone?

Não mais. A busca por telefone e por nome de usuário foi retirada em maio de 2025, com a versão 2.0. Ela servia só para dois casos: os números vazados do Facebook em 2021 e os nomes de usuário do Snapchat. Continua nas APIs (as interfaces que os programas usam), mas Troy Hunt avisa para não esperar dados novos desse tipo. Nas APIs o número é escrito em formato internacional: código do país e número, sem o zero inicial.

Se você tem receio pelo seu número, veja o item **Phone numbers** entre os dados expostos nos vazamentos do seu e-mail.

### Have I Been Pwned pesquisa CPF?

Não. A busca é só por e-mail: o site não tem campo para CPF. Desconfie de quem pede seu CPF para dizer “se vazou”: muitas vezes é exatamente assim que ele é coletado.

Para saber se alguém está usando o seu, abra o **Registrato** do Banco Central, gratuito, e veja contas, empréstimos e chaves Pix em seu nome.

## O que fazer se você foi “pwned”

Comece pelos tipos de dados que vazaram, não pelo número de vazamentos:

1. **Senha**: troque no serviço e em todos os lugares onde a usava. Comece pelo e-mail, porque com ele se redefinem todas as outras.
2. **E-mail**: espere phishing citando aquele serviço. Não clique: abra o site por conta própria.
3. **Telefone**: cuidado com SMS e ligações de falsos atendentes do banco.
4. **Documentos ou CPF**: guarde a prova e confira no Registrato do Banco Central se alguém abriu contas ou empréstimos em seu nome.
5. **Cartão de pagamento**: ligue para o banco e peça a substituição.

Em seguida, ative a verificação em duas etapas, começando pelo e-mail, e use um [gerenciador de senhas](/pt/artigos/gerenciador-de-senhas/). Ter uma senha diferente para cada site transforma um vazamento em um aborrecimento. No guia sobre vazamento de dados você encontra seus direitos e o que a empresa que perdeu os dados precisa fazer.

> Se você receber um e-mail de chantagem com uma senha antiga sua, quase sempre ele veio de um desses vazamentos. Isso não prova que alguém está espionando você. Não pague.

### Dá para apagar o próprio e-mail dos vazamentos?

Da base do Have I Been Pwned, sim, com o opt-out. Dos arquivos que circulam entre criminosos, não: nenhum serviço consegue recolhê-los. Quem promete “apagar você da dark web” mediante pagamento vende algo que não consegue fazer.

## Have I Been Pwned password: como checar uma senha sem revelá-la

A página **Passwords** mostra quantas vezes uma senha apareceu em vazamentos. Digitar uma senha num site parece péssima ideia, mas aqui o site não a recebe. O navegador calcula o hash SHA-1 da senha e envia só os primeiros **5 caracteres** do hash. O servidor responde com todos os hashes que começam assim, e a comparação acontece no seu computador. O método se chama *k-anonymity*.

![Como se verifica uma senha sem enviá-la](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IFNldSBuYXZlZ2Fkb3IgfCBQd25lZCBQYXNzd29yZHMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRGlnaXRlIGEgc2VuaGEmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgU8OzIG9zIHByaW1laXJvcyA1IGNhcmFjdGVyZXMgZG8gaGFzaCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBUb2RvcyBvcyBoYXNoZXMgcXVlIGNvbWXDp2FtIGFzc2ltJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IENvbXBhcmHDp8OjbyBmZWl0YSBsb2NhbG1lbnRlLCBhcXVpIGVzdMOhIG8gcmVzdWx0YWRvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ4NyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMDIuOTc1IiB5PSIxMTQiIHdpZHRoPSIxNzUuMzg0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRGlnaXRlIGEgc2VuaGE8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI2Mi41NzQiIHk9IjE4NyIgd2lkdGg9IjIxMy41MTgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTw7Mgb3MgcHJpbWVpcm9zIDU8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jYXJhY3RlcmVzIGRvIGhhc2g8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0OS42NyIgeT0iMjgzIiB3aWR0aD0iMjM5LjMyNyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFRvZG9zIG9zIGhhc2hlcyBxdWU8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jb21lw6dhbSBhc3NpbTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzEuNzEyOSIgeT0iMzc5IiB3aWR0aD0iMzE3LjkwOCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbXBhcmHDp8OjbyBmZWl0YSBsb2NhbG1lbnRlLDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmFxdWkgZXN0w6EgbyByZXN1bHRhZG88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1MSIgeDI9IjEwNS4zMzMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Wb2PDqjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2V1PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+bmF2ZWdhZG9yPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHduZWQ8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UGFzc3dvcmRzPC90ZXh0Pgo8L3N2Zz4K)

Você pode fazer isso também pelo terminal, sem conta e sem chave. Este script pede a senha sem mostrá-la:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# Hash SHA-1 em maiúsculas, calculado no seu computador
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Envia só o prefixo de 5 caracteres
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Com a senha `Password1`, em 1º de janeiro de 2027, a resposta foi esta:

```text
Password:
Found in breaches: 3462096
```

O cabeçalho `Add-Padding: true` acrescenta linhas falsas com contagem 0: quem observa a rede não consegue adivinhar o prefixo pelo tamanho da resposta.

### As senhas mais vazadas

Veja quantas vezes algumas senhas apareciam em 1º de janeiro de 2027. Elas estão entre as primeiras que quem ataca testa, então nunca as use:

| Senha | Vezes em vazamentos |
| --- | --- |
| `123456` | mais de 210 milhões |
| `12345678` | mais de 70 milhões |
| `password` | mais de 52 milhões |
| `qwerty` | mais de 30 milhões |
| `senha123` | 1,1 milhão |
| `flamengo` | 430 mil |
| `brasil` | 390 mil |

Um **zero** não quer dizer senha forte. Quer dizer que ela ainda não vazou: nome, ano e cidade são adivinhados do mesmo jeito com as regras do [Hashcat](/pt/artigos/hashcat/).

## Have I Been Pwned em um pentest

Vazamentos públicos são uma das primeiras coisas que quem ataca uma empresa observa. Num pentest autorizado, a mesma base serve para três coisas: entender quais endereços estão expostos, escolher os nomes de usuário mais promissores e medir quantas senhas internas já são conhecidas.

> Pesquisas sobre endereços de outras pessoas só devem ser feitas se estiverem no escopo escrito do trabalho. São dados pessoais mesmo quando são públicos.

### Procurar vazamentos ligados a uma empresa

A lista de vazamentos é pública e não pede chave:

```bash
# Baixa a lista completa de vazamentos
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Sites brasileiros vazados: data, domínio, conta
jq -r '.[] | select(.Domain | endswith(".br")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort | tail -5
# Os cinco vazamentos adicionados por último
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Só as bases que vêm de infostealers
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

O segundo comando, em 1º de janeiro de 2027, devolvia estes sites com o domínio `.br`, os 5 mais recentes por data:

```text
2020-04-02	homerefill.com.br	187457
2020-06-22	vakinha.com.br	4775203
2021-03-14	descomplica.com.br	4845378
2021-08-05	habibs.com.br	3517679
2024-12-24	speedio.com.br	27501041
```

A base reúne só os vazamentos que chegaram a Troy Hunt. A ausência de uma empresa não prova que ela nunca foi violada.

### Pesquisar um e-mail com a API

A pesquisa por e-mail pela API é paga: é preciso uma chave, a partir de US$ 4,39 por mês com pagamento anual, para 10 requisições por minuto. Para testar seus scripts há uma chave de teste, com endereços falsos:

```bash
# Chave de teste oficial: funciona só com endereços de teste
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Código | Significado |
| --- | --- |
| 200 | Encontrado: a resposta lista os vazamentos |
| 401 | Chave ausente ou inválida |
| 403 | Falta o cabeçalho `user-agent` |
| 404 | Nenhum resultado público |
| 429 | Requisições demais: espere os segundos indicados em `Retry-After` |

Um `404` não prova que o endereço está limpo: os vazamentos delicados continuam escondidos.

Na prática, coletam-se os endereços com theHarvester, conferem-se os vazamentos e dá-se prioridade a quem aparece nos *stealer logs*. As senhas não vêm do Have I Been Pwned, que não as fornece. A lista, porém, indica para quem faz sentido tentar um password spraying lento e previamente acordado, ou uma simulação de phishing.

### Checar todo o domínio da sua empresa

Se você administra um domínio, pode ver todos os endereços corporativos envolvidos. Entre no painel, adicione o domínio e prove que ele é seu com um registro DNS, um arquivo no site, uma meta tag ou um e-mail para um endereço como `security@`. Para até 10 endereços vazados, a verificação é gratuita.

### Encontrar senhas já conhecidas nos hashes NTLM

Depois de um dump autorizado com secretsdump, você pode dizer ao cliente quantas senhas do domínio já circulam, sem quebrar nenhuma. O Pwned Passwords aceita também os hashes NTLM, os usados pelo Windows:

```bash
# hashes.txt: linhas usuário:rid:lm:nt::: geradas pelo secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Com duas contas de laboratório, a primeira com a senha `password`, o resultado é:

```text
LAB\alice 52373976
LAB\bob 0
```

Também aqui saem só 5 caracteres por vez. Para um cliente, de qualquer forma, é melhor trabalhar offline: a ferramenta oficial baixa os intervalos NTLM para o seu computador. Ela exige .NET SDK 10 ou superior.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

No relatório, escreva só os números, nunca as senhas em texto claro: quantas contas, quantos administradores, quantas contas de serviço. É um argumento que a diretoria entende.

## Como defender uma empresa com esses dados

- **Bloqueie senhas já vazadas** no momento da escolha, com a mesma API ou com os recursos do seu sistema de identidade. As [diretrizes do NIST](https://pages.nist.gov/800-63-4/sp800-63b.html) pedem justamente essa comparação.
- **Ative os avisos sobre o domínio**, para saber de um vazamento antes que chegue o phishing.
- **Reaja a stealer logs** como a um computador infectado: isole a máquina, encerre as sessões, depois troque as senhas. Trocá-las antes, na máquina infectada, as entrega de novo.
- **Use [passkeys](/pt/artigos/passkey/) ou chaves físicas** nas contas importantes: uma senha roubada sozinha já não basta.
- **Limite as tentativas de login** e observe logins com falha em muitas contas a partir do mesmo endereço.

## Alternativas ao Have I Been Pwned

| Serviço | O que faz a mais | O que saber |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Interface simples e avisos | Usa os dados do Have I Been Pwned |
| Identity Leak Checker (HPI) | Base reunida por um instituto universitário alemão | O site é pensado para quem lê alemão |
| Verificação de senhas do Chrome, Apple e Firefox | Compara todas as senhas salvas | Só funciona com as senhas salvas ali |
| Serviços pagos que mostram as senhas | Dados mais brutos | Tratar dados roubados pode ser crime: só com autorização e parecer jurídico |

Para uma pessoa, bastam o Have I Been Pwned e a verificação do seu gerenciador de senhas. Se quiser entender o que acontece com os dados depois do roubo, leia o guia sobre a [dark web](/pt/artigos/dark-web/).

## Perguntas frequentes sobre o Have I Been Pwned

### O Have I Been Pwned é grátis?

Sim, para a busca no site, os avisos, a verificação de senhas e os domínios pequenos. Pagam-se as buscas pela API e os domínios com muitos endereços violados.

### Por que apareço num site onde nunca me cadastrei?

Pode ser uma coletânea de vários vazamentos, uma lista de spam, um serviço que mudou de nome ou uma empresa que comprou os seus dados. Às vezes alguém digitou seu e-mail por engano.

### Troquei a senha, por que meu e-mail continua aparecendo como vazado?

Porque a lista registra o passado. O vazamento continua lá mesmo depois de você resolver, e não há nada para “marcar como resolvido”.

### Existe um app oficial?

Dá para usar pelo navegador, inclusive no celular. Não instale apps que copiam o nome e pedem senha ou pagamento.

### Com que frequência convém verificar?

Basta uma vez, se você ativar os avisos. Sem avisos, a cada três ou quatro meses.

## Fontes

- [NIST SP 800-63B: senhas](https://pages.nist.gov/800-63-4/sp800-63b.html)
