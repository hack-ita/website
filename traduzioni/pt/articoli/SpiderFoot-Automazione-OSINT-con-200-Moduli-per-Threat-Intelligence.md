---
title: "SpiderFoot: o que é, instalação e como usar para OSINT"
description: SpiderFoot reúne dados públicos sobre domínios, emails e IPs. Veja a instalação, o site oficial, os comandos, a varredura passiva e como ler os resultados.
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
SpiderFoot é um programa gratuito e de código aberto que automatiza o OSINT (a coleta de informações públicas): você lhe dá um domínio, um email ou um IP e ele consulta dezenas de fontes, conectando o que encontra. Roda no seu computador, com uma página web local ou pelo terminal. Os comandos abaixo valem para a versão 4.0, no Kali ou a partir do código-fonte com Python 3. Use em laboratório ou em alvos para os quais você tenha autorização por escrito.

## O que é o SpiderFoot para OSINT: o que ele encontra e como funciona

O SpiderFoot parte de um único dado e deriva outros: **cada resultado de um módulo vira o ponto de partida dos seguintes**. Um módulo é um componente que consulta uma fonte ou faz uma operação. O dado que ele produz se chama evento.

![De um domínio até as portas](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYxMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IFNwaWRlckZvb3QgfCBGb250ZXMgcMO6YmxpY2FzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IERvbcOtbmlvIGV4YW1wbGUuY29tJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IENlcnRpZmljYWRvcyBlIEROUyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTdWJkb23DrW5pbyBkZXYuZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgRW5kZXJlw6dvIElQIGRvIHN1YmRvbcOtbmlvJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFBvcnRhcyBjb25oZWNpZGFzIHBlbG8gU2hvZGFuJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFJlc3VsdGFkb3MgZSBjb3JyZWxhw6fDtWVzJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjYxMCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU5OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1OTgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1OTgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2NC44NDAxIiB5PSIxMTQiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRG9tw61uaW8gZXhhbXBsZS5jb208L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1Ny45NTIiIHk9IjE4NyIgd2lkdGg9IjIyMi43NjMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBDZXJ0aWZpY2Fkb3MgZSBETlM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNiIgeDI9IjQ1NC42NjciIHkyPSIyMzYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI3OC4xNzUiIHk9IjI2MCIgd2lkdGg9IjE4Mi4zMTciIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBTdWJkb23DrW5pbzwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRldi5leGFtcGxlLmNvbTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMzMiIgeDI9IjI4NCIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjE3Ljg5MSIgeT0iMzU2IiB3aWR0aD0iMzAyLjg4NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEVuZGVyZcOnbyBJUCBkbyBzdWJkb23DrW5pbzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDA1IiB4Mj0iNDU0LjY2NyIgeTI9IjQwNSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM4LjQ5OSIgeT0iNDI5IiB3aWR0aD0iMjYxLjY2OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBvcnRhcyBjb25oZWNpZGFzIHBlbG88L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDc0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5TaG9kYW48L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1MDEiIHgyPSIyODQiIHkyPSI1MDEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ5LjA0NjkiIHk9IjUyNSIgd2lkdGg9IjI4My4yNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1NDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIFJlc3VsdGFkb3MgZSBjb3JyZWxhw6fDtWVzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1NzQiIHgyPSIxMDUuMzMzIiB5Mj0iNTc0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm9jw6o8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TcGlkZXJGb290PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Rm9udGVzPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnDDumJsaWNhczwvdGV4dD4KPC9zdmc+Cg==)

- **O que você pode pesquisar:** domínio ou subdomínio, nome de host, endereço IP, rede em formato CIDR (um bloco de endereços), ASN (o número que identifica a rede de uma operadora), email, telefone, nome de usuário, nome de pessoa, endereço Bitcoin.
- **O que pode encontrar:** subdomínios, emails, perfis em redes sociais, buckets na nuvem (espaços de armazenamento online), vazamentos de dados, portas, metadados de documentos e resultados na [dark web](/pt/artigos/dark-web/) via TOR.
- **Para quem serve:** para quem faz um pentest (ataque simulado e autorizado) e precisa coletar informações sobre o alvo, e para quem defende uma empresa e quer saber o que ela deixa exposto.

No nosso teste em laboratório, a versão 4.0.0 lista 232 módulos. Desses, 85 pedem uma chave API (um código pessoal para usar um serviço externo). Você pode começar sem: a maioria dos módulos funciona mesmo assim, e muitos serviços que pedem a chave têm um plano gratuito.

O SpiderFoot não explora vulnerabilidades. Produz uma lista de pistas para verificar.

## Como fazer o download e instalar o SpiderFoot

No Kali use o pacote: é o caminho mais curto. Em outro sistema com Python 3, use o código-fonte. O nome do comando muda, `spiderfoot` no Kali e `python3 ./sf.py` a partir do código-fonte, mas as opções são as mesmas.

### Kali Linux

```bash
# Instalação no Kali
sudo apt install spiderfoot

# Página web, acessível só pelo seu computador
spiderfoot -l 127.0.0.1:5001
```

Deixe o terminal aberto e abra no navegador `http://127.0.0.1:5001`. O pacote também instala `spiderfoot-cli`, que se conecta a um SpiderFoot já em execução: para lançar varreduras pelo terminal basta `spiderfoot`.

### A partir do código-fonte

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

O comando `pip3` instala as bibliotecas necessárias. Se, ao iniciar, um módulo não carregar, verifique antes de tudo se essa etapa terminou sem erros.

### Docker

No Docker Hub não há uma imagem oficial do projeto: os guias que escrevem `docker pull spiderfoot/spiderfoot` apontam para um nome que hoje não existe. A imagem (o pacote a partir do qual o contêiner é iniciado) é criada a partir do código-fonte, com o arquivo já pronto na pasta:

```bash
# Dentro da pasta spiderfoot-4.0
docker build -t spiderfoot .

# Porta aberta só no seu computador, resultados salvos em um volume
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Não tire `127.0.0.1` de `-p`: só com `5001:5001` o Docker abre a porta em todas as interfaces, e quem está na sua rede consegue acessar uma página que sobe sem senha.

### SpiderFoot no celular (Android) e no Windows

No Windows o caminho simples é o Kali em uma máquina virtual ou o contêiner Docker. Para o celular, o projeto não distribui nem um app nem um arquivo APK: se você encontrar um com esse nome, não vem daqui. Mas dá para abrir no navegador do celular um SpiderFoot rodando no seu computador, depois de ter colocado uma senha nele.

## Site oficial do SpiderFoot, versão online e SpiderFoot HX

O projeto oficial está no [GitHub, na página de smicallef](https://github.com/smicallef/spiderfoot), e o pacote mais seguro e prático é o do Kali. No Google o primeiro resultado costuma ser outro site, então confira onde você está:

| Endereço | O que é |
| --- | --- |
| github.com/smicallef/spiderfoot | O código original, para baixar |
| spiderfoot.net | O site antigo: hoje leva à Intel 471, a empresa que adquiriu o SpiderFoot |
| spiderfoot.tools | Um serviço online que declara não ser afiliado ao projeto |
| spiderfoot.xyz | Um guia independente |

**SpiderFoot HX** era a versão online mantida pela empresa: as páginas dela não existem mais. Hoje a versão original e gratuita se instala, não se usa por um site. Antes de digitar o domínio de um cliente ou um email em um serviço online que leva o mesmo nome, lembre que a pesquisa fica nos sistemas dele.

## SpiderFoot, como usar: primeira varredura pela interface e qual modo escolher

Para a primeira varredura escolha **Passive**: ela coleta dados sem tocar no alvo nem nos seus afiliados.

1. Abra `New Scan` e dê um nome à varredura.
2. Digite o alvo, por exemplo `example.com`.
3. Escolha o modo, ou selecione os módulos individualmente.
4. Clique em `Run Scan Now`.
5. Abra `Browse` para ler os resultados separados por tipo de dado.

| Modo | O que faz | Toca no alvo? | Quando usar |
| --- | --- | --- | --- |
| Passive | Ativa só os módulos que não o contatam | Não | Primeira rodada ou regras que proíbem o contato direto |
| Footprint | Procura o que o alvo mostra na Internet | Sim, visita bastante as páginas web dele | Mapa de uma empresa que você tem permissão para contatar |
| Investigate | Faz uma coleta limitada e consulta blacklists e fontes sobre sites maliciosos | Possivelmente: confira os módulos | Domínio ou IP suspeito |
| All | Ativa todos os módulos | Sim | Coleta completa, quando você pode esperar |

O nome Footprint parece inofensivo, mas gera visitas que o alvo pode ver nos registros dele. Mesmo com Passive fica um rastro em outro lugar: os serviços externos recebem suas consultas e podem associá-las à sua chave API. Em um trabalho, use chaves dedicadas àquele cliente e revogue-as no fim.

A duração depende dos módulos ativados, do tamanho do alvo e dos limites das APIs.

## Login no SpiderFoot: como colocar uma senha

O SpiderFoot não tem credenciais padrão: **a página web básica abre sem senha**. Para ativar o login, crie um arquivo chamado `passwd` na pasta de dados do SpiderFoot, com uma linha neste formato:

`user:password`

Quando o arquivo existir, o SpiderFoot pede usuário e senha. A senha fica em texto puro no arquivo, então escolha uma que você não use em outro lugar. Se você trabalha sozinho, deixe o programa escutando em `127.0.0.1`: quem alcança uma página sem senha pode ler os resultados.

## Usar o SpiderFoot pelo terminal e salvar os resultados

Para salvar uma varredura use `>` seguido do nome do arquivo. **A opção `-f` não indica um arquivo**: mostra apenas os tipos de dado pedidos com `-t`.

```bash
# Varredura passiva pelo terminal, resultado em CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Só os módulos escolhidos: certificados, WHOIS e email
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Lista dos módulos e dos tipos de dado
spiderfoot -M
spiderfoot -T
```

| Opção | Efeito |
| --- | --- |
| `-s` | O alvo |
| `-u` | Escolhe os módulos por uso: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Usa só os módulos que você listar |
| `-t` | Pede certos tipos de dado, e os módulos são escolhidos automaticamente |
| `-f` | Mostra só os tipos pedidos com `-t` |
| `-x` | Usa só os módulos que aceitam o alvo diretamente |
| `-o` | Formato: `tab`, `csv` ou `json` |
| `-q` | Oculta as mensagens, **inclusive os erros** |
| `-max-threads` | Quantos módulos trabalham juntos |

Um arquivo vazio não prova que o alvo esteja limpo. Repita o comando sem `-q`: se houve um erro, agora você o verá.

## Encontrar subdomínios: da rodada passiva às tentativas no DNS

Os subdomínios mostram a quem ataca quais sistemas existem. Nomes como `dev`, `staging`, `admin` ou `vpn` merecem a primeira verificação, porque podem indicar ambientes de teste ou pontos de acesso.

Dos três comandos abaixo **só o primeiro é passivo**. O segundo pode ativar também módulos que contatam o alvo, o terceiro com certeza o contata.

```bash
# Primeira rodada: só módulos que não tocam no alvo
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Só subdomínios, dos módulos que partem direto do domínio: pode tocar no alvo
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Testa nomes comuns: este módulo toca no alvo
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

O primeiro comando salva todos os tipos de dado. No segundo, é `-f` que mostra apenas os nomes, enquanto `-t` escolhe os módulos pelo tipo de dado, sem se importar se tocam no alvo. A opção `-x` reduz o ruído, mas também interrompe a cadeia: não usa os módulos que trabalham só com os dados descobertos pelo caminho. Se o contato for proibido, pare no primeiro.

Cada linha do CSV tem quatro partes: módulo, tipo de dado, dado de origem e dado encontrado. Com este comando você mantém só os subdomínios, sem duplicatas:

```bash
# Do CSV a uma lista limpa de subdomínios
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Módulo | O que você obtém | Toca no alvo? |
| --- | --- | --- |
| `sfp_crt` | Nomes presentes em certificados antigos do crt.sh | Não |
| `sfp_certspotter` | Nomes de certificados da CertSpotter | Não |
| `sfp_dnsbrute` | Subdomínios com nomes comuns | Sim |
| `sfp_dnszonexfer` | A lista DNS completa, se o servidor permitir a transferência de zona | Sim |
| `sfp_spider` | Dados contidos nas páginas web | Sim |
| `sfp_subdomain_takeover` | Subdomínios que outra pessoa poderia assumir | Sim |
| `sfp_s3bucket` | Buckets da Amazon S3 com o nome do alvo, e tenta listar o conteúdo deles | Não, contata a Amazon |
| `sfp_archiveorg` | Versões antigas de arquivos e páginas interessantes da Wayback Machine | Não |

Um nome encontrado em um certificado antigo pode não existir mais. Para ampliar a busca, compare a lista com a do Amass, dedicada à enumeração de subdomínios.

## Pesquisar email com o SpiderFoot: nomes de usuário e vazamentos de dados

Para pesquisar um email com o SpiderFoot, digite-o como alvo, na página web ou depois de `-s`. Se você parte de um domínio, procura os endereços da empresa.

- `sfp_email` coleta os endereços de email.
- `sfp_hunter` pergunta ao hunter.io os emails de um domínio.
- `sfp_accounts` procura o mesmo nome de usuário em quase 200 sites.
- `sfp_github` procura repositórios públicos associados.
- A integração com o [Have I Been Pwned](/pt/artigos/have-i-been-pwned/) indica a presença de um email em vazamentos de dados conhecidos.

Quem ataca usa esses dados para reconstruir o formato dos endereços da empresa e escolher as pessoas a atingir. O MITRE ATT&CK, o catálogo público de técnicas de ataque, chama essa coleta de identidades de T1589.

Um email em um vazamento de dados **não significa que a senha ainda funcione**. Verifique a data e se o dado está em texto puro ou é um hash (uma impressão digital da senha). Um hash não se reverte: a senha precisa ser obtida quebrando-o, ou seja, testando possíveis senhas até uma produzir a mesma impressão. O reuso de senhas só deve ser testado se o escopo do trabalho permitir. Mesmo um nome de usuário igual em dois sites pode pertencer a pessoas diferentes.

## Ler os resultados: uma correlação não é prova

Comece pelas correlações e depois volte ao dado que as gerou. Desde a versão 4.0, 37 regras prontas leem os resultados e sinalizam o que merece atenção. Cada sinalização é uma pista a confirmar manualmente.

| Regra | O que sugere | O que verificar |
| --- | --- | --- |
| `database_exposed` | Banco de dados aberto na Internet | Se ainda responde e de quem é |
| `remote_desktop_exposed` | Área de trabalho remota acessível | Se a porta continua aberta hoje |
| `cloud_bucket_open` | Armazenamento na nuvem aberto | Se realmente pertence ao alvo |
| `dns_zone_transfer_possible` | O DNS entrega a lista de nomes | Se o servidor aceita a requisição |
| `dev_or_test_system` | Sistema de teste | Se está ativo e contém dados reais |
| `outlier_webserver` | Servidor diferente dos outros | Se é um sistema esquecido |
| `open_port_version` | A porta revela a versão | Se a versão declarada é verdadeira |
| `email_in_multiple_breaches` | Email em vários vazamentos de dados | Datas e tipo de dados expostos |

O nível de risco está escrito na regra, não medido no alvo. INFO não indica uma falha.

Dois tipos de dado enganam com frequência:

- `WEBSERVER_BANNER` é o texto com que o servidor se apresenta. Ler “Apache 2.4” indica o que verificar, não que o servidor seja vulnerável.
- `CO_HOSTED_SITE` indica outro site no mesmo IP. Pode ser um cliente da mesma hospedagem: sem uma confirmação, fica fora do teste.

## SpiderFoot no pentest: verificar hosts e portas

Depois do SpiderFoot, verifique quais subdomínios respondem e depois quais portas e serviços estão abertos. A partir daqui você entra em contato com o alvo: é varredura ativa (T1595) e pode aparecer nos registros dele.

Parta de `subdomains.txt`, criado acima, e retire os nomes fora da autorização.

```bash
# Quais subdomínios respondem, com título e tecnologias
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Portas e versões em um host autorizado
nmap -sV -Pn 192.168.56.20 -oA host
```

Em `live.txt` você encontra os hosts que respondem via web, com código de status, título e tecnologias. Um nome ausente pode ainda ter outros serviços ativos. Para filtrar listas longas há o guia sobre httpx para probing HTTP.

No resultado do Nmap observe as portas `open` e a coluna da versão. Com `-Pn` a varredura começa mesmo se o host parecer desligado, então pode demorar mais. As outras opções estão na página sobre os [comandos do Nmap para escanear portas](/pt/artigos/nmap/).

## Repetir a varredura todo dia

Uma varredura agendada revela subdomínios e exposições novos. Este script cria uma pasta para cada dia e salva nela o CSV:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Salve como `/opt/scripts/daily_osint_scan.sh`, torne-o executável e adicione esta linha com `crontab -e` para rodá-lo toda noite às 2h:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

O usuário que executa o script precisa ter permissão de escrita em `/var/scans`. Compare os arquivos de dois dias: um nome novo deve ser verificado, um que sumiu pode ser culpa de uma fonte que não respondeu.

## Criar módulos e regras personalizadas

Escreva um módulo para consultar uma fonte que o SpiderFoot não conhece. Escreva uma regra para sinalizar uma combinação de dados já coletados.

### Módulo personalizado em Python

Salve este código na pasta `modules` do SpiderFoot, em um arquivo Python que tenha o mesmo nome da classe: `sfp_custom_example`.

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

- `watchedEvents` diz quais dados ativam o módulo.
- `producedEvents` diz quais dados ele pode devolver.
- `handleEvent` faz o trabalho e pula os valores já vistos.
- `notifyListeners` passa o resultado para os outros módulos.

O código é um esqueleto: se a fonte responder, ele sempre cria o nome `subdomain` seguido do domínio. Substitua essa parte pela leitura da resposta real, senão você gera um dado falso que os outros módulos vão usar. Depois reinicie o SpiderFoot e procure `sfp_custom_example` na lista de `-M`. Se não estiver lá, confira de novo a pasta e o nome do arquivo.

### Regras de correlação em YAML

Uma regra é uma pergunta ao banco de resultados, escrita em YAML (um formato de texto com campos). Tem quatro seções principais:

| Seção | Para que serve | Exemplo em palavras |
| --- | --- | --- |
| `collections` | Escolhe os dados | Pegue as portas abertas |
| `aggregation` | Agrupa-os | Junte-as por host |
| `analysis` | Avalia-os | Mantenha só os grupos que interessam |
| `headline` | Escreve a frase exibida | Serviço a verificar neste host |

O jeito mais seguro de começar é copiar uma regra pronta parecida e mudar uma parte de cada vez. Alguns exemplos em circulação usam as chaves `trigger` e `action`: eles não seguem essa estrutura e não funcionam, então não comece por eles.

Com `-C` você aplica as regras a uma varredura já feita, sem coletar os dados de novo. Se a regra encontrar algo, leia a frase de `headline` e volte aos dados que a fizeram disparar. O limite é a coleta: se nenhum módulo procurou as portas, uma regra sobre portas não sinaliza nada, mesmo que estejam abertas.

## Alternativas ao SpiderFoot: qual ferramenta escolher

Escolha o SpiderFoot quando quiser cobrir muitas fontes com pouca configuração. As outras ferramentas convêm quando você precisa de mais controle ou de uma busca mais restrita.

| Ferramenta | Como funciona | Quando usar |
| --- | --- | --- |
| SpiderFoot | Coleta e correlação automáticas | Mapa amplo e verificações repetidas |
| Maltego | Grafo guiado manualmente | Seguir as ligações entre pessoas, domínios e empresas |
| Recon-ng | Módulos pelo terminal, adequados a scripts | Controlar cada passo |
| theHarvester | Coleta rápida e direcionada | Uma primeira rodada de emails e subdomínios |

Dá também para combiná-las: colete com o SpiderFoot e depois siga uma relação específica no [grafo do Maltego](/pt/artigos/maltego/). Se quiser um fluxo repetível pelo terminal, veja o Recon-ng; já para uma lista rápida de endereços, basta o theHarvester.

## Problemas comuns

- **A varredura fica em 0%:** os módulos escolhidos podem não aceitar esse tipo de alvo. Um módulo para domínios não começa a partir de um IP.
- **Nenhum resultado:** confira se digitou bem o domínio, tire `-q` e leia os erros.
- **Limite de requisições excedido:** a fonte bloqueou as consultas. Adicione a chave API nas configurações ou verifique o seu plano.
- **Um módulo não carrega:** pode faltar uma biblioteca Python. Repita a instalação de `requirements.txt`.
- **Resultados não salvos:** verifique o espaço em disco e as permissões da pasta de dados.

## Como detectar o SpiderFoot e reduzir o que ele encontra

Uma varredura passiva é difícil de detectar, porque acontece fora da sua rede. A defesa mais útil é reduzir os dados públicos: rode o SpiderFoot no seu domínio e corrija o que aparecer, nesta ordem.

1. **Feche os serviços expostos.** Tire da Internet bancos de dados e área de trabalho remota, e coloque o acesso remoto atrás de uma VPN. Deixe os buckets na nuvem privados.
2. **Desligue os sistemas esquecidos.** Desative os ambientes de teste e apague os registros DNS deles. Um registro que aponta para um serviço abandonado pode permitir um subdomain takeover (alguém assume o controle do subdomínio).
3. **Bloqueie a transferência de zona.** Permita-a apenas para os seus servidores DNS secundários.
4. **Torne inúteis as senhas vazadas.** Ative a autenticação multifator, troque as senhas que apareceram em um vazamento de dados e impeça o reuso delas.
5. **Monitore os certificados novos.** Os registros são públicos: um nome interno escrito em um certificado fica visível para todos.
6. **Limpe os documentos.** Remova os metadados antes de publicar e limite os detalhes técnicos nos anúncios de vaga.

Os módulos ativos, por outro lado, deixam rastros. Nos registros DNS procure muitas requisições para nomes inexistentes em pouco tempo e tentativas de transferência de zona. Nos registros web procure um único endereço que visita muitas páginas em sequência. Limite a frequência das requisições e crie um alerta para esses sinais: eles indicam que uma varredura foi feita, não qual programa a fez.

Alguns dados não podem mais ser retirados do ar: WHOIS histórico, certificados antigos e vazamentos já publicados. Trate-os como conhecidos por quem ataca.

Proteja também o seu SpiderFoot. O banco de dados dele reúne emails, pontos fracos e dados de clientes: mantenha a página web local, defina a senha e apague as varreduras que não servem mais.

## Perguntas frequentes sobre o SpiderFoot

### O SpiderFoot é gratuito?

Sim, o SpiderFoot 4.0 é software livre sob licença MIT. Alguns serviços externos que ele consulta podem ser pagos: muitos oferecem um plano gratuito, com limites de requisições.

### Usar o SpiderFoot é legal?

Depende do que você procura, de quem e com quais módulos. Consultar fontes públicas é diferente de contatar os sistemas de outras pessoas, e mesmo dados pessoais públicos têm regras próprias. Para um teste é preciso uma autorização por escrito que indique os alvos e as atividades permitidas. No Brasil, a invasão de dispositivo informático é punida pelo artigo 154-A do Código Penal.

### É seguro instalar o SpiderFoot?

O código é aberto e o Kali o distribui como pacote: baixe-o dali ou do projeto oficial. O risco prático é a configuração, porque a página web inicia sem senha. Deixe-a acessível apenas do seu computador.

### Existe um jeito de usar o SpiderFoot online?

Não na versão original: você o usa pelo navegador, mas o programa roda na sua máquina. Os sites que oferecem SpiderFoot online não fazem parte do projeto. Se você quiser acessá-lo de fora de casa, coloque-o em um servidor seu com senha e limite quem pode entrar.

## Fontes

- [SpiderFoot no Kali Linux: pacote e opções](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: coleta de informações sobre o alvo](https://attack.mitre.org/tactics/TA0043/)
