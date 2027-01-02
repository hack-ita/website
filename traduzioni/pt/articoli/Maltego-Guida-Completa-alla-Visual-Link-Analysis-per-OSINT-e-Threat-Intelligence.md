---
title: "Maltego: o que é, download, como usar e OSINT na prática"
description: "Maltego explicado de forma simples: o que é, se é gratuito, como baixar e fazer a primeira investigação. Veja Transform, Machine e como conferir resultados."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**O Maltego é um programa que busca informações públicas sobre domínios, e-mails, pessoas e redes e as mostra como um mapa de conexões.** Existe uma versão gratuita. Aqui você vê como instalar, como fazer a primeira pesquisa e como usar em um teste de segurança sem confundir uma pista com uma prova.

## O que é o Maltego e para que serve?

O Maltego é um programa de OSINT, ou seja, de pesquisa em fontes públicas. Você começa com um dado, como um domínio, um e-mail ou um endereço IP. O Maltego consulta várias fontes e desenha um **mapa** do que está ligado a ele.

Ele é útil quando há muitos dados e o que importa são as ligações: dois sites no mesmo servidor, a mesma pessoa por trás de duas empresas, um subdomínio antigo esquecido. Um pentester usa o programa para preparar um teste autorizado. Quem defende usa para ver o que se encontra na internet sobre a própria empresa.

Cinco palavras bastam para entender o programa:

| Palavra | O que significa | Exemplo |
| --- | --- | --- |
| **Entity** | Um ponto no mapa | `example.com`, um IP, um e-mail |
| **Transform** | A busca que parte de um ponto e encontra outros | Do domínio aos seus IPs |
| **Link** | A linha entre dois pontos | Este domínio usa este IP |
| **Pivot** | Recomeçar a partir de um ponto recém-encontrado | Do IP aos outros sites hospedados ali |
| **Machine** | Várias Transforms executadas em sequência | Footprint L1 em um domínio |

![O Maltego consulta as fontes e desenha as conexões](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IE1hbHRlZ28gfCBGb250ZXMgcMO6YmxpY2FzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IERpZ2l0ZSB1bSBkb23DrW5pbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBUcmFuc2Zvcm06IG8gcXVlIHZvY8OqIHNhYmU/JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IElQLCBlLW1haWwsIHN1YmRvbcOtbmlvcyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBNYXBhIGRlIGNvbmV4w7VlcyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQaXZvdCBlbSB1bSBub3ZvIHBvbnRvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ5MSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ3OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI4My41MjIzIiB5PSIxMTQiIHdpZHRoPSIyMTQuMjg5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRGlnaXRlIHVtIGRvbcOtbmlvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTEuMTUiIHk9IjE4NyIgd2lkdGg9IjMxNi4zNjciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm06IG8gcXVlIHZvY8OqIHNhYmU/PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzcuMzQ0IiB5PSIyNjAiIHdpZHRoPSIyNjMuOTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBJUCwgZS1tYWlsLCBzdWJkb23DrW5pb3M8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDkiIHgyPSIyODQiIHkyPSIzMDkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjgzLjMyOTciIHk9IjMzMyIgd2lkdGg9IjIxNC42NzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBNYXBhIGRlIGNvbmV4w7VlczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgyIiB4Mj0iMTA1LjMzMyIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTkuMDYyMSIgeT0iNDA2IiB3aWR0aD0iMjYzLjIwOSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBpdm90IGVtIHVtIG5vdm8gcG9udG88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0NTUiIHgyPSIyNzYiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Wb2PDqjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk1hbHRlZ288L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Gb250ZXM8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cMO6YmxpY2FzPC90ZXh0Pgo8L3N2Zz4K)

## O Maltego é gratuito? Planos e preços

Sim, existe um Maltego free: um plano gratuito sem prazo de validade. Ele se chama **Basic** e inclui a Community Edition, muitas vezes abreviada como Maltego CE. Estes são os preços lidos no site oficial em 1º de janeiro de 2027:

| Plano | Preço | Créditos por mês |
| --- | --- | --- |
| Basic | 0 euro | 200 |
| Basic+ | 0 euro, com e-mail governamental ou de uma organização | 1.000 |
| Entry | 3.000 euros por ano | 10.000 |
| Professional | 7.500 euros por ano | 20.000 ou 40.000 |
| Enterprise | Sob consulta | A combinar |

A versão gratuita tem dois limites que você logo vai notar: **24 resultados por Transform** e **10.000 entities por grafo**. Os créditos servem para os dados vendidos pelo Maltego, e os que não forem usados se perdem no fim do mês.

Em guias antigos você ainda encontra os nomes Classic e XL: hoje eles não estão mais na página de preços. Se você precisa usar o plano gratuito no trabalho, confira antes o contrato no site.

### Chave de licença, keygen e crack do Maltego

Você não precisa de chave de licença para o plano gratuito: basta entrar com uma conta, o **Maltego ID**. Os “keygen” e os “crack” são programas de desconhecidos que você executa no seu PC, ou seja, o jeito mais clássico de pegar um malware. Além disso, as buscas passam pelos servidores do Maltego e de outros fornecedores, então um programa modificado não libera dados pagos para você.

## Qual é o site do Maltego? Download e instalação

O site oficial é **maltego.com**: baixe o programa só por lá. Ele precisa de Java de 64 bits, versão 8, 11 ou 17, e de pelo menos 8 GB de RAM.

| Sistema | O que escolher |
| --- | --- |
| Windows | O arquivo EXE com Java incluído, se você ainda não tem Java |
| Mac | O arquivo DMG, para arrastar para Aplicativos |
| Linux | O pacote DEB, RPM ou ZIP |
| Kali Linux | O pacote `maltego`, com `apt` |

No Kali:

```bash
sudo apt update
sudo apt install maltego
```

No Ubuntu e no Debian, baixe o DEB e, na mesma pasta, use o nome dele no lugar do exemplo:

```bash
sudo apt install ./Maltego.deb
```

Na primeira vez, escolha **Maltego ID**, depois **Online Activation** e **Browser Login**. Faça o login no navegador e volte para o programa.

## Como usar o Maltego gratuito: a primeira pesquisa

Para usar o Maltego gratuito, comece com uma pesquisa simples, em poucos passos.

1. Abra um grafo novo.
2. Arraste para a tela uma entity **Domain** e digite o domínio: o seu, ou um para o qual você tem autorização.
3. Clique com o botão direito: aparece a lista de Transforms adequadas para um domínio.
4. Execute primeiro as que atuam no DNS: elas encontram nomes, servidores de e-mail e endereços IP.
5. Escolha um resultado interessante e recomece a partir dele. Isso é o pivot.

Execute uma Transform por vez. Executando todas de uma vez, você gasta créditos e enche o grafo de dados que não pediu.

### Machines: uma pesquisa já pronta

Uma Machine executa várias etapas sozinha. Clique em **Run Machine**, escolha uma, digite o domínio e clique em **Finish**. Estas já vêm incluídas e são gratuitas:

| Machine | Quando usar |
| --- | --- |
| Footprint L1 | Primeiro olhar para um domínio |
| Footprint L2 e L3 | Pesquisa mais ampla, com mais resultados para limpar |
| Footprint XXL | Empresas com muitos domínios |
| Company Stalker | E-mails ligados a um domínio |
| Person - Email Address | E-mail de uma pessoa |

Comece pela L1. As outras ampliam a busca e, junto com ela, também os erros.

## Maltego OSINT: três pesquisas úteis em um teste de intrusão (pentest)

Os exemplos usam `example.com`. Use os mesmos procedimentos apenas no escopo descrito na sua autorização.

### Do domínio aos servidores esquecidos

É a pesquisa que mais rende. Parta do domínio, encontre os subdomínios e observe os nomes: `old`, `dev`, `staging` e `vpn` costumam indicar máquinas que ninguém atualiza.

Uma fonte excelente são os **certificados HTTPS**: todo certificado público acaba em um registro aberto a todos, com os nomes dos sites. Você pode ler isso também sem o Maltego:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

A partir dos IPs encontrados, vá ao [Shodan](/pt/artigos/shodan/), que mostra portas e serviços já vistos por outros, sem que você toque no servidor.

### Do e-mail à pessoa

A partir de um endereço corporativo você pode chegar ao nome, aos perfis públicos e ao padrão dos e-mails, por exemplo nome.sobrenome. O padrão serve para preparar a lista de usuários para um teste de senha autorizado.

Se o e-mail aparece em um vazamento de dados, você encontrou uma **pista, não uma senha**. É preciso ver o que aquele vazamento contém. Se houver um hash, teste offline com o [Hashcat](/pt/artigos/hashcat/); se houver só o e-mail, você sabe apenas que aquela conta existia.

### Do IP a outros sites

A partir do IP você pode chegar à rede e aos outros sites hospedados ali. Cuidado com as **hospedagens compartilhadas**: no mesmo endereço podem existir centenas de sites de outras pessoas. Estar perto não significa pertencer à mesma empresa.

## Confira um resultado antes de acreditar nele

Uma linha no grafo diz “uma fonte ligou estes dois dados”. Não diz que isso seja verdade hoje. Antes de colocar no relatório, faça três perguntas: de qual fonte vem, de que data é e uma segunda fonte confirma?

Para um domínio bastam três comandos. Os dois primeiros pedem informações a serviços públicos; o terceiro **contata o servidor de verdade**, por isso precisa de permissão:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Importar dados do theHarvester para o Maltego

O theHarvester é mais rápido para coletar e-mails e subdomínios, e o Maltego é melhor para mostrá-los. Use os dois juntos. Primeiro colete e salve em JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Depois salve este script como `harvest_to_csv.py`. Ele cria uma tabela com o domínio na primeira coluna e o que foi encontrado na segunda:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Com um arquivo de teste, o resultado é este:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

No Maltego, abra a aba **Import | Export**, escolha **Import a 3rd Party Table** e indique o que cada coluna contém. O programa desenha as linhas sozinho.

## Criar uma Transform em Python

Se você tem uma fonte própria, por exemplo um inventário interno, pode conectá-la. Muitos guias ainda usam `maltego-trx`, mas esse projeto foi arquivado em julho de 2026. O atual se chama **maltego-transforms** e exige Python 3.11 ou superior.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Este `project.py` recebe um domínio e devolve os seus endereços IP:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Inicie-o e, de outro terminal, confira se a Transform aparece:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

No laboratório, a função, com o domínio `localhost`, devolveu `127.0.0.1`. Para usá-la no programa, acrescente ao Maltego o endereço do servidor local, que termina com `/seed`. Deixe o servidor só no seu PC: quem o alcança pode usar a sua fonte.

## O Maltego deixa rastros?

Em geral o alvo não percebe nada, porque o Maltego consulta fontes externas. Há, porém, duas exceções:

- **algumas Transforms contatam o site**, por exemplo as que fazem uma cópia ou uma captura de tela;
- **o fornecedor dos dados sabe o que você pesquisou**, com qual conta e quando.

Para um cliente, use contas e chaves separadas, leia a descrição da Transform antes de executá-la e, ao final do trabalho, apague grafos e chaves. Lembre-se também de que você está coletando dados de pessoas reais: no Brasil vale a LGPD, a lei de proteção de dados, e na Europa o GDPR, mesmo quando a informação é pública.

## Como se proteger: reduza o que o Maltego encontra sobre você

- **Faça a pesquisa sobre o seu domínio** umas duas vezes por ano e compare os mapas.
- **Desative os subdomínios antigos** e remova também o registro DNS.
- **Não coloque nomes internos nos certificados**: eles acabam em um registro público.
- **Verifique os e-mails da empresa** em vazamentos e troque as senhas envolvidas.
- **Retire detalhes técnicos** de vagas de emprego, perfis e documentos publicados. Autor e programas escondidos nos arquivos aparecem com o FOCA.

## Alternativas ao Maltego

| Programa | Escolha certa quando |
| --- | --- |
| theHarvester | Você quer e-mails e subdomínios rapidamente |
| [SpiderFoot](/pt/artigos/spiderfoot/) | Você quer executar muitas verificações automaticamente |
| Recon-ng | Você trabalha no terminal e quer repetir os mesmos passos |
| Maltego | Você precisa entender e mostrar as conexões |

Todos podem ser usados gratuitamente, pelo menos em alguma versão. Um caminho prático é coletar com um dos três primeiros, organizar com o Maltego e verificar manualmente.

## Problemas comuns

| Problema | Causa provável | Solução |
| --- | --- | --- |
| O Maltego não abre | O Java está faltando ou é de versão errada | Instale o Java 17 de 64 bits, ou o pacote do Windows com Java incluído |
| Zero resultados | Falta uma chave, ou os créditos acabaram | Verifique as configurações da Transform e a sua conta |
| Sempre 24 resultados | É o limite da versão gratuita | Comece com um dado mais preciso |
| Grafo ilegível | Pontos demais | Apague os que não têm ligações e divida em vários arquivos |

## Perguntas frequentes

**O Maltego é seguro?** Sim, o programa oficial é, desde que você o baixe do site. Os resultados, porém, precisam ser conferidos, porque dependem das fontes.

**O Maltego é legal?** Sim. O que conta é como você o usa: coletar dados sobre uma pessoa sem um motivo válido pode violar a privacidade, e tentar acessar sistemas encontrados sem permissão é crime.

**Dá para usar o Maltego online?** Sim, existe uma versão do Maltego Graph para o navegador. Na sua conta você vê se o seu plano a inclui.

**O Maltego faz varredura de portas?** Não, esse não é o trabalho dele. Ele pode mostrar dados já coletados por outros, como os do Shodan. Para uma varredura, use o Nmap.

## Fontes

- [Documentação do Maltego: limites da Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Documentação do Maltego: instalação, requisitos e ativação](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Documentação do Maltego: Machines e importação de tabelas](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
