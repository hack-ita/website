---
title: "Shodan: o que é, como funciona e como usar (com dorks)"
description: "Shodan encontra webcams, servidores e bancos de dados expostos na internet. Guia prático: conta grátis, filtros, dorks, busca por IP, API e como sair da lista."
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan é o motor de busca de dispositivos conectados à internet: mostra quais portas estão abertas e o que responde.** Aqui você aprende a usá-lo do zero: conta gratuita, filtros, dorks prontos e linha de comando. Depois vê como ele entra em um penetration test e como tirar as suas máquinas dos resultados.

## O que é o Shodan e para que serve

Ao contrário do Google, que procura páginas web, o Shodan procura **aparelhos e serviços**: servidores, roteadores, câmeras, impressoras, bancos de dados, sistemas de controle industrial. Ele se conecta a cada endereço da internet, testa as portas mais comuns e guarda a resposta. Essa resposta se chama **banner**: geralmente traz o nome do programa, a versão e algumas configurações.

Quem ataca usa para achar um alvo fraco sem enviar nenhum pacote para ele. Quem defende usa para descobrir o que deixou aberto antes dos outros.

## Como funciona o Shodan

![Shodan coleta primeiro as respostas, você pesquisa na base de dados](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEaXNwb3NpdGl2byB8IFNob2RhbiB8IFZvY8OqJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFRlc3RhIGFzIHBvcnRhcyBtYWlzIGNvbXVucyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBSZXNwb25kZSBjb20gbyBiYW5uZXImcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUGVzcXVpc2EgY29tIHVtIGZpbHRybyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBSZWNlYmUgb3MgZGFkb3MgasOhIGNvbGV0YWRvcyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzIuMDk4MSIgeT0iODkiIHdpZHRoPSIzMTcuMTM3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gVGVzdGEgYXMgcG9ydGFzIG1haXMgY29tdW5zPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMzgiIHgyPSIxMDUuMzMzIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Ny4zMjg3IiB5PSIxNjIiIHdpZHRoPSIyNjYuNjc2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUmVzcG9uZGUgY29tIG8gYmFubmVyPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjExIiB4Mj0iMjc2IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDAuMjMzIiB5PSIyMzUiIHdpZHRoPSIyNTguMjAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUGVzcXVpc2EgY29tIHVtIGZpbHRybzwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjExLjE1IiB5PSIzMDgiIHdpZHRoPSIzMTYuMzY3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmVjZWJlIG9zIGRhZG9zIGrDoSBjb2xldGFkb3M8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1NyIgeDI9IjQ1NC42NjciIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRpc3Bvc2l0aXZvPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaG9kYW48L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Wb2PDqjwvdGV4dD4KPC9zdmc+Cg==)

Quando você pesquisa, portanto, consulta uma base já coletada: o aparelho não vê o seu endereço. Só que essa base tem data. O Shodan relê a internet pelo menos uma vez por semana, e a busca mostra os últimos **30 dias**: uma porta pode já estar fechada.

## Shodan é pago? Quanto custa e como funcionam os créditos

Para começar não precisa pagar: basta uma conta gratuita. Os limites chegam com os **créditos de busca**: você gasta um crédito quando usa um filtro ou abre a segunda página. Um crédito vale 100 resultados e é renovado no início do mês.

| O que você usa | O que precisa |
| --- | --- |
| Busca com uma palavra, primeira página | Conta gratuita, nenhum crédito |
| InternetDB (portas e CVEs de um IP) | Nada, nem conta |
| Filtros, páginas seguintes, download | Créditos de busca |
| Nova leitura de um IP | Créditos de varredura, um por IP |
| Filtro `vuln` | Plano que inclua o filtro ou conta universitária |

A **Membership** é pagamento único, 49 dólares, e dá 100 créditos por mês: para estudar é a escolha mais sensata. No passado foi vendida várias vezes por poucos dólares, inclusive na Black Friday. Com um e-mail universitário você pode pedir gratuitamente o upgrade acadêmico. Os preços mudam: consulte a página oficial antes de pagar.

## Como usar o Shodan: a primeira pesquisa

1. Cadastre-se em **shodan.io** e entre.
2. Digite o nome de um produto, por exemplo `nginx`, e veja os resultados.
3. Adicione um filtro: `nginx country:BR` mostra só o Brasil.
4. Abra um IP: você encontra portas, banners, certificado e data da última leitura.
5. Use a coluna à esquerda para ver os países, as portas e as organizações mais frequentes.

Quatro regras bastam para quase tudo:

- Um filtro se escreve `filtro:valor`, **sem espaços** depois dos dois-pontos.
- Se o valor tiver espaços, use aspas: `org:"Acme Corporation"`.
- Quando há vários filtros, todos são aplicados.
- O sinal de menos na frente exclui: `-country:US`.

O filtro `country:BR` limita a busca ao Brasil, e `city:`, a uma cidade. A localização é estimada pelo endereço IP, então pode estar errada.

### Mapas, imagens e extensão para o navegador

Além da busca em shodan.io, há outros três caminhos:

- **Shodan Maps** (`maps.shodan.io`) coloca os resultados no mapa: útil para ver onde um problema se concentra.
- **Shodan Images** (`images.shodan.io`) mostra só as capturas de tela coletadas.
- **A extensão oficial** para Chrome e Firefox mostra IP, país e portas abertas do site que você está visitando.

Você não precisa baixar nenhum programa para começar: bastam o site ou o cliente de linha de comando. Desconfie de apps que pedem a sua API key.

### Baixar o Shodan: apps, APK e Android

Para pesquisar não precisa baixar nada: o shodan.io também abre no navegador do celular. No computador você pode instalar o cliente oficial com Python, como explicado mais adiante.

Os **APKs** que circulam fora das lojas oficiais são um risco: um app que pede a sua API key pode gastar os seus créditos, e você não sabe o que mais ele faz. Se precisa de acesso rápido pelo celular, salve o shodan.io na tela inicial.

## Filtros Shodan: a tabela para ter sempre à mão

| Filtro | Exemplo | O que encontra |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Tudo o que responde na sua rede |
| `org` e `asn` | `org:"Acme Corporation"` | Endereços de uma empresa ou de uma operadora |
| `hostname` | `hostname:example.com` | Máquinas com aquele nome DNS |
| `port` | `port:3389` | Uma porta específica |
| `product` e `version` | `product:nginx version:1.18.0` | Programa e versão |
| `http.title` | `http.title:"Index of /"` | Título da página |
| `http.html` | `http.html:"admin login"` | Texto dentro da página |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Sites com o mesmo ícone |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certificados emitidos para aquele nome |
| `has_screenshot` | `has_screenshot:true` | Serviços dos quais existe uma imagem |
| `after` e `before` | `after:01/12/2026` | Data da leitura, dia/mês/ano |
| `hash` | `port:23 -hash:0` | Com o menos, tira as respostas vazias |

## O que pesquisar no Shodan: shodan dorks para serviços abertos

Um **dork** é uma busca já pronta para um caso específico. Estes procuram serviços que respondem sem senha ou mostram informação demais. Na fase de reconhecimento de um penetration test, acrescente sempre `net:` ou `org:` com o perímetro escrito na autorização.

| O que está exposto | Dork | Por que é grave |
| --- | --- | --- |
| Desktop remoto VNC sem senha | `"authentication disabled" "RFB 003.008"` | Qualquer um vê e usa a tela |
| MongoDB sem senha | `"MongoDB Server Information" port:27017 -authentication` | Dados legíveis e apagáveis |
| API do Docker | `"Docker Containers:" port:2375` | Dá para assumir o controle do servidor |
| Pastas compartilhadas do Windows | `"Authentication: disabled" port:445` | Arquivos abertos para todos |
| FTP anônimo | `"220" "230 Login successful." port:21` | Arquivos baixáveis, às vezes editáveis |
| Depuração do Android | `"Android Debug Bridge" "Device" port:5555` | Comandos no celular ou na TV |
| Jenkins sem login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Código e credenciais dos projetos |
| Controladores industriais Siemens | `"Siemens, SIMATIC" port:161` | Um controlador industrial na internet |

Um resultado não prova a falha. Alguns são **honeypots**, ou seja, armadilhas feitas para observar quem ataca, e outros já foram corrigidos. Para cada serviço, comece pelos guias sobre [RDP](/pt/artigos/rdp/), MongoDB e Elasticsearch.

## Como ver câmeras com o Shodan: encontrar as câmeras expostas

As câmeras aparecem no Shodan porque o roteador as deixa acessíveis de fora, muitas vezes com a senha de fábrica. Estas buscas reconhecem os modelos pelo banner:

| O que procura | Busca |
| --- | --- |
| Fluxos de vídeo RTSP com uma imagem salva | `port:554 has_screenshot:true` |
| Celulares usados como câmera | `"Server: IP Webcam Server" "200 OK"` |
| Programa Yawcam para PC | `"Server: yawcam" "Mime-Type: text/html"` |

**Encontrar uma câmera não autoriza você a acessá-la.** Testar uma senha num sistema alheio pode ser crime, mesmo que a senha seja “admin”. Para verificar a sua casa, procure o seu IP público e veja se aparece a porta 554 ou a página de login. Como esse protocolo funciona está explicado no artigo sobre a porta 554 RTSP.

### Shodan Brasil: câmeras abertas no país e o que pesquisar

Para buscar só no Brasil, acrescente o país à busca, e a cidade se precisar:

```text
port:554 country:BR
port:554 country:BR city:"São Paulo"
```

O resultado diz quantas câmeras respondem e qual programa usam. Use para entender se a sua também está ali: compare o IP com o IP público de casa ou da empresa. Entrar na câmera de outra pessoa é crime: o artigo 154-A do Código Penal brasileiro, criado pela Lei Carolina Dieckmann, pune quem invade dispositivo alheio.

Se encontrar a sua, troque a senha, atualize o firmware e veja as imagens de fora só por VPN.

## Shodan IP: pesquisar um IP de graça com InternetDB

O InternetDB é o serviço do Shodan para quem quer uma resposta rápida. Não precisa de conta nem de chave:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` são as portas vistas abertas, `vulns` as CVEs ligadas à versão encontrada. É prático para ordenar uma lista longa de IPs antes dos testes de verdade.

## Shodan pela linha de comando e a API key

A **API key** (a chave pessoal para usar o Shodan via código) fica na página da sua conta. Coloque-a na variável `SHODAN_API_KEY` e nunca a salve em um repositório público.

```bash
# Ambiente separado e cliente oficial
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Salva a chave no computador
shodan init "$SHODAN_API_KEY"
# Créditos restantes
shodan info
```

> Se aparecer `No module named 'pkg_resources'`, falta o setuptools: o cliente 1.31.0 precisa dele, mas as versões recentes do Python não o instalam mais sozinhas. Por isso ele já está no comando acima.

Os comandos para usar primeiro:

```bash
# Quantos resultados há, sem baixá-los
shodan count port:3389 country:BR
# Tudo o que o Shodan sabe sobre um IP
shodan host 203.0.113.10
# Também as leituras passadas
shodan host --history 203.0.113.10
```

`count` não gasta créditos: comece por ele e restrinja a busca até o número ficar administrável. `--history` chega até 90 dias atrás.

### Baixar os resultados sem desperdiçar créditos

Baixe uma vez e depois trabalhe no arquivo. `parse` e `convert` leem do seu disco e não custam nada.

```bash
# Baixe uma vez só (100 resultados = 1 crédito)
shodan download --limit 500 acme net:203.0.113.0/24
# Depois filtre o arquivo quantas vezes quiser, de graça
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Planilha para o relatório
shodan convert acme.json.gz xlsx
```

## Shodan em um penetration test: do nome da empresa aos alvos

Suponha que você tenha só um domínio e uma autorização assinada. O caminho é este:

1. **Encontre as máquinas.** Parta do domínio, dos certificados e da rede da empresa.
2. **Veja o quadro geral.** Portas e produtos estranhos aparecem nas estatísticas.
3. **Procure o que ninguém lembra**: servidores de teste, painéis, VPNs antigas.
4. **Confirme** com uma varredura sua: o Shodan pode estar dias atrasado.
5. **Teste a falha** só nos alvos confirmados e incluídos no escopo.

```bash
# Subdomínios e registros DNS, com os detalhes dos IPs
shodan domain --details example.com
# Portas, produtos e CVEs mais frequentes na rede
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Se `stats` mostrar poucas máquinas, amplie com o Amass, que procura subdomínios em muitas outras fontes.

### Encontrar o servidor atrás de uma CDN

Uma CDN, por exemplo a Cloudflare, esconde o endereço real do site. Muitas vezes, porém, o servidor ainda responde a todos com o mesmo certificado ou o mesmo ícone. No primeiro caso basta `ssl.cert.subject.cn:example.com`. No segundo é preciso o número que o Shodan calcula a partir do ícone:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Salve o script como `favicon_hash.py` e use o número no filtro `http.favicon.hash`. Um IP que não pertence à CDN é um candidato. Se realmente responder, quem ataca pode contornar o firewall web: a defesa é aceitar tráfego só dos endereços da CDN.

### Confirmar com Nmap e Nuclei

```bash
# Confirme com o Nmap os endereços encontrados
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

A partir daqui os pacotes saem de você e aparecem nos logs. O [Nmap](/pt/artigos/nmap/) diz se a porta ainda está aberta, o Nuclei verifica as falhas conhecidas. O Nmap também pode consultar só a base de dados do Shodan, sem tocar no alvo:

```bash
# Consulte os dados do Shodan sem enviar pacotes ao alvo
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Cuidado com as **CVEs** (os códigos que identificam uma falha). O Shodan quase sempre as deduz pela versão e as marca como não verificadas. Uma distribuição Linux pode ter corrigido o defeito sem mudar o número da versão: no relatório escreva só o que você confirmou.

## Usar a API do Shodan com Python

Este script lista os serviços da sua rede e para nos primeiros 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` passa sozinho para a página seguinte e gasta um crédito a cada 100 resultados: o limite no código evita que você os esgote sem perceber. Para muitos endereços isolados, o InternetDB é melhor.

## Alternativas ao Shodan

| Serviço | Quando escolher |
| --- | --- |
| Censys | Certificados e hosts descritos em detalhes |
| ZoomEye | Segunda opinião, com boa cobertura na Ásia |
| FOFA | Busca de painéis e aplicações web |
| InternetDB | Verificação rápida de muitos IPs, grátis |

Cada um enxerga a internet em momentos diferentes. Em um trabalho importante use pelo menos dois: o que falta em um costuma estar no outro.

### Censys ou Shodan: qual escolher?

Comece pelo **Shodan** se procura dispositivos, câmeras, equipamentos industriais ou quer dorks já prontos: tem mais exemplos públicos e um cliente simples. Comece pelo **Censys** se trabalha com certificados ou quer reconstruir todas as máquinas ligadas a um domínio.

## Como tirar seus dispositivos do Shodan

Bloquear os endereços do Shodan não basta: os outros continuam vendo você. O que importa é fechar o que não é necessário.

| O que você encontra | O que fazer |
| --- | --- |
| Desktop remoto, SSH, painéis de administração | Acesso só por VPN, com segundo fator |
| Bancos de dados e API do Docker | Escuta só local ou na rede interna, acesso com senha |
| Câmeras, NAS, impressoras | Remova o redirecionamento de porta no roteador e desligue o UPnP (abertura automática de portas) |
| Site atrás de CDN | O firewall aceita só os endereços da CDN |
| Versão antiga | Atualize: esconder a versão no banner não fecha a falha |

Depois da correção, peça uma nova leitura, que custa um crédito de varredura por IP:

```bash
# Peça uma nova leitura depois de fechar a porta
shodan scan submit 203.0.113.10
```

Se não tiver créditos, aguarde a leitura seguinte. Um serviço fechado desaparece da busca no máximo em 30 dias.

### Shodan Monitor: ser avisado quando uma porta abre

O Shodan Monitor acompanha as suas redes e avisa quando algo muda. Com a Membership você cobre 16 endereços IP.

```bash
# Crie o alerta na sua rede e mostre o seu ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Alertas úteis: serviço novo, banco aberto, falha, certificado vencido
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Mesma coisa partindo do domínio
shodan alert domain example.com
```

No lugar de `ALERT_ID` coloque o código mostrado por `alert list`. O alerta mais importante é `new_service`: ele sinaliza cada porta que antes não existia. Acrescente também o domínio, porque uma máquina ligada na nuvem pode ficar fora da sua rede.

## O Shodan é legal?

**Sim: pesquisar no Shodan é legal**, porque você lê dados já coletados. Muda tudo quando você se conecta ao dispositivo.

| O que você faz | Pode? |
| --- | --- |
| Pesquisar e ler os resultados | Sim |
| Verificar os seus IPs ou os de um cliente, com autorização dele | Sim |
| Entrar em um serviço alheio sem senha | Não: no Brasil pode ser invasão de dispositivo informático (artigo 154-A do Código Penal) |
| Testar a senha de fábrica | Não, vale a mesma regra |

Se encontrar por acaso um serviço exposto e perigoso, não o acesse: avise o proprietário ou o CERT.br com IP, porta e data.

## Perguntas frequentes sobre o Shodan

### O Shodan pode encontrar a minha localização ou o meu computador de casa?

A localização exata não: de um IP ele mostra país e cidade, ou seja, uma estimativa. Do computador de casa ele vê o roteador, isto é, o endereço público. Um PC atrás do roteador só aparece se alguém tiver aberto uma porta até ele.

### Com que frequência o Shodan é atualizado?

Pelo menos uma vez por semana. As redes acompanhadas pelo Shodan Monitor são relidas várias vezes por dia.

### O Shodan é seguro?

Sim. Você lê dados já coletados e não se conecta aos dispositivos. O risco está em outro lugar: nos apps não oficiais que pedem a sua API key e na chave salva dentro de um programa que você depois publica.

### Por que um filtro não dá resultados?

Geralmente há um espaço depois dos dois-pontos, faltam as aspas ou o filtro não está incluído no seu plano, como `vuln`.

### O que significa o nome Shodan?

Vem de SHODAN, a inteligência artificial vilã do videogame System Shock. Nas artes marciais japonesas, shodan é o primeiro dan da faixa preta, mas não tem nada a ver com o motor de busca.

### O Shodan e o Google são a mesma coisa?

Não. O Google lê o conteúdo das páginas, o Shodan lê a resposta dos serviços, inclusive dos que não têm site.

## Fontes

- [Shodan Help Center: search syntax, credits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: network monitoring, timeframes, vulnerabilities](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: property hashes and favicon](https://help.shodan.io/mastery/property-hashes)
