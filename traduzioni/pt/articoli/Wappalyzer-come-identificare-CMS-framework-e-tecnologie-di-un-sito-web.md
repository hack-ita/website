---
title: "Wappalyzer: o que é, como usar e o que fazer depois"
description: Wappalyzer descobre com quais tecnologias um site é feito. Veja como instalar no Chrome e no Firefox, usar no terminal e ir do resultado à falha para testar.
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
O Wappalyzer é uma extensão gratuita que mostra as tecnologias de um site: CMS, servidor, bibliotecas. Aqui você aprende a usá-lo no navegador e pelo terminal, a reconhecer os resultados errados e a escolher a verificação certa para cada tecnologia encontrada.

## O que é Wappalyzer e para que serve

**Wappalyzer** é uma extensão gratuita para o navegador que mostra **com o que um site é feito**. Você abre uma página, clica no ícone e lê o CMS (o programa que gerencia o conteúdo, como o WordPress), o servidor web, as bibliotecas JavaScript e as ferramentas de estatística.

O Wappalyzer é usado por desenvolvedores, agências e quem trabalha com segurança. Em um teste de intrusão (pentest), ele é um dos primeiros passos: se você sabe o que tem por baixo, sabe quais falhas procurar. Essa etapa se chama **fingerprinting**, ou seja, tirar a impressão digital do site.

## Download do Wappalyzer: como instalar no Chrome, Firefox e celular

Para instalar a extensão Wappalyzer, use a loja do seu navegador ou do seu aparelho:

| Onde você usa | Como instalar |
| --- | --- |
| Chrome, Brave e Opera | Pela Chrome Web Store |
| Firefox | Pelos complementos da Mozilla |
| Edge | Pela loja do Edge |
| Android | Com o Firefox, pelos seus complementos: o Chrome para Android não aceita extensões |
| Safari, iPhone e iPad | Pela App Store, com o app Wappalyzer |

Comece pela [página oficial dos apps](https://www.wappalyzer.com/apps/): ela leva à loja certa e evita cópias. Não é preciso se cadastrar.

### Como usar o Wappalyzer

1. Abra o site que você quer verificar e espere terminar de carregar.
2. Clique no ícone do Wappalyzer. Se não o vir, procure no menu de extensões (o ícone de peça de quebra-cabeça) e fixe-o na barra.
3. Leia as tecnologias, divididas por categoria. Ao lado de algumas aparece a versão.
4. Abra outras páginas: login, carrinho e área do cliente podem usar programas diferentes da home.

O último passo é o que quase todo mundo pula. Um blog em WordPress e uma loja em outro programa podem aparecer sob o mesmo nome.

## O Wappalyzer é grátis? Planos e preços

Sim, a extensão é gratuita e não expira. Você só paga se quiser dados sobre empresas ou grandes volumes de sites.

| Plano | Preço | O que acrescenta |
| --- | --- | --- |
| Grátis | US$ 0 | Extensão e buscas individuais. Com uma conta gratuita você vê também o histórico de 12 meses |
| Plus | US$ 15 por mês, pagamento anual | Contatos e dados da empresa |
| Pro | US$ 200 por mês | Listas de sites para quem vende |
| Business | US$ 375 por mês | Mais volume e mais pessoas |
| API | A partir de US$ 49 por 500 créditos | Buscas feitas por um programa |

Para um pentest basta a versão gratuita, junto com as ferramentas de terminal que você encontra abaixo.

## O Wappalyzer é seguro? Quais dados ele envia

A análise acontece **dentro do seu navegador**. Se o compartilhamento estiver ativo, porém, a extensão envia de tempos em tempos ao Wappalyzer o **nome do site** e as **tecnologias encontradas**. Não envia o conteúdo das páginas nem o endereço completo. Isso está na [política de privacidade deles](https://www.wappalyzer.com/privacy/), que também prevê a venda desses dados.

> Está trabalhando no site restrito de um cliente? Antes, desligue o compartilhamento nas configurações da extensão. Senão, o nome de um servidor interno pode vazar.

## Como o Wappalyzer reconhece as tecnologias

Todo programa deixa rastros. O Wappalyzer os compara com um catálogo de impressões digitais: cabeçalhos do servidor, cookies, nomes de arquivos, trechos no código da página.

![Das pistas da página ao próximo teste](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IFdhcHBhbHl6ZXIgfCBTaXRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEFicmEgYSBww6FnaW5hJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IENhYmXDp2FsaG9zLCBjb29raWVzLCBhcnF1aXZvcyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBXb3JkUHJlc3MsIG5naW54LCBQSFAmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgVmVyaWZpY2HDp8O1ZXMgZGlyZWNpb25hZGFzJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQxNiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxOTIuNjkzIiB5PSI4OSIgd2lkdGg9IjE3NC42MTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEFicmEgYSBww6FnaW5hPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iNDU0LjY2NyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ5LjI4NSIgeT0iMTYyIiB3aWR0aD0iMjQwLjA5NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIENhYmXDp2FsaG9zLCBjb29raWVzLDwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmFycXVpdm9zPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjM0IiB4Mj0iMjg0IiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Ny43MTM5IiB5PSIyNTgiIHdpZHRoPSIyNjUuOTA2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gV29yZFByZXNzLCBuZ2lueCwgUEhQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzMDciIHgyPSIxMDUuMzMzIiB5Mj0iMzA3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMzUuNDkxIiB5PSIzMzEiIHdpZHRoPSIyODkuMDE4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBWZXJpZmljYcOnw7VlcyBkaXJlY2lvbmFkYXM8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzODAiIHgyPSI0NTQuNjY3IiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Wb2PDqjwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2FwcGFseXplcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Muitos desses rastros você também consegue reconhecer sozinho:

| Rastro | O que indica |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, ou seja, Node.js |
| Caminho `/wp-json/` | WordPress |
| Caminho `/_next/static/` | Next.js |
| Caminho `/administrator/` | Joomla |

### Verificar na mão com curl

Dois comandos bastam para ver as mesmas evidências que a extensão lê:

```bash
# Cabeçalhos e cookies
curl -sI http://192.168.56.20
```

```bash
# Rastros de WordPress no código da página
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

No nosso site de teste, as respostas são estas:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## Quão confiável é: o teste com quatro ferramentas

Preparamos uma página que declara WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 e jQuery 3.6.4, **sem nenhum banco de dados**. Depois a verificamos com quatro ferramentas.

| Ferramenta | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer pelo terminal | Sem versão | Sem versão | Indicado, mas não havia |
| httpx | 7.4.33 | Sem versão | Indicado, mas não havia |
| WhatWeb | 7.4.33 | 3.6.4 | Não indicado |
| curl na mão | 7.4.33 | 3.6.4 | Não indicado |

A ferramenta marcou **MySQL com confiança 100**, mas ninguém o tinha visto: ela deduz isso porque o WordPress costuma usá-lo. No relatório, escreva só o que você verificou.

A versão também pede cuidado. Um servidor pode declarar uma falsa, e algumas distribuições Linux corrigem falhas sem mudar o número.

## Wappalyzer pelo terminal

Muitos guias mandam instalar o pacote `wappalyzer` pelo npm: **ele não tem mais suporte**. Hoje existe o [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), um projeto livre que usa as impressões digitais da extensão:

```bash
# Instalação no Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Análise rápida, sem abrir um navegador
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Sem `--scan-type` ele entra no modo `full`: abre um navegador escondido, então é mais lento, mas também enxerga as páginas construídas com JavaScript. Para muitos sites, use um arquivo:

```bash
# Muitos sites: um endereço por linha, resultado em CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Muitas aplicações só mostram o melhor depois do login. Com o cookie da sua sessão, você verifica também essas páginas:

```bash
# Página atrás de login: use o cookie da sua sessão
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer em um pentest

A extensão serve para um site. Com cem subdomínios, use o httpx, que usa o mesmo catálogo do Wappalyzer com a opção `-td`:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Junto com o Subfinder, você vai do nome de um domínio ao mapa de todos os sites ativos:

```bash
# Do domínio aos sites ativos, com as tecnologias de cada um
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Agora consulte o arquivo. O primeiro comando isola os sites WordPress, o segundo conta as tecnologias:

```bash
# Só os sites feitos com WordPress
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Lista das tecnologias, começando pela mais usada
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Preste atenção sobretudo aos **casos únicos**. Se noventa sites usam o mesmo programa e um não usa, este costuma ser o servidor esquecido, e por isso o menos atualizado.

### Da tecnologia à falha: o que testar

O nome de uma tecnologia vale pouco se não leva a um teste. Esta tabela dá o primeiro passo:

| Encontrou | Teste logo | O que pode obter |
| --- | --- | --- |
| WordPress | WPScan em plugins e usuários | Plugins com falhas conhecidas, nomes para o login |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Usuário e senha do banco de dados |
| Drupal antes de 7.58 ou 8.5.1 | CVE-2018-7600 | Execução de comandos |
| Spring Boot | `/actuator/env` e `/actuator/heapdump` | Configuração e cópia da memória |
| Laravel | `/.env` | Senha e chave da aplicação |
| Next.js | CVE-2025-29927 | Páginas restritas sem login |
| GraphQL | Introspecção | Lista de tipos e campos |
| Twig, Jinja2 e similares | SSTI | Execução de código pelo template da página |
| JavaScript com arquivo `.map` | Abrir os arquivos `.map` | Código original, endereços escondidos |

Com o Nuclei, você pode deixar a tecnologia encontrada escolher as verificações, ou limitá-las você mesmo:

```bash
# O Nuclei escolhe as verificações de acordo com as tecnologias encontradas
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Só as verificações para WordPress, na lista de antes
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` mantém baixo o número de requisições por segundo: menos risco de deixar o site lento.

### Os comandos prontos para cada tecnologia

**WordPress.** Procure plugins vulneráveis (`vp`) e nomes de usuário (`u`):

```bash
# WordPress: plugins vulneráveis e nomes de usuário
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Se a resposta contém `password`, a falha existe:

```bash
# Joomla: configuração legível sem senha (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** A primeira resposta lista as páginas abertas, a segunda a configuração:

```bash
# Spring Boot: variáveis e páginas de monitoramento
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Um `200` com a senha do banco de dados já é um resultado grave:

```bash
# Laravel: arquivos com senhas e chaves
curl -s http://192.168.56.20/.env
```

**Next.js.** Se a primeira resposta redireciona para o login e a segunda traz `200`, o controle de acesso pode ser contornado. Versões antigas usam outro valor, então um resultado negativo não encerra a questão:

```bash
# Next.js: compare as duas respostas (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Se você receber a lista dos tipos, tem o mapa da API:

```bash
# GraphQL: pede a lista dos tipos
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Use estes comandos somente em sistemas seus ou com autorização por escrito. Se encontrar senhas reais, pare, colete a evidência mínima e avise o cliente.

## Alternativas ao Wappalyzer: BuiltWith, WhatRuns e WhatWeb

| Ferramenta | Como funciona | Quando escolher |
| --- | --- | --- |
| **BuiltWith** | Site com buscas e histórico | Ver o que um site usava no passado |
| **WhatRuns** | Extensão para o navegador | Uma segunda opinião enquanto navega |
| WhatWeb | Terminal, com testes mais ou menos agressivos | Ler bem as versões |
| **httpx** | Terminal, usa o catálogo do Wappalyzer | Verificar centenas de sites |

A melhor dupla é **Wappalyzer enquanto navega e WhatWeb para confirmar**: eles leem rastros diferentes e se corrigem entre si.

## O Wappalyzer não encontra nada: por que acontece

| O que você vê | Causa provável | O que fazer |
| --- | --- | --- |
| Só Cloudflare ou outra CDN | Há um serviço na frente do servidor | Olhe os subdomínios: muitas vezes um responde direto |
| Nenhuma versão | O site a esconde | Procure `ver=` no código da página ou compare os arquivos públicos |
| Menos resultados que no navegador | A página é montada com JavaScript | Mude para o modo `full` |
| O ícone fica vazio | A página já estava aberta | Recarregue-a |

## Como esconder as tecnologias do seu site

Primeiro tire os números de versão, que são o dado mais útil para quem ataca:

```bash
# nginx, dentro do bloco http
server_tokens off;
```

```bash
# PHP, no arquivo php.ini
expose_php = Off
```

```bash
# WordPress, no arquivo functions.php do tema filho
remove_action('wp_head', 'wp_generator');
```

Depois confira o resultado com os dois comandos `curl` de antes. Lembre, porém, que **esconder não é consertar**: um plugin antigo continua atacável mesmo sem número.

- **Atualize** programa, plugins e bibliotecas, e remova o que não usa.
- **Feche** `/actuator`, `/.env` e os arquivos `.map` no servidor web.
- **Bloqueie o robô** do Wappalyzer com uma regra para `WappalyzerBot` no robots.txt. Quem visita o site com a extensão continua vendo as tecnologias.
- **Mantenha uma lista** do que você usa: quando sai uma falha, você sabe na hora se ela o afeta.

### Perceber quem está estudando o site

Quem usa só a extensão parece um visitante comum: **nos logs não dá para distingui-lo**. O que se vê é o passo seguinte, quando começam os testes em muitos endereços. Este comando conta as páginas inexistentes pedidas por cada IP:

```bash
# Endereços que pedem muitas páginas inexistentes
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Um IP com centenas de erros 404 em poucos minutos está procurando algo. Se entre as requisições você vir `/.env`, `/actuator/env` ou `/wp-json/` em um site que não os usa, é uma varredura automática.

## Perguntas frequentes

**Usar o Wappalyzer é legal?** Sim: ele lê o que o site envia a qualquer visitante. Os testes seguintes, como WPScan ou Nuclei, exigem autorização.

**O site percebe que eu uso o Wappalyzer?** Pela extensão, não, porque ela trabalha no seu navegador. As ferramentas de terminal, por outro lado, mandam requisições que ficam nos logs.

**O Wappalyzer encontra vulnerabilidades?** Não. Ele diz quais programas existem. Cabe a você verificar se aquela versão tem falhas conhecidas.

**Posso ver qual tema WordPress um site usa?** Muitas vezes, sim. No código da página, o nome aparece depois de `wp-content/themes/`.

## Fontes

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei e WPScan: da tecnologia às verificações](https://github.com/projectdiscovery/nuclei)
- [NVD: falhas ligadas à tecnologia encontrada](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
