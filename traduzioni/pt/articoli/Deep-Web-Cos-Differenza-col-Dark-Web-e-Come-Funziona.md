---
title: "Deep web: o que é, como acessar e diferença do dark web"
description: "Deep web: o que é, como acessar, quais buscadores usar e qual a diferença para a dark web. Com as técnicas para achar páginas escondidas e protegê-las."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
**Deep web** é tudo o que está online mas que o Google não mostra: seu e-mail, o internet banking, os prontuários médicos, os acervos com busca interna. Você entra nela todo dia com um navegador comum, quase sempre fazendo login. A **dark web** é outra coisa: uma pequena parte escondida de propósito, que só abre com programas como o Tor. Aqui você encontra a diferença, como entrar na deep web, quais buscadores usar e como um hacker ético descobre páginas que uma empresa achava invisíveis.

## O que é deep web e o que ela contém

Um buscador trabalha em três passos: encontra uma página, a lê e a coloca no seu índice, ou seja, na lista de onde tira os resultados. Se um dos três passos não acontece, a página existe mas não aparece nas buscas. Ela está na deep web.

Isso acontece por motivos bem comuns:

| Por que fica de fora | Exemplo |
| --- | --- |
| Precisa de login | E-mail, internet banking, área do cliente, chats privados |
| A página só nasce após uma busca | Horários dos trens, catálogo de uma biblioteca |
| Precisa de assinatura | Artigos pagos, revistas científicas |
| O site pede para não mostrá-la | Páginas com a regra `noindex` |
| Ninguém nunca a linkou | Um arquivo enviado e esquecido no servidor |

As quatro primeiras linhas são escolhas. A última costuma ser um erro, e é ela que interessa a quem faz [OSINT](/pt/artigos/maltego/) (busca de informações em fontes abertas) e pentest.

> “Não aparecer no Google” não quer dizer “está protegido”. Se uma página abre sem login, qualquer pessoa que conheça o endereço pode lê-la.

## Diferença entre surface web, deep web e dark web

| Aspecto | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| O que é | As páginas que você acha no Google | As páginas fora do índice | Uma pequena parte escondida de propósito |
| Como se abre | Navegador comum | Navegador comum, geralmente com login | Tor Browser ou programas parecidos |
| Endereços | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Exemplo | Um jornal online | Sua caixa de e-mail | Um fórum acessível só com Tor |
| É legal? | Sim | Sim | Entrar, sim; comprar droga ou dados roubados, não |

Toda a dark web está fora do Google, então faz parte da deep web. O contrário não vale: seu e-mail é deep web, mas não tem nada a ver com a dark web. Para a parte escondida, existe o guia sobre a [dark web](/pt/artigos/dark-web/).

### É verdade que a deep web é 90% da internet?

Ninguém sabe. O número circula junto com a imagem do iceberg, e quase todas as estimativas remontam a um estudo de Michael Bergman publicado em 2001, quando a web era outra. Que a parte não indexada seja muito maior é razoável. Um número preciso e atualizado, porém, não existe.

## Como entrar na deep web

Não existe uma porta de entrada. Depende do que você procura:

1. Para os seus dados, abra o site e faça login: e-mail, banco, prontuário eletrônico (como o Meu SUS Digital).
2. Para documentos e pesquisas, use os buscadores especializados da próxima seção.
3. Para uma página apagada, procure a cópia na Wayback Machine.
4. Para um acervo público, entre no site e use a caixa de busca dele: o Google vê a caixa, não todos os resultados.

Nenhum desses passos exige um programa especial.

### Precisa do Tor?

Não. O Tor Browser serve para os sites `.onion`, ou seja, para a dark web. É uma versão do Firefox que faz o tráfego passar por vários computadores de voluntários. Usá-lo para ler o e-mail não leva você a lugar nenhum novo.

### Como entrar na deep web pelo celular?

Do mesmo jeito: navegador ou app, e login. Nas lojas há apps com “Deep Web” no nome que prometem acessos secretos. São navegadores com um rótulo chamativo: antes de instalar um, veja quem o publica e quais permissões ele pede. Para os sites `.onion` no Android existe o Tor Browser oficial.

### Qual site dá acesso à deep web?

Nenhum, e desconfie de quem vende um. As listas de “links deep web” quase sempre trazem endereços `.onion`, portanto dark web, e muitos estão fora do ar ou são cópias golpistas de outros sites.

### Fóruns, chans e grupos da deep web

No Brasil muita gente procura “fóruns deep web” e “chans”. Um fórum fechado, visível só para os inscritos, é de fato deep web: existem milhares, sobre informática, saúde ou games. Já um **chan** é um mural anônimo com imagens. Alguns ficam em sites normais, outros em endereços `.onion`, e vários hospedam conteúdo ilegal, violência e malware.

Por isso aqui você não encontra uma lista de links. As listas que circulam em grupos do Telegram e do WhatsApp costumam levar a cópias falsas criadas para roubar contas. No Brasil, crimes online se denunciam no [Denuncie SaferNet](https://new.safernet.org.br/denuncie), também de forma anônima.

## Buscadores da deep web

Estas ferramentas pesquisam onde o Google não alcança direito. São legais, gratuitas para consultar e abrem no navegador que você já tem.

| Ferramenta | O que você encontra |
| --- | --- |
| Wayback Machine | Versões antigas de sites, até as que saíram do ar |
| Google Scholar e BASE | Artigos científicos e teses |
| PubMed | Pesquisas médicas |
| WorldCat e Biblioteca Digital Brasileira de Teses e Dissertações (BDTD) | Catálogos de bibliotecas do mundo e teses brasileiras |
| crt.sh | Os certificados dos sites, e por isso os seus subdomínios |
| [Shodan](/pt/artigos/shodan/) | Dispositivos e serviços conectados à internet |
| Ahmia | Sites `.onion`, ou seja, dark web |

## Como os hackers encontram páginas escondidas

Para quem ataca, a deep web interessante é a que surgiu por engano: backups, painéis antigos, documentos internos. Em pentests essa fase se chama reconhecimento (coleta de informações antes do ataque). Nos exemplos `example.com` é um espaço reservado: no lugar dele coloque só um domínio seu ou um para o qual você tenha autorização por escrito.

![De uma página esquecida aos dados](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IEZvbnRlcyBww7pibGljYXMgfCBTaXRlIGRhIGVtcHJlc2EmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQnVzY2EgZW5kZXJlw6dvcyBhbnRpZ29zIGUgc3ViZG9tw61uaW9zJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFVtIGNhbWluaG8gcXVlIG8gR29vZ2xlIG7Do28gbW9zdHJhJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEFicmUgYSBww6FnaW5hIHNlbSBsb2dpbiZxdW90OywgJnF1b3Q7ISAzICZndDsgMSB8IE8gc2Vydmlkb3IgcmVzcG9uZGUgY29tIG9zIGRhZG9zJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0My42NTQxIiB5PSIxMTQiIHdpZHRoPSIyOTQuMDI1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQnVzY2EgZW5kZXJlw6dvcyBhbnRpZ29zIGU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zdWJkb23DrW5pb3M8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ5LjYyNDciIHk9IjIxMCIgd2lkdGg9IjI4Mi4wODQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBVbSBjYW1pbmhvIHF1ZSBvIEdvb2dsZTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPm7Do28gbW9zdHJhPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNDUuODkyIiB5PSIzMDYiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBYnJlIGEgcMOhZ2luYSBzZW0gbG9naW48L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTUiIHgyPSI0NTQuNjY3IiB5Mj0iMzU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5NC44NTI2IiB5PSIzNzkiIHdpZHRoPSIzNzAuMjk1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBPIHNlcnZpZG9yIHJlc3BvbmRlIGNvbSBvcyBkYWRvczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQyOCIgeDI9IjEwNS4zMzMiIHkyPSI0MjgiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BdGFjYW50ZTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Rm9udGVzPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cMO6YmxpY2FzPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U2l0ZSBkYTwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5lbXByZXNhPC90ZXh0Pgo8L3N2Zz4K)

### Google dork: o que o índice já pegou

Uma dork é uma busca com operadores que restringem os resultados. Encontra arquivos que foram parar no índice por engano.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

A última linha mostra os subdomínios diferentes do principal. Milhares de buscas já prontas estão no [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), mantido pela OffSec. Os documentos encontrados também revelam outras coisas: com o FOCA você lê nomes de usuário e programas deixados nos metadados (as informações escondidas dentro de um arquivo).

### robots.txt e sitemap: a lista que o site publica sozinho

O arquivo `robots.txt` diz aos buscadores quais pastas não visitar. É público, então às vezes aponta justamente o que se queria esconder.

```bash
# Pastas que o site pede para não visitar
curl -s https://example.com/robots.txt | grep -i disallow
# Endereços declarados no sitemap
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: os endereços de ontem

Um painel tirado do menu pode continuar ligado. O arquivo guarda os endereços vistos ao longo dos anos:

```bash
# Todos os endereços arquivados do domínio, sem duplicatas
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Só os arquivos que normalmente não deveriam ser públicos
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certificados: os subdomínios que ninguém divulgou

Quase todo certificado HTTPS acaba num registro público. Você encontra nomes como `dev`, `vpn` ou `staging`.

```bash
# Nomes presentes nos certificados do domínio
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Para ampliar a busca a outras fontes existem Subfinder e Amass.

### Arquivos JavaScript: os endereços escritos no código

O código que roda no navegador costuma conter os caminhos das APIs (as interfaces pelas quais as aplicações trocam dados).

```bash
# Caminhos entre aspas dentro de um arquivo JavaScript
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: testar os nomes um por um

Se nenhuma fonte ajudar, você testa uma lista de nomes comuns e observa como o servidor responde.

```bash
# Testa os nomes da lista e mostra só as respostas úteis
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Mesma coisa para arquivos de backup
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` escolhe quais códigos mostrar, `-rate` limita as requisições por segundo para não sobrecarregar o servidor. Filtros, subdomínios e parâmetros estão no guia do ffuf; como alternativa há o Gobuster.

### Da página encontrada ao acesso aos dados

Encontrar um endereço é metade do trabalho. O teste sério é verificar se ele está realmente protegido:

| O que você encontra | O que você testa | Se funcionar |
| --- | --- | --- |
| Uma página interna | Abri-la sem login | Falta o controle de acesso |
| `/api/invoices?id=10` | Trocar 10 por 11 com um usuário seu de teste | É um IDOR: você vê dados de outras pessoas |
| Uma pasta `/.git/` | Ler `/.git/HEAD` | O código-fonte pode ser reconstruído |
| Um armazenamento na nuvem | Listar os arquivos sem credenciais | O bucket (a pasta na nuvem) é público |
| Um painel antigo | Procurar versão e credenciais padrão | Ponto de entrada na rede |

```bash
# Código de resposta de cada endereço encontrado: 200 sem login merece atenção
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Repositório Git exposto: se responder com “ref:”, há problema
curl -s https://example.com/.git/HEAD
# Bucket S3 legível por qualquer pessoa
aws s3 ls s3://example-bucket --no-sign-request
```

Em um teste autorizado, você para na prova mínima: um só documento, nada de cópias em massa. Para armazenamentos na nuvem existe o S3Scanner.

## Laboratório: esconda uma página e ache de novo

Bastam cinco minutos e o seu computador. Este site de teste tem uma pasta “secreta” citada só em `robots.txt`.

```bash
# Cria o site de teste
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Suba o servidor, acessível só pelo seu computador
python3 -m http.server 8080 --bind 127.0.0.1
```

Em um segundo terminal, faça o papel do atacante:

```bash
# O próprio site indica a pasta
curl -s http://127.0.0.1:8080/robots.txt
# A resposta é 200: o arquivo abre sem login
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Uma lista de quatro nomes basta para achá-la mesmo sem robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

O primeiro comando mostra `Disallow: /old-backup/`, o segundo `200`, o último `old-backup` e `js`. Nenhuma dessas páginas está no Google, e mesmo assim todas estão abertas.

## Como proteger as páginas que não devem ser achadas

A regra é uma só: **esconder não é proteger**. Toda página reservada deve pedir quem você é, mesmo que ninguém conheça o endereço.

| Medida | O que faz | Basta sozinha? |
| --- | --- | --- |
| Login e permissões controlados pelo servidor | Bloqueia quem não deve entrar | Sim, é a base |
| `noindex` | Tira a página dos resultados do Google | Não, a página continua aberta |
| `robots.txt` | Pede aos buscadores que não a visitem | Não, e é público |
| Endereço longo e aleatório | Dificulta adivinhá-la | Não, pode parar num chat ou nos logs |

Um detalhe que muita gente erra: se você bloqueia uma página no `robots.txt`, o Google não consegue ler o seu `noindex` e o endereço pode aparecer mesmo assim. A [documentação do Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing) explica: para tirar uma página do índice é preciso `noindex`, sem bloqueio, ou então uma senha.

No Nginx, uma pasta se fecha assim:

```nginx
# Senha obrigatória e nenhuma presença nos buscadores
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Arquivos ocultos como .git e .env nunca servidos
location ~ /\.(?!well-known) {
    deny all;
}
```

Quem procura páginas escondidas deixa rastro: centenas de erros 404 do mesmo endereço em poucos minutos. Para vê-los:

```bash
# Endereços IP que mais pediram páginas inexistentes
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Depois refaça todo mês, sobre o seu próprio site, as buscas deste guia: dork, certificados e arquivo. O que você encontra, outra pessoa também encontra.

## É crime acessar a deep web?

Não, é legal: você a usa quando lê o seu e-mail. Vira crime entrar em uma área protegida sem permissão: no Brasil vale o artigo 154-A do Código Penal. Um endereço adivinhado não é um convite: se encontrar dados de terceiros expostos, pare e avise quem administra o site.

Os vírus também não têm relação com o fato de a página estar ou não no Google. Os riscos reais são dois: o phishing, ou seja, páginas de login falsas que roubam a senha, e os seus dados vazando de um serviço invadido. No segundo caso, leia o que fazer depois de um vazamento de dados.

## Os níveis da deep web e a lenda da Mariana's Web

Circula na rede uma imagem com cinco, sete ou oito níveis, até a **Mariana's Web**, um fundo secreto acessível só com computadores quânticos. Não existe nenhuma rede documentada com esse nome, nem uma classificação técnica em níveis. As distinções reais são três: indexado, não indexado, acessível só com redes como o Tor.

### Vídeos da deep web e red room

Os “vídeos da deep web” que você encontra no YouTube estão, justamente, no YouTube. Geralmente são filmes de ficção ou jogos de enigma com um título forte. As **red rooms**, transmissões ao vivo de violência paga, são consideradas uma farsa: nenhuma jamais foi comprovada. Os sites que vendem o ingresso querem o seu dinheiro.

O mesmo vale para os “experimentos humanos” e as “bonecas humanas” da deep web: são histórias de terror escritas como se fossem reais, copiadas de um site para outro sem uma fonte que se possa verificar.

### Dinheiro falso e outros anúncios

Anúncios de notas falsas existem na dark web, no Telegram e até nas redes sociais comuns. Muitas vezes são golpes contra quem compra, e comprar dinheiro falso para usá-lo é crime de qualquer forma.

## Grupos de Telegram sobre a deep web

O Telegram não é a deep web. Mas os chats privados não aparecem no Google, então a definição técnica os inclui. Canais e grupos “deep web” costumam oferecer arquivos de senhas roubadas ou links: dentro há malware, golpes e dados de pessoas reais. Quem trabalha na defesa observa esses grupos para saber se a empresa foi citada, sem comprar nem baixar nada.

## Deep web: o documentário e o álbum

“Deep Web” é também o título de um documentário de 2015 dirigido por Alex Winter. Conta a história do Silk Road, o mercado escondido, e do julgamento de Ross Ulbricht. Apesar do título, fala portanto de dark web. “No Love Deep Web”, por outro lado, é um álbum do grupo Death Grips, lançado em 2012.

## Perguntas frequentes sobre a deep web

### Qual é a diferença entre deep web e dark web?

A deep web é tudo o que os buscadores não mostram, como o seu e-mail. A dark web é a pequena parte que só abre com redes como o Tor.

### Como acessar a deep web?

Com um navegador comum: abra o site e faça login, ou use a busca interna dele. O Tor serve só para os endereços `.onion`.

### É possível acessar a deep web pelo Google?

Por definição, não, mas o Google pode levar você ao site certo. Dali você usa o login ou a caixa de busca interna. As dorks, por outro lado, encontram páginas que estão no índice e não deveriam estar.

### Qual é o melhor buscador para a deep web?

Depende do que você procura: Google Scholar ou BASE para estudos, WorldCat para livros, Wayback Machine para sites que saíram do ar, Ahmia para os sites `.onion`.

### A polícia consegue ver o que eu faço na deep web?

Ler seu e-mail ou seu banco é atividade normal. Numa investigação, os provedores de serviço podem ser obrigados a entregar os dados que guardam, como em qualquer outro site.

## Fontes

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: reconhecimento, metafile; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Laboratório local testado em 1/1/2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
