---
title: "Nessus: o que é, como usar e como instalar gratuitamente"
description: "Nessus na prática: download, instalação no Kali e no Windows, limites da versão gratuita, scans com credenciais, relatórios e como confirmar as falhas."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
slug: nessus
keyword: nessus
ai_label: translated
---
**O Nessus é o programa da Tenable que procura falhas conhecidas em computadores, servidores e equipamentos de rede.** A versão gratuita, o Nessus Essentials, hoje cobre 5 endereços IP. Aqui você instala o programa, faz o primeiro scan e aprende a identificar quais resultados importam, como confirmá-los e como evitar que alguém roube a conta usada nos scans.

## O que é o Nessus e para que serve

O Nessus é um **vulnerability scanner** (um programa que procura falhas conhecidas) desenvolvido pela **Tenable**. Ele se conecta às máquinas que você indicar, reconhece portas, serviços e versões e os compara com milhares de verificações prontas, chamadas **plugins**. No fim, entrega uma lista ordenada por gravidade, com a explicação e a correção.

Quem cuida da defesa usa o programa para saber o que atualizar primeiro. Quem faz avaliação de vulnerabilidades ou pentest usa para não esquecer nada em uma rede grande. O Nessus encontra as falhas, não as explora: entrar no sistema continua sendo trabalho seu.

## Como funciona um scan do Nessus

![De um scan do Nessus à verificação final](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBNw6FxdWluYSB8IFZvY8OqJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFByb2N1cmEgcG9ydGFzIGUgc2VydmnDp29zIGFiZXJ0b3MmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmVzcG9uZGUgY29tIG5vbWVzIGUgdmVyc8O1ZXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgVGVzdGEgb3MgcGx1Z2lucyBhZGVxdWFkb3MgcGFyYSBlc3NlcyBzZXJ2acOnb3MmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgUmVsYXTDs3JpbyBvcmRlbmFkbyBwb3IgZ3JhdmlkYWRlJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFZvY8OqIGNvbmZpcm1hIGEgZmFsaGEgbWFudWFsbWVudGUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTU4IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQzLjY1NDEiIHk9Ijg5IiB3aWR0aD0iMjk0LjAyNSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFByb2N1cmEgcG9ydGFzIGUgc2VydmnDp29zPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+YWJlcnRvczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MSIgeDI9IjI3NiIgeTI9IjE2MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTkuODMyNSIgeT0iMTg1IiB3aWR0aD0iMjYxLjY2OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFJlc3BvbmRlIGNvbSBub21lcyBlPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dmVyc8O1ZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1NyIgeDI9IjEwNS4zMzMiIHkyPSIyNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQwLjc2NTEiIHk9IjI4MSIgd2lkdGg9IjI5OS44MDMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUZXN0YSBvcyBwbHVnaW5zIGFkZXF1YWRvczwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnBhcmEgZXNzZXMgc2VydmnDp29zPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzUzIiB4Mj0iMjc2IiB5Mj0iMzUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDAuMjQ1IiB5PSIzNzciIHdpZHRoPSIzNTkuNTA5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBSZWxhdMOzcmlvIG9yZGVuYWRvIHBvciBncmF2aWRhZGU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0MjYiIHgyPSI0NTQuNjY3IiB5Mj0iNDI2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDYuMDExIiB5PSI0NTAiIHdpZHRoPSIyNDYuNjQ2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gVm9jw6ogY29uZmlybWEgYSBmYWxoYTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0OTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPm1hbnVhbG1lbnRlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNTIyIiB4Mj0iMjg0IiB5Mj0iNTIyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OZXNzdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk3DoXF1aW5hPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm9jw6o8L3RleHQ+Cjwvc3ZnPgo=)

Os plugins são escritos em **NASL**, a linguagem do Nessus. Cada resultado traz o número deles: guarde-o, porque serve para buscar a ficha oficial e para repetir só aquela verificação.

## O Nessus é gratuito? Essentials, Professional, Expert e preços

Sim, o **Nessus Essentials é gratuito**, mas hoje cobre só **5 endereços IP**. Muitos guias ainda falam em 16: era o limite antigo. Os plugins dele chegam com 30 dias de atraso, então ele não vê as falhas recém-divulgadas.

| Versão | Endereços IP | Preço | Para quem é |
| --- | --- | --- | --- |
| Essentials | 5 | Grátis | Estudo e rede de casa |
| Essentials Plus | 20 | 199 dólares por ano, grátis para estudantes e professores verificados | Laboratório, plugins em tempo real |
| Professional | Ilimitados | 4.790 dólares por ano | Consultores e pentesters |
| Expert | Ilimitados | No site da Tenable | Quem também verifica sites, nuvem e domínios expostos |

Os 5 endereços são contados no total, e não por scan. Um endereço deixa de contar se você não o escanear por 90 dias. Os scans que procuram só os hosts ligados não consomem a licença: use-os para escolher os cinco que importam.

## Nessus download: onde baixar

Faça o download do Nessus só pela página oficial `tenable.com/downloads/nessus`. O pacote certo depende do sistema:

| Sistema | Arquivo a escolher |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Evite cópias com crack e sites que prometem o Nessus Professional de graça: é um programa que roda como administrador e conhece todas as suas falhas.

## Como instalar o Nessus no Kali Linux, Debian e Ubuntu

Os exemplos de instalação do Nessus usam a versão 10.12.7: troque o número pelo que você baixou. Confira antes o SHA256 com o da página de download.

```bash
# Instala o pacote baixado
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Inicia o Nessus e verifica se está ativo
sudo systemctl start nessusd
systemctl status nessusd

# Inicia também a cada boot
sudo systemctl enable nessusd
```

1. Abra `localhost:8834` no navegador, com https no início. **8834** é a porta padrão do Nessus.
2. Aceite o aviso sobre o certificado: ele é criado pelo próprio programa.
3. Escolha o Nessus Essentials e cadastre-se para receber por e-mail o **código de ativação**.
4. Crie usuário e senha, depois espere os plugins terminarem de se preparar. Até lá você não pode iniciar scans.

Se quiser inserir o código pelo terminal ou verificar a licença:

```bash
# Código de ativação e status da licença
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus no Windows e no macOS

Abra o instalador, aceite a licença e mantenha a pasta sugerida. No fim, o navegador abre a página do Nessus. No Windows, o serviço se chama **Tenable Nessus**: se a página não responder, reinicie-o pelo aplicativo Serviços.

### Nessus com Docker

A imagem oficial foi pensada para o Nessus Professional ou para um scanner conectado às outras plataformas da Tenable:

```bash
# Imagem oficial para o Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

O contêiner não guarda os dados: se você o substituir, perde scans e configurações. Para aprender, a instalação normal é mais prática.

## Como usar o Nessus: o primeiro scan

1. **Encontre os hosts ligados.** Clique em **New Scan**, escolha **Host Discovery** e depois digite a rede, por exemplo `192.168.56.0/24`.
2. **Escolha os alvos.** Abra o resultado e marque os endereços que interessam.
3. **Crie o scan de verdade.** Escolha **Basic Network Scan** e informe esses endereços.
4. **Ajuste as portas.** No Discovery, você pode passar das portas comuns para todas.
5. **Inicie e leia.** Clique em **Launch** e abra a aba Vulnerabilities.

Por padrão, o Nessus testa cerca de 4.790 portas TCP comuns. O scan das portas UDP vem desativado: se você procura SNMP ou DNS, ative-o. Antes de começar, você também pode olhar a rede com o [Nmap](/pt/artigos/nmap/).

### Qual modelo de scan escolher

| Modelo | Quando usar |
| --- | --- |
| Host Discovery | Saber quem está ligado |
| Basic Network Scan | Primeira rodada em qualquer máquina |
| Advanced Scan | Definir você mesmo portas, velocidade e plugins |
| Advanced Dynamic Scan | Procurar uma falha específica, filtrando por CVE |
| Credential Validation | Testar as credenciais antes do scan longo |
| Credentialed Patch Audit | Listar as atualizações que faltam |
| Active Directory Starter Scan | Procurar Kerberoasting, senhas vazias e delegações perigosas |

Para uma falha recém-divulgada, crie um **Advanced Dynamic Scan** e filtre pelo número CVE: você verifica a rede inteira só para aquele problema.

## Scan com credenciais: por que encontra muito mais

Sem credenciais, o Nessus vê o que um estranho veria: portas e versões. Com uma conta, ele entra na máquina e lê as atualizações realmente instaladas. Encontra mais e erra menos.

| Tipo de scan | O que vê | Quando usar |
| --- | --- | --- |
| Sem credenciais | Serviços acessíveis pela rede | Entender o que um atacante enxerga |
| Com credenciais | Atualizações, programas e configurações | Saber o que corrigir |

Em um trabalho interno, faça os dois: a diferença mostra o que está exposto de imediato e o que ajuda quem já conseguiu entrar.

### Linux: acesso com chave SSH

Crie um usuário só para o Nessus, sem senha utilizável, que entra com uma chave. Repita a segunda parte em cada servidor:

```bash
# Chaves dedicadas ao Nessus
ssh-keygen -t ed25519 -f nessus_key

# No servidor Linux a verificar
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

No Nessus, abra **Credentials**, escolha **SSH** e carregue a chave privada `nessus_key`. Para as verificações completas, são necessárias permissões de root: elas são dadas com `sudo`, escolhido como método de elevação. Se você não conhece bem as chaves, comece pelo guia de [SSH](/pt/artigos/ssh/).

### Windows: o que precisa estar aberto

- Uma conta de administrador da máquina, de preferência de domínio e usada só nos scans.
- Portas **139** e **445** acessíveis pelo Nessus.
- O serviço **Registro Remoto** ativo: o Nessus pode iniciá-lo sozinho durante o scan.

Se a conta for local, o Windows tira os privilégios de administrador de quem se conecta de fora. A Tenable recomenda esta chave de registro:

```bash
:: Só para contas locais, não para as de domínio
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: Ao terminar, volte tudo como estava
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Enquanto ela ficar ativa, porém, ajuda também quem ataca: com um hash roubado, ele pode usar as contas locais via SMB. Remova-a assim que terminar, ou use uma conta de domínio.

### Como saber se as credenciais funcionaram

É o erro mais comum: o scan termina, o relatório parece limpo, mas o Nessus nunca entrou. Procure estes plugins entre os resultados:

| Plugin | O que informa |
| --- | --- |
| 19506 | Resumo do scan: portas testadas e se as verificações com credenciais foram feitas ou não |
| 141118 | As credenciais são válidas |
| 110095 | Login bem-sucedido, sem problemas de permissão |
| 104410 | Falha no login |
| 117887 | Leu as atualizações do sistema |

## Ler os resultados e descartar os falsos positivos

Não comece pelo número de linhas vermelhas. Quatro perguntas organizam quase tudo:

- **Existe um exploit público?** O relatório informa isso para cada falha.
- **Qual a chance de ser usada?** Veja o **VPR**, a nota da Tenable que leva em conta ataques reais, além do CVSS, que mede só a gravidade.
- **De onde é possível alcançá-la?** Um serviço exposto na Internet vem antes de um interno.
- **O que existe naquela máquina?** Um controlador de domínio pesa mais do que uma impressora.

Um falso positivo costuma nascer de uma versão lida no banner: a distribuição Linux corrigiu a falha sem mudar o número. Leia o **Plugin Output**, ou seja, a prova coletada, e depois confirme. Se quiser esconder um resultado errado, use as **Plugin Rules**: elas mudam só o relatório, a verificação é feita do mesmo jeito.

## Do relatório do Nessus aos alvos de um pentest

Em **Export**, escolha o formato `.nessus`: é um arquivo XML com todos os detalhes. Este script mantém só as falhas altas e críticas e coloca no topo as que têm exploit público:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = alta, 4 = crítica
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# Primeiro as falhas com exploit público
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Cria uma tabela ordenada a partir do relatório
python3 report.py scan.nessus > findings.csv
```

Salve como `report.py`. Se o arquivo `.nessus` vier de outra pessoa, trate-o como não confiável, porque você está abrindo um XML escrito por terceiros.

### Confirmar as falhas manualmente

No relatório final, escreva só o que você confirmou. Alguns resultados frequentes se verificam em poucos segundos:

```bash
# Confirma as falhas SMB
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Confirma as cifras fracas
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Resultado do Nessus | O que permite |
| --- | --- |
| MS17-010 (plugin 97833) | Executar comandos no Windows sem conhecer credenciais (a falha EternalBlue) |
| SMB Signing not required (57608) | Retransmitir a autenticação de outra pessoa para aquela máquina, ou seja, NTLM relay |
| SWEET32 (42873) | Criptografia fraca: difícil de explorar, costuma ficar no fim da lista |

O segundo aparece só como médio, mas em uma rede Windows muitas vezes abre caminho até o administrador. A cor não basta: o que importa é o que você consegue encadear. O passo a passo completo está no guia de SMB.

### Levar os resultados para o Metasploit

```bash
# Importa o relatório no Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Depois de `msfconsole`, digite os comandos dentro do Metasploit, com o banco de dados ativo. `vulns` lista as falhas importadas, `services -p 445 -R` coloca os hosts com aquela porta aberta como alvos do próximo módulo.

## O Nessus como alvo: roubar as credenciais do scan

O Nessus entra em todas as máquinas com uma conta poderosa. Para quem ataca, isso é um presente, e há dois caminhos.

**Uma máquina comprometida espera o scan.** Se o Nessus acessa por SSH com uma senha, um servidor controlado pelo atacante pode registrá-la. No Windows, ele pode capturar a tentativa de acesso, como faz o Responder. A mesma conta, então, abre todas as outras.

**O servidor do Nessus.** Ele guarda credenciais, relatórios e a lista das falhas ainda não corrigidas. Uma senha fraca na porta 8834 vale tanto quanto um mapa da rede.

| Risco | Defesa |
| --- | --- |
| Senha SSH registrada por um servidor comprometido | Chaves SSH protegidas por frase secreta, nunca senha |
| Conta Windows reutilizada em outro lugar | Conta dedicada, ativa só durante o scan, com Kerberos no lugar de NTLM |
| Uma única conta para tudo | Contas diferentes para servidores, PCs e controladores de domínio |
| Interface acessível por todos | Escuta só em localhost e acesso por túnel SSH |
| Relatórios copiados para pastas compartilhadas | Arquivos criptografados e acesso só para quem corrige |

```bash
# O Nessus responde só em localhost
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# No seu computador, abra um túnel até o servidor
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Os dois últimos passos deixam a página acessível só pelo servidor: você a abre do seu computador, pelo túnel, em `localhost:8834`.

### Como detectar um scan do Nessus na sua rede

Um scan faz barulho: um único endereço testa milhares de portas em muitas máquinas e deixa tentativas de acesso em sequência. Registre o endereço e os horários do seu scanner. Se você vir o mesmo comportamento vindo de outro endereço ou fora do horário, trate como um ataque.

## Nessus Agent: o que é e quando vale a pena

O **Nessus Agent** (hoje Tenable Agent) é um pequeno programa instalado no computador a ser verificado. Ele faz as verificações por dentro e envia os resultados ao gerenciador quando a rede volta.

| Situação | O que usar |
| --- | --- |
| Notebooks que passam muito tempo fora da rede | Nessus Agent |
| Servidores sempre ligados, com uma conta disponível | Scan com credenciais |
| Roteadores, impressoras, câmeras | Scan de rede: neles não dá para instalar o agent |
| Ver o que um atacante enxerga de fora | Scan sem credenciais |

O agent não funciona sozinho: ele se conecta ao **Nessus Manager** ou ao Tenable Vulnerability Management, portanto não ao Nessus Essentials. A chave de vinculação é obtida no gerenciador:

```bash
# Vincule o agent ao gerenciador
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# Verifique se está vinculado
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

No Windows, o mesmo comando está em `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`. Mantenha a chave em sigilo, como uma senha.

## Nessus vs OpenVAS, Nmap ou Nuclei?

| Ferramenta | Onde se destaca | Limite |
| --- | --- | --- |
| Nessus | Muitas falhas conhecidas, verificações com credenciais, relatório pronto | 5 IPs na versão gratuita |
| Nmap | Portas, serviços e testes direcionados | Não é um banco completo de falhas |
| OpenVAS (Greenbone) | Alternativa livre, nascida do código do Nessus 2 | Mais trabalho para instalar e manter |
| Nuclei | Falhas web e exposições recentes, muito rápido | Vê pouco dentro do sistema |

Para estudar, bastam o Nessus Essentials e o Nmap. Para um site, acrescente o Nuclei; para uma rede grande sem orçamento, teste o OpenVAS. O Nessus era livre até 2005: o OpenVAS continua a partir daquela versão.

## Problemas comuns do Nessus

| Problema | Solução |
| --- | --- |
| A página na porta 8834 não abre | Verifique o serviço `nessusd` e use `https`, não `http` |
| New Scan não está disponível | Os plugins ainda estão se preparando: espere |
| Hosts ligados marcados como desligados | Desative o **Ping the remote host** no Host Discovery |
| Limite de hosts atingido | Você já escaneou 5 endereços: espere 90 dias ou troque de licença |
| Scan Linux lentíssimo | O prompt `PS1` do usuário deve ter pelo menos quatro caracteres |

Esqueceu a senha? Troque-a pelo terminal, sem reinstalar:

```bash
# Encontre o seu usuário e troque a senha
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

O Nessus atualiza os plugins sozinho todo dia. Para fazer isso agora:

```bash
# Atualiza só os plugins
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Perguntas frequentes sobre o Nessus

### Qual é a diferença entre o Nessus e a Tenable?

A Tenable é a empresa, e o Nessus é o scanner dela. O Tenable Vulnerability Management, por sua vez, é a plataforma em nuvem que reúne os resultados de vários scanners.

### O Nessus pode derrubar um servidor?

É raro, mas pode acontecer com equipamentos antigos ou industriais. Mantenha ativas as verificações seguras, não aumente a velocidade e combine um horário.

### O Nessus funciona sem Internet?

Sim, com o Professional e o Expert, que têm o registro offline. O Nessus Essentials não suporta esse registro.

### Posso escanear qualquer endereço?

Não. Só máquinas suas ou de quem autorizou por escrito: um scan não autorizado pode derrubar um serviço e trazer problemas legais para você.

### Quem foi Nessus?

Nessus é o nome em inglês de Nesso, o centauro morto por Hércules na mitologia grega.

## Fontes

- [Tenable Nessus: edições, limites, modelos de scan](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Instalar o Tenable Nessus: Linux, Windows, Docker, offline](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: criar um scan, discovery, plugins, gravidade](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
