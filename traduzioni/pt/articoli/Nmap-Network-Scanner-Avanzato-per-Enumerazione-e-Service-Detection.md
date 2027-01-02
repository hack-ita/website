---
title: "Nmap: o que é, comandos, como usar e escanear portas"
description: "Nmap explicado de forma simples: download para Windows e Linux, comandos prontos, scan de todas as portas, scripts NSE e como perceber quem escaneia você."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
slug: nmap
keyword: nmap
ai_label: translated
---
**O Nmap é um port scanner gratuito que diz quais computadores estão numa rede e quais portas estão abertas.** Aqui você instala, roda a primeira varredura e encontra os comandos prontos para copiar. Depois vê o caminho completo para um pentest, os scripts mais úteis e os rastros que uma varredura deixa.

## O que é o Nmap e para que serve?

O Nmap, sigla de **Network Mapper**, é um programa gratuito e de código aberto que envia pacotes a um computador e observa como ele responde. A partir dessas respostas, ele descobre quatro coisas:

- quais máquinas estão ligadas;
- quais **portas** estão abertas, ou seja, quais serviços aceitam conexões;
- qual programa responde em cada porta, e muitas vezes a versão;
- qual sistema operacional provavelmente está por trás.

Quem ataca usa isso para escolher por onde entrar. Quem defende usa para descobrir o que deixou aberto. O comando é o mesmo; muda quem deu a permissão.

## Nmap download: Windows, Linux, Mac e Android

| Sistema | Como instalar |
| --- | --- |
| Windows | Baixe o arquivo `setup.exe` em **nmap.org**. Dentro você encontra também o Zenmap e o Npcap |
| Kali Linux | Já vem instalado |
| Ubuntu e Debian | `sudo apt install nmap` |
| Mac | Pacote `.dmg` em nmap.org |
| Android | No app Termux: `pkg install nmap`. Sem root, algumas varreduras não funcionam |

No Linux, atualize a lista e instale assim, depois confira a versão:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

No Windows, execute o instalador baixado de nmap.org e depois abra o Prompt de Comando ou o PowerShell. Os comandos do Nmap deste guia são os mesmos, sem `sudo`. As varreduras avançadas precisam de uma janela aberta como administrador.

### Zenmap e Nmap online

**Zenmap** é a interface gráfica oficial: você escolhe um perfil, digita o endereço e vê o comando que está sendo usado. É um bom jeito de começar.

**Nmap online** são sites que rodam a varredura nos servidores deles. Servem para ver as portas abertas do seu endereço público. Eles não enxergam sua rede interna e conhecem tanto o alvo quanto o resultado, então não use com os sistemas de um cliente.

## Como usar o Nmap? A primeira varredura

Para usar o Nmap, você começa com o comando e o endereço do alvo. Nos exemplos o alvo é `192.168.56.20`, uma máquina de laboratório. Comece por aqui:

```bash
nmap 192.168.56.20
```

Sem outras opções, o Nmap verifica as 1.000 portas TCP mais usadas. Se você não sabe quais máquinas existem na rede, procure primeiro as que estão ligadas:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` encontra os dispositivos sem olhar as portas. O segundo comando salva só os endereços ativos; o terceiro escaneia todos eles. Na rede local o Nmap usa o ARP, que funciona mesmo quando o ping está bloqueado.

## Quais são os comandos Nmap mais usados?

A tabela a seguir reúne as opções que você mais usa, com quando aplicar cada uma.

| Opção | O que faz | Quando usar |
| --- | --- | --- |
| `-p 22,80` | Verifica só essas portas | Você já sabe o que procura |
| `-p-` | Verifica todas as 65535 portas TCP | Sempre, num teste sério |
| `-F` | Só as 100 portas mais comuns | Você está com pressa |
| `-sS` | SYN scan, rápido; exige `sudo` | É a escolha padrão como root |
| `-sT` | Conexão completa, sem privilégios | Você não é root ou passa por um proxy |
| `-sU` | Portas UDP | DNS, SNMP, TFTP |
| `-sV` | Programa e versão | Porta aberta, mas você não sabe quem responde |
| `-sC` | Scripts básicos | Primeiras informações sem riscos particulares |
| `-O` | Sistema operacional | Precisa descobrir se é Windows, Linux ou outro |
| `-A` | `-O`, `-sV`, `-sC` e traceroute juntos | Laboratório: faz muito barulho |
| `-Pn` | Pula a verificação “está ligado?” | O ping está bloqueado |
| `-n` | Não procura nomes DNS | Você quer ir mais rápido |
| `-T4` | Acelera | Rede estável |
| `--open` | Mostra só as portas abertas | Resultados demais |
| `--reason` | Diz por que uma porta tem aquele estado | Um resultado não convence você |
| `-oA scan` | Salva em três formatos | Sempre |

## Como verificar portas abertas com o Nmap?

Para verificar portas abertas, você pode testar uma porta, várias, um intervalo ou todas. Os casos mais comuns são estes:

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Para procurar a mesma porta em toda a rede, por exemplo SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed e filtered: o que significam

| Estado | O que aconteceu |
| --- | --- |
| `open` | Um programa aceitou a conexão |
| `closed` | A máquina responde, mas não há nenhum programa nessa porta |
| `filtered` | Nenhuma resposta: geralmente há um firewall |
| `open / filtered` | O Nmap não consegue distinguir. Acontece com frequência com UDP |
| `unfiltered` | A porta é alcançável, mas essa varredura não diz se está aberta |

Com `--reason` você vê a prova. Nesta varredura de laboratório a porta 8888 estava bloqueada de propósito por um firewall:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

O nome na coluna **SERVICE** sem `-sV` é apenas o nome habitual daquela porta: aqui `sun-answerbook` não tem nada a ver.

### SYN scan e connect scan: a diferença

![No SYN scan a conexão nunca é concluída](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgQWx2byZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTWU46IHBvc3NvIG1lIGNvbmVjdGFyPyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBTWU4gQUNLOiBwb3J0YSBhYmVydGEmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUlNUOiBkZWl4YSBwcmEgbMOhJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjMyMCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjMwOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjEzNy44MDIiIHk9Ijg5IiB3aWR0aD0iMjg0LjM5NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU1lOOiBwb3NzbyBtZSBjb25lY3Rhcj88L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTQ5LjM1OCIgeT0iMTYyIiB3aWR0aD0iMjYxLjI4MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gU1lOIEFDSzogcG9ydGEgYWJlcnRhPC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE3NS41NTIiIHk9IjIzNSIgd2lkdGg9IjIwOC44OTYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFJTVDogZGVpeGEgcHJhIGzDoTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMjg0IiB4Mj0iNDEwIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Tm1hcDwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkFsdm88L3RleHQ+Cjwvc3ZnPgo=)

`-sS` para no meio: é mais rápido e muitos programas não registram a conexão. `-sT` a completa, então aparece com mais facilidade nos logs. Nos dois casos um firewall ou um IDS vê os pacotes: “stealth” é um nome, não uma garantia.

## Nmap scan all ports: escanear todas as portas num pentest

Escanear tudo de uma vez, com scripts e versões, é lento. Vale fazer em duas etapas: primeiro achar todas as portas TCP, depois aprofundar só nas abertas.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

A segunda linha coloca as portas abertas em uma variável. Aqui está um trecho do resultado numa máquina de teste:

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

Leia assim: o site lista os arquivos da pasta, então vale abri-lo. No SMB a assinatura não é obrigatória, então essa máquina pode ser alvo para NTLM relay.

> `--min-rate 1000` é adequado para um laboratório. Em rede lenta pode perder portas: se o resultado parecer estranho, repita sem ele.

### Varredura UDP com Nmap

Muitos param no TCP e perdem SNMP, DNS e TFTP. O UDP é lento, porque muitas portas abertas não respondem. Comece pelas portas úteis:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Adicionar `-sV` ajuda a entender se uma porta duvidosa está realmente aberta.

## Nmap Scripting Engine (NSE): um script para cada serviço

Os scripts, chamados **NSE**, fazem perguntas precisas a um serviço: se o FTP aceita usuários anônimos, quais arquivos estão num site, qual domínio Windows existe por trás. Este é o mapa da porta até o próximo passo:

| Porta | Comando | Depois |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Porta 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/pt/artigos/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Porta 25 |
| 80 e 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf e [Burp Suite](/pt/artigos/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB e NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Porta 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Monte a pasta compartilhada |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Porta 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Porta 3389](/pt/artigos/rdp/) |

Outras três verificações úteis: a transferência de zona DNS, as cifras TLS fracas e as informações SNMP.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Para achar um script e ler o que ele faz antes de usar:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Procurar vulnerabilidades com Nmap

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` verifica os problemas antigos de SMB, incluindo MS17-010, o do EternalBlue. A categoria `vuln` testa de fato algumas fraquezas e pode derrubar um serviço frágil: em produção, combine antes.

`vulners` compara a versão com uma base online de CVE. Cuidado com falsos alarmes: muitas distribuições corrigem o defeito sem mudar o número da versão. Lembre também que o script envia nomes e versões dos programas para um serviço externo.

### Encontrar os domain controllers

Numa rede Windows, procure máquinas com estas portas abertas juntas: Kerberos, LDAP, SMB e Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap através de um túnel

Se você só alcança a rede interna passando por uma máquina já comprometida, use o proxychains. É preciso `-sT`, porque o proxy transporta conexões completas e não pacotes montados à mão. O ping não passa, então adicione `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall e IDS: o que realmente funciona

Antes de tentar truques, descubra se existe filtro. O ACK scan não procura portas abertas: ele diz quais portas o firewall deixa passar.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Técnica | Comando | Quanto ajuda |
| --- | --- | --- |
| Desacelerar | `nmap -T2 --max-rate 10 192.168.56.20` | É a mais útil: fica abaixo dos limites de muitos alarmes |
| Porta de origem | `sudo nmap --source-port 53 192.168.56.20` | Só contra firewalls mal configurados |
| Fragmentar | `sudo nmap -f 192.168.56.20` | Pouco: firewalls modernos remontam os pacotes |
| Iscas | `sudo nmap -D RND:5 192.168.56.20` | Confunde os logs, mas seu endereço está na lista |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Esconde seu IP, mas precisa de uma máquina intermediária com características hoje raras |

Há ainda um detalhe que entrega quase todo mundo: os scripts web se apresentam com o nome Nmap. Em laboratório, uma única varredura com `-sV`, `http-title` e `http-enum` deixou **2.212 requisições assinadas como “Nmap”** no registro do servidor. O nome muda assim:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

O número de requisições, porém, continua o mesmo, e dá para perceber mesmo assim.

## Salvar os resultados e comparar

O Nmap não salva nada sozinho. Com `-oA` você obtém três arquivos: texto, XML e uma versão prática para `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` retoma uma varredura interrompida. `xsltproc` transforma o XML numa página para abrir no navegador. `ndiff` compara duas varreduras e mostra o que mudou: é o jeito mais simples de perceber uma porta nova.

### myNmap: todo o percurso em um comando

Para CTF e laboratórios escrevemos o **myNmap**, um script de código aberto que roda em sequência a varredura completa, versões, scripts, sistema operacional e UDP. O motor continua sendo o Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Como perceber uma varredura do Nmap

Isto é o que aparece para quem está do outro lado:

- **No firewall**: um único endereço que sonda dezenas de portas ou máquinas em pouco tempo.
- **No servidor web**: uma rajada de erros 404 e o texto `Nmap Scripting Engine`.
- **No Wireshark**: muitos pacotes SYN sem conexão completa.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Para se defender:

- **Feche o que você não usa.** Uma porta fechada não pode ser atacada.
- **Coloque um firewall** que bloqueie tudo e libere só o necessário, inclusive entre redes internas.
- **Escaneie os seus próprios sistemas** uma vez por semana e compare os resultados com `ndiff`.
- **Não confie numa porta trocada**: mudar o SSH para outra porta reduz o ruído, mas `-p-` encontra do mesmo jeito.

## O Nmap é legal?

O programa, sim. Você pode usá-lo nas suas máquinas, em laboratórios e onde tem permissão por escrito. Escanear sistemas de terceiros sem permissão é terreno delicado: as leis mudam de país para país, o provedor pode bloquear você e, se depois da varredura você entrar num sistema, o crime fica claro.

Os próprios autores do Nmap recomendam sempre ter autorização por escrito. Para testar sem problemas existe o **scanme.nmap.org**, uma máquina que o projeto disponibiliza para algumas varreduras de teste.

## Erros comuns

| Problema | Causa provável | Solução |
| --- | --- | --- |
| `Host seems down` | O ping está bloqueado | Adicione `-Pn` |
| Todas as portas `filtered` | Firewall, ou VPN desconectada | Verifique a rede, depois tente `--reason` |
| A varredura nunca termina | `-p-` com scripts e versões juntos | Divida em duas etapas |
| Falta um serviço que você sabe que existe | Está numa porta alta ou em UDP | `-p-`, depois `-sU` |
| Erro de permissões | `-sS`, `-sU` e `-O` exigem privilégios | Use `sudo`, ou `-sT` |

## Perguntas frequentes

**O Nmap é um risco para a segurança?** Tê-lo no PC, não. Pode causar problemas em equipamentos antigos e industriais, que às vezes travam mesmo com uma varredura simples.

**Nmap ou Masscan?** Masscan é mais rápido em redes enormes; o Nmap é mais preciso e reconhece os serviços. Muitas vezes os dois são usados um depois do outro.

**Quanto tempo dura uma varredura?** De poucos segundos a horas: depende de quantas portas você verifica, de quantas máquinas e do firewall. Aperte Enter durante a varredura para ver em que ponto ela está.

**O Nmap substitui um scanner de vulnerabilidades?** Não. Ele encontra serviços e alguns defeitos conhecidos; para uma verificação completa é preciso um programa dedicado.

## Fontes

- [Nmap Reference Guide: todas as opções](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: estados das portas, descoberta de hosts e técnicas](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: download e Zenmap](https://nmap.org/download.html)
