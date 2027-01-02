---
title: "Wireshark: o que é, como baixar, filtros e como usar"
description: "Wireshark na prática: download, primeira captura e filtros por IP, porta e protocolo. Depois senhas em texto puro, hashes NTLM, HTTPS e sinais de um ataque."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wireshark é o programa gratuito que mostra tudo o que passa pela sua rede, pacote por pacote.** Aqui você instala, faz a primeira captura e aprende os filtros que realmente importam. Depois vê como ele é usado em um teste de penetração para encontrar senhas, arquivos e hashes, e como reconhecer um ataque em andamento.

## O que é Wireshark e para que serve?

Wireshark é um **sniffer**, ou seja, um programa que registra os pacotes que passam pela placa de rede e os mostra de forma legível, um por um. É gratuito, open source, e na versão que você baixa não falta nada. Antes se chamava Ethereal.

Serve para três coisas:

- **Entender uma falha**: você vê qual pacote se perde e quem não responde.
- **Atacar em um teste autorizado**: você encontra senhas em texto puro, hashes e arquivos que passam pela rede.
- **Defender**: você reconhece varreduras, ARP spoofing e malware que se comunica com o servidor do invasor.

Os hackers o usam para a segunda coisa: numa rede onde já entraram, escutam e coletam credenciais sem fazer barulho.

Uma coisa que o Wireshark não faz: não invade nada sozinho. Ele só lê o que chega na sua placa de rede.

## Wireshark download: Windows, Mac, Linux e Portable

Baixe somente pelo site oficial, **wireshark.org**. No momento a versão estável é a 5.0.1.

| Sistema | O que baixar |
| --- | --- |
| Windows | Windows x64 Installer, ou Arm64 se o seu processador for ARM |
| Mac | macOS Universal Disk Image |
| Linux | O pacote da sua distribuição |
| Pen drive | Windows x64 PortableApps |

No Windows, aceite também o **Npcap** durante a instalação: é o componente que captura os pacotes. Sem ele, você consegue abrir arquivos já salvos, mas não gravar ao vivo.

### Instalar o Wireshark no Ubuntu, Debian e Kali Linux

No Kali geralmente ele já vem instalado. No Ubuntu e no Debian bastam estes comandos:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

O segundo comando pergunta se usuários comuns também podem capturar: responda **Sim**. O terceiro adiciona você ao grupo certo. Depois saia e entre de novo na sessão, senão você não vai ver as interfaces.

### Wireshark Portable, Android, iPhone e online

| O que você procura | Como fazer |
| --- | --- |
| Wireshark Portable | É a versão PortableApps para Windows. Para capturar ao vivo, continua sendo preciso o Npcap |
| Wireshark para Android | Não existe app oficial. O PCAPdroid captura o tráfego do celular sem root e salva um arquivo para abrir no PC |
| Wireshark para iPhone | É preciso um Mac: conecte o celular por USB e crie a interface `rvi0` com `rvictl` |
| Wireshark online | Há sites que analisam um arquivo enviado. Evite usá-los com tráfego real: o arquivo pode conter senhas |

No Mac, com o iPhone conectado:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Desconfie de APKs chamados “Wireshark”: eles não vêm do projeto.

## Como usar o Wireshark: a primeira captura

1. Abra o Wireshark e dê dois cliques na interface que mostra tráfego: Wi-Fi, `eth0` ou `tun0` se você usar uma VPN de laboratório.
2. Abra um site ou execute o comando que quer observar.
3. Clique no quadrado vermelho para parar a captura.
4. Digite um filtro no topo, por exemplo `dns`, e pressione Enter.
5. Salve em **File**, **Save As**: você obtém um arquivo `.pcapng` para reabrir quando quiser.

A janela tem três partes. No topo fica a lista dos pacotes. Embaixo, o pacote escolhido, dividido por camadas: Ethernet, IP, TCP, aplicação. Na última aparecem os bytes reais.

Antes de ler pacote por pacote, veja o quadro geral, no menu **Statistics**:

- **Protocol Hierarchy** mostra quais protocolos existem. Se aparecer FTP ou Telnet, comece por aí.
- **Conversations** mostra quem fala com quem e quanto.
- **Endpoints** lista todas as máquinas vistas.

## Por que vejo só o meu tráfego?

Porque o switch entrega a cada porta apenas os pacotes destinados àquela máquina. De um computador qualquer você vê o seu tráfego mais as mensagens enviadas para todos, como ARP e LLMNR. O **modo promíscuo**, que aceita também pacotes de outros destinatários, não basta: esses pacotes simplesmente não chegam.

Para ver o resto você tem três caminhos:

| Caminho | Quando usar |
| --- | --- |
| Porta espelho (mirror) do switch | Você administra a rede: o switch copia o tráfego para uma porta |
| Captura na máquina certa | Você já tem acesso ao servidor ou ao PC que interessa |
| ARP spoofing | Em um teste autorizado: você convence a vítima de que o roteador é você |

![Com o ARP spoofing, o tráfego passa primeiro por você](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUxNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw610aW1hIHwgVm9jw6ogY29tIG8gV2lyZXNoYXJrIHwgUm90ZWFkb3ImcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVm9jw6ogZGl6IHF1ZSDDqSBvIHJvdGVhZG9yJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEVsYSBtYW5kYSBvIHRyw6FmZWdvIHBhcmEgdm9jw6omcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVm9jw6ogZW5jYW1pbmhhJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFJlc3Bvc3RhIGRvIHNlcnZpZG9yJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFZvY8OqIGVudHJlZ2EmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTE0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTAyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQ4LjY2MTciIHk9IjExNCIgd2lkdGg9IjI4NC4wMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFZvY8OqIGRpeiBxdWUgw6kgbyByb3RlYWRvcjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTYzIiB4Mj0iMTA1LjMzMyIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTEuMTY1NSIgeT0iMTg3IiB3aWR0aD0iMjc5LjAwMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEVsYSBtYW5kYSBvIHRyw6FmZWdvIHBhcmE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj52b2PDqjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjI1OSIgeDI9IjI3NiIgeTI9IjI1OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjcxLjI0MSIgeT0iMjgzIiB3aWR0aD0iMTk2LjE4NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFZvY8OqIGVuY2FtaW5oYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzMyIiB4Mj0iNDU0LjY2NyIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ2Ljc4MSIgeT0iMzU2IiB3aWR0aD0iMjQ1LjEwNSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFJlc3Bvc3RhIGRvIHNlcnZpZG9yPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDA1IiB4Mj0iMjg0IiB5Mj0iNDA1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMDYuMjQ5IiB5PSI0MjkiIHdpZHRoPSIxNjguODM1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQ1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gVm9jw6ogZW50cmVnYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDc4IiB4Mj0iMTA1LjMzMyIgeTI9IjQ3OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlbDrXRpbWE8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvY8OqIGNvbSBvPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2lyZXNoYXJrPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlJvdGVhZG9yPC90ZXh0Pgo8L3N2Zz4K)

O primeiro comando faz os pacotes seguirem para o roteador, assim a vítima não fica sem rede. O segundo inicia o engano: aqui `192.168.56.20` é a vítima e `192.168.56.1` é o roteador.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

As outras técnicas estão no guia sobre sniffing de rede.

## Filtros do Wireshark: captura e visualização

O Wireshark tem dois tipos de filtro com sintaxes diferentes. Confundi-los é o erro mais comum.

| Tipo | Quando age | Exemplo |
| --- | --- | --- |
| Filtro de captura | Antes: o que você exclui nem chega a ser gravado | `host 192.168.56.20 and port 80` |
| Filtro de visualização | Depois: esconde, mas os pacotes continuam no arquivo | `ip.addr == 192.168.56.20 && tcp.port == 80` |

Na dúvida, capture tudo e filtre depois. O filtro de captura é útil quando a rede está muito carregada ou quando você quer tirar da captura a sua sessão [SSH](/pt/artigos/ssh/) com `not port 22`.

### Filtrar por endereço IP

| O que você quer ver | Filtro |
| --- | --- |
| Todo o tráfego de um IP | `ip.addr == 192.168.56.20` |
| Somente IP de origem | `ip.src == 192.168.56.20` |
| Somente IP de destino | `ip.dst == 192.168.56.20` |
| Uma sub-rede inteira | `ip.addr == 192.168.56.0/24` |
| A conversa entre duas máquinas | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Filtrar por porta e por protocolo

| O que você quer ver | Filtro |
| --- | --- |
| Uma porta TCP | `tcp.port == 443` |
| Porta de origem | `tcp.srcport == 443` |
| Porta de destino | `tcp.dstport == 80` |
| Uma porta UDP | `udp.port == 53` |
| Várias portas juntas | `tcp.port in {80, 443, 8080}` |
| Um protocolo | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Se você procura HTTPS, o nome do filtro é `tls`. Parte dos sites, porém, usa HTTP/3, que viaja sobre UDP: acrescente `quic` ou você não vai vê-lo.

### Filtrar por endereço MAC, texto e com AND, OR, NOT

| O que você quer ver | Filtro |
| --- | --- |
| Um endereço MAC | `eth.addr == 02:00:00:00:00:01` |
| Um fabricante de placas | `eth.addr[0:3] == 02:00:00` |
| Uma palavra no pacote | `frame contains "password"` |
| Uma palavra, maiúsculas ou minúsculas | `frame matches "(?i)passw"` |
| Duas condições juntas (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Uma das duas (OR) | `tcp.port == 80 or tcp.port == 443` |
| Tudo menos o ruído (NOT) | `!(arp or dns)` |

Os três primeiros bytes do MAC se chamam **OUI** e indicam quem fabricou a placa. O Wireshark já mostra o nome do fabricante; para um endereço isolado existe a ferramenta OUI Lookup no wireshark.org. Um MAC pode ser falsificado, então trate-o como pista.

> **Cuidado com `!=`**: a partir da versão 3.6 o `ip.addr != 192.168.56.20` realmente exclui esse endereço. Em guias antigos você encontra o contrário escrito.

## Encontrar senhas em texto puro com o Wireshark

Alguns protocolos enviam usuário e senha sem criptografar. Estes filtros levam você direto ao pacote certo:

| Protocolo | Filtro | O que você encontra |
| --- | --- | --- |
| HTTP, formulário de login | `http.request.method == "POST"` | Os campos do formulário |
| HTTP Basic | `http.authbasic` | Usuário e senha já decodificados |
| Cookie | `http.cookie or http.set_cookie` | A sessão para reutilizar |
| FTP | `ftp.request.command in {"USER", "PASS"}` | As credenciais |
| Telnet | `telnet` | Tudo o que for digitado |
| POP3 | `pop.request.command == "PASS"` | A senha do e-mail |
| IMAP | `imap.request contains "LOGIN"` | Usuário e senha |
| SMTP | `smtp.req.command == "AUTH"` | Credenciais em Base64 |
| SNMP | `snmp.community` | A community string, que vale como senha |
| LDAP | `ldap.simple` | Senha do bind simples |

Achado o pacote, clique com o botão direito, **Follow**, **TCP Stream**: o Wireshark remonta a conversa inteira. Esta é uma sessão FTP de laboratório:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Com um arquivo grande, vale a pena usar o TShark, a versão de terminal. O primeiro comando lista as credenciais encontradas, o segundo extrai os formulários de login:

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

A primeira coluna é o número do pacote: abra-o no Wireshark e leia a senha.

## Extrair arquivos de uma captura

Se um arquivo passou sem criptografia, o Wireshark consegue remontá-lo. Vá em **File**, **Export Objects** e escolha HTTP, SMB, FTP-DATA ou TFTP. Pelo terminal:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Procure scripts, configurações e backups: costumam conter outras senhas. O filtro `smb2.filename` mostra os nomes dos arquivos abertos nos compartilhamentos SMB. Abra o que você extrair em uma máquina virtual: pode ser malware.

## Obter um hash NTLMv2 com o Wireshark

Quando o Windows se autentica com NTLM, a senha não trafega em texto puro. Trafega, porém, uma resposta calculada a partir da senha, e essa resposta pode ser atacada offline. São necessários dois pacotes: o desafio do servidor e a resposta do cliente, que você encontra com `ntlmssp.messagetype == 0x00000003`.

Estes comandos pegam as partes e as colocam no formato do [Hashcat](/pt/artigos/hashcat/). Servem para um arquivo com **uma só** autenticação; se houver mais, isole antes a conversa.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

Em laboratório, com o TShark 4.2.2, o hash obtido assim foi quebrado com o Hashcat e revelou a senha usada no teste. Se a senha for longa e aleatória, porém, ela não aparece.

Dois filtros parecidos, úteis em Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` mostra os tickets de serviço com criptografia RC4, os que são buscados no Kerberoasting. O restante está no guia sobre Kerberos.
- `llmnr or nbns or mdns` mostra as máquinas que perguntam um nome para a rede inteira: aí o Responder pode responder no lugar do servidor verdadeiro.

## O Wireshark consegue ver o tráfego HTTPS?

Ele vê com quais sites você se comunica, não as páginas que você abre nem o que você digita. Mesmo sem chaves, você tira bastante coisa:

| Filtro | O que mostra |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | O nome do site pedido, se não estiver escondido pelo ECH |
| `tls.handshake.ja4` | A impressão digital do programa que se conecta: útil para reconhecer malware |
| `dns.qry.name contains "example"` | O nome pesquisado pouco antes, se o DNS não estiver criptografado |

Para ler o conteúdo são necessárias as chaves da sessão. Firefox, Chrome e curl as salvam em um arquivo quando existe a variável `SSLKEYLOGFILE`. Feche o navegador e depois:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Inicie a captura e acesse o site pelo navegador recém-aberto.
2. Vá em **Edit**, **Preferences**, **Protocols**, **TLS**.
3. Em **(Pre)-Master-Secret log filename** escolha o arquivo `keys.log`.
4. Filtre com `http or http2`: agora você lê requisições e respostas.

Funciona no seu navegador ou em uma máquina que você controla. Não é possível adivinhar as chaves de outro computador só capturando o tráfego. Apague o arquivo quando terminar: quem estiver com ele pode descriptografar tudo.

## Wireshark e Wi-Fi: o que é preciso para capturar

No Wi-Fi, normalmente você vê só o seu tráfego. Para escutar os outros é preciso uma placa em **modo monitor**, que recebe tudo o que passa pelo canal. No Linux muitas placas oferecem isso; no Windows, poucas.

Uma rede WPA2 continua criptografada. O Wireshark só a descriptografa se você tiver a senha e tiver capturado os quatro primeiros pacotes, o **handshake**, que você encontra com `eapol`. A chave é inserida em **Preferences**, **Protocols**, **IEEE 802.11**: escreva a senha, dois-pontos e o nome da rede. Com WPA3, ter a senha não basta para ler o tráfego dos outros.

O filtro `wlan.fc.type_subtype == 0x0c` mostra os pacotes de desconexão: se forem muitos, talvez alguém esteja derrubando os clientes.

## Capturar em um computador remoto

Em um teste você costuma ter um shell em um servidor sem interface gráfica. Com SSH, capture lá e observe em tempo real no seu PC:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` é importante: sem ele, você capturaria também a conexão que transporta a captura. Se quiser deixá-la ligada por muito tempo, `dumpcap` mantém só os últimos dez arquivos de cerca de 100 MB e não lota o disco:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Reconhecer um ataque com o Wireshark

Aqui estão as mesmas ferramentas do lado de quem defende. Cada filtro dá uma pista, que depois precisa ser conferida.

| Suspeita | Filtro | O que observar |
| --- | --- | --- |
| Varredura de portas | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Um único IP falando com muitíssimas portas |
| ARP spoofing | `arp.duplicate-address-detected` | Dois MACs para o mesmo IP, muitas vezes o do roteador |
| DNS tunneling | `dns.qry.name.len > 50` | Nomes longos e aleatórios sob o mesmo domínio |
| Malware que se comunica com o servidor do invasor | `tls.handshake.type == 1` | Conexões com o mesmo site em intervalos regulares |
| Brute force na web | `http.response.code >= 400` | Rajada de erros na página de login |
| Rede com problemas | `tcp.analysis.retransmission` | Pacotes reenviados: em geral é falha, não ataque |

No caso de malware, abra **Statistics**, **I/O Graph**: um pico exato a cada 60 segundos aparece logo num gráfico, numa lista de pacotes não. Sobre os nomes DNS suspeitos, há mais no guia sobre DNS tunneling.

## Como se defender de quem usa o Wireshark

- **Criptografe tudo**: HTTPS, SSH, SFTP e LDAPS no lugar de HTTP, Telnet, FTP e LDAP simples.
- **Use SNMPv3** com criptografia no lugar de SNMP v1 e v2c.
- **Ative Dynamic ARP Inspection e DHCP Snooping** nos switches: eles bloqueiam o ARP spoofing.
- **Desligue LLMNR e NetBIOS** e torne obrigatória a assinatura SMB.
- **Use WPA3** no Wi-Fi e uma VPN nas redes públicas.

Quem apenas escuta não envia pacotes, por isso é quase impossível de descobrir. O [Nmap](/pt/artigos/nmap/) pode tentar perceber se uma placa na mesma rede está em modo promíscuo, mas o resultado é uma pista, não uma prova:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wireshark ou tcpdump: qual escolher?

| Programa | Use quando |
| --- | --- |
| Wireshark | Você precisa entender e acompanhar uma conversa com o mouse |
| TShark | Quer os mesmos filtros dentro de um script |
| tcpdump | Está em um servidor remoto e só quer gravar |
| dumpcap | Precisa capturar por horas com pouca memória |

A combinação mais prática é esta: grave com o tcpdump no servidor e depois abra o arquivo com o Wireshark no seu PC.

## É legal usar o Wireshark?

Sim, o programa é legal e você pode usá-lo na sua rede e nas máquinas que administra. Muda tudo se você interceptar comunicações de outras pessoas sem permissão: no Brasil, o artigo 10 da **Lei 9.296/1996** prevê reclusão de dois a quatro anos e multa.

Vale também para o Wi-Fi de um bar ou de um hotel: o fato de a rede ser aberta não autoriza você a ler o tráfego dos clientes. Em uma empresa é preciso uma autorização por escrito que diga quais redes você pode capturar e por quanto tempo guarda os arquivos.

## Erros comuns

| Problema | Causa provável | Solução |
| --- | --- | --- |
| Nenhuma interface no Windows | Falta o Npcap | Reinstale o Wireshark e mantenha marcado o Npcap |
| Nenhuma interface no Linux | Você não está no grupo `wireshark` | Repita os comandos de instalação e depois saia e entre de novo |
| Barra de filtro vermelha | Você escreveu um filtro de captura no lugar de um de visualização | Use `tcp.port == 80`, não `port 80` |
| Nenhum pacote HTTP | O site usa HTTPS | Filtre com `tls` ou `quic` |
| Você vê só o seu PC | Há um switch no meio | Porta espelho, ou captura na máquina certa |

## Onde praticar

Comece pela sua própria rede: capture enquanto abre um site e procure a requisição DNS, o handshake TCP e o TLS. Depois passe para os arquivos prontos: a página **SampleCaptures** da wiki do Wireshark tem exemplos para quase todo protocolo, enquanto o **malware-traffic-analysis.net** traz casos de infecções reais com exercícios. Os arquivos do segundo site podem conter malware: use uma máquina virtual isolada.

## Perguntas frequentes

**O Wireshark é grátis?** Sim, inclusive para uso empresarial. Não existe versão paga com mais funções.

**É difícil de aprender?** Não, o básico é simples: com cinco filtros (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) você já resolve muitos casos. O que leva tempo é conhecer os protocolos.

**O ChatGPT pode analisar uma captura do Wireshark?** Pode ajudar a ler uma parte exportada como texto ou a escrever um filtro, mas pode errar os nomes dos campos: o Wireshark pinta de vermelho um filtro mal escrito. Não envie tráfego real, porque ele pode conter senhas e dados pessoais.

**Alguém pode perceber que eu uso o Wireshark?** Só a captura, por si, não deixa rastros na rede. Deixam rastros o ARP spoofing e o programa instalado em um computador corporativo monitorado.

## Fontes

- [Guia do usuário do Wireshark: instalação, filtros de captura e de visualização](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, download e versão estável](https://www.wireshark.org/faq.html)
- [Wiki do Wireshark: TLS e Wi-Fi, como descriptografar](https://wiki.wireshark.org/TLS)
