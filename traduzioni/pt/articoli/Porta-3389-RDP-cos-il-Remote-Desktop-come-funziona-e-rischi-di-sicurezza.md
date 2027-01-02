---
title: "RDP e porta 3389: o que é, como usar e como é atacado"
description: RDP é o Desktop remoto do Windows na porta 3389. Veja como ativar, conectar pelo PC, Mac e Linux, testar a segurança e proteger o acesso passo a passo.
image: /porta-3389-rdp.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - rdp
  - bluekeep
slug: rdp
keyword: rdp
ai_label: translated
---
RDP (Remote Desktop Protocol) é o protocolo que permite usar um computador Windows à distância, pela porta 3389. Aqui você ativa o RDP, se conecta a partir de qualquer sistema, vê como ele é atacado em um pentest e como protegê-lo do jeito certo.

## O que é RDP e para que serve

RDP significa **Remote Desktop Protocol**, o protocolo da Microsoft para usar um computador à distância. Você enxerga a tela dele, move o mouse e abre programas como se estivesse sentado na frente dele. No Windows, a função se chama **Área de Trabalho Remota**.

Quem usa é o pessoal de TI, para administrar servidores, e quem trabalha de casa, para entrar no PC do escritório. Justamente por isso interessa também a quem ataca: com uma senha válida, consegue uma área de trabalho completa.

![Uma conexão RDP passa pela porta 3389](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtTZXUgUEMgfCBQQyByZW1vdG8mcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUGVkaWRvIG5hIHBvcnRhIDMzODkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUGVkZSB1c3XDoXJpbyBlIHNlbmhhJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFRlY2xhZG8gZSBtb3VzZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBJbWFnZW0gZGEgdGVsYSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxNTkuOTUxIiB5PSI4OSIgd2lkdGg9IjI0MC4wOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFBlZGlkbyBuYSBwb3J0YSAzMzg5PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE1Ny40NDgiIHk9IjE2MiIgd2lkdGg9IjI0NS4xMDUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFBlZGUgdXN1w6FyaW8gZSBzZW5oYTwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzkuMDE5IiB5PSIyMzUiIHdpZHRoPSIyMDEuOTYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUZWNsYWRvIGUgbW91c2U8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjI4NCIgeDI9IjQxMCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTg4LjA3MSIgeT0iMzA4IiB3aWR0aD0iMTgzLjg1OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSW1hZ2VtIGRhIHRlbGE8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjM1NyIgeDI9IjE1MCIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNldSBQQzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBDIHJlbW90bzwvdGV4dD4KPC9zdmc+Cg==)

## Porta RDP: 3389 TCP e UDP

A porta padrão RDP é a **3389**. O TCP abre a conexão e basta sozinho. O UDP, quando disponível, deixa a imagem mais fluida.

Na internet, muitos mudam para outro número, por exemplo a 33389: isso diminui o barulho dos bots, mas uma varredura encontra do mesmo jeito.

## Como ativar o RDP no Windows 11 e 10

O PC ao qual você quer se conectar precisa ter **Windows Pro** ou uma versão para empresas. Aquele de onde você se conecta pode ter qualquer edição, inclusive Home.

1. Abra **Configurações → Sistema → Área de Trabalho Remota**.
2. Ative a opção e clique em **Confirmar**.
3. Anote o nome do PC que aparece na página.
4. Escolha quais usuários podem entrar. Os administradores já podem.

> Não abra a porta 3389 no roteador de casa para acessar o PC de fora. Use antes uma VPN e depois a Área de Trabalho Remota.

### RDP Wrapper no Windows Home: vale a pena?

**RDP Wrapper** é um programa não oficial que tenta ativar a Área de Trabalho Remota nas edições Home. Não recomendo: a última versão publicada é de 2017, pode parar de funcionar depois de uma atualização do Windows, e alguns antivírus o removem. O melhor é passar para o Windows Pro ou usar outro programa de controle remoto.

## Como se conectar com RDP a partir do Windows, Mac e Linux

| De onde você se conecta | O que usar |
| --- | --- |
| Windows | **Conexão de Área de Trabalho Remota**, já instalada: procure `mstsc` |
| Mac, iPhone e iPad | **Windows App** da Microsoft |
| Android | **Remote Desktop** da Microsoft |
| Linux | FreeRDP ou Remmina |

No Windows você também pode abrir pelo terminal. Se a porta for diferente, escreva-a depois dos dois-pontos:

```bash
# Computador Windows (precisa do Windows Pro)
mstsc /v:192.168.56.20
# Porta diferente de 3389
mstsc /v:192.168.56.20:3390
```

No Linux, com o FreeRDP:

```bash
# Kali e Ubuntu
sudo apt install freerdp2-x11
xfreerdp /v:192.168.56.20 /u:alice /p:'Spring2027!' /cert:tofu
```

`/cert:tofu` aceita o certificado na primeira vez e avisa se ele mudar depois. Nos guias você encontra muitas vezes `/cert:ignore`: ele tira todo aviso, então use só em laboratório.

### Programas grátis para RDP

| Programa | Para que serve |
| --- | --- |
| **Remote Desktop Connection Manager** | Da Microsoft, para Windows: organiza muitos servidores |
| **Remmina** | No Linux, abre RDP, VNC e SSH em uma só janela |
| **Apache Guacamole** | Abre RDP dentro do navegador, passando por um servidor seu |
| **Chrome Remote Desktop** | É do Google e **não usa RDP** nem a porta 3389. Prático também pelo celular e no Windows Home |

**Ctrl+Alt+Del** age no seu computador, não no remoto. A partir do Windows, dentro da sessão, aperte **Ctrl+Alt+End**.

### RDP no Ubuntu: conectar a um PC Linux

Acontece também o contrário: você pode entrar com RDP em um computador Linux. Instale o servidor **xrdp** com `sudo apt install xrdp`; é preciso que já exista um ambiente gráfico. Depois conecte-se pelo Windows, como faria com qualquer outro PC.

### Transferir arquivos com RDP

O jeito mais rápido é copiar e colar. Para arquivos grandes, conecte uma pasta do seu PC: na sessão ela aparece como um disco.

```bash
# Conecta a pasta local tools: na sessão aparece como disco
xfreerdp /v:192.168.56.20 /u:alice /p:'Spring2027!' /drive:tools,/home/kali/tools +clipboard
```

No Windows, a mesma coisa está em **Mostrar opções → Recursos locais → Mais → Unidades**. Faça isso só com computadores em que você confia: quem controla o remoto pode ler a pasta que você conectou.

## Mudar a porta RDP

Primeiro leia o número em uso, no PowerShell como administrador:

```bash
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber'
```

Depois escolha o novo e libere no firewall:

```bash
$port = 3390
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber' -Value $port
New-NetFirewallRule -DisplayName 'RDP TCP 3390' -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow
New-NetFirewallRule -DisplayName 'RDP UDP 3390' -Direction Inbound -Protocol UDP -LocalPort $port -Action Allow
```

Reinicie o PC e conecte-se informando a porta. Trocar o número **não é uma defesa**: serve só para receber menos tentativas automáticas.

## Arquivos RDP: o que são e quando são perigosos

Um arquivo `.rdp` guarda as configurações de uma conexão: endereço, usuário, tela, discos a compartilhar. Com um duplo clique você se conecta.

Também é um truque usado em phishing. Chega um arquivo `.rdp` por e-mail, você o abre e seu PC se conecta ao servidor de quem ataca, **compartilhando discos e a área de transferência**. Desde abril de 2026 o Windows mostra um aviso e deixa os compartilhamentos desligados: ative só aqueles de que precisar.

Se você distribui os arquivos, assine-os. O primeiro comando testa a assinatura, o segundo a grava no arquivo:

```bash
rdpsign /sha256 CERTIFICATE_THUMBPRINT /l office.rdp
rdpsign /sha256 CERTIFICATE_THUMBPRINT office.rdp
```

A assinatura diz quem criou o arquivo. Não diz que o servidor é seguro.

## Qual a diferença entre RDP, VNC, RDS e VPN

RDP é o protocolo para usar um PC à distância; RDS é o conjunto de recursos do Windows Server que entrega área de trabalho e programas a muitas pessoas.

| Nome | O que é | Quando serve |
| --- | --- | --- |
| **RDP** | O protocolo da Microsoft para usar um PC à distância | Trabalhar no Windows |
| **RDS** | Os recursos do Windows Server que entregam área de trabalho e programas a muitas pessoas. Usa RDP | Empresas com muitos usuários |
| VNC | Mostra a tela de quase qualquer sistema | Suporte a quem está na frente do PC |
| **VPN** | Liga seu PC a uma rede, não a uma tela | Acessar o escritório antes de usar o RDP |

## RDP não funciona: o que verificar

No computador remoto, em um Prompt de Comando como administrador:

```bash
# 0 = Área de Trabalho Remota ativa, 1 = desligada
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections
# A linha rdp-tcp precisa estar escutando
qwinsta
# Qual processo usa a porta
netstat -ano | findstr ":3389"
```

| Problema | Causa provável | O que fazer |
| --- | --- | --- |
| A conexão expira | Firewall, PC desligado ou endereço errado | Verifique se a porta responde a partir da mesma rede |
| Erro `0x204` no Mac ou no celular | O PC remoto não responde | Veja se a Área de Trabalho Remota está ativa e se o firewall a deixa passar |
| `fDenyTSConnections` volta para 1 | Uma diretiva de grupo regrava o valor | Mude a diretiva, não o registro |
| `rdp-tcp` não está escutando | O serviço TermService está parado | Reinicie-o |
| Senha recusada | Usuário não autorizado ou senha vazia | Adicione-o aos usuários da Área de Trabalho Remota |

## RDP em um pentest: a porta 3389

O primeiro passo é entender o que está por trás da porta e quais métodos de acesso ela aceita:

```bash
nmap -Pn -sV -p 3389 --script rdp-enum-encryption,rdp-ntlm-info 192.168.56.20
```

```text
PORT     STATE SERVICE       VERSION
3389/tcp open  ms-wbt-server xrdp
| rdp-enum-encryption: 
|   Security layer
|     CredSSP (NLA): SUCCESS
|     CredSSP with Early User Auth: SUCCESS
|     Native RDP: SUCCESS
|     RDSTLS: SUCCESS
|     SSL: SUCCESS
|   RDP Encryption level: High
|     128-bit RC4: SUCCESS
|_  RDP Protocol Version:  RDP 5.x, 6.x, 7.x, or 8.x server
```

Este é o resultado de um servidor Linux de teste que montamos. O **NLA** (autenticação antes da área de trabalho) está presente, mas também há o **Native RDP**, o método antigo: este servidor aceita os dois. Se você vir só o CredSSP, o NLA é obrigatório. No Windows, o script `rdp-ntlm-info` pode acrescentar nome do computador, domínio e versão, sem senha.

### Testar senhas sem se deixar enganar

No laboratório demos ao Hydra três senhas para o usuário `prova`. Só a terceira estava certa.

```bash
hydra -t 1 -l prova -P passwords.txt rdp://192.168.56.20
```

```text
[WARNING] the rdp module is experimental. Please test, report - and if possible, fix.
[3389][rdp] host: 127.0.0.1   login: prova   password: sbagliata1
1 of 1 target successfully completed, 1 valid password found
```

O Hydra indicou como válida `sbagliata1`, que estava **errada**. O módulo RDP dele é experimental e, com este servidor, se confunde. Regra simples: um resultado só vale depois de um acesso de verdade.

Em um domínio Windows é melhor testar **uma senha em muitos usuários**, para não bloquear contas:

```bash
# Uma só senha para muitos usuários
nxc rdp 192.168.56.0/24 -u users.txt -p 'Spring2027!' --continue-on-success
# Pares já conhecidos: primeira linha com primeira linha
nxc rdp 192.168.56.0/24 -u users.txt -p passwords.txt --no-bruteforce
```

Antes, pergunte qual é a regra de bloqueio das contas: depois de quantos erros ela dispara e por quanto tempo. Quando achar credenciais válidas, o NetExec pode salvar uma captura da tela como prova:

```bash
# Tela depois do login
nxc rdp 192.168.56.20 -u alice -p 'Spring2027!' --screenshot --screentime 5
```

### Entrar com o hash: Restricted Admin

Normalmente o RDP pede a senha verdadeira. Se no computador estiver ativo o modo **Restricted Admin**, basta o hash NTLM de um administrador. É um pass the hash com a área de trabalho:

```bash
xfreerdp /v:192.168.56.20 /u:administrator /pth:8846f7eaee8fb117ad06bdd830b7586c
```

Se estiver desligado e você já tiver outro acesso de administrador, o valor a mudar é este. Anote no relatório e devolva-o ao estado original no final:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /d 0 /t REG_DWORD
```

### RDP hijacking: pegar a sessão de outro

Quem fecha a janela sem sair deixa a sessão aberta. Com as permissões de **SYSTEM** você pode retomá-la **sem a senha dele**:

```bash
# Quem está conectado e com qual ID
query session
# Como SYSTEM: traz a sessão 2 para dentro da sua
tscon 2 /dest:rdp-tcp#5
```

Se nessa lista houver um administrador de domínio, você achou um caminho para a rede toda. As credenciais dele ainda podem estar na memória, de onde o Mimikatz consegue extraí-las.

### Credenciais salvas e arquivos esquecidos

Depois de um acesso, veja o que o usuário salvou:

```bash
# Credenciais salvas pelo usuário
cmdkey /list
# Arquivos de conexão nas pastas dos usuários
dir C:\Users\*.rdp /s /b
```

`cmdkey` mostra os nomes dos servidores e dos usuários, não as senhas. Mesmo assim, indica para onde ir depois.

### BlueKeep: verificar CVE-2019-0708

**BlueKeep** permite executar código sem senha. Atinge Windows XP, Vista, 7, Server 2003, 2008 e 2008 R2 sem atualização. Windows 8, Server 2012 e as versões seguintes não são afetados. Este módulo só verifica:

```bash
msfconsole -q
use auxiliary/scanner/rdp/cve_2019_0708_bluekeep
set RHOSTS 192.168.56.20
run
```

Pare na verificação. O exploit pode derrubar o servidor com uma tela azul: rode-o só se o cliente tiver pedido por escrito.

### Acessar o RDP dentro de uma rede

Muitas vezes a 3389 está fechada do lado de fora e aberta por dentro. Se você tem um acesso [SSH](/pt/artigos/ssh/) a uma máquina intermediária, crie um túnel:

```bash
ssh -L 13389:10.10.20.5:3389 alice@192.168.56.10
xfreerdp /v:127.0.0.1:13389 /u:bob
```

A partir daí começa o movimento lateral: passa-se de um computador a outro com credenciais válidas. Se você tem um terminal de administrador mas o RDP está desligado, estes comandos o ligam:

```bash
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f
netsh advfirewall firewall set rule group="@FirewallAPI.dll,-28752" new enable=Yes
```

É uma mudança bem visível. Se um terminal basta, o WinRM faz menos barulho.

### Sticky Keys: a porta dos fundos na tela de login

Apertando Shift cinco vezes, o Windows abre `sethc.exe`. Quem já é administrador pode fazer o Windows abrir, no lugar dele, o Prompt de Comando, com permissões de SYSTEM e antes do login. É uma forma conhecida de **voltar depois**. Verifique se alguém fez isso:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe"
```

Se aparecer um valor `Debugger`, alguém redirecionou esse programa. Verifique também se `sethc.exe` ainda é o arquivo assinado pela Microsoft.

## Reconhecer um ataque RDP nos logs

| Evento | O que significa | Quando se preocupar |
| --- | --- | --- |
| **4624** tipo 10 | Acesso com Área de Trabalho Remota bem-sucedido | Horário ou endereço incomuns |
| **4625** | Acesso com falha | Muitos erros em poucos minutos. Com NLA pode aparecer o tipo 3 |
| **4778** | Sessão retomada | Reconexão sem um novo acesso |
| **4779** | Sessão desconectada | Útil para reconstruir os horários |

```bash
# Acessos RDP bem-sucedidos: hora, usuário, endereço de quem entra
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 2000 |
  Where-Object { $_.Properties[8].Value -eq 10 } |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[5].Value}}, @{n='IP';e={$_.Properties[18].Value}}
# Tentativas de acesso com falha, contadas por endereço
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 2000 |
  Group-Object { $_.Properties[19].Value } | Sort-Object Count -Descending
```

O sinal mais claro é a sequência: muitos **4625** do mesmo endereço e depois um **4624** bem-sucedido. O log do Terminal Services também guarda conexões e desconexões:

```bash
Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 20 |
  Select-Object TimeCreated, Id, Message
```

## Como se defender: proteger o RDP

- **Nunca a 3389 na internet.** Passe por uma VPN ou por um gateway de Área de Trabalho Remota.
- **Segundo fator** (MFA) em todo acesso vindo de fora.
- **NLA obrigatório**, para que a área de trabalho só abra depois do login.
- **Poucos usuários** no grupo Usuários da Área de Trabalho Remota. Revise todo mês.
- **Bloqueio de contas** depois de alguns erros, e senhas diferentes para cada administrador local.
- **Sessões desconectadas fechadas** automaticamente depois de pouco tempo: isso impede o roubo de sessão.
- **Firewall**: a porta responde só aos endereços de quem administra.
- **Atualizações** instaladas, e RDP desligado onde não for necessário.

Quem administra servidores deveria se conectar com o **Remote Credential Guard**: `mstsc /remoteGuard`. As credenciais ficam no seu PC, então um servidor comprometido não consegue roubá-las. Funciona com Kerberos, ou seja, dentro de um domínio.

## Perguntas frequentes

**O RDP é seguro?** Sim, dentro de uma rede protegida e atualizada, com NLA e segundo fator. Exposto na internet com uma só senha, é um dos alvos preferidos.

**O RDP é como uma VPN?** Não. O RDP permite usar um único computador; a VPN liga você a uma rede. Muitas vezes os dois são usados juntos.

**O RDP usa TCP ou UDP?** Os dois, na porta 3389. O TCP é indispensável; o UDP melhora a fluidez.

**Quem está na frente do PC vê o que eu faço?** Em geral não: no Windows de uso pessoal a tela local fica bloqueada enquanto você está conectado.

**Existe RDP grátis?** A Área de Trabalho Remota vem no Windows Pro. Desconfie de sites que oferecem RDP grátis: são servidores de terceiros, e quem os administra pode ver senhas e arquivos.

## Fontes

- [Microsoft: usar a Área de Trabalho Remota](https://support.microsoft.com/en-us/windows/how-to-use-remote-desktop-5fe128d5-8fb1-7a23-3b8a-41e636865e8c)
- [Microsoft: alterar a porta da Área de Trabalho Remota](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/change-listening-port)
- [Microsoft: solucionar problemas da Área de Trabalho Remota](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting)
