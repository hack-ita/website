---
title: "Hashcat: como usar para quebrar hashes, com exemplos"
description: "Como usar o Hashcat no Kali e no Windows: tipos de hash, dicionário, regras e máscaras, com exemplos para NTLM, Kerberos, Wi-Fi e ZIP. Teste real e defesa."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
O Hashcat recupera uma senha a partir do seu hash: calcula a impressão digital de milhões de senhas candidatas e compara com a que você capturou, até achar a certa. Não inverte o hash (o hash é a impressão digital irreversível com que uma senha é guardada): ele adivinha testando. Roda em Linux, Windows e macOS, com placa de vídeo ou só com processador, e é a ferramenta com que, num teste autorizado, você transforma um hash tirado de um banco de dados, do Windows ou do Wi-Fi numa senha em texto claro. Antes você precisa do hash a ser quebrado e de uma lista de palavras, como a rockyou.

## Como usar o Hashcat: instalar e verificar a placa de vídeo

No Kali, Debian e Ubuntu você instala pelos pacotes. No Windows, baixe o arquivo com os binários na página oficial, extraia e rode `hashcat.exe` no Prompt de Comando dentro dessa pasta. Nos computadores Apple não precisa de mais nada.

```bash
# Instalação no Kali, Debian e Ubuntu
sudo apt install hashcat
```

Para ir rápido, você precisa do driver certo para a sua placa: a NVIDIA pede o driver NVIDIA e o CUDA Toolkit; a AMD, no Linux, ROCm, e no Windows, Adrenalin Edition e HIP SDK; a Intel, o Compute Runtime; e, só com o processador, use o Intel CPU Runtime ou o PoCL. Sem o driver, o Hashcat roda só no processador, bem mais devagar.

```bash
# Versão e placas reconhecidas
hashcat --version
hashcat -I
```

`hashcat -I` lista as placas que o Hashcat enxerga. Se aparecer a sua GPU, está pronto. Se der `No devices found`, falta o driver: reinstale e reinicie. A versão atual é a 8.1.0, de 30 de novembro de 2026.

```bash
# Velocidade para um só tipo de hash, aqui NTLM
hashcat -b -m 1000
```

O benchmark (`-b`) mede quantos hashes por segundo a sua placa testa para um tipo específico. É o melhor caso: na prática, a velocidade depende do número de hashes e do tipo de ataque. Se a placa esquenta, perde velocidade; a 90 graus o Hashcat para sozinho.

## Como escrever um comando: -m e -a

Todo comando segue sempre a mesma ordem: com `-m` você escolhe o tipo de hash, com `-a` o tipo de ataque, depois indica o arquivo com os hashes e, por último, a lista de palavras ou a máscara. O erro mais comum é o `-m` errado: o Hashcat não carrega o hash ou nunca encontra a senha.

- `-a 0` dicionário: testa uma lista de palavras, uma por uma
- `-a 1` combinação: junta as palavras de duas listas
- `-a 3` máscara ou força bruta: testa todas as combinações de um padrão
- `-a 6` palavra mais máscara: acrescenta caracteres no fim de cada palavra
- `-a 7` máscara mais palavra: acrescenta caracteres no começo

Algumas opções úteis: `--show` mostra as senhas já encontradas, `--left` os hashes que ainda faltam, `-o` salva o resultado em arquivo, `-O` usa os kernels otimizados (mais rápidos, mas limitados a senhas curtas), `-w` regula a carga da placa. `--session` dá um nome ao trabalho, assim você pode parar e retomar.

```bash
# Trabalho longo com um nome, depois retomado
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Aperte `q` para parar e salvar o estado; depois `--restore` recomeça exatamente de onde tinha parado: útil em campanhas longas.

## Qual tipo de hash você tem: os -m mais comuns

Não existe um jeito certo de reconhecer um hash só olhando: o tipo se descobre pela origem. Um MD5 e um NTLM têm ambos 32 caracteres hexadecimais e são parecidos. Esta é a lista dos tipos que você mais encontra em um teste, com o respectivo número de `-m`.

| Tipo | -m | Onde encontrar |
| --- | --- | --- |
| MD5 | 0 | Bancos de dados web antigos |
| SHA1 | 100 | Git, sistemas antigos |
| SHA2-256 | 1400 | Arquivos baixados, apps web |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Captura em rede, Responder |
| sha512crypt ($6$) | 1800 | Arquivos shadow do Linux |
| yescrypt ($y$) | 36100 | Arquivos shadow do Debian, Ubuntu e Kali recentes, a partir do Hashcat 8 |
| bcrypt ($2) | 3200 | Apps web recentes |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA e WPA2 | 22000 | Handshake Wi-Fi |
| 7-Zip | 11600 | Arquivos 7z |
| Office 2013 | 9600 | Documentos protegidos |
| ZIP (WinZip AES) | 13600 | Arquivos zip protegidos |
| PDF 1.4-1.6 | 10500 | Documentos PDF com senha |
| KeePass | 13400 | Arquivo de senhas |
| DCC2 | 2100 | Logins de domínio salvos no Windows |

Se você errar o tipo, o Hashcat dá `Token length exception` ou `No hashes loaded`. Um hash NTLM, por exemplo, precisa ter 32 caracteres hexadecimais, sem espaços e sem prefixos na frente.

> Nosso teste, Hashcat 6.2.6: num hash de 32 caracteres o comando `hashcat --identify hash.txt` listou 11 tipos possíveis, entre eles MD4, MD5 e NTLM. `--identify` restringe o campo, mas a escolha final é sua, sabendo de onde vem o hash.

## Ataque de dicionário: o primeiro teste a fazer

O ataque de dicionário (`-a 0`) testa cada palavra de uma lista. É rápido e pega senhas fracas ou reutilizadas, por isso sempre se começa por aqui, antes da força bruta. A lista clássica é a rockyou: 14,3 milhões de senhas reais vazadas no passado.

```bash
# No Kali, rockyou está compactada: precisa ser extraída uma vez
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Procura a senha de um hash MD5 com rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Quando acha, o Hashcat marca o estado como quebrado e mostra o hash seguido da senha depois dos dois pontos. Se, ao contrário, esgota a lista sem achar tudo, você precisa de uma lista maior, de uma máscara ou de regras. Além da rockyou, vale a pena usar as coletâneas do SecLists e do CrackStation.

No nosso teste (Hashcat 6.2.6, só processador), com uma lista de oito palavras, a palavra `password` caiu logo. As outras exigiram regras e híbridos, que você vê abaixo. Se preferir a CPU ou precisar de um formato raro, existe a alternativa clássica John the Ripper, que reconhece o formato sozinho.

```bash
# Senhas já encontradas e hashes ainda abertos
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

O Hashcat guarda num arquivo chamado potfile as senhas já encontradas. Se você rodar o mesmo comando de novo, ele pula os hashes já conhecidos e os mostra com `--show`.

## Regras: de uma palavra a dezenas de variantes

Uma regra transforma cada palavra da lista na hora: `password` vira `Password`, `PASSWORD`, `password123`, `Password!`. Assim você cobre as variantes que as pessoas de fato criam, sem inflar a lista. É o passo certo quando o dicionário simples falha.

- `c` força a maiúscula inicial, `u` converte tudo em maiúsculas
- `$1` acrescenta um 1 no fim da palavra, `^1` coloca na frente
- `r` escreve a palavra ao contrário, `d` a duplica, `:` não a modifica

```bash
# Lista de palavras mais regras já prontas
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

As regras prontas ficam em `/usr/share/hashcat/rules`. A coletânea curta agora se chama `best66.rule`; na 6.2.6 era `best64.rule`. Uma coletânea pequena multiplica a lista por algumas dezenas de vezes; as grandes (`dive.rule`) multiplicam por milhares, mas deixam mais lento.

```bash
# Uma regra sua: maiúscula inicial, ano e ponto de exclamação
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Veja o que uma regra produz, sem atacar nada
hashcat --stdout -r year.rule words.txt
```

`--stdout` imprime as palavras transformadas em vez de atacar: útil para conferir se a regra faz o que você pensa antes de rodar de verdade.

> No nosso teste, com a regra best64 de 77 transformações, caiu `admin123`; com uma regra pessoal (maiúscula, ano e `!`) caíram `Summer2026!` e `Juventus1`. Cinco senhas de seis com apenas oito palavras de partida. A sexta, `k9$Tz!q7Lw2`, aleatória de 11 caracteres, ficou de pé: nenhuma lista e nenhuma regra a produz.

## Máscara e força bruta: testar padrões

Quando as listas falham, o ataque com máscara (`-a 3`) testa todas as combinações de um padrão que você descreve. Cada posição tem um marcador: `?l` minúsculas, `?u` maiúsculas, `?d` dígitos, `?s` símbolos, `?a` tudo, `?h` dígitos hexadecimais. Uma letra escrita normal fica fixa.

```bash
# Uma maiúscula, cinco minúsculas e dois dígitos
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Descrever bem o padrão corta o tempo de forma enorme. Exemplo oficial com a senha `Julia1984`: força bruta pura sobre maiúsculas, minúsculas e dígitos de 9 caracteres são 62 elevado a 9 combinações, mais de 4 anos a 100 milhões por segundo. Com a máscara certa (uma letra, quatro minúsculas, quatro dígitos) viram 40 minutos.

```bash
# De 6 a 8 caracteres, minúsculas e dígitos
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Com `-1` você define um grupo seu (aqui minúsculas mais dígitos) e o chama com `?1`. `--increment` testa primeiro os tamanhos curtos e depois aumenta: útil quando não sabe quantos caracteres a senha tem. Quanto mais caracteres e símbolos você acrescenta, mais o tempo cresce rápido: uma senha aleatória longa fica fora de alcance.

## Ataques híbridos: palavra mais números

Muitas senhas corporativas são uma palavra comum com alguns dígitos ou um símbolo no fim, para cumprir a política. O ataque híbrido junta lista e máscara: `-a 6` acrescenta os caracteres depois da palavra, `-a 7` antes.

```bash
# Cada palavra da lista seguida de dois dígitos
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

Esse comando pega cada palavra e acrescenta no fim todos os pares de dígitos, de `00` a `99`. Com `-a 7` e `?s?d` na frente você obtém, em vez disso, um símbolo e um dígito antes da palavra. No nosso teste, o híbrido `-a 6` com dois dígitos achou `azienda26`, que nenhuma lista continha.

## Quebrar NTLM e NetNTLMv2 no Windows

Num teste no Active Directory você encontra dois hashes que se parecem no nome mas são coisas diferentes. O NTLM (`-m 1000`) é a impressão digital estática da senha no Windows, rapidíssima de testar. O NetNTLMv2 (`-m 5600`) é uma resposta challenge-response (um vai e vem de autenticação que muda a cada vez), mais lenta de quebrar.

```bash
# Hash NTLM com uma lista
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# Hash NetNTLMv2 capturado na rede
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

A diferença importa também depois: com um hash NTLM você pode entrar sem nem achar a senha (Pass-the-Hash, ou seja, reutilizar o hash como se fosse a senha). Com um NetNTLMv2 não: ou você quebra, ou repassa com um relay. O hash NetNTLMv2 se captura na rede com Responder, que coleta hashes NTLM no Linux, e a técnica completa você encontra na página sobre NTLM, Pass-the-Hash e relay no Active Directory.

## Hashes Kerberos: Kerberoasting e AS-REP Roasting

Dois ataques no Active Directory dão hashes Kerberos para quebrar offline. O Kerberoasting pede os tickets dos serviços e produz hashes `-m 13100` (RC4). O AS-REP Roasting mira usuários sem pré-autenticação e produz hashes `-m 18200`. Você os extrai com [Impacket, o toolkit Python para SMB, Kerberos e AD](https://github.com/fortra/impacket).

![Kerberoasting, do ticket à senha](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgQ29udHJvbGFkb3IgZGUgZG9tw61uaW8gfCBIYXNoY2F0JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNvbGljaXRhw6fDo28gZGUgdGlja2V0IGRlIHVtIHNlcnZpw6dvJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFRpY2tldCBjaWZyYWRvIGNvbSBhIHNlbmhhIGRvIHNlcnZpw6dvJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEhhc2ggZW0gdGdzLnR4dCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDEgfCBTZW5oYSBlbmNvbnRyYWRhLCBzZW0gb3V0cm9zIGNvbnRhdG9zIGNvbSBhIHJlZGUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDg3IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQ1LjAwMjMiIHk9IjExNCIgd2lkdGg9IjI5MS4zMjkiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTb2xpY2l0YcOnw6NvIGRlIHRpY2tldCBkZSB1bTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNlcnZpw6dvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0Mi44ODM3IiB5PSIyMTAiIHdpZHRoPSIyOTUuNTY2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gVGlja2V0IGNpZnJhZG8gY29tIGEgc2VuaGE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kbyBzZXJ2acOnbzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjgyIiB4Mj0iMTA1LjMzMyIgeTI9IjI4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTg2LjUzIiB5PSIzMDYiIHdpZHRoPSIxODYuOTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggZW0gdGdzLnR4dDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1NSIgeDI9IjQ1NC42NjciIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ1LjE2MTgiIHk9IjM3OSIgd2lkdGg9IjQ2OS42NzYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFNlbmhhIGVuY29udHJhZGEsIHNlbSBvdXRyb3MgY29udGF0b3MgY29tIGE8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnJlZGU8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0NTEiIHgyPSIxMDUuMzMzIiB5Mj0iNDUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+S2FsaTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Q29udHJvbGFkb3I8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5kZSBkb23DrW5pbzwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5IYXNoY2F0PC90ZXh0Pgo8L3N2Zz4K)

```bash
# Kerberoasting: tickets dos serviços, depois a busca pela senha
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: usuários sem pré-autenticação
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Atenção ao encryption type. Se o domínio desativou o RC4 e usa AES, o `-m` muda: para o TGS-REP AES256 é `19700`, para o AS-REP AES256 é `32200`, a partir do Hashcat 7. Sempre confira o prefixo do hash (`$krb5tgs` ou `$krb5asrep`) e o etype antes de rodar, senão o Hashcat nunca vai achar um match. Os procedimentos completos estão nas páginas sobre Kerberoasting, do SPN ao Domain Admin e AS-REP Roasting sem credenciais.

## Hashes de Linux e handshake de Wi-Fi

Os hashes do Linux vêm do arquivo shadow e têm o nome de usuário na frente: `--username` pula essa parte. O tipo sha512crypt (que começa com `$6$`) é `-m 1800`, lento por construção. Nos sistemas recentes o hash começa com `$y$`: é o yescrypt, ainda mais lento, e exige o Hashcat 8 com `-m 36100`.

```bash
# Hash do arquivo shadow, com o nome de usuário na frente
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Para o Wi-Fi WPA e WPA2 o tipo é `-m 22000`. A captura precisa ser convertida antes em hash com `hcxpcapngtool`, do pacote hcxtools. A senha WPA tem de 8 a 63 caracteres, então a força bruta pura raramente é viável: o que conta são as listas direcionadas.

```bash
# Da captura ao hash, depois a busca pela senha
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Quebrar ZIP, PDF, Office e KeePass

Um arquivo protegido não vai direto para o Hashcat: primeiro você extrai o hash dele, depois procura a senha. As ferramentas que extraem vêm com o John the Ripper, já presente no Kali.

```bash
# Extraia o hash do arquivo protegido
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Documento Office 2013, com o nome do arquivo antes do hash
hashcat -m 9600 --username office.txt rockyou.txt
```

O resultado começa com o nome do arquivo e dois pontos: `--username` pula essa parte. O número de `-m` muda conforme a versão do formato, então compare o começo do hash com os exemplos oficiais. Nos ZIP antigos o formato é PKZIP (`-m 17200` e parecidos), nos que usam AES é `-m 13600`.

## Usar as senhas encontradas: password spray

Depois de quebradas, as senhas servem para o passo seguinte: testá-las nas contas do domínio (password spray). Extraia as senhas do potfile e reuse-as contra os serviços.

```bash
# Extraia só as senhas dos hashes quebrados
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

As contas são bloqueadas após poucos erros: teste **uma senha por vez** em todos os usuários, depois espere antes da próxima. O NetExec faz isso com um comando:

```bash
# Uma senha quebrada, testada uma vez em cada usuário
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Onde aparecer `[+]` o par é válido; se ao lado tiver `Pwn3d!`, o usuário também é administrador daquela máquina. Para abrir as pastas compartilhadas com a conta encontrada, use o Smbclient. É preciso autorização por escrito: testar senhas em contas de terceiros é crime.

## Erros do Hashcat: Token length exception e os outros

Algumas mensagens do Hashcat dizem onde você está, não que algo quebrou. Leia assim:

- `Exhausted`: testou todas as combinações sem achar tudo. Troque a lista, a máscara ou as regras.
- `Approaching final keyspace`: restam poucas palavras e a velocidade cai. É normal, você está no fim.
- `No hashes loaded` ou `Token length exception`: o `-m` está errado, ou o hash está cortado ou tem espaços e prefixos a mais.
- `Separator unmatched`: falta ou está errado o caractere que separa as partes do hash, geralmente os dois pontos entre hash e sal. Compare a linha com os exemplos oficiais.
- `Temperature abort trigger`: a placa chegou a 90 graus e parou. Reduza a carga com `-w 2`.

E existe o limite de fundo: o Hashcat adivinha, não inverte. Uma senha longa e realmente aleatória, fora de qualquer lista e de qualquer padrão razoável, não cai. No nosso teste, `k9$Tz!q7Lw2` continuou de pé contra lista, regras e híbridos. Esse é também o ponto de partida da defesa.

## Como se defender da quebra de senhas

O Hashcat roda no computador de quem ataca: a busca pela senha não deixa rastro nos logs da rede. A defesa age antes (quando o hash é capturado) e em tornar o hash difícil de quebrar.

Se você cuida de um site, nunca guarde senhas com MD5 ou SHA-256: uma placa de vídeo testa muitas delas por segundo. A OWASP, projeto de referência em segurança web, recomenda funções lentas de propósito, antes de tudo o Argon2id, e depois scrypt, bcrypt ou PBKDF2. Cada usuário também deve ter um sal (um valor aleatório somado à senha), para que duas senhas iguais não gerem o mesmo hash. Aumente a dificuldade de vez em quando: as placas de quem ataca melhoram.

Num domínio Windows, proteja primeiro os alvos desta página. As contas de serviço precisam de senhas muito longas, de preferência gerenciadas pelo Windows (gMSA, contas que trocam a senha sozinhas). Desative o RC4 e deixe só AES. Confira se nenhum usuário está com a pré-autenticação Kerberos desativada e proíba as senhas mais comuns. O roubo do hash, por outro lado, aparece: no controlador de domínio, o evento 4769 com criptografia `0x17` indica um ticket pedido em RC4, sinal típico do Kerberoasting.

A regra que resume tudo: a defesa não torna a quebra impossível, torna-a tão lenta que não vale a pena. Precisam andar juntas uma senha longa e única e uma função de armazenamento lenta. No nosso teste, os hashes eram NTLM, rápidos de testar: só a senha aleatória resistiu.

## Perguntas frequentes

### Hashcat ou John the Ripper: qual escolher?

Hashcat quando você tem placa de vídeo e hashes comuns: ele foi feito para isso. John the Ripper quando trabalha só com o processador, quando tem um formato raro ou quando precisa extrair o hash de um arquivo. Muita gente usa os dois: o John extrai, o Hashcat procura.

### Hashcat é legal?

Sim. O programa é livre e você pode instalá-lo. Usá-lo nas suas próprias senhas, em laboratório ou num teste com autorização por escrito não tem problema. No Brasil, invadir um dispositivo informático é crime previsto no artigo 154-A do Código Penal. Quebrar hashes tirados de outra pessoa não é permitido.

### Existe Hashcat online, para Android ou com interface gráfica?

Não. O projeto oficial é um programa de terminal para computador. Evite sites que prometem quebrar hashes: você entrega uma senha de verdade, talvez de um cliente, para desconhecidos. No celular, mesmo com o Termux, faltam potência e drivers, então o melhor é usar num computador.

### O Hashcat funciona sem placa de vídeo?

Sim, só com o processador, usando o Intel CPU Runtime ou o PoCL, mas é bem mais lento. Nosso teste foi feito exatamente assim, na CPU: serve para poucos hashes e senhas fracas, enquanto para campanhas sérias a GPU faz diferença.

### Como saber que tipo de hash eu tenho?

Não há um jeito certo só olhando: MD5 e NTLM têm a mesma forma. `hashcat --identify` lista os tipos possíveis, mas a escolha é sua, sabendo de onde vem o hash (um dump de banco de dados, Windows, uma captura de Wi-Fi).

### Como baixar o Hashcat para Windows?

Baixe o arquivo com os binários na página oficial, extraia e rode `hashcat.exe` no Prompt de Comando dentro dessa pasta. Para ir rápido no Windows também precisa dos drivers da sua placa (NVIDIA CUDA ou AMD HIP SDK).

### Quanto tempo leva para quebrar uma senha aleatória de 8 caracteres?

Depende do tipo de hash. Com os 95 caracteres do teclado, as combinações são 95 elevado a 8, cerca de 6,6 quatrilhões. A 100 bilhões de tentativas por segundo, um número alcançável com várias placas num hash rápido como o NTLM, bastam cerca de 18 horas. Em bcrypt, lento de propósito, a mesma busca fica inviável. Meça a sua velocidade com `hashcat -b -m 1000` e faça a conta.

## Fontes

- [Hashcat: página oficial](https://hashcat.net/hashcat/)
- [Hashcat: opções e tipos de hash](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: ataque com máscara](https://hashcat.net/wiki/doku.php?id=mask_attack)
