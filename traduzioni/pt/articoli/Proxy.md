---
title: "Proxy: o que é, como configurar e como hackers usam"
description: O que é um proxy, como configurar no Windows, Android e iPhone e por que só 34,5% dos proxies grátis funcionaram. Depois, SOCKS5 e pivoting, com provas.
image: /proxy.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - proxy
  - socks5
  - pivoting
  - tunneling
  - mitmproxy
slug: proxy
keyword: proxy
ai_label: translated
---
Um **proxy** é um computador que fica no meio entre você e a Internet: você manda a requisição para ele, ele a encaminha ao site e devolve a resposta para você. O site vê o endereço IP do proxy, não o seu. **Não é uma VPN**: geralmente vale para um só programa e não criptografa sozinho o tráfego, e quem o administra enxerga pelo menos quais sites você abre. Aqui você vê como configurar, quanto você arrisca com os gratuitos e como um proxy é usado para atacar: Burp, SOCKS, pivoting e roubo de sessões.

## O que é um proxy e para que serve

Em inglês, “proxy” quer dizer **delegado**, quem age no seu lugar. Em informática, um servidor proxy faz exatamente isso: fala com o site em seu nome. A palavra também aparece fora dos computadores: uma “guerra por procuração” é uma proxy war, e na estatística um indicador proxy é um dado que substitui outro difícil de medir.

![Uma requisição passando por um proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb2PDqiB8IFByb3h5IHwgU2l0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBRdWVybyBhIHDDoWdpbmEgZG8gc2l0ZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBQZWRlIGNvbSBvIHNldSBlbmRlcmXDp28gSVAmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUmVzcG9uZGUgYW8gcHJveHkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgRW50cmVnYSBhIHDDoWdpbmEgYSB2b2PDqiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNjQuODQwMSIgeT0iODkiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gUXVlcm8gYSBww6FnaW5hIGRvIHNpdGU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSIyNzYiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNS4wMDIiIHk9IjE2MiIgd2lkdGg9IjMwOC42NjMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBQZWRlIGNvbSBvIHNldSBlbmRlcmXDp28gSVA8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIxMSIgeDI9IjQ1NC42NjciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1Ny45NTIiIHk9IjIzNSIgd2lkdGg9IjIyMi43NjMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSZXNwb25kZSBhbyBwcm94eTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTYuOTQzNSIgeT0iMzA4IiB3aWR0aD0iMjY3LjQ0NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEVudHJlZ2EgYSBww6FnaW5hIGEgdm9jw6o8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1NyIgeDI9IjEwNS4zMzMiIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvY8OqPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qcm94eTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Ele serve a motivos bem diferentes:

- **Empresa e escola:** bloquear sites, registrar a navegação, controlar os arquivos baixados.
- **Localização:** ver um site como aparece em outro país.
- **Velocidade:** guardar uma cópia das páginas pedidas com frequência (cache).
- **Sites:** ficar na frente dos servidores, distribuir as visitas e cuidar do HTTPS.
- **Testes de segurança:** interceptar uma requisição, alterá-la e ver como a aplicação reage.
- **Ataque:** esconder de onde se chega ou entrar numa rede interna passando por um computador já comprometido.

### O que vê quem administra o proxy

| Tráfego | O que o proxy vê |
| --- | --- |
| Site em HTTP | Tudo: páginas, formulários, cookies, senhas. Pode até alterar a resposta |
| Site em HTTPS | Nome do site, horários e quantidade de dados. Não o conteúdo |
| HTTPS com certificado próprio instalado no seu dispositivo | De novo tudo, como no primeiro caso |

A última linha é a mais importante. Se um serviço pede que você instale um **certificado** para usar o proxy dele, você lhe dá o poder de abrir o tráfego criptografado. É normal num computador de empresa gerenciado ou num laboratório. Não é para um serviço gratuito.

## Tipos de servidor proxy

| Tipo | Onde fica | Para que serve |
| --- | --- | --- |
| **Forward proxy** | Na frente de quem navega | É o proxy clássico: sai para a Internet em nome dos usuários |
| **Reverse proxy** | Na frente dos servidores | Recebe as visitas e as distribui aos servidores que ficam atrás |
| **Proxy transparente** | Na rede | Intercepta o tráfego sem que você tenha configurado nada |
| **Proxy web** | Numa página | Você digita um endereço na página e o site abre ali dentro |
| **Proxy SOCKS5** | Num programa ou num servidor | Transporta conexões de todo tipo, não só páginas web |
| **Proxy residencial** | Nas casas | Sai pela linha de um usuário comum, então parece um visitante qualquer |
| **Proxy de datacenter** | Num servidor alugado | Rápido e barato, mas o endereço é fácil de reconhecer |

Os vendedores também falam de proxies “anônimos” e de “alto anonimato” (elite). A diferença está nos cabeçalhos, as linhas que acompanham a requisição. Um proxy pode se declarar com `Via` e escrever seu endereço em `X-Forwarded-For`. Um anônimo não escreve seu endereço, um elite não escreve nem que é um proxy. Mesmo assim, ele continua conhecendo você.

### HTTP ou SOCKS5: qual escolher

Um **proxy HTTP** entende a web. Para um site HTTPS ele recebe o comando `CONNECT` e abre um túnel até o servidor. Um **proxy SOCKS5** não olha o que transporta: serve para navegador, SSH, e-mail e varreduras. Nenhum dos dois criptografa o trecho entre você e o proxy, a não ser que o programa que você usa já faça isso.

Com SOCKS5 há um detalhe que trai muita gente: **quem traduz o nome do site em endereço**. Com `curl` dá para ver bem.

```bash
# O nome é resolvido pelo seu computador: quem administra o seu DNS o vê
curl --socks5 127.0.0.1:1080 http://intranet.example/
# O nome é resolvido pelo proxy: a consulta não sai do seu computador
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

No nosso teste com um nome inexistente, o primeiro comando parou logo, sem tocar no proxy. Com o segundo, o erro apareceu no servidor do outro lado. No Firefox, a mesma escolha é a caixa **Proxy DNS ao usar SOCKS v5**.

## Proxy, VPN e Tor: as diferenças

| Pergunta | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| O que passa por ele? | Geralmente um programa | O dispositivo inteiro | O navegador Tor ou os programas configurados |
| Criptografa o trecho até o servidor? | Não sozinho | Sim | Sim, em camadas |
| Quem sabe quem você é e aonde vai? | O administrador do proxy | O administrador da VPN | Nenhum nó sozinho |
| Velocidade | Alta, se o servidor for bom | Alta | Baixa |
| Quando escolher | Um teste, um app, uma rede corporativa | Wi-Fi público, acesso ao trabalho | Anonimato em relação ao site |

Escolha o **proxy** se precisa fazer só um programa sair de outro endereço. Escolha uma VPN se quer proteger todo o tráfego numa rede em que não confia. Escolha o **Tor** se ninguém, nem quem administra o serviço, deve conectar você ao site: como funciona está explicado no guia sobre a [dark web](/pt/artigos/dark-web/).

Nenhum dos três esconde você se entra com a sua conta. Cookies, logins e características do navegador identificam você mesmo quando o endereço IP mudou.

## Proxy web grátis: como funciona e quais riscos

Um **proxy web** (proxy site, proxy online) é uma página com uma caixa: você digita o endereço e o site abre lá dentro. Você não instala nada, e para ver uma página pública de outro país pode bastar. Os limites chegam logo: vídeos que não carregam, acessos que falham, verificações de “não sou um robô” sem fim.

O risco está no funcionamento: é a **própria página** que baixa o conteúdo e o reescreve, depois manda para você. Por isso pode ler também o que você digita em formulários de um site HTTPS, porque a conexão criptografada termina no servidor dela.

As listas de **free proxy** são outra coisa: endereços e portas para colocar nas configurações. Um grupo de pesquisadores testou-as todos os dias durante 30 meses. Entre mais de 640.600 proxies gratuitos coletados de 11 listas:

- só **34,5%** funcionaram pelo menos uma vez;
- **16.923** modificavam o conteúdo das páginas;
- **42.206** pareciam rodar em roteadores MikroTik, ou seja, aparelhos que talvez o proprietário não saiba que estão compartilhando.

**Qual é o melhor proxy grátis?** Um que você administra, por exemplo num servidor seu com `ssh -D`, ou o plano gratuito de um fornecedor que tem nome, sede e uma política de privacidade clara. Nunca um endereço anônimo tirado de uma lista. Se você realmente precisar usar um, faça isso sem entrar em nenhuma conta, só em sites HTTPS, sem instalar certificados nem programas. Se o navegador avisar que o certificado não é válido, feche.

### Proxies residenciais: quando a saída é a casa de alguém

Um **proxy residencial** vende o endereço de linhas domésticas. Algumas pessoas aceitam em troca de alguns trocados. Muitas não sabem: o código chega dentro de apps gratuitos, VPNs gratuitas ou boxes de TV já infectados quando você os compra.

Em janeiro de 2026 o Google desarticulou uma dessas redes, a **IPIDEA**, e contou mais de 600 apps Android com o código dela dentro. Para quem acaba numa rede assim o prejuízo é concreto: as ações de um desconhecido saem do endereço da pessoa, e o dispositivo dela vira uma porta para a rede de casa.

Desconfie de apps que pagam pela “banda não usada” e de boxes que prometem todo o streaming de graça.

### Qual proxy gratuito posso usar para liberar sites bloqueados?

Nenhum proxy gratuito garante isso: às vezes funciona, se o bloqueio olha só o endereço ou o DNS. Muitas vezes não: plataformas de vídeo, jogos e serviços de streaming reconhecem os endereços dos proxies e os recusam. Numa rede escolar ou corporativa, contornar o filtro pode violar o regulamento. E um conteúdo ilegal continua ilegal mesmo visto por um proxy.

### Um proxy funciona para o YouTube?

Às vezes, mas tem dois limites precisos. O primeiro é a velocidade: para um vídeo em HD 1080p o YouTube [recomenda 5 Mbps constantes](https://support.google.com/youtube/answer/3037019), e com um proxy todos esses dados passam pelo servidor dele. Se o vídeo travar, reduza a qualidade: em 480p bastam 1,1.

O segundo é o endereço compartilhado. Quando de uma rede chega tráfego que parece automático, o Google pode [pedir um reCAPTCHA](https://support.google.com/websearch/answer/86640) na Pesquisa, e diz que isso acontece também com VPNs.

Não entre na sua conta do Google por um proxy web: a página é reescrita por ele, que assim pode ler também a senha.

### O que é o servidor proxy do WhatsApp

O WhatsApp tem uma opção de proxy própria, [anunciada em janeiro de 2023](https://blog.whatsapp.com/connecting-to-whatsapp-by-proxy) para quem não consegue se conectar porque a rede está bloqueada ou interrompida. O app passa por um servidor disponibilizado por voluntários e organizações, e as mensagens continuam protegidas pela criptografia de ponta a ponta: o proxy não as lê.

Você a encontra nas configurações do app. Precisa do endereço de um servidor: pegue-o só de alguém em quem confie, porque quem administra o servidor vê de todo modo o seu endereço IP e que você está usando o WhatsApp. Se o WhatsApp já funciona, não ative: não acrescenta nada.

## Como configurar um proxy

Você precisa de dois dados: **endereço** (ou nome) e **porta**, por exemplo `proxy.example` e `8080`. Quem fornece é o administrador da rede ou o serviço. Se, em vez disso, você tiver um endereço que termina em `.pac`, é um script que escolhe o proxy sozinho: vá à opção de configuração automática.

### Proxy no Windows

1. Abra **Configurações**, **Rede e Internet**, **Proxy**.
2. Em **Configuração manual de proxy**, ao lado de **Usar um servidor proxy**, escolha **Configurar**.
3. Ligue a chave, digite endereço e porta e clique em **Salvar**.
4. Se houver sites para abrir sem proxy, coloque-os nas exceções separados por ponto e vírgula.

As conexões VPN têm uma configuração de proxy separada, como diz o [guia da Microsoft](https://support.microsoft.com/pt-br/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1). No terminal você verifica assim:

```powershell
# Proxy do usuário: ProxyEnable em 0 significa desligado
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Endereço e porta escritos nas configurações
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy dos programas que usam WinHTTP, que é uma configuração diferente
netsh winhttp show proxy
```

### Onde fica o proxy do celular no Android?

Fica na configuração da rede Wi-Fi, não no menu geral. Siga estes passos:

1. Abra **Configurações**, **Rede e Internet**, **Internet**.
2. Toque na rede Wi-Fi à qual você está conectado: abrem-se os **Detalhes da rede**. Depois escolha **Editar**.
3. Abra as **Opções avançadas**, encontre **Proxy** e escolha **Manual**.
4. Preencha **Nome do host do proxy** e **Porta do proxy**, depois salve.

São os nomes do Android sem personalizações: a sua marca pode tê-los mudado, então procure “proxy” nas configurações. É o próprio Android que avisa que o proxy é usado pelo navegador e que **outros apps podem ignorá-lo**.

### Proxy no iPhone

1. Abra **Ajustes**, **Wi-Fi**.
2. Toque no **(i)** ao lado da rede à qual você está conectado.
3. Role até a opção para configurar o proxy e mude para o modo manual.
4. Digite servidor e porta, depois salve.

Também aqui vale só para essa rede. Com os dados móveis o proxy não é usado.

### Proxy no navegador e no Mac

O **Chrome** normalmente segue o proxy do sistema. O **Firefox** pode ter um próprio: nas configurações, painel **Geral**, procure a parte sobre rede e escolha **Configuração manual de proxy**. Por isso é prático nos testes, porque o resto do computador continua saindo normalmente.

No **Mac**, abra **Ajustes do Sistema**, **Rede**, escolha o serviço, depois **Detalhes** e **Proxies**.

O Chrome aceita também um proxy na inicialização, útil para um perfil separado:

```bash
# Um perfil separado que sai por um proxy SOCKS5 local
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy pelo terminal no Linux

```bash
# Um só comando
curl -x http://proxy.example:8080 http://example.com/
# Todos os programas desta janela que leem essas variáveis
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Endereços a alcançar sem proxy
export no_proxy=localhost,127.0.0.1
# Desliga tudo
unset http_proxy https_proxy no_proxy
```

Se `curl` parecer ignorar o proxy que você deu, veja `no_proxy`: no nosso teste, um endereço incluído nessa lista foi direto mesmo com o proxy escrito no comando. `curl --noproxy ''` anula a lista.

### Como remover o proxy e quando se preocupar

Volte à mesma tela e desligue a chave, ou escolha **Nenhum** no Android. No iPhone desligue o proxy na mesma opção em que o ligou; no Firefox escolha **Sem proxy**. Se o navegador disser que não consegue se conectar ao servidor proxy, geralmente há um endereço antigo que ficou nas configurações.

Se em casa você encontrar um proxy que **não colocou**, leve a sério. Alguns malwares configuram um para fazer a navegação passar por um programa deles. Desligue-o, confira os programas e extensões instalados recentemente, faça uma varredura e veja se apareceu algum certificado que você não conhece. Se ele voltar sozinho, alguma coisa o está recolocando. Numa máquina da empresa, por outro lado, é normal: pergunte antes de mexer.

## Proxies de interceptação: Burp Suite e mitmproxy

Daqui em diante, trabalhe só em sistemas seus ou com permissão por escrito. As saídas que você vê vêm de um laboratório nosso isolado, com as versões indicadas onde importa.

Um **proxy de interceptação** fica entre o navegador e a aplicação que você está testando. Ele para cada requisição, mostra em texto claro e deixa você alterá-la antes que seja enviada. É a forma mais rápida de ver que um controle feito só na página não protege nada: basta trocar o preço, o identificador ou o perfil depois que o navegador já deu o aval.

- [Burp Suite](/pt/artigos/burp-suite/) escuta na `127.0.0.1:8080` e tem a interface mais completa para aplicações web.
- OWASP ZAP é gratuito e livre.
- mitmproxy funciona pelo terminal e se controla com scripts Python.

```bash
# Proxy comum na porta 8080, que imprime as requisições
mitmdump -p 8080
# Salva todo o tráfego em um arquivo para reabrir depois
mitmdump -p 8080 -w traffic.mitm
# Fica na frente de um único servidor, sem configurar o cliente
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Captura só um programa do mesmo computador
mitmproxy --mode local:curl
```

### Por que o HTTPS dá erro e como resolver

Para ler HTTPS, o proxy cria na hora um certificado falso para cada site. O cliente o recusa até confiar na autoridade que o assinou. Com `curl` e mitmproxy 12.3.2 vimos isto:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

E na janela do proxy, a mesma coisa vista do outro lado:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

Indicando o certificado do proxy, a requisição passa, e quem emite o certificado do site passa a ser o mitmproxy:

```bash
# Confia no certificado do mitmproxy só para este comando
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

Num celular de teste, você configura o proxy do Wi-Fi e abre `mitm.it` para baixar o certificado. No iPhone também é preciso ativar a confiança total em **Ajustes**, **Geral**, **Sobre**, **Certificados Confiáveis**. Todas as etapas estão na [documentação do mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

Se o navegador funciona e um app não, os motivos típicos são três: o app ignora o proxy, não confia nos certificados adicionados pelo usuário, ou usa o **certificate pinning** (aceita apenas um certificado escolhido de antemão). Um app que se recusa a conversar com o seu proxy, nesse ponto, está bem feito.

> Remova o certificado de teste quando terminar. Quem roubar a chave privada desse proxy pode se passar por qualquer site diante do seu dispositivo.

## Proxy SOCKS e pivoting: entrar numa rede interna

O **pivoting** é usar um computador comprometido como passagem para uma rede que, de fora, você não alcança. No nosso laboratório há três máquinas:

| Máquina | Endereço | O que alcança |
| --- | --- | --- |
| Atacante | `10.10.14.5` | Só o pivot |
| Pivot | `10.10.14.20` e `172.16.5.1` | As duas redes |
| Servidor interno | `172.16.5.10` | Só a rede interna |

Do atacante, o servidor interno não responde. Cada técnica a seguir o torna alcançável.

![Um proxy SOCKS através do pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IFBpdm90IHwgU2Vydmlkb3IgaW50ZXJubyZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEFicmUgbyB0w7puZWwgZSB1bSBwcm94eSBTT0NLUyBsb2NhbCZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IFBlZGUgYSBww6FnaW5hIGRvIHNlcnZpZG9yIGludGVybm8mcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBDb25lY3RhLXNlIGEgcGFydGlyIGRhIHJlZGUgaW50ZXJuYSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBSZXNwb25kZSBhbyBwaXZvdCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBBIHJlc3Bvc3RhIHZvbHRhIHBlbG8gdMO6bmVsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2MCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU0OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1Ni41NTgzIiB5PSIxMTQiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQWJyZSBvIHTDum5lbCBlIHVtIHByb3h5PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+U09DS1MgbG9jYWw8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjQ2LjE1NzkiIHk9IjIxMCIgd2lkdGg9IjI4OS4wMTgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBQZWRlIGEgcMOhZ2luYSBkbyBzZXJ2aWRvcjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmludGVybm88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyODIiIHgyPSIyNzYiIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0My41MDciIHk9IjMwNiIgd2lkdGg9IjI1MS42NTMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBDb25lY3RhLXNlIGEgcGFydGlyIGRhPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+cmVkZSBpbnRlcm5hPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzNzgiIHgyPSI0NTQuNjY3IiB5Mj0iMzc4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNjIuOTU5IiB5PSI0MDIiIHdpZHRoPSIyMTIuNzQ4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmVzcG9uZGUgYW8gcGl2b3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0NTEiIHgyPSIyODQiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ1LjM4NzUiIHk9IjQ3NSIgd2lkdGg9IjI5MC41NTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDk3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBBIHJlc3Bvc3RhIHZvbHRhIHBlbG8gdMO6bmVsPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1MjQiIHgyPSIxMDUuMzMzIiB5Mj0iNTI0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+QXRhY2FudGU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QaXZvdDwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNlcnZpZG9yPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPmludGVybm88L3RleHQ+Cjwvc3ZnPgo=)

### ssh -D: um proxy SOCKS com o que já existe

Se você tem acesso [SSH](/pt/artigos/ssh/) ao pivot, não precisa carregar nada.

```bash
# Proxy SOCKS na porta 1080 do seu computador, sem abrir um shell
ssh -D 1080 -N -f james@10.10.14.20
# Teste: a página interna chega através do pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` cria o proxy, `-N` não executa comandos, `-f` manda o SSH para segundo plano. Se você encontrar um SOCKS já aberto numa máquina, comece pelo guia sobre a porta 1080. Se o pivot pode sair mas você não consegue entrar, faz-se ao contrário:

```bash
# Do pivot: o proxy SOCKS abre na máquina do atacante
ssh -R 1080 -N -f james@10.10.14.5
```

Com só a porta depois de `-R`, o SSH funciona como SOCKS: a porta se abre do seu lado, as conexões partem do pivot. Use uma conta criada para isso: esse pivot tem em mãos uma chave que dá acesso à sua máquina.

### proxychains: fazer passar até os programas que não conhecem proxies

Proxychains intercepta as conexões de um programa e as envia ao proxy. No fim de `/etc/proxychains4.conf` coloque o seu e remova a linha de exemplo:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Varredura completa de três portas através do pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

No nosso laboratório, com proxychains 4.17 e Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

O que costuma dar errado:

- **Varredura SYN (`-sS`)**: não passa. Ela monta os pacotes à mão e pula o proxy. No nosso caso, respondeu `failed to determine route`. Use `-sT`.
- **Ping e UDP**: proxychains transporta só TCP. É preciso `-Pn`, senão o host parece desligado.
- **Portas fechadas ou filtradas**: não confie na diferença, por um proxy os dois casos se confundem.
- **Programas compilados de forma estática**, como muitos escritos em Go: ignoram o proxychains. Procure a opção deles para proxy.
- **Lentidão**: escolha poucas portas ou rode o scanner no pivot.

### chisel: um SOCKS dentro do HTTP

Chisel é um único programa que funciona como cliente e servidor. O túnel trafega numa conexão web, útil quando do pivot só se sai para portas de navegador.

```bash
# Atacante: espera o pivot e aceita túneis no sentido contrário
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: conecta-se para fora e abre um SOCKS na máquina do atacante
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

O servidor confirma com uma linha que termina em `R:127.0.0.1:1080=>socks: Listening`. A partir daí, curl e proxychains são usados como antes. Sem `--auth`, qualquer um que encontrar sua porta pode usar o servidor: sempre o configure. Sem TLS, a primeira requisição é legível na rede, e ela traz escrito `chisel-v3`.

### ligolo-ng: uma rota no lugar do proxy

Ligolo-ng não usa SOCKS. Cria uma placa de rede virtual no seu computador: a rede interna vira uma rota, e os programas funcionam sem proxychains.

```bash
# Atacante: inicia o servidor com um certificado gerado por ele
sudo ./proxy -selfcert
# Pivot: conecta-se, não são necessárias permissões de administrador
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

A impressão digital do certificado é mostrada pelo comando `certificate_fingerprint` no console do servidor. Depois, ainda no console:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

No nosso teste, `nmap -sS` deu o mesmo resultado da varredura com proxychains, em menos tempo. O servidor, porém, precisa criar a placa de rede, então no **seu** computador são necessárias permissões de administrador. Na inicialização ele também avisa que o nome padrão `ligolo` no certificado é uma pista para quem defende.

### Qual usar

| Ferramenta | O que carregar no pivot | Funciona com `nmap -sS`? | Quando convém |
| --- | --- | --- | --- |
| `ssh -D` | Nada | Não | Você já tem uma chave ou senha SSH |
| chisel | Um arquivo | Não | Só se sai com tráfego web |
| ligolo-ng | Um arquivo | Sim | Rede grande, muitas ferramentas, teste longo |

O método completo, com vários saltos um depois do outro, está no guia sobre pivoting.

## Encontrar um proxy aberto

Um **proxy aberto** aceita requisições de qualquer pessoa. Se ele estiver numa máquina com um pé na rede interna, é um pivot pronto: nenhum exploit, basta pedir. As portas a observar são `3128` (Squid), `8080`, `8888` e `1080` (SOCKS).

```bash
# Procura proxies na rede autorizada
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Verifica se o proxy realmente abre um endereço interno
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# O mesmo teste manual
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

No nosso teste, o Nmap respondeu `Potentially OPEN proxy`, e `curl` mostrou a página interna. Os argumentos importam: sem eles, o script tenta alcançar um site na Internet e pode não perceber um proxy que só alcança a rede interna.

No relatório, escreva o que se alcança: painéis, serviços escutando em `127.0.0.1` do proxy, endereços da nuvem. É o mesmo dano de uma SSRF (um servidor convencido a fazer requisições por você). O Squid tem um guia próprio: porta 3128.

## Reverse proxy: para que serve e como é abusado

Um **reverse proxy** fica na frente dos servidores de um site. Nginx, HAProxy, Traefik e redes como a Cloudflare fazem esse trabalho: recebem a visita, cuidam do HTTPS e passam a requisição para a aplicação. O **Nginx Proxy Manager** é um painel que permite fazer isso pelo navegador, muito usado em servidores de casa.

O problema surge quando proxy e aplicação **não entendem a mesma coisa**.

### X-Forwarded-For: fingir outro endereço

A aplicação atrás do proxy sempre vê o endereço do proxy. O verdadeiro chega escrito num cabeçalho, que porém pode ser enviado também pelo visitante.

```bash
# O visitante declara um endereço inventado
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Com a configuração mais copiada do Nginx, `$proxy_add_x_forwarded_for`, no nosso teste a aplicação recebeu isto:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

O valor falso é o **primeiro**, o verdadeiro é o último. Uma aplicação que lê o primeiro se deixa enganar: pula limites de tentativas, listas de endereços permitidos e registros. Teste com `127.0.0.1` num painel que responde só localmente.

Corrige-se assim: o primeiro proxy da cadeia **sobrescreve** o cabeçalho, e a aplicação confia só nos proxies que conhece.

```nginx
# Descarta o que o visitante escreveu
proxy_set_header X-Forwarded-For $remote_addr;
```

### Uma barra esquecida em proxy_pass

```nginx
# Errado: falta a barra depois de /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

No nosso teste, pedindo `/api../admin`, o servidor de trás recebeu `/v1/../admin`. Se a aplicação resolver esse caminho relativo, você sai da pasta publicada e chega a `/admin`. Com `location /api/` o truque não funciona.

```bash
# --path-as-is impede o curl de corrigir o caminho sozinho
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Quando, ao contrário, proxy e servidor não concordam sobre **onde termina** uma requisição, chega-se ao HTTP request smuggling. E se você descobrir o endereço real do servidor, talvez por um registro DNS antigo, tenta falar com ele sem passar pelo proxy e pelas suas proteções. Por isso o servidor deve aceitar conexões só do seu reverse proxy.

## Adversary-in-the-middle: o proxy que rouba a sessão

No **adversary-in-the-middle** (AiTM) o site falso não é uma cópia: é um reverse proxy na frente do site **verdadeiro**. A vítima vê a página autêntica, digita a senha e ainda passa pelo segundo fator. O proxy guarda o cookie de sessão, ou seja, a prova de que o login já aconteceu.

![O roubo da sessão com um reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYxMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw610aW1hIHwgU2l0ZSBkbyBhdGFjYW50ZSB8IFNpdGUgdmVyZGFkZWlybyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBYnJlIG8gbGluayBlIGRpZ2l0YSBhIHNlbmhhJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUmVwYXNzYSBhIHNlbmhhIGFvIHNpdGUgdmVyZGFkZWlybyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQZWRlIG8gc2VndW5kbyBmYXRvciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBEaWdpdGEgbyBjw7NkaWdvJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUmVwYXNzYSBvIGPDs2RpZ28mcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCBPIGNvb2tpZSBkZSBzZXNzw6NvIGZpY2EgY29tIG8gYXRhY2FudGUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNjEwIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTk4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjU5OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjU5OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQyLjQ5ODUiIHk9IjExNCIgd2lkdGg9IjI5Ni4zMzYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBYnJlIG8gbGluayBlIGRpZ2l0YSBhIHNlbmhhPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzUuNjEiIHk9IjE4NyIgd2lkdGg9IjI2Ny40NDYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBSZXBhc3NhIGEgc2VuaGEgYW8gc2l0ZTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnZlcmRhZGVpcm88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0OS4yODUiIHk9IjI4MyIgd2lkdGg9IjI0MC4wOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBQZWRlIG8gc2VndW5kbyBmYXRvcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMzMiIgeDI9IjI4NCIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTAwLjA4NiIgeT0iMzU2IiB3aWR0aD0iMTgxLjE2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIERpZ2l0YSBvIGPDs2RpZ288L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0MDUiIHgyPSIyNzYiIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI2NS44NDgiIHk9IjQyOSIgd2lkdGg9IjIwNi45NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIFJlcGFzc2EgbyBjw7NkaWdvPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0NzgiIHgyPSI0NTQuNjY3IiB5Mj0iNDc4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMzguMTE0IiB5PSI1MDIiIHdpZHRoPSIyNjIuNDM5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjUyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Ni4gTyBjb29raWUgZGUgc2Vzc8OjbyBmaWNhPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU0NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Y29tIG8gYXRhY2FudGU8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1NzQiIHgyPSIyODQiIHkyPSI1NzQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ww610aW1hPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TaXRlIGRvPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+YXRhY2FudGU8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaXRlPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnZlcmRhZGVpcm88L3RleHQ+Cjwvc3ZnPgo=)

A Microsoft descreveu uma campanha desse tipo contra mais de 10.000 organizações, feita com Evilginx2. Com o cookie roubado, os atacantes entravam no e-mail sem fazer login de novo e se inseriam nas conversas sobre pagamentos.

O ponto fraco é um só: **o endereço na barra não é o certo**. O cadeado não ajuda, porque também o proxy tem um certificado válido. Códigos por SMS e apps de códigos não bastam. Uma [passkey](/pt/artigos/passkey/) ou uma chave física sim, porque responde só ao domínio para o qual foi criada.

Em teste autorizado, combinam-se antes os destinatários, a duração e o fim das sessões coletadas. Como preparar isso está no guia sobre o Evilginx.

## Como descobrir um proxy ou túnel na rede

| Sinal | O que pode ser | Onde olhar |
| --- | --- | --- |
| `sshd` que abre conexões para muitos hosts internos | `ssh -D` | Conexões do servidor, registro do SSH |
| Uma conexão web que fica aberta por horas | chisel ou similares | Registros do proxy corporativo e do firewall |
| `chisel-v3` numa requisição com `Upgrade: websocket` | chisel sem TLS | IDS, captura de rede |
| Certificado com nome `ligolo`, porta `11601` | ligolo-ng com os valores padrão | Registros TLS |
| Um só servidor que testa muitas portas internas | Varredura por um pivot | Firewall interno |
| Acesso bem-sucedido de um lugar ou provedor novo, depois regras estranhas no e-mail | Cookie roubado por AiTM | Registros de acesso, e-mail |

Nomes e portas se mudam em um minuto. Funciona melhor observar o **comportamento**: um servidor que não tem motivo para falar com os computadores internos e começa a fazê-lo.

### Ver um túnel SSH a partir do pivot

```bash
# Conexões abertas com o programa que as usa
sudo ss -tnp state established
# Tentativas de encaminhamento que falharam ou foram recusadas pelo SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

No nosso teste, com o proxy em uso, no pivot via-se o **mesmo processo** `sshd` com duas conexões: uma do atacante e outra para o servidor interno.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Depois da varredura, no registro do nosso pivot havia também as portas fechadas:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Fechar o caminho

1. Onde os encaminhamentos SSH não são necessários, coloque `AllowTcpForwarding no` em `sshd_config`. No nosso teste o proxy ainda abria no computador do atacante, mas cada requisição era recusada e registrada. Quem tem um shell ainda pode carregar outra coisa: é um obstáculo, não um muro.
2. **Limite as saídas.** Um servidor deve alcançar só os endereços de que precisa. Chisel e ligolo-ng partem de dentro para fora.
3. **Separe as redes**, para que um pivot não veja tudo.
4. No proxy corporativo exija autenticação e proíba destinos internos e `127.0.0.1`.
5. Contra o AiTM use passkeys ou chaves físicas e aceite acessos só de dispositivos gerenciados. Se uma conta foi comprometida, **revogue as sessões**: trocar a senha pode não bastar.

## Perguntas frequentes sobre proxies

### É melhor deixar o proxy ativado ou desativado?

Em casa, desativado: se você não tem um para usar, não falta nada. Na empresa, deixe o que o administrador configurou. A opção do Windows que **detecta automaticamente** as configurações é outra coisa e não significa que você está usando um proxy.

### Usar um proxy é legal?

O proxy é uma ferramenta de rede comum: o Windows tem até uma tela para configurá-lo. O que importa é o que você faz com ele: entrar num dispositivo alheio sem permissão é crime no Brasil segundo o artigo 154-A do código penal, mesmo passando por dez proxies. Para um caso concreto, consulte um advogado. O administrador do serviço pode ter registros que levam até você.

### Qual o proxy da minha rede? Como faço para saber se estou usando um proxy?

O proxy da sua rede aparece nas configurações de rede do dispositivo e nas do Firefox, que podem ser diferentes. Depois compare seu endereço IP público num site que o mostre, com o navegador e com o celular nos dados móveis. Um proxy transparente não aparece nas configurações: um indício é o certificado de um site famoso emitido pela sua empresa em vez de uma autoridade pública.

## Fontes

- [MDN: proxy server e tunnel](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: usar um servidor proxy no Windows, com as páginas oficiais dos outros sistemas](https://support.microsoft.com/pt-br/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: certificados, modos e opções](https://docs.mitmproxy.org/stable/concepts/certificates/)
