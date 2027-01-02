---
title: "Dark Web: o que é, como entrar e como funciona na prática"
description: Entenda o que é a dark web, a diferença entre deep web e Tor, como a rede funciona, a economia criminosa que circula nela e o que há de verdade nas Red Room.
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
slug: dark-web
keyword: dark web
ai_label: translated
---

# Dark web: deep web, legalidade e segurança

A dark web reúne serviços e conteúdos hospedados em redes pensadas para não serem acessadas diretamente pela web tradicional, como os serviços .onion da rede Tor, e que só abrem com programas específicos. Não é, por si só, um esconderijo de criminosos nem “a parte perigosa da internet”: é uma camada de rede com propriedades técnicas bem definidas, como o anonimato para quem publica e para quem navega. Essa mesma camada pode proteger um jornalista ou servir para vender dados roubados. O que define a legalidade é o uso que se faz, não o acesso em si.

**Em resumo:**

* **[Deep web](/pt/artigos/deep-web/)** — tudo o que os buscadores não indexam (e-mails, intranets, bancos de dados): em geral legal e do dia a dia
* **Dark web** — a parte da deep web acessível só com softwares específicos, feita para garantir anonimato
* **Darknet** — tecnicamente, a rede overlay (o Tor é a mais usada) na qual a dark web funciona; na linguagem comum, porém, os dois termos são usados como sinônimos
* **Tor** — a rede de anonimização mais usada para chegar lá, por meio do onion routing
* **.onion** — o endereço dos sites acessíveis somente dentro da rede Tor
* **Legalidade** — usar o Tor e acessar a dark web não é crime; são crimes as atividades ilícitas que eventualmente acontecem ali dentro

## Surface web, deep web e dark web: as diferenças

“Deep web” e “dark web” são usados como sinônimos quase em todo lugar, mas descrevem níveis diferentes de um mesmo modelo de três camadas.

| Nível | O que inclui | Como se acessa |
| ----- | ------------ | -------------- |
| Surface web | Páginas indexadas pelo Google e pelos outros buscadores, por onde você navega todo dia | Navegador comum |
| Deep web | Tudo o que NÃO é indexado: sua caixa de e-mail, o internet banking, prontuários médicos online, um banco de dados interno da empresa, um artigo atrás de paywall | Acesso direto ou login, sem programa especial |
| Dark web | Uma parte específica e bem menor da deep web, feita para ficar fora de alcance sem um software dedicado e para garantir anonimato a quem publica e a quem visita | Software específico, como o Tor Browser |

A deep web é, na grande maioria dos casos, conteúdo totalmente legal e do dia a dia, só que não público. Seu webmail não é “dark web” só porque o Google não o indexa. Toda dark web é deep web, mas a deep web é quase toda outra coisa.

## Como funciona: Tor e onion routing

A forma mais comum de chegar à dark web é pelo **Tor** (The Onion Router), uma rede de anonimização que nasceu de um projeto da Marinha dos Estados Unidos e hoje é mantida pelo Tor Project, uma organização sem fins lucrativos. O mecanismo que dá nome à rede é o **onion routing**: o tráfego é envolvido em várias camadas de criptografia, uma para cada nó que vai atravessar. Em um site comum, o circuito passa por três relays: um nó de entrada, um intermediário e um nó de saída, que dá para o resto da internet. Cada nó remove uma camada de criptografia e conhece apenas o salto anterior e o seguinte, nunca o percurso inteiro.

Nos serviços .onion o mecanismo muda. Tanto o cliente quanto o serviço montam, cada um, o próprio circuito de três relays até um **ponto de rendezvous** escolhido ao acaso, somando cerca de seis saltos. Não existe nó de saída, porque a conexão nunca sai da rede Tor. É por isso que os onion services continuam protegidos também do lado de quem os publica, e não só do lado de quem os visita.

O Tor **não garante um anonimato perfeito**. Para proteger de verdade a identidade, é preciso não fazer login com contas pessoais, não preencher dados identificadores em formulários, não instalar plugins ou extensões no navegador (podem contornar as proteções) e não usar serviços como torrents pela rede, que de qualquer forma expõem o endereço IP real.

Os sites acessíveis só dentro dessa rede usam endereços que terminam em **.onion** em vez de .com ou .br. São cadeias geradas pela chave criptográfica do próprio serviço, não registradas em uma autoridade como os domínios comuns. Eles não fazem parte do sistema DNS normal: um navegador tradicional nem sabe como resolvê-los, e só se chega a eles passando pela rede Tor.

## Como acessar a dark web com segurança

Entrar é simples: o jeito padrão é baixar o **[Tor Browser](https://www.torproject.org/)** no site oficial do Tor Project, a única fonte confiável, porque cópias modificadas distribuídas em outros lugares são um veículo comum de malware. A instalação é igual à de qualquer navegador. Depois de aberto, ele encaminha todo o tráfego pela rede Tor e permite visitar tanto os sites .com/.br normais (de forma anônima) quanto os sites .onion. No iPhone, o Tor Project não publica um app oficial. A alternativa que ele recomenda é o **Onion Browser**, desenvolvido por terceiros, mas explicitamente apoiado pelo Tor Project para iOS.

Poucas regras práticas reduzem a maioria dos riscos concretos:

* **Não baixe arquivos** de sites .onion desconhecidos: é, de longe, o vetor de infecção mais comum nesse contexto.
* **Não use suas credenciais reais** nem faça login em contas pessoais enquanto navega na dark web.
* **Não instale plugins ou extensões** no Tor Browser: podem comprometer o anonimato que a rede já oferece por padrão.
* **Não confie no que você lê**: a falta de qualquer controle sobre quem publica torna a dark web um terreno fértil para golpes, mais ainda do que para conteúdo ilegal de fato.

Sobre a VPN, um esclarecimento que desmente um conselho muito difundido na internet: o próprio Tor Project **desaconselha** combinar uma VPN com o Tor, a menos que você saiba exatamente como configurar as duas, porque uma combinação mal feita pode reduzir o anonimato em vez de aumentá-lo. Para a navegação normal com o Tor Browser, usá-lo sozinho já é a configuração pensada para ser segura por padrão.

### Tor vs VPN: não são a mesma coisa

|  | Tor | VPN |
| --- | --- | --- |
| Encaminha o tráfego por | Três (ou mais) relays independentes | Um único servidor do provedor |
| Acessa sites .onion | Sim | Não |
| Em quem é preciso confiar | Nenhum nó isolado vê o percurso inteiro | O provedor VPN vê todo o seu tráfego |
| Velocidade | Mais lenta | Geralmente mais rápida |
| Objetivo principal | Anonimato e resistência à censura | Privacidade da conexão em relação ao seu provedor de internet |

Uma VPN esconde seu tráfego do provedor de internet, mas o próprio provedor da VPN consegue vê-lo. O Tor distribui a confiança entre vários nós independentes, mas é mais lento e, sozinho, não esconde do seu provedor de internet que você está usando o Tor. São ferramentas com objetivos diferentes, e uma não substitui a outra.

### Dá para entrar na dark web pelo celular?

Dá, sim. No **Android** existe o Tor Browser oficial: instale pela Google Play Store ou pelo site do Tor Project. No **iPhone**, use o Onion Browser, o app recomendado pelo Tor Project.

Na loja você encontra vários apps com nome de “dark web browser” que não têm nada a ver com o Tor: sempre confira quem os publica. No celular valem as mesmas regras do computador, com uma a mais: não abra em outros apps os arquivos baixados, porque eles se conectam sem passar pelo Tor.

### Verificar se o Tor Browser é original

O Tor Project assina cada arquivo. Com estes comandos no Linux, você pega a chave dele e verifica o instalador. Os nomes dos arquivos mudam a cada versão, então use os que você baixou:

```bash
# Importa a chave dos desenvolvedores do Tor Browser
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Salva a chave em um arquivo
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Verifica a assinatura do arquivo baixado
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Se você ler `Good signature`, o arquivo é o original. Com qualquer outro resultado, não instale.

### Níveis de segurança adicionais

O Tor Browser tem um controle deslizante de segurança integrado (Configurações → Privacidade e segurança → Nível de segurança) que, no nível mais alto, desativa o JavaScript em todos os sites. Isso reduz bastante a superfície de ataque para exploits do navegador, ao custo de quebrar algumas funcionalidades interativas das páginas. Quem tem necessidades de anonimato mais altas costuma ir além do Tor Browser: o **Whonix** encaminha todo o tráfego do sistema (não só do navegador) pelo Tor, usando duas máquinas virtuais separadas. Assim, nem um aplicativo comprometido consegue revelar o endereço IP real ao contornar o Tor por engano. Para um uso mais ocasional, o **Tails**, um sistema operacional live que roda a partir de um pendrive e não deixa rastros no computador usado, é a alternativa mais difundida.

## O que são os sites .onion

Um endereço .onion é gerado automaticamente a partir da chave pública do serviço no momento em que ele é criado. Por isso aparece como uma sequência aleatória de caracteres (na versão atual do protocolo, 56 caracteres) em vez de um nome escolhido livremente. Essa arquitetura elimina a necessidade de uma autoridade central que atribua os endereços: qualquer um pode criar um serviço .onion sem registrá-lo em lugar nenhum. Mas tem uma consequência direta na forma de encontrar esses sites: não existe um registro público consultável, e um endereço precisa ser compartilhado diretamente ou encontrado por meio de um buscador dedicado.

## Onde achar a dark web?

Você acha sites .onion pela fonte direta ou por buscadores dedicados, porque não existe um registro público de endereços. O método mais confiável é a fonte direta: muitos serviços publicam o próprio endereço .onion no site oficial, na web aberta, ou o sinalizam pelo **Onion-Location**, um cabeçalho que o Tor Browser reconhece automaticamente e que se oferece para redirecionar você para a versão .onion de um site quando você o visita pela web normal.

**Os buscadores da dark web.** Existem também buscadores dedicados que fazem o próprio crawling dentro da rede Tor. O **Ahmia** é um dos mais conhecidos, porque aplica filtros explícitos contra conteúdos como material de abuso sexual infantil, uma escolha de design que nem todos os buscadores da dark web compartilham. O limite estrutural continua o mesmo de sempre: um buscador só consegue indexar o que alcança seguindo links conhecidos, e muitos serviços .onion continuam inalcançáveis justamente porque foram projetados para isso.

Outro nome que aparece com frequência é o **The Hidden Wiki**, um dos diretórios .onion mais conhecidos e antigos da história da dark web. Diferentemente do Ahmia, porém, ele não aplica filtro algum: mistura sem distinção links para serviços legítimos e links para conteúdos ilegais, e já foi clonado várias vezes por versões falsas feitas para roubar dados de quem as visita. Por isso não é um bom ponto de partida. Um buscador filtrado ou a fonte direta de um serviço continuam sendo escolhas mais seguras.

## O que acessar na dark web? Sites .onion seguros

**Não existe um site oficial da dark web.** A dark web não tem dono, então quem se apresenta como “site oficial” ou “dark web .com” está usando o nome para atrair visitas. Existem, em compensação, sites conhecidos que também têm uma versão .onion:

| Site | O que você encontra |
| --- | --- |
| BBC News e Deutsche Welle | Notícias, legíveis também onde são censuradas |
| ProPublica, The Guardian, The New York Times | Jornalismo e investigações |
| SecureDrop | As caixas de envio anônimo pelas quais as redações recebem documentos |
| Ahmia | Um buscador que filtra os piores conteúdos |
| Tor Project | Programas e guias oficiais |

Para chegar lá, abra o site normal com o Tor Browser. Se existir a versão .onion, aparece um botão na barra para ir até ela. É mais seguro do que copiar um endereço de uma lista, porque as cópias falsas mudam só alguns caracteres dos 56.

## O que se encontra na dark web

O conteúdo se divide, grosso modo, em duas categorias. A segunda ocupa muito mais espaço na mídia do que a primeira, embora não seja necessariamente a mais difundida:

**Uso legítimo.** Plataformas de whistleblowing como o SecureDrop, usadas por jornais como o New York Times e o Guardian para receber documentos de fontes anônimas com segurança, e o **GlobaLeaks**, um framework parecido, usado também em ações contra a corrupção; o **OnionShare**, uma ferramenta de código aberto para compartilhar arquivos de forma anônima pela rede Tor, sem passar por um servidor de terceiros; espelhos .onion de sites que querem continuar acessíveis mesmo sob censura: BBC News, ProPublica e até o Facebook mantêm um serviço .onion próprio por esse motivo; fóruns de ativistas, dissidentes políticos e jornalistas que atuam sob regimes que limitam a própria rede Tor (China, Rússia, Irã, Turquia). Uma curiosidade técnica pouco conhecida: nem todos os sites .onion são públicos do mesmo jeito. Um serviço pode exigir uma chave de autenticação além do endereço, ficando invisível e inacessível para quem não a recebeu diretamente de quem o administra.

**Uso ilícito.** Mercados que vendem dados roubados, credenciais comprometidas (muitas vezes o resultado de uma campanha de phishing bem-sucedida), malware pronto para uso, drogas, armas e produtos falsificados; fóruns de black hat onde se compram e vendem exploits e acessos comprometidos. Os mercados desse tipo que ganharam mais fama com o grande público, como Silk Road e AlphaBay acima de todos, foram desmontados por operações policiais internacionais, com os administradores presos e os fundos apreendidos. Já o Dream Market encerrou as atividades em 2019, em circunstâncias menos claras. Esses casos mostram a natureza instável dos mercados criminosos, que podem parar de funcionar de repente por causa de operações policiais, apreensões ou decisões dos próprios administradores. A dark web também abriga conteúdos e atividades de extrema gravidade, entre eles material relacionado à exploração sexual infantil, alvo de investigações e operações de combate em nível internacional. São fenômenos que fogem ao objetivo deste artigo e são citados apenas para completar o quadro.

## Sites da dark web

**Nota:** Os mercados da dark web mencionados neste artigo aparecem exclusivamente para fins informativos, educativos e de pesquisa em cibersegurança e Threat Intelligence. O objetivo é documentar a evolução das atividades criminosas online, analisar os riscos e conscientizar leitores e profissionais sobre as ameaças digitais. A HackITA não promove, não apoia nem incentiva o uso dessas plataformas ou a compra de bens e serviços ilegais. Não fornecemos links de acesso, endereços onion nem orientações para fazer transações.

### Mercados da dark web monitorados em 2026

Na dark web existem muitos mercados usados para atividades comerciais ilegais. Alguns operam em escala internacional, enquanto outros atendem principalmente a regiões ou comunidades linguísticas específicas.

A seguir estão alguns dos mercados mais citados nos monitoramentos e nas análises publicados em 2026. A inclusão tem finalidade exclusivamente documental e de pesquisa: não é uma recomendação, uma avaliação de confiabilidade nem um convite ao uso.

### Mercados ocidentais e internacionais

| Mercado | Região e características gerais | Situação informada |
| --- | --- | --- |
| **TorZon Market** | Mercado generalista com presença internacional. | Apontado como online nos monitoramentos de novembro de 2026; citado pelo UNODC entre os principais mercados ocidentais restantes. |
| **WeTheNorth** | Mercado voltado principalmente para o Canadá. | Apontado como online em 24 de novembro de 2026. |
| **Black Ops** | Mercado generalista, com uma parcela significativa de produtos digitais. | Apontado como online em 24 de novembro de 2026. |
| **Catharsis** | Mercado presente no ecossistema internacional dos mercados clandestinos. | Apontado como online em 24 de novembro de 2026. |
| **Mars Market** | Mercado que surgiu no ecossistema posterior à fragmentação dos grandes mercados anteriores. | Apontado como online em 24 de novembro de 2026. |
| **Vortex** | Mercado presente em vários diretórios de monitoramento. | Apontado como online em 19 de novembro de 2026. |
| **Omega** | Mercado presente nos monitoramentos do ecossistema clandestino. | Apontado como online em 19 de novembro de 2026. |
| **CannaExpress (CannaEx)** | Mercado de nicho listado nos diretórios especializados. | Apontado como online em 19 de novembro de 2026; classificação comercial a verificar. |
| **Atlas Market** | Mercado presente nos sistemas de monitoramento de plataformas clandestinas. | Apontado como online em 24 de novembro de 2026; poucas informações públicas. |
| **Flugsvamp 4.0** | Mercado sueco, documentado também no relatório do CAN, o Conselho Sueco de Informação sobre Álcool e Outras Drogas. | Presença documentada em um relatório de 2026 e apontado como online em 24 de novembro de 2026. |
| **DrugHub** | Mercado associado principalmente ao comércio de substâncias ilegais. | Situação incerta: alguns monitoramentos o apontam como online, enquanto outros o indicavam como offline em novembro de 2026. |
| **Awazon** | Mercado que surgiu em 2025 e ainda é citado por alguns diretórios especializados. | Indicado como ativo pelo DNM Watch, mas pouco documentado e sem confirmações independentes suficientes. |

### Mercados do ecossistema de língua russa

Os mercados clandestinos não se limitam às plataformas ocidentais. Uma parte muito significativa da economia criminosa da dark web é formada por mercados predominantemente de língua russa.

Segundo uma análise publicada pela TRM Labs em outubro de 2026, esse ecossistema representou cerca de 95% do volume econômico detectado nos mercados da darknet analisados entre janeiro e setembro de 2026, sem contar as transações em Monero.

| Mercado | Região e características gerais | Atividade documentada |
| --- | --- | --- |
| **Kraken Market** | Um dos principais mercados de língua russa, com forte presença na economia subterrânea do Leste Europeu. | Indicado pela TRM Labs como o maior mercado da darknet em operação na análise de outubro de 2026. |
| **Blacksprut** | Mercado que pertence ao ecossistema de língua russa. | Cerca de 140 milhões de dólares em volume de transações detectado pela TRM Labs entre janeiro e setembro de 2026. |
| **Mega Darknet Market** | Mercado do ecossistema de língua russa, que surgiu depois do fechamento do Hydra. | Cerca de 90 milhões de dólares em volume de transações detectado no mesmo período. |
| **OMG!OMG!** | Mercado associado principalmente ao ecossistema de língua russa. | Cerca de 50 milhões de dólares em volume de transações detectado no mesmo período. |

Os dados econômicos desses últimos mercados descrevem transações observadas no período considerado e não servem para verificar em tempo real se as plataformas estão acessíveis.

### Volatilidade e confiabilidade dos mercados

A presença de um mercado nos diretórios especializados não garante que ele ainda esteja em operação, que seus administradores sejam autênticos ou que as atividades comerciais continuem normalmente.

Também é importante considerar os fechamentos repentinos, as apreensões e os chamados *exit scams*, em que os administradores encerram as operações e ficam com o dinheiro dos usuários.

Entre os exemplos mais significativos dos últimos anos estão:

* **Abacus Market**: encerrou as operações em julho de 2025, provavelmente em um exit scam.
* **Archetyp Market**: derrubado em junho de 2025 por uma operação liderada pela polícia alemã.
* **DarkMatter**: apontado como exit scam em 2026.
* **Nexus Market**: apontado como exit scam em setembro de 2026.

Esses casos mostram como esse ecossistema é instável e como o equilíbrio entre as plataformas pode mudar rapidamente.

Para quem trabalha com cibersegurança e Threat Intelligence, o monitoramento desses ambientes pode trazer informações úteis sobre a evolução das ameaças, a circulação de dados comprometidos e a dinâmica do cibercrime organizado.

###### *Nota metodológica: as situações indicadas refletem observações e relatos disponíveis em datas específicas de novembro de 2026. As informações vêm de fontes públicas de monitoramento e análise, não de uma certificação das plataformas. Não são fornecidos endereços onion, mirrors nem instruções de acesso.*

## A economia subterrânea: não são só drogas

A imagem de mercados que vendem apenas substâncias ilegais já está superada. Uma parte considerável do cibercrime moderno gira em torno de acessos e dados, não de bens físicos. Entender como isso funciona ajuda a entender por que certos ataques acontecem em cadeia, em vez de serem obra isolada de um único criminoso.

| O que é vendido | O que significa |
| --- | --- |
| Credenciais e session cookies | Usuário, senha e tokens de sessão roubados por malware, phishing ou vazamentos de dados. Um cookie de sessão válido permite reutilizar um acesso já autenticado sem nem conhecer a senha |
| Initial access | Um acesso já obtido a uma rede corporativa (VPN, RDP, conta privilegiada), vendido por quem o comprometeu a quem vai explorá-lo num segundo momento. Quem entra e quem ataca costumam ser pessoas diferentes |
| Exploits e vulnerabilidades | Código ou informações para explorar falhas ainda não corrigidas (0-day) ou já conhecidas (n-day). O valor varia muito conforme a gravidade e a difusão do software afetado |
| Leak site de ransomware | Páginas .onion onde um grupo publica, ou ameaça publicar, dados roubados de uma empresa que se recusou a pagar. É o modelo conhecido como dupla extorsão |

Essa separação de papéis (quem obtém o acesso, quem o compra, quem conduz o ataque, quem gerencia a extorsão) é um dos aspectos mais concretos de como o cibercrime organizado funciona hoje. É uma cadeia com especializações diferentes, não o trabalho de um hacker isolado num quarto escuro.

### A dark web no Telegram

Parte desse comércio migrou para o **Telegram**: canais e bots vendem cartões roubados, senhas e malware barato. A Kaspersky acompanhou mais de 800 canais bloqueados entre 2021 e 2024 e viu as suspensões crescerem. As vendas de maior valor continuam nos fóruns da dark web, onde a reputação conta. O Telegram, porém, não é a dark web: abre-se com um app comum e está vinculado a um número de telefone.

## Como saber se seus dados vazados estão na dark web

Não é preciso entrar na dark web para descobrir. Digite seu e-mail no **[Have I Been Pwned](/pt/artigos/have-i-been-pwned/)** (`haveibeenpwned.com`), um serviço gratuito, que mostra em quais vazamentos o seu endereço aparece. O **relatório da dark web do Google não existe mais**: as verificações pararam em 15 de janeiro de 2026 e o serviço foi encerrado em 16 de fevereiro.

Se você encontrar seu e-mail:

1. Troque a senha daquele site e de todos os lugares onde a tinha reutilizado.
2. Ative a verificação em duas etapas, começando pelo e-mail.
3. Encerre as sessões abertas em outros dispositivos: uma senha nova nem sempre as interrompe.
4. Se houver dados do cartão, peça ao banco o bloqueio dele.

Apagar os dados da dark web não é possível, e quem oferece isso mediante pagamento não consegue cumprir. Você só consegue torná-los inúteis. O que fazer depois de um vazamento está explicado no guia sobre vazamento de dados.

## CPF vazado na dark web: o que fazer?

Um CPF vazado não se troca como uma senha, então o que você precisa fazer é verificar se alguém já o está usando. O Banco Central do Brasil oferece dois serviços gratuitos. Para entrar, é preciso uma conta gov.br de nível prata ou ouro.

1. **Registrato**: mostra as contas, os empréstimos e as chaves Pix vinculados ao seu CPF. Procure o que você não reconhece.
2. **BC Protege+**: bloqueia a abertura de novas contas em seu nome. Se você precisar abrir uma conta, remova o bloqueio pelo tempo necessário.

Se encontrar uma conta que não é sua, procure o banco imediatamente, registre uma reclamação no Banco Central e faça um boletim de ocorrência na polícia. O Registrato mostra as contas, mas não as encerra.

Desconfie de sites que pedem CPF, data de nascimento e telefone para dizer se seus dados vazaram: muitas vezes servem justamente para coletar esses dados.

## O mito do anonimato total: duas coisas que quase ninguém sabe

Duas convicções muito difundidas sobre a dark web estão, na prática, erradas. Entendê-las é provavelmente a parte mais instrutiva deste artigo.

**Pagar em Bitcoin não significa ser anônimo.** Cada transação fica registrada para sempre, às claras, na blockchain pública, e qualquer pessoa pode consultá-la. Empresas de análise forense especializadas colaboram rotineiramente com a polícia para reconstruir o fluxo de fundos entre carteiras. O ponto fraco quase sempre aparece quando alguém converte criptomoedas em reais ou dólares numa exchange regulamentada, que por lei precisa identificar os próprios usuários. Vários casos judiciais importantes, incluindo o Silk Road, foram resolvidos seguindo o dinheiro na blockchain, e não quebrando o Tor.

**Um marketplace que funciona normalmente não garante nada.** O caso mais marcante é o do Hansa Market. Quando a polícia holandesa assumiu o controle dele em junho de 2017, não o fechou: manteve-o no ar sob disfarce por cerca de um mês, justamente enquanto milhares de usuários do AlphaBay, recém-fechado (encerramento coordenado sob o nome Operation Bayonet), migravam para lá achando que era um refúgio seguro. Naquelas semanas, a polícia holandesa registrou senhas em texto claro, interceptou pedidos antes que as mensagens fossem criptografadas com PGP e coletou mais de 10.000 endereços de entrega reais, depois compartilhados com a Europol. Um site que aceita login e processa um pedido normalmente pode, naquele momento, estar sendo administrado por quem já investiga quem o usa.

## Laboratório: criar um site .onion de teste

Para entender de verdade como funciona, crie o seu. Você precisa de uma máquina Linux com um servidor web que responda apenas localmente:

```bash
sudo apt install tor nginx
```

Acrescente estas duas linhas ao arquivo `/etc/tor/torrc`. Elas dizem onde guardar as chaves e para qual porta encaminhar as visitas:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Verifique a configuração, reinicie o Tor e leia o endereço que ele gerou:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

Na mesma pasta fica a chave privada: quem a copiar pode se passar pelo seu site. Repare também que você não abriu nenhuma porta no roteador, porque o Tor usa apenas conexões de saída. Isso é cômodo para quem publica, e é o motivo pelo qual um atacante pode usar o mesmo sistema para manter um acesso dentro de uma rede.

## Tor na empresa: como reconhecer e limitar

Atacantes usam o Tor para esconder de onde chegam e para conversar com computadores infectados. No [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/), isso é a técnica **T1090.003**, [proxy](/pt/artigos/proxy/) de vários saltos.

Quem **chega** ao seu site vindo do Tor pode ser reconhecido, porque os nós de saída são públicos:

```bash
# Baixa os endereços dos nós de saída do Tor
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Conta as visitas vindas desses nós, endereço por endereço
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

Muitas tentativas de acesso vindas desses nós merecem um bloqueio na página de login. Bloquear o site inteiro, por outro lado, deixa de fora também quem usa o Tor para proteger a própria privacidade.

Quem **sai** para o Tor a partir da rede interna se descobre examinando os computadores: um programa `tor` ou `proxychains` que ninguém instalou, ou conexões criptografadas contínuas com muitos endereços nunca vistos. Em um servidor, quase nunca há um motivo válido para isso.

## Lendas da dark web: o que é verdade e o que não é

Em torno da dark web circulam há anos histórias que construíram sua fama sinistra, mas que não resistem bem a uma checagem dos fatos.

**As “Red Room”.** A lenda mais difundida fala de sites escondidos onde seria possível assistir, ao vivo, a violências extremas pagando em criptomoeda. Apesar de dezenas de relatos online, não há provas públicas confiáveis de que uma Red Room desse tipo tenha funcionado de fato como descrito. A maioria dos casos documentados se revelou golpe: a vítima é convencida a pagar por uma transmissão que não existe, e depois vêm novos pedidos de dinheiro.

**Assassinos de aluguel.** Vários sites .onion declararam, ao longo do tempo, oferecer assassinatos sob encomenda. As investigações que os seguiram nunca documentaram um caso em que um homicídio tenha sido de fato executado por meio desses serviços. Quase todos se mostraram armações para extorquir dinheiro de quem acreditava, e em alguns casos quem tentou contratá-los acabou processado só pela tentativa.

**Os “níveis secretos” da internet.** Uma história muito popular em fóruns e vídeos descreve a web como dividida em camadas cada vez mais escondidas e perigosas. Não corresponde a nenhuma estrutura técnica real, já que a internet não é organizada em níveis, e nasceu como pura creepypasta, a mesma categoria de lenda urbana da internet à qual pertencem as Red Room.

O fio condutor é sempre o mesmo: medo e curiosidade são a isca perfeita para um golpe. Quem entra na dark web esperando o pior costuma descobrir que o risco real é muito mais banal (ser enganado, infectado ou identificado) do que as histórias de terror que circulam online.

## É crime acessar a dark web?

Não, e vale deixar isso claro, porque é o ponto mais mal compreendido de todo o assunto. Usar o Tor e acessar a dark web não constitui crime no Brasil nem na maioria dos países do mundo, com exceção de Estados como China, Rússia, Irã e Turquia, onde a própria rede Tor é restringida ou proibida. O que continua ilegal são as atividades específicas eventualmente praticadas lá dentro: comprar bens ou serviços ilícitos, acessar ou divulgar conteúdos proibidos, cometer fraudes ou invasões a sistemas informáticos. São exatamente os mesmos crimes que continuam valendo no restante da internet, e não regras novas criadas pelo contexto. “Achei isso por acaso” não é uma defesa jurídica válida se, depois de encontrar conteúdo ilegal, você o baixa, guarda ou redistribui conscientemente.

### A polícia consegue te rastrear?

Consegue, e geralmente sem violar o Tor. As investigações conhecidas exploram erros: o próprio e-mail usado uma vez a mais, um endereço de entrega, um pagamento em Bitcoin, ou um site administrado às escondidas pela polícia, como o Hansa. Abrir uma página .onion legal não coloca você em apuros. Comprar, vender ou baixar material ilegal, sim.

### Silk Road, o mercado mais famoso

O Silk Road foi o caso que tornou a dark web conhecida de todos. Ross Ulbricht o criou em 2011 e vendia principalmente drogas, pagas em Bitcoin. Em 2013 as autoridades americanas fecharam o site e o prenderam numa biblioteca pública da Califórnia. Em 2015 foi condenado à prisão perpétua, e em 21 de janeiro de 2025 recebeu o perdão do presidente Trump. O que o entregou foram, sobretudo, os rastros deixados fora do Tor: nas primeiras mensagens sobre o projeto, ele havia usado um endereço de e-mail com o próprio nome.

## O filme “Unfriended: Dark Web” conta a verdade?

Não, é um terror de 2018: um rapaz pega um notebook que não é dele e acaba na mira de um grupo criminoso. Ele usa nomes e medos reais, mas a violência ao vivo paga pertence às lendas explicadas acima.

## FAQ

**O que é a dark web?** É a parte da internet acessível apenas com softwares específicos, como o Tor, projetada para garantir anonimato tanto a quem publica quanto a quem navega. É uma pequena parte da deep web, que é mais ampla (tudo o que os buscadores não indexam).

**Qual a diferença entre deep web e dark web?** A deep web é todo conteúdo não indexado pelo Google (e-mails, bancos de dados, intranets corporativas) e, na maior parte, totalmente legal e do dia a dia. A dark web é uma subparte específica dela, acessível só com o Tor ou softwares semelhantes e feita para o anonimato avançado.

**Como se acessa a dark web?** Baixando o Tor Browser no site oficial do Tor Project, a única fonte segura, e navegando como em um navegador comum até endereços .onion.

**Usar o Tor é legal no Brasil?** Sim, com a mesma base jurídica de qualquer outro software. Usar o Tor não torna ilegal nenhuma atividade por si só. O que pode virar crime é o comportamento específico adotado, não a ferramenta usada para isso.

**O que se encontra de fato na dark web?** Uma mistura de serviços legítimos de privacidade e liberdade de informação (whistleblowing, espelhos de jornais censurados em outros lugares) e mercados ou fóruns dedicados a atividades ilegais. A percepção da mídia enfatiza a segunda categoria mais do que reflete o uso real da rede.

**É perigoso navegar na dark web?** O principal risco não é jurídico, e sim prático: malware distribuído por downloads, golpes em marketplaces sem nenhuma garantia e a ausência total de moderação ou controle de qualidade sobre qualquer conteúdo encontrado.

**Preciso de VPN para entrar na dark web?** Não é necessário. O Tor Browser sozinho já é pensado para ser seguro por padrão, e o próprio Tor Project desaconselha combinar uma VPN, a menos que você saiba configurá-la corretamente junto com o Tor.

**O Tor esconde totalmente a identidade?** Não. Ele reduz muito a rastreabilidade do tráfego, mas um login em contas pessoais, dados inseridos em um formulário ou um plugin do navegador ainda podem identificar você. O anonimato depende também do comportamento, não só da ferramenta.

**Dá para usar o Tor sem entrar na dark web?** Sim. A maioria de quem usa o Tor Browser faz isso para navegar anonimamente na web normal, sem nunca visitar um site .onion. Tor e dark web não são sinônimos.

**O Google indexa a dark web?** Não. Os sites .onion não fazem parte do sistema DNS tradicional e não são alcançáveis pelos rastreadores dos buscadores padrão. Para encontrá-los, é preciso usar buscadores dedicados que fazem o próprio crawling dentro da rede Tor.

**As Red Room existem de verdade?** Não há provas públicas confiáveis que demonstrem a existência de uma Red Room funcionando como a lenda descreve. A maioria dos casos documentados com esse nome se revelou um golpe de extorsão.

**Qual a diferença entre Tor e dark web?** O Tor é o software e a rede usados para chegar à dark web de forma anônima. A dark web é o conjunto de conteúdos e serviços acessíveis por essa rede. Dá para usar o Tor sem nunca tocar na dark web, mas não dá para acessar a dark web sem um software como o Tor.
