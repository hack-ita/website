---
title: Como recuperar mensagens apagadas do WhatsApp na prática
description: Como recuperar mensagens apagadas do WhatsApp com backup, cópias locais, notificações ou do remetente. Veja o que funciona no Android, iPhone e o que evitar.
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: como-recuperar-mensagens-apagadas-whatsapp
keyword: como recuperar mensagens apagadas do whatsapp
ai_label: translated
---
Para saber como recuperar mensagens apagadas do WhatsApp, você precisa de uma cópia feita **antes** da exclusão: o backup no Google ou no iCloud, uma cópia local no telefone Android, o histórico de notificações ou a conversa com a outra pessoa. Se nenhuma dessas cópias existir, o WhatsApp não consegue devolvê-las e nenhum app consegue inventá-las. O mais urgente é uma coisa: **não faça um novo backup**. Ele substitui o antigo, que talvez ainda contenha a sua conversa.

## Como recuperar mensagens apagadas do WhatsApp: quando é possível

Depende de quem apagou e de qual cópia existe. Comece pela linha que se aplica a você:

| O que aconteceu | Dá para recuperar? | Por onde começar |
| --- | --- | --- |
| Você apagou uma mensagem ou uma conversa, nem que tenha sido sem querer | Sim, se o backup for mais antigo que a exclusão | Backup do Google ou do iCloud |
| O remetente apagou a mensagem | Às vezes, só o texto | Histórico de notificações do Android |
| Você desinstalou o WhatsApp | Sim, se houver backup | Reinstale e toque em Restaurar |
| Não há backup na nuvem | Às vezes | Cópias locais, telefone antigo, outra pessoa |
| A mensagem temporária sumiu | Quase nunca | Notificações, respostas que a citam |

Mais abaixo há também a parte técnica: como abrir o backup criptografado no computador, o que resta no banco de dados e como um atacante usa as mesmas cópias.

## Primeiro de tudo: salve a cópia que você já tem

1. Não toque em **Fazer backup** e não restaure o telefone para as configurações de fábrica.
2. Abra **Configurações**, **Conversas**, **Backup de conversas** e veja a data e a hora do último backup.
3. Se a data for **anterior** à exclusão, a mensagem pode estar lá dentro. Pause o backup automático: no Android, o diário costuma rodar de madrugada.
4. Se a data for **posterior**, esse backup não ajuda. Siga para as opções sem backup.
5. Apagou há pouco com “Apagar para mim”? Toque em **Desfazer**: você tem 5 segundos.

Confira também as conversas arquivadas, no topo da lista. Uma conversa arquivada some da vista, mas não foi apagada: procure pelo nome e tire-a do arquivo.

## Recuperar uma conversa do WhatsApp apagada com o backup

A restauração não começa nas configurações: é preciso desinstalar e reinstalar o app. Funciona tanto para uma mensagem quanto para uma conversa inteira, porque o backup devolve tudo como estava naquele momento.

Há um preço: **você perde as mensagens recebidas depois do backup**. Antes de seguir, exporte as conversas recentes que importam, em **Mais opções**, **Exportar conversa**. Você obtém um arquivo de texto para ler, que o WhatsApp não consegue importar de novo.

### No Android com o backup do Google

1. Confirme que o backup está completo e que é anterior à exclusão.
2. Veja se você está com o mesmo número e a mesma conta Google usados para criá-lo.
3. Conecte o carregador e uma rede Wi-Fi.
4. Desinstale o WhatsApp, reinstale pela Play Store e confirme o número.
5. Toque em **Restaurar**. Se tocar em **Pular**, o backup seguinte substitui o antigo.
6. Deixe o app aberto até as conversas aparecerem. Fotos e vídeos chegam depois, em segundo plano.

### No iPhone com o iCloud

1. Em **Ajustes**, **Seu nome**, **iCloud**, **iCloud Drive**, confira se a sincronização está ativa e se o WhatsApp está ligado.
2. Desinstale o WhatsApp e reinstale pela App Store.
3. Confirme o número e a conta Apple.
4. Toque em **Restaurar histórico de conversas** e não feche o app até ver as conversas.

Um backup feito no Android não se restaura no iPhone, nem o contrário. Para trocar de sistema, use a transferência de conversas.

### No WhatsApp Business

O método é o mesmo: confira a data do backup, desinstale, reinstale o **WhatsApp Business** e toque em **Restaurar**. Use o mesmo número da empresa e a mesma conta do backup.

Duas coisas mudam. O app tem um pacote próprio, `com.whatsapp.w4b`, então as cópias locais ficam em uma pasta diferente da do WhatsApp comum. E se várias pessoas respondem aos clientes pelos dispositivos vinculados, avise antes: uma conversa apagada por elas também some do telefone principal.

### Quando a restauração não funciona

- **Não encontra o backup**: quase sempre o número ou a conta não são os certos.
- **Pede uma senha ou uma chave**: o backup é criptografado de ponta a ponta, ou seja, só você consegue lê-lo. Sem a senha, a chave de acesso ([passkey](/pt/artigos/passkey/), guardada no dispositivo) ou a chave de 64 dígitos, não há como abri-lo. O WhatsApp não consegue enviar uma cópia dela.
- **O backup está velho**: depois de 120 dias a restauração pode falhar. O Google pode apagar backups que não foram atualizados por cinco meses.
- **Para por falta de espaço**: libere memória sem apagar o backup e tente de novo.

O procedimento atualizado, com as mensagens de erro, está no [guia oficial do WhatsApp](https://faq.whatsapp.com/618575946635920).

## Como recuperar mensagens apagadas do WhatsApp sem backup

“Sem backup” geralmente quer dizer sem cópia na nuvem. No Android, porém, costuma existir uma cópia no próprio telefone, e as mensagens podem estar em outro lugar também.

### As cópias locais dos últimos dias no Android

O WhatsApp para Android salva todo dia uma cópia do banco de dados na memória do telefone. Com um gerenciador de arquivos, você a encontra aqui:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

O arquivo `msgstore.db.crypt14` ou `msgstore.db.crypt15` é a cópia mais recente. Ao lado podem existir arquivos com uma data no nome, tipo `msgstore-yyyy-mm-dd`: são as cópias dos dias anteriores. Essa é a diferença mais útil em relação ao Google, que guarda apenas o último backup.

Como usar:

1. **Copie agora toda a pasta `WhatsApp` para um computador.** É a sua rede de segurança.
2. Escolha o arquivo com data anterior à exclusão.
3. Se tiver a **chave de 64 dígitos**, abra o arquivo no computador sem tocar no telefone: o método está mais abaixo.
4. Se não tiver a chave, resta a restauração pelo app. Renomeie o arquivo escolhido para o principal, por exemplo `msgstore.db.crypt14`, mantendo a mesma terminação. Desvincule a conta Google do telefone, reinstale o WhatsApp, coloque a pasta de volta no lugar e procure por **Restaurar**.

O ponto 4 é uma tentativa, não uma garantia. É um método conhecido há anos, mas o guia atual do WhatsApp fala apenas de backup na nuvem, e nós não o testamos em um telefone. Não apague o backup do Google para fazê-lo funcionar, como sugerem alguns guias: você pode jogar fora a única cópia boa.

### No iPhone sem backup do iCloud

O iPhone não tem uma pasta de cópias diárias para navegar. Sobram três caminhos: um backup do telefone feito com o Finder ou o iTunes no computador, um iPhone antigo que você ainda não restaurou, ou a conversa com a outra pessoa.

### Telefone antigo, computador e outra pessoa

- **Telefone antigo**: se o WhatsApp ainda estiver instalado, não o atualize nem o restaure. Veja a conversa primeiro.
- **WhatsApp Web e Desktop**: não fazem backup nem restauram nada. A exclusão se propaga para os dispositivos vinculados **online**. Um computador que ficou desligado pode ainda ter a mensagem: ligue-o sem rede e veja, antes de conectá-lo.
- **A outra pessoa**: se você escolheu “Apagar para mim”, na conversa dela nada muda. Peça que encaminhe a mensagem para você ou que exporte a conversa. É o caminho mais simples, e quase ninguém pensa nele.

### Recuperar mensagens apagadas há muito tempo

Quanto mais tempo passa, menos cópias restam. O Google guarda só o último backup, então depois de meses de backups automáticos o útil já foi substituído. Procure nesta ordem:

1. As **cópias locais** com data no nome, na pasta `Databases` do telefone Android.
2. Um **telefone antigo** em que o WhatsApp não foi aberto desde então.
3. Um **backup do iPhone** no computador, feito com o Finder ou o iTunes naquele período.
4. Uma **conversa exportada** e enviada por e-mail: procure o arquivo de texto na caixa de entrada.
5. A conversa da **outra pessoa**, que guarda a cópia dela.

Se o backup automático estava desligado há meses, veja a data dele antes de religá-lo: justamente esse backup antigo pode conter as mensagens. Depois de 120 dias, porém, a restauração pode falhar.

## Mensagens do WhatsApp apagadas pelo remetente: como ler

Quando alguém escolhe “Apagar para todos”, no lugar do texto aparece “Esta mensagem foi apagada”. Isso pode ser feito em até **dois dias** depois do envio. No Android você tem uma chance concreta: o texto pode já ter passado por uma notificação.

### O histórico de notificações no Android

1. Abra **Configurações**, **Notificações**, **Histórico de notificações**. Nos Samsung geralmente fica em **Configurações avançadas**.
2. Ative **Usar histórico de notificações**.
3. A partir daí você encontra as notificações dispensadas recentemente e as das últimas 24 horas.

Os limites importam mais do que o truque:

- Ele precisa estar **já ativo** quando a mensagem chega. Se for ligado depois, começa vazio.
- Se a conversa estava aberta ou silenciada sem notificações, não há nada para ler.
- Sobram poucas linhas de texto. Fotos, vídeos e áudios não aparecem.
- Alguns telefones não têm essa opção.

### Ler mensagens apagadas no iPhone

No iPhone não existe um histórico equivalente. Restam três possibilidades:

- A **prévia** da notificação, enquanto ela ainda estiver na central de notificações.
- Uma **resposta** que cita a mensagem.
- Um **backup** feito depois da chegada e antes da exclusão: ao restaurá-lo, porém, você perde tudo o que chegou depois.

Um app instalado depois não acrescenta uma quarta saída: no iPhone, os dados do WhatsApp são fechados para os outros apps.

### As respostas que citam a mensagem

Se alguém respondeu à mensagem antes da exclusão, a caixa da citação pode ainda conter o texto. Role a conversa e olhe as respostas: funciona também no iPhone, em grupos e com mensagens temporárias.

### Como recuperar mensagens temporárias apagadas do WhatsApp?

Quase nunca. As mensagens temporárias desaparecem após 24 horas, 7 dias ou 90 dias, para todos. Um backup criado antes do vencimento as contém, mas o WhatsApp as elimina quando você restaura. Elas podem permanecer em uma notificação, em uma citação ou em uma conversa para onde foram encaminhadas.

## Apaguei o WhatsApp por engano: como restaurar

Desinstalar o app não apaga a conta. Reinstale o WhatsApp pela loja oficial, confirme **o mesmo número** e toque em **Restaurar** quando ele oferecer. Você recupera as conversas até o último backup.

Se você não tinha backup, os grupos e os contatos da agenda voltam, as conversas não. Antes de desistir, veja se ainda existe no Android a pasta com as cópias locais e se você tem um telefone antigo com as conversas.

Já usou **Excluir conta** nas configurações? Essa é outra operação: apaga também o perfil e o backup, não só o ícone.

## Fotos, vídeos e áudios do WhatsApp apagados

Os arquivos têm uma vida separada das mensagens. Mesmo quando a conversa some, a foto pode continuar no telefone.

1. **Android**: abra `Android/media/com.whatsapp/WhatsApp/Media` com o gerenciador de arquivos. Lá dentro estão as pastas de imagens, vídeos, documentos e áudios. Os arquivos não são criptografados.
2. **Galeria**: procure o álbum do WhatsApp e a lixeira da galeria.
3. **iPhone**: veja no app Fotos. Se o salvamento estava ativo, o arquivo pode continuar lá mesmo depois de “Apagar para todos”.
4. **Backup**: a restauração devolve os arquivos de mídia. Os vídeos só voltam se você tiver ativado **Incluir vídeos**.

Se com “Apagar para mim” você removeu uma foto da sua conversa, a outra pessoa ainda a tem.

## Como recuperar mensagens de áudio apagadas do WhatsApp, com fotos e vídeos

Os áudios também seguem o mesmo caminho dos arquivos: não dependem da mensagem que os trouxe. Se a mensagem sumiu, o arquivo pode estar na pasta de áudios do telefone.

## Abrir o backup do WhatsApp no computador

Aqui começa a parte forense. Serve para ler uma cópia sem reinstalar o app, para verificar se uma mensagem existe de fato antes de mexer no telefone e para trabalhar em um caso autorizado.

Faça isso **somente no seu telefone ou com uma autorização por escrito** do dono. Abrir as conversas de outra pessoa, inclusive de parceiros e familiares, pode ser crime: no Brasil, o artigo 154-A do Código Penal pune quem invade o dispositivo informático de outra pessoa.

Os arquivos que importam no Android:

| Arquivo | O que contém | Precisa de root? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Backup criptografado com a chave de 64 dígitos | Não |
| `msgstore.db.crypt14` | Backup criptografado com uma chave guardada pelo app | Não para copiar, sim para a chave |
| `/data/data/com.whatsapp/databases/msgstore.db` | Banco de dados ativo, em texto claro | Sim |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Chave dos arquivos crypt15 | Sim |

Root é o controle completo do telefone. Obtê-lo pode apagar dados: em um aparelho com mensagens que você precisa guardar, não é o primeiro passo.

### Copiar os arquivos com adb

`adb` é a ferramenta do Google para falar com o Android a partir do computador. Ative a **Depuração USB** nas opções do desenvolvedor, conecte o cabo e aceite a solicitação na tela.

```bash
# Verifica se o telefone está conectado e autorizado
adb devices
# Lista as cópias locais com data e tamanho
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Copia a pasta para o computador, mantendo as datas
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Calcula o hash de cada arquivo, para provar que não muda
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Olhe as datas: você precisa da cópia mais recente entre as **anteriores** à exclusão. Se `adb devices` mostrar `unauthorized`, desbloqueie o telefone e aceite o computador. Com o WhatsApp Business, o nome do pacote é `com.whatsapp.w4b` e o caminho muda.

### Descriptografar um arquivo crypt15 com a chave de 64 dígitos

`crypt15` é o formato dos backups com criptografia de ponta a ponta, inclusive dos salvos no telefone. A chave de 64 dígitos aparece quando você ativa a proteção. Se escolheu uma **senha**, ela não abre o arquivo: serve só para recuperar a chave dos servidores do WhatsApp.

A ferramenta é o [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), livre e escrito em Python:

```bash
# Cria um ambiente isolado e instala as ferramentas
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Mostra a versão do WhatsApp e os últimos dois dígitos do número
wainfo msgstore.db.crypt15
# Descriptografa: no lugar de KEY_64_DIGITS escreva a chave sem espaços
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

Testamos com um banco de dados inventado, criptografado com uma chave de teste. Com a chave certa:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

A primeira linha não é um erro: o programa procura um arquivo com aquele nome, não o encontra e usa os dígitos. O banco obtido era idêntico ao original. Com uma chave errada:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Não confie na palavra “corrupted”: no nosso teste o arquivo estava íntegro e a chave é que estava errada. Confira primeiro os dígitos.

Para um arquivo `crypt14` o comando é o mesmo, mas no lugar dos dígitos vai o arquivo `key` tirado da pasta privada do app, ou seja, com root. Sem chave não se descriptografa nada: quem promete o contrário está vendendo outra coisa.

### Ler as mensagens no msgstore.db

`msgstore.db` é um banco de dados SQLite, ou seja, um arquivo único que se consulta com comandos de texto. As mensagens ficam na tabela `message`.

```bash
# Mensagens em ordem de tempo, com a data legível em UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Procura uma palavra em todas as conversas
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` vale 1 se a mensagem for sua. `message_type` indica o tipo: 0 texto, 1 imagem, 2 áudio, 3 vídeo, **15 mensagem apagada**. No nosso teste a linha do tipo 15 existe, com hora e remetente, mas sem texto:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## O que resta de uma mensagem apagada no banco de dados

Apagar uma linha de um banco SQLite nem sempre destrói os bytes. Depende de como o app o configurou e de quanto tempo passou. Há quatro vestígios para procurar, sempre **em uma cópia**.

### O texto citado nas respostas

A tabela `message_quoted` guarda o texto da mensagem a que alguém respondeu. Esta consulta mostra as citações de mensagens que não existem mais:

```bash
# Citações cuja mensagem original sumiu
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

A mensagem 4 tinha sido apagada, e a resposta 5 a entregou. É o vestígio que dura mais, porque pertence a uma mensagem ainda viva.

### Os números que faltam

Cada mensagem recebe um número sequencial. Um salto indica linhas removidas, mesmo quando o texto não existe mais:

```bash
# Intervalos de números faltando na tabela de mensagens
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

O buraco diz **que** algo foi tirado, não o quê nem de quem. Mensagens temporárias vencidas também podem deixá-lo. No iPhone, o mesmo raciocínio vale para a coluna `Z_PK` da tabela `ZWAMESSAGE`, dentro de `ChatStorage.sqlite`.

### O arquivo WAL

Ao lado do banco ativo existe `msgstore.db-wal`, um registro onde o SQLite escreve as alterações antes de uni-las ao arquivo principal. Até essa união acontecer, ele pode conter mensagens já apagadas. Em um teste divulgado pela Belkasoft, que produz ferramentas forenses, no Android justamente o WAL devolveu a maior parte das mensagens apagadas. No iPhone, nenhuma voltou.

```bash
# Procura texto legível no registro, sem abrir o banco de dados
strings -n 8 msgstore.db-wal | less
```

Atenção à ordem: copie juntos `msgstore.db` e `msgstore.db-wal`, e leia o registro **antes** de abrir o banco. No nosso teste bastou uma leitura simples com `sqlite3` para fazer o arquivo WAL desaparecer, e com ele a mensagem. O WAL fica na pasta privada do app, então é preciso root.

### O espaço livre

As linhas apagadas podem permanecer no espaço livre do arquivo até outros dados as cobrirem. Apagamos a mesma mensagem de três formas e procuramos o texto com `strings`:

| Como é apagada | O texto ainda está no arquivo? |
| --- | --- |
| `DELETE` com `secure_delete` desligado | Sim |
| `DELETE` com `secure_delete` ligado | Não |
| `DELETE` seguido de `VACUUM` | Não |

`secure_delete` é a opção que sobrescreve com zeros, `VACUUM` reconstrói o arquivo. O teste diz respeito ao SQLite em geral, não demonstra como o WhatsApp está configurado no seu telefone. Um backup criptografado é uma fotografia do banco: abra-o e procure, mas não espere milagres do espaço livre.

## Como um atacante lê conversas apagadas

As mesmas cópias que salvam você são um alvo. Quem apaga uma conversa e deixa o backup por aí apagou apenas o que está à vista.

![Do telefone desbloqueado às conversas apagadas](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IFRlbGVmb25lIHwgQ29tcHV0YWRvciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBdXRvcml6YSBhIGRlcHVyYcOnw6NvIFVTQiBkbyBwcsOzcHJpbyBjb21wdXRhZG9yJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgQ29waWEgb3MgYmFja3VwcyBkb3MgZGlhcyBhbnRlcmlvcmVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFByb2N1cmEgbmFzIGZvdG9zIGEgY2FwdHVyYSBkZSB0ZWxhIGRhIGNoYXZlJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgT2J0w6ltIG9zIDY0IGTDrWdpdG9zJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAzIHwgRGVzY3JpcHRvZ3JhZmEgYSBjw7NwaWEgYW50ZXJpb3Igw6AgZXhjbHVzw6NvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjUzNSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0NC40MjQ1IiB5PSI4OSIgd2lkdGg9IjI5Mi40ODQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBdXRvcml6YSBhIGRlcHVyYcOnw6NvIFVTQjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRvIHByw7NwcmlvIGNvbXB1dGFkb3I8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ2LjE1NzkiIHk9IjE4NSIgd2lkdGg9IjI4OS4wMTgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBDb3BpYSBvcyBiYWNrdXBzIGRvcyBkaWFzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+YW50ZXJpb3JlczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjU3IiB4Mj0iMTA1LjMzMyIgeTI9IjI1NyIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMzcuODc2MSIgeT0iMjgxIiB3aWR0aD0iMzA1LjU4MSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFByb2N1cmEgbmFzIGZvdG9zIGEgY2FwdHVyYTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRlIHRlbGEgZGEgY2hhdmU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTMiIHgyPSIyNzYiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijc1LjYyNTciIHk9IjM3NyIgd2lkdGg9IjIzMC4wODIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBPYnTDqW0gb3MgNjQgZMOtZ2l0b3M8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQyNiIgeDI9IjEwNS4zMzMiIHkyPSI0MjYiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjU4LjgzNjQiIHk9IjQ1MCIgd2lkdGg9IjQ0Mi4zMjciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0NzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIERlc2NyaXB0b2dyYWZhIGEgY8OzcGlhIGFudGVyaW9yIMOgIGV4Y2x1c8OjbzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ5OSIgeDI9IjQ1NC42NjciIHkyPSI0OTkiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkF0YWNhbnRlPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5UZWxlZm9uZTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbXB1dGFkb3I8L3RleHQ+Cjwvc3ZnPgo=)

Os caminhos que devem entrar em um teste autorizado:

| Caminho | O que é preciso | O que se obtém |
| --- | --- | --- |
| Cópias locais | Telefone desbloqueado e chave | Conversas como estavam nos últimos dias |
| Captura de tela da chave | Acesso à galeria ou à nuvem de fotos | A chave: o wa-crypt-tools a lê também de uma imagem |
| Conta Google ou Apple | Senha e segundo fator | O backup, mais fácil de ler se não for de ponta a ponta |
| Acesso às notificações | Um app com essa permissão | O texto que chega, mesmo que depois seja apagado |
| Dispositivo vinculado | Um QR ou um código aprovado | As conversas presentes e as mensagens novas |

O acesso às notificações é o mais subestimado. Um app que o obtém recebe do sistema cada nova notificação, não só as do WhatsApp: e-mails e códigos inclusive. Alguns spyware funcionam assim, sem quebrar a criptografia. Se você acha que alguém está na sua conta agora, siga o guia sobre [WhatsApp hackeado](/pt/artigos/whatsapp-clonado/).

### Como perceber

- **Dispositivos vinculados**: abra a lista no WhatsApp e desconecte os que você não reconhece.
- **Acesso às notificações**: nas configurações do Android, procure os apps com essa permissão e remova-a de quem não precisa.
- **Depuração USB**: se estiver ligada e você não a usa, revogue as autorizações e desligue.

```bash
# Apps que leem as notificações
adb shell settings get secure enabled_notification_listeners
# Apps instalados por você, com a loja de origem
adb shell pm list packages -3 -i
```

No primeiro resultado você deve reconhecer cada nome: relógio, Android Auto, launcher. Um nome desconhecido deve ser pesquisado. No segundo, observe os apps sem uma loja como origem.

## Apps para recuperar mensagens apagadas do WhatsApp: quais evitar

Um app instalado **depois** da exclusão não consegue ler os dados privados do WhatsApp em um telefone normal: o Android mantém os apps separados. Veja o que fazem de fato os que aparecem por aí:

- **Apps que salvam notificações**: funcionam só para mensagens posteriores à instalação e leem todas as notificações. O histórico do Android faz quase a mesma coisa sem entregar as conversas a um estranho.
- **Programas para computador pagos**: muitas vezes mostram uma prévia e cobram pelo resto. Antes de pagar, exija ver uma mensagem **sua** que você sabe ter apagado.
- **Versões modificadas do WhatsApp**: prometem não deixar mensagens sumirem, mas você entrega a conta e as conversas a um desconhecido.
- **Serviços que pedem só um número de telefone**: golpe. Em 2026 a ESET descreveu o CallPhantom, 28 apps na Play Store com mais de 7,3 milhões de downloads. Prometiam registros de chamadas, SMS e chamadas de WhatsApp de qualquer número: os dados eram inventados e apareciam depois do pagamento.

A regra é simples: quem pede o código de verificação, a chave de 64 dígitos ou o acesso à sua conta Google não está recuperando mensagens. Está pegando as suas.

Já pagou? Cancele a assinatura pela Play Store, peça o reembolso e avise o banco se deu o cartão fora da loja. Depois retire as permissões do app e desinstale-o.

### Como recuperar mensagens apagadas do WhatsApp grátis?

Todos os métodos que funcionam são gratuitos: a restauração do backup, o histórico de notificações, as cópias locais e a conversa com a outra pessoa. Também são livres as ferramentas para abrir o backup no computador.

Um programa pago não tem uma porta secreta. Ele lê as mesmas cópias e, se elas não existem, não encontra nada. Desconfie de quem oferece a varredura de graça e cobra para mostrar o resultado.

## Como não perder mais as conversas e mantê-las seguras

1. **Ative o backup automático** diário ou semanal e verifique a data de vez em quando.
2. **Ative o backup criptografado de ponta a ponta** em **Configurações**, **Conversas**, **Backup de conversas**. Vale também para as cópias no telefone.
3. **Escolha a chave de 64 dígitos** se quiser poder abrir as cópias no computador. Guarde-a em um [gerenciador de senhas](/pt/artigos/gerenciador-de-senhas/), nunca em uma captura de tela.
4. **No iPhone**, desligue o WhatsApp no backup geral do iCloud quando ativar o criptografado: o primeiro não tem a proteção do WhatsApp.
5. **Ligue o histórico de notificações**, se aceitar que quem desbloqueia o telefone possa lê-lo.
6. **Exporte as conversas importantes**: trabalho, contratos, denúncias. O arquivo permanece mesmo se você trocar de telefone.
7. **Para apagar de verdade** uma conversa, apague-a, depois faça um novo backup e lembre-se das cópias locais dos últimos dias. A outra pessoa guarda a dela.

## Perguntas frequentes

### Tem como recuperar mensagens apagadas do WhatsApp sempre?

Não. É preciso uma cópia feita antes da exclusão. O WhatsApp informa que não consegue recuperar mensagens apagadas no seu lugar, e um novo backup substitui o antigo.

### Existe uma lixeira do WhatsApp?

Não, para mensagens não existe. Você só tem o botão **Desfazer** por 5 segundos depois de “Apagar para mim”. A lixeira que alguns guias citam é a da galeria e diz respeito a fotos e vídeos.

### Posso recuperar mensagens apagadas de outro telefone?

Do seu novo telefone, sim, se usar o mesmo número e a mesma conta do backup. Do telefone de outra pessoa, não: é preciso o consentimento dela e as credenciais, e só com o número não se obtém nada.

## Fontes
