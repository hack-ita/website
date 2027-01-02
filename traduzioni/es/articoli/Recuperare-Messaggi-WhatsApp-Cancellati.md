---
title: "Cómo recuperar mensajes eliminados de WhatsApp: qué sirve"
description: "Cómo recuperar mensajes eliminados de WhatsApp con o sin copia de seguridad y del remitente: Android, iPhone, notificaciones, copias locales y qué apps evitar."
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: recuperar-mensajes-eliminados-whatsapp
keyword: como recuperar mensajes eliminados de whatsapp
ai_label: translated
---
Para recuperar mensajes eliminados de WhatsApp necesitas una copia hecha **antes** de la eliminación: la copia de seguridad en Google o iCloud, una copia local en el teléfono Android, el historial de notificaciones o el chat de la otra persona. Si no existe ninguna de estas copias, WhatsApp no puede devolvértelos y ninguna app puede inventarlos. Lo urgente es una sola cosa: **no hagas una copia de seguridad nueva**. Sustituiría a la anterior, que quizá todavía contiene tu chat.

## Cómo recuperar mensajes eliminados de WhatsApp: cuándo es posible

Depende de quién eliminó y de qué copia exista. Busca la fila que te corresponda:

| Qué ha pasado | ¿Se puede recuperar? | Por dónde empezar |
| --- | --- | --- |
| Eliminaste tú un mensaje o un chat, aunque fuera por error | Sí, si la copia de seguridad es más antigua que la eliminación | Copia de Google o iCloud |
| El remitente eliminó el mensaje | A veces, solo el texto | Historial de notificaciones de Android |
| Desinstalaste WhatsApp | Sí, si hay copia de seguridad | Reinstala y toca Restaurar |
| No tienes copia en la nube | A veces | Copias locales, teléfono antiguo, otra persona |
| El mensaje temporal ha desaparecido | Casi nunca | Notificaciones, respuestas que lo citan |

Más abajo hay también la parte técnica: cómo se abre la copia cifrada en el ordenador, qué queda en la base de datos y cómo un atacante aprovecha las mismas copias.

## Antes de nada: guarda la copia que ya tienes

1. No toques **Hacer copia de seguridad** y no restaures el teléfono a los datos de fábrica.
2. Abre **Ajustes**, **Chats**, **Copia de seguridad de chats** y mira la fecha y la hora de la última copia.
3. Si la fecha es **anterior** a la eliminación, el mensaje puede estar ahí dentro. Suspende la copia automática: en Android la diaria se hace de noche.
4. Si la fecha es **posterior**, esa copia no te sirve. Pasa a las vías sin copia de seguridad.
5. ¿Acabas de eliminar hace unos segundos con «Eliminar para mí»? Toca **Deshacer**: tienes 5 segundos.

Revisa también los chats archivados, al principio de la lista. Un chat archivado desaparece de la vista pero no está eliminado: búscalo por nombre y sácalo del archivo.

## Recuperar un chat de WhatsApp eliminado con la copia de seguridad

La restauración no se inicia desde los ajustes: tienes que desinstalar y reinstalar la app. Sirve tanto para un mensaje como para un chat completo, porque la copia devuelve todo tal como estaba en ese momento.

Tiene un coste: **pierdes los mensajes recibidos después de la copia**. Antes de seguir, exporta los chats recientes que necesites, desde **Más**, **Exportar chat**. Obtienes un archivo de texto para leer, que WhatsApp no puede volver a importar.

### En Android con la copia de Google

1. Comprueba que la copia esté completa y que sea anterior a la eliminación.
2. Asegúrate de tener el mismo número y la misma cuenta de Google que se usaron para crearla.
3. Conecta el cargador y una red Wi-Fi.
4. Desinstala WhatsApp, reinstálalo desde Play Store y verifica el número.
5. Toca **Restaurar**. Si tocas **Omitir**, la siguiente copia sustituirá a la antigua.
6. Deja la app abierta hasta que aparezcan los chats. Las fotos y los vídeos llegan después, en segundo plano.

### ¿Cómo puedo recuperar mensajes eliminados de WhatsApp en mi iPhone?

Sí, si tienes una copia en iCloud anterior a la eliminación. Así se restaura:

1. En **Ajustes**, **tu nombre**, **iCloud**, **iCloud Drive**, comprueba que la sincronización esté activa y que WhatsApp esté encendido.
2. Desinstala WhatsApp y reinstálalo desde App Store.
3. Verifica el número y la cuenta de Apple.
4. Toca **Restaurar historial de chats** y no cierres la app hasta que veas las conversaciones.

Una copia hecha en Android no se restaura en iPhone, ni al revés. Para cambiar de sistema se usa la transferencia de chats.

### Cuando la restauración no funciona

- **No encuentra la copia**: casi siempre el número o la cuenta no son los correctos.
- **Pide una contraseña o una clave**: la copia está cifrada de extremo a extremo, es decir, solo es legible para ti. Sin contraseña, [passkey](/es/articulos/passkey/) (la clave de acceso guardada en el dispositivo) o clave de 64 dígitos no se abre. WhatsApp no puede enviarte una copia de ella.
- **La copia es antigua**: a partir de 120 días la restauración puede fallar. Google puede eliminar las copias sin actualizar desde hace cinco meses.
- **Se detiene por falta de espacio**: libera memoria sin borrar la copia y vuelve a intentarlo.

El procedimiento actualizado, con los mensajes de error, está en la [guía oficial de WhatsApp](https://faq.whatsapp.com/618575946635920).

## Cómo recuperar mensajes eliminados de WhatsApp sin copia de seguridad

Para recuperar mensajes eliminados de WhatsApp sin copia de seguridad, primero hay que aclarar qué significa «sin copia»: normalmente, sin copia en la nube. En Android, sin embargo, suele existir una copia en el teléfono, y los mensajes pueden estar también en otro sitio.

### Las copias locales de los días anteriores en Android

WhatsApp para Android guarda cada día una copia de la base de datos en la memoria del teléfono. Con un gestor de archivos la encuentras aquí:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

El archivo `msgstore.db.crypt14` o `msgstore.db.crypt15` es la copia más reciente. Junto a él puede haber archivos con una fecha en el nombre, como `msgstore-yyyy-mm-dd`: son las copias de los días anteriores. Es la diferencia más útil respecto a Google, que conserva solo la última copia de seguridad.

Cómo se usan:

1. **Copia enseguida toda la carpeta `WhatsApp` en un ordenador.** Es tu red de seguridad.
2. Elige el archivo con fecha anterior a la eliminación.
3. Si tienes la **clave de 64 dígitos**, ábrelo en el ordenador sin tocar el teléfono: el método está más abajo.
4. Si no tienes la clave, queda la restauración desde la app. Renombra el archivo elegido como el principal, por ejemplo `msgstore.db.crypt14`, manteniendo la misma terminación. Desvincula del teléfono la cuenta de Google, reinstala WhatsApp, vuelve a poner la carpeta en su sitio y busca **Restaurar**.

El punto 4 es un intento, no una garantía. Es un método conocido desde hace años, pero la guía actual de WhatsApp solo habla de copias en la nube y nosotros no lo hemos probado en un teléfono. No borres la copia de Google para que funcione, como sugieren algunas guías: podrías perder la única copia buena.

### En iPhone sin copia de seguridad de iCloud

iPhone no tiene una carpeta de copias diarias que se pueda explorar. Quedan tres vías: una copia de seguridad del teléfono hecha con Finder o iTunes en el ordenador, un iPhone antiguo que todavía no hayas restaurado o el chat de la otra persona.

### Teléfono antiguo, ordenador y otra persona

- **Teléfono antiguo**: si WhatsApp sigue instalado, no lo actualices ni lo restaures. Mira primero el chat.
- **WhatsApp Web y Escritorio**: no hacen copias de seguridad ni las restauran. La eliminación se propaga a los dispositivos vinculados **en línea**. Un ordenador que ha estado apagado puede conservar el mensaje: enciéndelo sin red y mira antes de conectarlo.
- **La otra persona**: si elegiste «Eliminar para mí», en su chat no cambia nada. Pídele que te reenvíe el mensaje o que exporte el chat. Es la vía más sencilla y casi nadie lo piensa.

## Mensajes de WhatsApp eliminados por el remitente: cómo leerlos

Cuando alguien elige «Eliminar para todos», en lugar del texto aparece «Este mensaje fue eliminado». Puede hacerlo hasta **dos días** después del envío. En Android tienes una posibilidad concreta: el texto ya había pasado por una notificación.

### El historial de notificaciones en Android

1. Abre **Ajustes**, **Notificaciones**, **Historial de notificaciones**. En los Samsung suele estar dentro de **Ajustes avanzados**.
2. Activa **Usar historial de notificaciones**.
3. A partir de ese momento encontrarás las notificaciones descartadas hace poco y las de las últimas 24 horas.

Los límites importan más que el truco:

- Tiene que estar **ya activo** cuando llega el mensaje. Si se activa después, empieza vacío.
- Si tenías el chat abierto o silenciado sin notificaciones, no hay nada que leer.
- Quedan pocas líneas de texto. Fotos, vídeos y audios no están.
- Algunos teléfonos no tienen esta opción.

### Leer mensajes eliminados en iPhone

En iPhone no existe un historial equivalente. Te quedan tres posibilidades:

- La **vista previa** de la notificación, mientras siga en el centro de notificaciones.
- Una **respuesta** que cite el mensaje.
- Una **copia de seguridad** hecha después de la llegada y antes de la eliminación: al restaurarla, sin embargo, pierdes todo lo que llegó después.

Una app instalada después no añade una cuarta vía: en iPhone los datos de WhatsApp están cerrados a las demás apps.

### Las respuestas que citan el mensaje

Si alguien respondió al mensaje antes de la eliminación, el recuadro de la cita puede conservar todavía el texto. Desplázate por el chat y mira las respuestas: funciona también en iPhone, en los grupos y con los mensajes temporales.

### Mensajes temporales: ¿se pueden recuperar?

Casi nunca. Los mensajes temporales desaparecen después de 24 horas, 7 días o 90 días para todos. Una copia creada antes del vencimiento los contiene, pero WhatsApp los elimina al restaurar. Pueden quedar en una notificación, en una cita o en un chat donde se hayan reenviado.

## He borrado WhatsApp por error: cómo restaurarlo

Desinstalar la app no elimina la cuenta. Reinstala WhatsApp desde la tienda oficial, verifica **el mismo número** y toca **Restaurar** cuando te lo proponga. Recuperas los chats hasta la última copia de seguridad.

Si no tenías copia de seguridad, los grupos y los contactos de la agenda vuelven, las conversaciones no. Antes de rendirte, mira si en el teléfono Android sigue la carpeta con las copias locales y si tienes un teléfono antiguo con los chats.

¿En cambio usaste **Eliminar cuenta** desde los ajustes? Es otra operación: borra también el perfil y la copia de seguridad, no solo el icono.

## Fotos, vídeos y audios de WhatsApp eliminados

Los archivos tienen una vida separada de los mensajes. Aunque el chat haya desaparecido, la foto puede seguir en el teléfono.

1. **Android**: abre `Android/media/com.whatsapp/WhatsApp/Media` con el gestor de archivos. Dentro están las carpetas de imágenes, vídeos, documentos y notas de voz. Los archivos no están cifrados.
2. **Galería**: busca el álbum de WhatsApp y la papelera de la galería.
3. **iPhone**: mira en la app Fotos. Si el guardado estaba activo, el archivo puede seguir ahí incluso después de «Eliminar para todos».
4. **Copia de seguridad**: la restauración devuelve los archivos multimedia. Los vídeos solo si tenías activada **Incluir vídeos**.

Si con «Eliminar para mí» quitaste una foto de tu chat, la otra persona sigue teniéndola.

## Abrir la copia de seguridad de WhatsApp en el ordenador

Aquí empieza la parte forense. Sirve para leer una copia sin reinstalar la app, comprobar si un mensaje existe de verdad antes de tocar el teléfono y trabajar en un encargo.

Hazlo **solo en tu teléfono o con un encargo por escrito** del propietario. Abrir los chats de otra persona, también los de pareja o familiares, es delito en la mayoría de los países. En España, el artículo 197 bis del Código Penal castiga a quien accede sin autorización a un sistema informático saltándose sus protecciones.

Los archivos que importan en Android:

| Archivo | Qué contiene | ¿Hace falta root? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Copia cifrada con la clave de 64 dígitos | No |
| `msgstore.db.crypt14` | Copia cifrada con una clave guardada por la app | No para copiarla, sí para la clave |
| `/data/data/com.whatsapp/databases/msgstore.db` | Base de datos activa, en claro | Sí |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Clave de los archivos crypt15 | Sí |

Root es el control completo del teléfono. Obtenerlo puede borrar datos: en un dispositivo con mensajes que conservar, no es el primer paso.

### Copiar archivos con adb

`adb` es la herramienta de Google para hablar con Android desde el ordenador. Activa **Depuración USB** en las opciones de desarrollador, conecta el cable y acepta la solicitud en la pantalla.

```bash
# Comprueba que el teléfono esté conectado y autorizado
adb devices
# Lista las copias locales con fecha y tamaño
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Copia la carpeta en el ordenador, conservando las fechas
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Calcula la huella de cada archivo, para demostrar que no cambia
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Fíjate en las fechas: necesitas la copia más reciente de las **anteriores** a la eliminación. Si `adb devices` devuelve `unauthorized`, desbloquea el teléfono y acepta el ordenador. Con WhatsApp Business el nombre del paquete es `com.whatsapp.w4b` y cambia la ruta.

### Descifrar un archivo crypt15 con la clave de 64 dígitos

`crypt15` es el formato de las copias con cifrado de extremo a extremo, también de las guardadas en el teléfono. La clave de 64 dígitos aparece cuando activas la protección. Si elegiste una **contraseña**, no abre el archivo: sirve solo para que los servidores de WhatsApp te devuelvan la clave.

La herramienta es [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), libre y escrita en Python:

```bash
# Crea un entorno aislado e instala las herramientas
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Muestra la versión de WhatsApp y las dos últimas cifras del número
wainfo msgstore.db.crypt15
# Descifra: en lugar de KEY_64_DIGITS escribe la clave sin espacios
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

La hemos probado con una base de datos inventada, cifrada con una clave de prueba. Con la clave correcta:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

La primera línea no es un error: el programa busca un archivo con ese nombre, no lo encuentra y usa las cifras. La base de datos obtenida era idéntica a la original. Con una clave equivocada:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

No te fíes de la palabra «corrupted»: en nuestra prueba el archivo estaba sano y la clave era la equivocada. Vuelve a comprobar primero las cifras.

Para un archivo `crypt14` el comando es el mismo, pero en lugar de las cifras va el archivo `key` tomado de la carpeta privada de la app, así que hace falta root. Sin clave no se descifra nada: quien promete lo contrario está vendiendo otra cosa.

### Leer los mensajes en msgstore.db

`msgstore.db` es una base de datos SQLite, es decir, un archivo único que se consulta con comandos de texto. Los mensajes están en la tabla `message`.

```bash
# Mensajes por orden de tiempo, con la fecha legible en UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Busca una palabra en todos los chats
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` vale 1 si el mensaje es tuyo. `message_type` indica el tipo: 0 texto, 1 imagen, 2 audio, 3 vídeo, **15 mensaje eliminado**. En nuestra prueba la fila de tipo 15 está, con hora y remitente, pero sin texto:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## Qué queda de un mensaje eliminado en la base de datos

Borrar una fila de una base de datos SQLite no siempre destruye los bytes. Depende de cómo esté configurada la app y de cuánto tiempo pase. Hay cuatro rastros que buscar, siempre **en una copia**.

### El texto citado en las respuestas

La tabla `message_quoted` conserva el texto del mensaje al que alguien respondió. Esta búsqueda muestra las citas de mensajes que ya no están:

```bash
# Citas cuyo mensaje original ha desaparecido
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

El mensaje 4 había sido eliminado, la respuesta 5 lo delató. Es el rastro que más dura, porque pertenece a un mensaje que sigue vivo.

### Los números que faltan

Cada mensaje recibe un número consecutivo. Un salto indica filas eliminadas, incluso cuando el texto ya no está:

```bash
# Intervalos de números que faltan en la tabla de mensajes
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

El hueco indica **que** algo se ha quitado, no qué ni de quién. Los mensajes temporales caducados también pueden dejarlos. En iPhone el mismo razonamiento vale para la columna `Z_PK` de la tabla `ZWAMESSAGE`, dentro de `ChatStorage.sqlite`.

### El archivo WAL

Junto a la base de datos activa está `msgstore.db-wal`, un registro donde SQLite escribe los cambios antes de incorporarlos al archivo principal. Hasta que se produce esa unión puede contener mensajes ya eliminados. En una prueba publicada por Belkasoft, empresa que fabrica herramientas forenses, en Android precisamente el WAL devolvió la mayoría de los mensajes eliminados. En iPhone no devolvió ninguno.

```bash
# Busca texto legible en el registro, sin abrir la base de datos
strings -n 8 msgstore.db-wal | less
```

Cuidado con el orden: copia juntos `msgstore.db` y `msgstore.db-wal`, y lee el registro **antes** de abrir la base de datos. En nuestra prueba bastó una lectura sencilla con `sqlite3` para hacer desaparecer el archivo WAL, y con él el mensaje. El WAL está en la carpeta privada de la app, así que hace falta root.

### El espacio libre

Las filas eliminadas pueden quedarse en el espacio libre del archivo hasta que otros datos las cubran. Hemos eliminado el mismo mensaje de tres formas y buscado el texto con `strings`:

| Cómo se elimina | ¿El texto sigue en el archivo? |
| --- | --- |
| `DELETE` con `secure_delete` desactivado | Sí |
| `DELETE` con `secure_delete` activado | No |
| `DELETE` seguido de `VACUUM` | No |

`secure_delete` es la opción que sobrescribe con ceros, `VACUUM` reconstruye el archivo. La prueba se refiere a SQLite en general, no demuestra cómo está configurado WhatsApp en tu teléfono. Una copia cifrada es una fotografía de la base de datos: ábrela y busca, pero no esperes milagros del espacio libre.

## Cómo un atacante lee los chats eliminados

Las mismas copias que te salvan son un objetivo. Quien elimina un chat y deja la copia de seguridad a la vista solo ha borrado lo que ve.

![Del teléfono desbloqueado a los chats eliminados](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IFRlbMOpZm9ubyB8IE9yZGVuYWRvciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBdXRvcml6YSBsYSBkZXB1cmFjacOzbiBVU0IgZGUgc3Ugb3JkZW5hZG9yJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgQ29waWEgbGFzIGNvcGlhcyBkZSBzZWd1cmlkYWQgZGUgbG9zIGTDrWFzIGFudGVyaW9yZXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQnVzY2EgZW4gbGFzIGZvdG9zIGxhIGNhcHR1cmEgZGUgbGEgY2xhdmUmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBPYnRpZW5lIGxhcyA2NCBjaWZyYXMmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDMgfCBEZXNjaWZyYSBsYSBjb3BpYSBhbnRlcmlvciBhIGxhIGVsaW1pbmFjacOzbiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1NTgiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzguNjQ2NSIgeT0iODkiIHdpZHRoPSIzMDQuMDQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBdXRvcml6YSBsYSBkZXB1cmFjacOzbiBVU0I8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kZSBzdSBvcmRlbmFkb3I8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijc3LjkzNjkiIHk9IjE4NSIgd2lkdGg9IjIyNS40NiIgaGVpZ2h0PSI4MSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIENvcGlhIGxhcyBjb3BpYXMgZGU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5zZWd1cmlkYWQgZGUgbG9zIGTDrWFzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+YW50ZXJpb3JlczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjgwIiB4Mj0iMTA1LjMzMyIgeTI9IjI4MCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMzQuNjAxOSIgeT0iMzA0IiB3aWR0aD0iMzEyLjEzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQnVzY2EgZW4gbGFzIGZvdG9zIGxhIGNhcHR1cmE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzQ5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kZSBsYSBjbGF2ZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM3NiIgeDI9IjI3NiIgeTI9IjM3NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNzIuNzM2NyIgeT0iNDAwIiB3aWR0aD0iMjM1Ljg2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gT2J0aWVuZSBsYXMgNjQgY2lmcmFzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0NDkiIHgyPSIxMDUuMzMzIiB5Mj0iNDQ5IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI2My4wNzM2IiB5PSI0NzMiIHdpZHRoPSI0MzMuODUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDk1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj41LiBEZXNjaWZyYSBsYSBjb3BpYSBhbnRlcmlvciBhIGxhIGVsaW1pbmFjacOzbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjUyMiIgeDI9IjQ1NC42NjciIHkyPSI1MjIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkF0YWNhbnRlPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5UZWzDqWZvbm88L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PcmRlbmFkb3I8L3RleHQ+Cjwvc3ZnPgo=)

Las vías que conviene incluir en una prueba autorizada:

| Vía | Qué hace falta | Qué obtiene |
| --- | --- | --- |
| Copias locales | Teléfono desbloqueado y clave | Chats como estaban en los días anteriores |
| Capturas de la clave | Acceso a la galería o a la nube de fotos | La clave: wa-crypt-tools la lee también desde una imagen |
| Cuenta de Google o Apple | Contraseña y segundo factor | La copia, más fácil de leer si no es de extremo a extremo |
| Acceso a notificaciones | Una app con ese permiso | El texto entrante, aunque después se elimine |
| Dispositivo vinculado | Un QR o un código aprobado | Los chats presentes y los mensajes nuevos |

El acceso a las notificaciones es el más subestimado. Una app que lo consigue recibe del sistema cada nueva notificación, no solo las de WhatsApp: también correos y códigos. Algunos spyware funcionan así, sin romper el cifrado. Si crees que alguien está dentro de tu cuenta ahora mismo, sigue la guía sobre [WhatsApp hackeado](/es/articulos/whatsapp-hackeado/).

### Cómo darse cuenta

- **Dispositivos vinculados**: abre la lista en WhatsApp y desconecta los que no reconozcas.
- **Acceso a notificaciones**: en los ajustes de Android busca las apps con ese permiso y quítaselo a las que no lo necesiten.
- **Depuración USB**: si está activada y no la usas, revoca las autorizaciones y desactívala.

```bash
# Apps que leen las notificaciones
adb shell settings get secure enabled_notification_listeners
# Apps instaladas por ti, con la tienda de procedencia
adb shell pm list packages -3 -i
```

En el primer resultado deberías reconocer cada nombre: reloj, coche, launcher. Un nombre desconocido hay que buscarlo. En el segundo, fíjate en las apps que no proceden de ninguna tienda.

## Apps para recuperar mensajes de WhatsApp eliminados: cuáles evitar

Una app instalada **después** de la eliminación no puede leer los datos privados de WhatsApp en un teléfono normal: Android mantiene separadas las apps. Esto es lo que hacen de verdad las que encuentras por ahí:

- **Apps que guardan las notificaciones**: funcionan solo con los mensajes posteriores a la instalación y leen todas las notificaciones. El historial de Android hace casi lo mismo sin entregar los chats a un desconocido.
- **Programas de ordenador de pago**: muchas veces muestran una vista previa y piden dinero por el resto. Antes de pagar, exige ver un mensaje **tuyo** que sepas que has eliminado.
- **Versiones modificadas de WhatsApp**: prometen que los mensajes no desaparezcan, pero confías la cuenta y los chats a un desconocido.
- **Servicios que piden solo un número de teléfono**: estafa. En 2026 ESET describió CallPhantom, 28 apps de Play Store con más de 7,3 millones de descargas. Prometían registros de llamadas, SMS y llamadas de WhatsApp de cualquier número: los datos eran inventados y aparecían tras el pago.

La regla es sencilla: quien pide el código de verificación, la clave de 64 dígitos o el acceso a tu cuenta de Google no está recuperando tus mensajes. Te los está quitando.

¿Ya pagaste? Cancela la suscripción desde Play Store, pide el reembolso y avisa al banco si diste la tarjeta fuera de la tienda. Después retira a la app los permisos y desinstálala.

### ¿Se pueden recuperar mensajes de WhatsApp eliminados gratis?

Sí, todos los métodos que funcionan son gratuitos: la restauración de la copia, el historial de notificaciones, las copias locales y el chat de la otra persona. También las herramientas para abrir la copia en el ordenador son libres.

Un programa de pago no tiene una puerta secreta. Lee las mismas copias y, si no existen, no encuentra nada. Desconfía de quien ofrece el escaneo gratis y cobra por ver el resultado.

## Cómo no perder los chats y mantenerlos a salvo

1. **Activa la copia de seguridad automática** diaria o semanal y revisa de vez en cuando la fecha.
2. **Activa la copia cifrada de extremo a extremo** en **Ajustes**, **Chats**, **Copia de seguridad de chats**. Vale también para las copias en el teléfono.
3. **Elige la clave de 64 dígitos** si quieres poder abrir las copias en el ordenador. Guárdala en un [gestor de contraseñas](/es/articulos/gestor-de-contrasenas/), nunca en una captura de pantalla.
4. **En iPhone** desactiva WhatsApp en la copia general de iCloud cuando actives la cifrada: la primera no tiene la protección de WhatsApp.
5. **Activa el historial de notificaciones**, si aceptas que quien desbloquea el teléfono pueda leerlo.
6. **Exporta los chats importantes**: trabajo, contratos, denuncias. El archivo se conserva aunque cambies de teléfono.
7. **Para borrar de verdad** una conversación, elimina el chat, haz después una copia nueva y recuerda las copias locales de los días anteriores. La otra persona conserva la suya.

## Preguntas frecuentes

### ¿Los mensajes eliminados de WhatsApp siempre se pueden recuperar?

No. Hace falta una copia creada antes de la eliminación. WhatsApp no puede recuperar por ti los mensajes eliminados, y una copia nueva sustituye a la antigua.

### ¿Existe una papelera de WhatsApp?

No, para los mensajes no existe. Solo tienes el botón **Deshacer** durante 5 segundos después de «Eliminar para mí». La papelera que citan algunas guías es la de la galería y se refiere a fotos y vídeos.

### ¿Se pueden recuperar mensajes eliminados hace tiempo?

Solo desde una copia de aquella época: un teléfono antiguo, una copia de seguridad en el ordenador o el archivo de un chat exportado. Google conserva solo la última copia de seguridad, así que después de meses de copias automáticas la útil ya ha sido sustituida.

### ¿Puedo recuperar mensajes eliminados desde otro teléfono?

Desde tu teléfono nuevo sí, si usas el mismo número y la misma cuenta de la copia. Desde el teléfono de otra persona no: hacen falta su consentimiento y sus credenciales, y con solo el número no se consigue nada.

## Fuentes
