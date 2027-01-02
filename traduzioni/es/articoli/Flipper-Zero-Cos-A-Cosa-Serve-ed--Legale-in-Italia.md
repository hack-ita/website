---
title: "Flipper Zero: qué es, para qué sirve y si es legal en España"
description: "Flipper Zero: para qué sirve, precio, alternativas y firmware. Guía práctica con tarjetas NFC y RFID, cancelas y BadUSB, y lo que es legal hacer en España."
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Flipper Zero
  - NFC
  - RFID
  - Sub-GHz
  - BadUSB
slug: flipper-zero
keyword: flipper zero
ai_label: translated
---
**El Flipper Zero es un dispositivo de bolsillo que lee, guarda y, en algunos casos, copia tarjetas de acceso, mandos a distancia y otras señales inalámbricas.** En España comprarlo es legal: lo que importa es para qué lo uses. Aquí tienes el precio, las alternativas y el firmware, luego las pruebas prácticas paso a paso y cómo defenderte.

## ¿Qué es el Flipper Zero?

Es un pequeño aparato con pantalla, botones y batería, fabricado por Flipper Devices. Dentro lleva las antenas y los chips que normalmente están en herramientas separadas. Lee una señal, la guarda y, cuando la tecnología lo permite, la repite en lugar del original.

No es una varita mágica: funciona bien con tecnologías antiguas o sin cifrado, y poco con las modernas. Buena parte de los vídeos virales muestra instalaciones viejas o escenas preparadas.

## ¿Para qué sirve el Flipper Zero y qué lleva dentro?

Sirve para entender y probar los objetos que se comunican a pocos metros. Quien trabaja en seguridad lo usa para enseñar a un cliente que una tarjeta de acceso se puede copiar o que un puerto USB acepta cualquier cosa.

| Parte | Con qué habla | Qué puedes hacer con ella |
| --- | --- | --- |
| Sub-GHz | Mandos de puertas de garaje y cancelas, sensores de radio | Escuchar, guardar, retransmitir donde esté permitido |
| NFC (13,56 MHz) | Tarjetas de acceso recientes, tarjetas de transporte, tags | Leer, guardar, emular |
| RFID (125 kHz) | Tarjetas y llaveros más antiguos | Leer, emular, copiar en una tarjeta virgen |
| Infrarrojos | TV, aires acondicionados, proyectores | Mando universal |
| iButton | Llaves de contacto de portones y cancelas | Leer, guardar, emular |
| USB y Bluetooth | Ordenadores | Hace de teclado y escribe comandos (BadUSB) |
| GPIO | Placas electrónicas y módulos externos | Conectar Wi-Fi, GPS o un circuito para estudiar |

También puede actuar como llave de seguridad U2F, es decir, como segundo paso para entrar en una cuenta web.

## ¿Es legal en España?

**Sí: comprarlo y tenerlo en el bolsillo es legal.** No existe una prohibición sobre el aparato. Lo que puede ser ilegal es el uso.

| Qué haces | ¿Se puede? |
| --- | --- |
| Lees una tarjeta, una puerta o un mando tuyo | Sí |
| Pruebas los sistemas de un cliente con autorización por escrito | Sí, dentro de los límites que figuren en ella |
| Copias la tarjeta de la oficina sin permiso de la empresa | No, aunque la tarjeta la tengas tú en el bolsillo |
| Abres una puerta o una cancela que no es tuya | No: puede ser delito |
| Transmites en frecuencias no permitidas o interfieres una comunicación | No |

Cada país decide qué frecuencias puedes usar. El firmware oficial bloquea por sí solo las prohibidas en tu zona. Un firmware que quita ese bloqueo no cambia la ley: responde quien transmite. Antes de un viaje, revisa las normas del país: en Brasil, por ejemplo, el aparato fue confiscado en la aduana.

#### España: dónde está el límite

Comprarlo y tenerlo es legal. Entrar en un sistema ajeno sin permiso es un delito. Hay además una prohibición clara sobre los **inhibidores de frecuencia**: desde el 29 de junio de 2022, en España no se pueden importar, vender, tener ni usar, como recuerda el [Ministerio para la Transformación Digital](https://digital.gob.es/telecomunicaciones-infraestructuras-digitales/areas-interes/equipos-telecomunicacion/inhibidores-frecuencia). Por eso los módulos vendidos para interferir el Bluetooth o el Wi-Fi están prohibidos incluso si solo los tienes en casa.

## Precio del Flipper Zero y dónde comprarlo

En la tienda oficial, el precio es de **169 dólares más el envío**. Puede cambiar según el país y la fecha. En Europa también lo venden distribuidores como Lab401. Añade una microSD, porque en la caja no viene.

- **Amazon**: aquí el Flipper Zero suele venderlo un tercero, no Flipper Devices. Revisa quién envía y cuánto más cuesta.
- **AliExpress y Temu**: un precio muy bajo casi siempre es un **clon**, o solo una funda o un accesorio.
- **De segunda mano**: un Flipper Zero de segunda mano cuesta menos, pero pide que te muestren la lectura de un tag y una actualización completa, de principio a fin. Luego reinstala tú el firmware oficial: no sabes qué lleva instalado.

## Alternativas al Flipper Zero

La elección depende de lo que quieras hacer, no de cuál sea más barato:

| Dispositivo | Mejor que el Flipper para | Peor para |
| --- | --- | --- |
| LilyGO T-Embed CC1101 con firmware Bruce | Wi-Fi ya incluido, además de Sub-GHz y NFC | Menos inmediato: el firmware lo instalas y lo actualizas tú |
| Proxmark3 | Tarjetas: llega mucho más a fondo en RFID y NFC | No hace otra cosa y exige estudio |
| HackRF One | Radio: recibe y transmite de 1 MHz a 6 GHz y muestra el espectro | Coste, tamaño y conocimientos |
| Smartphone con NFC | Leer los tags más comunes, gratis | Nada de 125 kHz ni de Sub-GHz |

Para aprender un poco de todo, el Flipper sigue siendo lo más sencillo. Si solo te interesan las tarjetas, empieza por el Proxmark3.

### Flipper Zero 2 y Flipper One: ¿son lo mismo?

No. No consta que se haya anunciado un **Flipper Zero 2**. El **Flipper One**, presentado el 21 de mayo de 2026 y financiado en Kickstarter en noviembre, es un ordenador Linux de bolsillo. Trabaja con redes, Wi-Fi y 5G, no con tarjetas de acceso ni mandos: es un producto distinto, no el sucesor. Si necesitas NFC, RFID y Sub-GHz, no tiene sentido esperarlo.

## Primer arranque: microSD y actualización

1. **Inserta la microSD.** Sin ella, muchas apps no pueden guardar nada.
2. **Conecta el Flipper** al teléfono con Flipper Mobile App, o al ordenador con qFlipper.
3. **Instala la versión Release**, la estable. Las versiones Dev y Release Candidate son para quien hace pruebas.
4. **Revisa la zona.** La actualización reconoce el país y desbloquea las frecuencias permitidas allí.
5. **Prueba con algo tuyo**, por ejemplo la tarjeta del autobús con la app NFC.

Si la app Sub-GHz dice que hace falta una actualización, te has saltado el tercer paso.

## Cómo se usa el Flipper Zero: las pruebas prácticas

Las pruebas que siguen valen para objetos tuyos o para un pentest autorizado. Los nombres de los menús están en inglés, como en la pantalla.

### Copiar una tarjeta RFID de 125 kHz

Son las tarjetas más fáciles: transmiten un número fijo, sin contraseña, a cualquiera que se acerque. Muchas oficinas y gimnasios todavía los usan.

1. Abre **125 kHz RFID**, elige **Read** y apoya la tarjeta en la parte trasera.
2. Pulsa **More**, luego **Save**, y ponle un nombre.
3. Desde **Saved** elige **Emulate** para usar el Flipper como tarjeta.
4. Para hacer una copia física, elige **Write** y apoya una tarjeta virgen **T5577**.

Si no lee nada, la tarjeta probablemente es NFC. Si el Flipper muestra `Successfully written` pero la puerta no se abre, revisa la tarjeta de destino: el mensaje también puede salir con una de solo lectura que ya contiene los mismos datos.

### Leer una tarjeta NFC y encontrar las claves MIFARE Classic

Una **MIFARE Classic** se divide en sectores, cada uno cerrado con dos claves. El Flipper prueba primero una lista de claves conocidas. Si algunos sectores siguen cerrados, aprovecha un punto débil del cifrado Crypto-1: se hace pasar por la tarjeta, recoge las respuestas del lector y de ahí saca la clave. El ataque se llama **MFKey32**.

![Cómo se obtiene la clave de una tarjeta MIFARE Classic](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM2NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBMZWN0b3IgZGUgbGEgcHVlcnRhJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNlIHByZXNlbnRhIGNvbW8gbGEgdGFyamV0YSZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IFJlc3BvbmRlIGNvbiBuw7ptZXJvcyBsaWdhZG9zIGEgbGEgY2xhdmUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgVnVlbHZlIGNvbiBsYSBjbGF2ZSBjYWxjdWxhZGEgeSBsYSBjb3BpYSBkZSBsYSB0YXJqZXRhJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM2NiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjM1NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjM1NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjEyOS4zMjgiIHk9Ijg5IiB3aWR0aD0iMzAxLjM0NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU2UgcHJlc2VudGEgY29tbyBsYSB0YXJqZXRhPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijk0LjQ2NzQiIHk9IjE2MiIgd2lkdGg9IjM3MS4wNjUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIFJlc3BvbmRlIGNvbiBuw7ptZXJvcyBsaWdhZG9zIGEgbGE8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmNsYXZlPC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMzQiIHgyPSIxNTAiIHkyPSIyMzQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9Ijc0LjYyOTYiIHk9IjI1OCIgd2lkdGg9IjQxMC43NDEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFZ1ZWx2ZSBjb24gbGEgY2xhdmUgY2FsY3VsYWRhIHkgbGEgY29waWE8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmRlIGxhIHRhcmpldGE8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjMzMCIgeDI9IjQxMCIgeTI9IjMzMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkZsaXBwZXIgWmVybzwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkxlY3RvciBkZSBsYSBwdWVydGE8L3RleHQ+Cjwvc3ZnPgo=)

1. Lee la tarjeta con **NFC**, luego **Read**, y guárdala.
2. Abre la tarjeta guardada y elige **Extract MF Keys**.
3. Acerca el Flipper al lector varias veces, hasta reunir 10 respuestas.
4. Calcula las claves con **Mfkey32** en la app del teléfono, o con la app MFKey del Flipper, que tarda algunos minutos.
5. Vuelve a leer la tarjeta: con las claves nuevas se abren más sectores.

¿No tienes acceso al lector? En algunas tarjetas también funciona el ataque solo con la tarjeta: tras **Read**, elige **More** y **Crack nonces in MFKey32**. Para una copia física hace falta una **magic card**, una tarjeta especial cuyo número de serie se puede cambiar, escrita con la app NFC Magic.

**Hasta dónde llega.** Las tarjetas con cifrado moderno, como las MIFARE DESFire bien configuradas, no se abren así. De una tarjeta de crédito el Flipper lee algunos datos, pero no crea una tarjeta que pague.

### Puertas y mandos a distancia: Sub-GHz

Primera pregunta: ¿el código es fijo o cambia? Con código fijo la copia funciona. Con el **rolling code**, que cambia en cada pulsación, no.

1. Abre **Sub-GHz**, luego **Frequency Analyzer**, y mantén pulsado el mando cerca del Flipper para leer la frecuencia.
2. Vuelve atrás, elige **Read** y pulsa de nuevo el mando.
3. Mira el protocolo. Si el menú te deja guardarlo, es estático: **Save** y después **Send** frente a la puerta.
4. Si el protocolo es desconocido, usa **Read RAW**, que registra la señal tal cual, como una grabadora.

En Europa el Flipper transmite solo entre `433.05 - 434.79` MHz y `868.15 - 868.55` MHz. Si aparece `Transmission is blocked`, no es una avería: esa frecuencia aquí está prohibida.

> No registres con Read RAW el mando de tu coche. El mando puede perder la sincronía y dejar de funcionar: la documentación oficial explica cómo arreglarlo, y a veces hace falta el concesionario.

### BadUSB: el Flipper que escribe por sí solo en el ordenador

Conectado por USB, el Flipper se presenta como un teclado. El ordenador se fía de los teclados, así que acepta todo lo que escriba. Los comandos van en un archivo de texto escrito en **DuckyScript**. Este es inofensivo y muestra el problema a un cliente:

```text
REM Prueba inofensiva: abre el Bloc de notas y escribe una línea
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` pulsa Windows y R a la vez, `DELAY` espera en milisegundos, `STRINGLN` escribe y pulsa Intro. En una prueba autorizada, el paso siguiente es recoger una evidencia, por ejemplo usuario y permisos:

```text
REM Guarda en el PC quién es el usuario y qué permisos tiene
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Guarda el archivo como `.txt` y cópialo en la carpeta `badusb` de la microSD con qFlipper.
2. Cierra qFlipper; si no, el puerto estará ocupado.
3. En el Flipper abre **Bad USB**, elige el archivo y, con el botón izquierdo, la disposición de teclado (layout) del ordenador objetivo. Con una equivocada, los símbolos salen distintos.
4. Conecta el cable y pulsa **Run**.

Funciona solo con la pantalla desbloqueada, y quien está delante ve cómo se abren las ventanas. Es una técnica parecida a la de un keylogger hardware: la defensa empieza por quien puede tocar el ordenador.

### Wi-Fi con la placa ESP32 y Marauder

El Flipper **no tiene Wi-Fi**. Hace falta una placa externa con chip ESP32, conectada a los pines de arriba, y el firmware **Marauder**. En tu propia red puedes ver los puntos de acceso, elegir uno y comprobar si aguanta una desconexión forzada:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` busca las redes, `list -a` las lista con un número, `select -a 0` elige la primera. `attack -t deauth` desconecta los dispositivos y molesta a cualquiera que use esa red: nunca en redes ajenas. Para trabajar con la contraseña conviene un ordenador con [Kali Linux](/es/articulos/kali-linux/) y una tarjeta Wi-Fi compatible.

### ¿Puede el Flipper Zero hacer de jammer?

Un **jammer** cubre las comunicaciones con ruido. El firmware oficial no tiene esta función. Existen módulos y apps de terceros, pero interferir el Bluetooth, las alarmas o los teléfonos está prohibido, incluso de broma. Quien tenga una alarma inalámbrica puede protegerse con un modelo que avisa por sí solo de la interferencia de radio.

### Controlar el Flipper desde el ordenador

También hay una línea de comandos. La forma más sencilla es la web `lab.flipper.net` con Chrome, en el apartado CLI. Desde Linux:

```bash
# Encuentra el Flipper entre los puertos serie
ls /dev/serial/by-id/

# Conéctate
screen /dev/ttyACM0
```

Escribe `help` para ver la lista de comandos. Los pines sirven también para hablar con una placa electrónica: el paso siguiente es JTAG, el puerto de depuración de los chips.

## Firmware del Flipper Zero: oficial, Momentum, Unleashed o RogueMaster

El **firmware** es el sistema operativo del Flipper. Para empezar, quédate con el oficial. Los demás nacen de él y añaden funciones:

| Firmware | Qué añade | Para quién |
| --- | --- | --- |
| Oficial | Estabilidad y límites de radio de tu país | Quien empieza y quien trabaja con clientes |
| Momentum | Aspecto y menús personalizables, muchas apps. Es la continuación del antiguo Xtreme | Quien lo usa a diario |
| Unleashed | Bloqueos de zona quitados, más protocolos, guardado de muchos rolling code | Quien sabe qué frecuencias puede usar |
| RogueMaster | La colección más amplia de apps y animaciones | Quien quiere probarlo todo |

Unleashed avisa de que ampliar las frecuencias puede dañar el hardware. Para volver atrás, conecta el Flipper a qFlipper y reinstala la versión oficial: los datos de la microSD se conservan.

### Apps para el Flipper Zero y archivos listos

Las apps se instalan desde el catálogo dentro de Flipper Mobile App, o desde `lab.flipper.net` con el Flipper conectado. Mandos de infrarrojos, scripts BadUSB y animaciones están reunidos en proyectos públicos en GitHub. Antes de ejecutar un script escrito por otros, ábrelo y léelo: es un archivo de texto, y escribirá en tu ordenador cualquier cosa que contenga.

## Lo que no puede hacer

- **Abrir coches modernos.** El rolling code hace inútil copiar una señal ya usada.
- **Clonar tarjetas de crédito** que funcionan en las tiendas.
- **Entrar en un smartphone.** Las notificaciones en ráfaga por Bluetooth molestan, pero no abren el teléfono, y iOS y Android las tienen en gran parte bloqueadas.
- **Averiguar la contraseña del Wi-Fi** por sí solo.
- **Abrir cualquier puerta.** Depende de la tarjeta, y con las de cifrado moderno no pasa de ahí.

## Cómo defenderte del Flipper Zero

El Flipper no crea los problemas: muestra los que ya existen. Empieza por lo que usas de verdad:

| Lo que usas | El riesgo | Qué hacer |
| --- | --- | --- |
| Tarjeta de 125 kHz | Se copia en segundos | Sustitúyela, no hay forma de arreglarla |
| MIFARE Classic | Las claves se pueden obtener | Pasa a tarjetas con cifrado moderno y claves propias, no las de fábrica |
| Lector que solo comprueba el número de la tarjeta | Basta con copiar el número | Activa la verificación cifrada en el lector: no basta con que la tarjeta la admita |
| Cancela con código fijo | Se graba y se repite | Receptor y mandos con rolling code |
| Ordenador con USB abiertos | Comandos escritos por un falso teclado | Bloquea la pantalla al levantarte y autoriza solo periféricos conocidos |

En la empresa añade un control que cuesta poco: busca en los registros de acceso la misma tarjeta usada en dos sitios demasiado lejanos o a horas raras. Es la señal típica de una copia.

## Preguntas frecuentes sobre el Flipper Zero

### ¿El Flipper Zero puede abrir una cancela?

Sí, si el mando usa un código fijo y la frecuencia está permitida. Con rolling code, la simple copia no funciona.

### ¿El Flipper Zero puede copiar una tarjeta de crédito?

No. Lee algunos datos expuestos por el contactless, pero la copia no puede pagar.

### ¿Merece la pena comprar el Flipper Zero?

Sí, merece la pena comprar el Flipper Zero si quieres aprender cómo funcionan las tarjetas de acceso, los mandos y las radios con un solo aparato, o si haces pruebas de seguridad física. No, si esperas abrir cualquier puerta o si te interesa sobre todo el Wi-Fi: al cabo de una semana acaba en el cajón.

### ¿Se puede llevar el Flipper Zero en el avión?

Por lo general sí, en el equipaje de mano, porque tiene batería de litio. Ninguna norma de la TSA, la agencia de seguridad de los aeropuertos estadounidenses, lo menciona. Pero el personal decide caso por caso: en septiembre de 2023, en el aeropuerto de Gatwick, a un pasajero se lo quitaron y lo entregaron a la policía. Viaja con el dispositivo apagado y comprueba que esté permitido en el país de llegada.

### ¿Se puede rastrear un Flipper Zero?

Por sí solo no revela quién eres: no tiene tarjeta SIM y una señal copiada no lleva tu nombre. Las huellas quedan alrededor: el registro de accesos muestra la tarjeta y la hora, las cámaras muestran quién estaba allí, y una transmisión de radio se puede localizar mientras está en curso.

### ¿Hace falta saber programar?

No para leer tarjetas, mandos e infrarrojos. Hace falta algo de práctica para BadUSB, la línea de comandos y las placas externas.

### ¿Cuál es el mejor firmware para el Flipper Zero?

El oficial para empezar, y Momentum si quieres más apps y personalización.

### ¿Qué microSD necesito?

Una tarjeta normal de marca, clase 10. Cómprala aparte, porque en el paquete no viene.

## Fuentes

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
