---
title: "Hashcat: cómo usarlo para crackear hashes, con ejemplos"
description: "Cómo usar Hashcat en Kali y Windows: tipos de hash, diccionario, reglas y máscaras, con ejemplos de NTLM, Kerberos, Wi-Fi, ZIP y Office. Prueba real y defensa."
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
Hashcat recupera una contraseña a partir de su hash: calcula la huella de millones de contraseñas candidatas y la compara con la que has capturado, hasta encontrar la correcta. No invierte el hash (la huella irreversible con la que se guarda una contraseña): la adivina probando. Funciona en Linux, Windows y macOS, con tarjeta gráfica o solo con el procesador, y es la herramienta con la que, en una prueba autorizada, conviertes un hash sacado de una base de datos, de Windows o del Wi-Fi en una contraseña en claro. Antes necesitas el hash que quieres crackear y una lista de palabras como rockyou.

## Descargar Hashcat, instalarlo y comprobar la tarjeta gráfica

En Kali, Debian y Ubuntu lo instalas desde los paquetes. En Windows descargas el archivo de binarios desde la página oficial, lo descomprimes y ejecutas `hashcat.exe` desde el Símbolo del sistema dentro de esa carpeta. En los Mac no hace falta nada más.

```bash
# Instalación en Kali, Debian y Ubuntu
sudo apt install hashcat
```

Para ir rápido necesitas el driver adecuado para tu tarjeta: NVIDIA necesita el driver de NVIDIA y el CUDA Toolkit; AMD, en Linux ROCm, y en Windows Adrenalin Edition y HIP SDK; Intel, el Compute Runtime; si solo usas el procesador, Intel CPU Runtime o PoCL. Sin driver, Hashcat funciona solo con el procesador, mucho más lento.

```bash
# Versión y tarjetas reconocidas
hashcat --version
hashcat -I
```

`hashcat -I` muestra las tarjetas que ve Hashcat. Si aparece tu GPU, estás listo. Si da `No devices found`, falta el driver: reinstálalo y reinicia. La versión actual es la 8.1.0, del 30 de noviembre de 2026.

```bash
# Velocidad para un solo tipo de hash, aquí NTLM
hashcat -b -m 1000
```

El benchmark (`-b`) mide cuántos hashes por segundo prueba tu tarjeta para un tipo concreto. Es el caso ideal: en la práctica la velocidad depende del número de hashes y del tipo de ataque. Si la tarjeta se calienta, baja el ritmo; a 90 grados, Hashcat se para solo.

## Ejemplos de Hashcat: cómo escribir un comando con -m y -a

Cada comando sigue siempre el mismo orden: con `-m` eliges el tipo de hash, con `-a` el tipo de ataque, luego indicas el archivo con los hashes y, al final, la lista de palabras o la máscara. El `-m` incorrecto es el error más común: Hashcat no carga el hash o nunca encuentra la contraseña.

- `-a 0` diccionario: prueba una lista de palabras, una por una
- `-a 1` combinación: une las palabras de dos listas
- `-a 3` máscara o fuerza bruta: prueba todas las combinaciones de un patrón
- `-a 6` palabra más máscara: añade caracteres al final de cada palabra
- `-a 7` máscara más palabra: añade caracteres delante

Algunas opciones útiles: `--show` vuelve a mostrar las contraseñas ya encontradas, `--left` los hashes que aún no se han resuelto, `-o` guarda el resultado en un archivo, `-O` usa los kernels optimizados (más rápidos, pero limitados a contraseñas cortas), `-w` ajusta cuánta carga le pone a la tarjeta. `--session` pone un nombre al trabajo para que puedas pararlo y retomarlo.

```bash
# Trabajo largo con nombre, luego retomado
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Pulsa `q` para parar y guardar el estado; después, `--restore` retoma exactamente desde donde se quedó. Es útil en las campañas largas.

## Modos de Hashcat según el hash: los -m más frecuentes

No hay forma segura de reconocer un hash mirándolo: el tipo se deduce de dónde viene. Un MD5 y un NTLM tienen ambos 32 caracteres hexadecimales y se parecen. Esta es la lista de los tipos que más te encuentras en una prueba, con su número de `-m`.

| Tipo | -m | Dónde lo encuentras |
| --- | --- | --- |
| MD5 | 0 | Bases de datos web antiguas |
| SHA1 | 100 | Git, sistemas antiguos |
| SHA2-256 | 1400 | Archivos descargados, apps web |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Captura en red, Responder |
| sha512crypt ($6$) | 1800 | Archivos shadow de Linux |
| yescrypt ($y$) | 36100 | Archivos shadow recientes de Debian, Ubuntu y Kali, desde Hashcat 8 |
| bcrypt ($2) | 3200 | Apps web recientes |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA y WPA2 | 22000 | Handshake Wi-Fi |
| 7-Zip | 11600 | Archivos 7z |
| Office 2013 | 9600 | Documentos protegidos |
| ZIP (WinZip AES) | 13600 | Archivos zip protegidos |
| PDF 1.4-1.6 | 10500 | Documentos PDF con contraseña |
| KeePass | 13400 | Archivo de contraseñas |
| DCC2 | 2100 | Cuentas de dominio guardadas en Windows |

Si eliges mal el tipo, Hashcat devuelve `Token length exception` o `No hashes loaded`. Un hash NTLM, por ejemplo, tiene que tener 32 caracteres hexadecimales, sin espacios ni prefijos delante.

> Nuestra prueba, con Hashcat 6.2.6: con un hash de 32 caracteres, el comando `hashcat --identify hash.txt` mostró 11 tipos posibles, entre ellos MD4, MD5 y NTLM. `--identify` reduce el abanico, pero la elección final la haces tú sabiendo de dónde viene el hash.

## Ataque de diccionario: lo primero que hay que probar

El ataque de diccionario (`-a 0`) prueba cada palabra de una lista. Es rápido y pilla las contraseñas débiles o reutilizadas, así que siempre se empieza por aquí antes de la fuerza bruta. La lista clásica es rockyou: 14,3 millones de contraseñas reales filtradas en el pasado.

```bash
# En Kali rockyou va comprimida: hay que extraerla una vez
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Busca la contraseña de un hash MD5 con rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Cuando encuentra algo, Hashcat marca el estado como crackeado y muestra el hash seguido de la contraseña tras los dos puntos. Si en cambio agota la lista sin encontrar todo, te hace falta una lista más grande, una máscara o unas reglas. Además de rockyou, sirven las colecciones de SecLists y CrackStation.

En nuestra prueba (Hashcat 6.2.6, solo con el procesador), con una lista de ocho palabras la palabra `password` cayó enseguida. Las demás necesitaron reglas e híbridos, que verás más abajo. Si prefieres la CPU o necesitas un formato poco común, tienes la alternativa clásica John the Ripper, que reconoce el formato por sí solo.

```bash
# Contraseñas ya encontradas y hashes aún abiertos
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat guarda en un archivo llamado potfile las contraseñas ya encontradas. Si vuelves a lanzar el mismo comando, salta los hashes ya conocidos, y los puedes volver a ver con `--show`.

## Reglas: de una palabra a decenas de variantes

Una regla transforma cada palabra de la lista al vuelo: `password` se convierte en `Password`, `PASSWORD`, `password123`, `Password!`. Así cubres las variantes que la gente construye de verdad, sin alargar la lista. Es el paso correcto cuando el diccionario sin más falla.

- `c` fuerza la mayúscula inicial, `u` lo convierte todo en mayúsculas
- `$1` añade un 1 al final de la palabra, `^1` lo antepone al principio
- `r` escribe la palabra al revés, `d` la duplica, `:` no la modifica

```bash
# Lista de palabras más reglas ya preparadas
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Las reglas ya preparadas están en `/usr/share/hashcat/rules`. La colección corta ahora se llama `best66.rule`; en la 6.2.6 era `best64.rule`. Una colección pequeña multiplica la lista unas decenas de veces; las grandes (`dive.rule`) la multiplican por miles, pero van más lentas.

```bash
# Una regla propia: mayúscula inicial, año y signo de exclamación
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Mira lo que produce una regla, sin atacar nada
hashcat --stdout -r year.rule words.txt
```

`--stdout` imprime las palabras transformadas en lugar de atacar: sirve para comprobar que la regla hace lo que crees antes de lanzarla en serio.

> En nuestra prueba, con la regla best64 de 77 transformaciones cayó `admin123`; con una regla propia (mayúscula, año y `!`) cayeron `Summer2026!` y `Juventus1`. Cinco contraseñas de seis con apenas ocho palabras de partida. La sexta, `k9$Tz!q7Lw2`, aleatoria de 11 caracteres, resistió: ninguna lista ni ninguna regla la produce.

## Máscara y fuerza bruta: probar los patrones

Cuando fallan las listas, el ataque con máscara (`-a 3`) prueba todas las combinaciones de un patrón que defines tú. Cada posición tiene un marcador: `?l` minúsculas, `?u` mayúsculas, `?d` dígitos, `?s` símbolos, `?a` todo, `?h` dígitos hexadecimales. Una letra escrita tal cual queda fija.

```bash
# Una mayúscula, cinco minúsculas y dos dígitos
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Describir bien el patrón recorta los tiempos de forma enorme. Ejemplo oficial con la contraseña `Julia1984`: por fuerza bruta pura, con mayúsculas, minúsculas y dígitos de 9 caracteres son 62 elevado a 9 combinaciones, más de 4 años a 100 millones por segundo. Con la máscara adecuada (una letra, cuatro minúsculas, cuatro dígitos) pasan a ser 40 minutos.

```bash
# De 6 a 8 caracteres, minúsculas y dígitos
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Con `-1` defines un grupo propio (aquí, minúsculas más dígitos) y lo llamas con `?1`. `--increment` prueba primero las longitudes cortas y luego va alargando: sirve cuando no sabes cuántos caracteres tiene la contraseña. Cuantos más caracteres y símbolos añadas, más rápido crece el tiempo: una contraseña aleatoria y larga queda fuera de alcance.

## Ataques híbridos: palabra más números

Muchas contraseñas de empresa son una palabra común más unos dígitos o un símbolo al final, para cumplir la política de contraseñas. El ataque híbrido une lista y máscara: `-a 6` añade los caracteres después de la palabra, `-a 7` antes.

```bash
# Cada palabra de la lista seguida de dos dígitos
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

Este comando toma cada palabra y le añade al final todas las parejas de dígitos, de `00` a `99`. Con `-a 7` y `?s?d` delante, en cambio, obtienes un símbolo y un dígito antes de la palabra. En nuestra prueba, el híbrido `-a 6` con dos dígitos dio con `azienda26`, que ninguna lista contenía.

## Crackear hashes NTLM y NetNTLMv2 de Windows

En una prueba sobre Active Directory te encuentras con dos hashes que se parecen en el nombre pero son cosas distintas. El NTLM (`-m 1000`) es la huella estática de la contraseña en Windows, muy rápida de probar. El NetNTLMv2 (`-m 5600`) es una respuesta challenge-response (un intercambio de autenticación que cambia cada vez), y es más lenta de crackear.

```bash
# Hash NTLM con una lista
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# Hash NetNTLMv2 capturado en red
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

La diferencia importa también después: con un hash NTLM puedes entrar sin ni siquiera encontrar la contraseña (Pass-the-Hash, es decir, reutilizar el hash como si fuera la contraseña). Con un NetNTLMv2 no: o lo crackeas, o lo reenvías con un relay. El hash NetNTLMv2 se captura en red con Responder, que recoge los hashes NTLM en Linux, y la técnica completa la encuentras en la página sobre NTLM, Pass-the-Hash y relay en Active Directory.

## Hashes Kerberos: Kerberoasting y AS-REP Roasting

Dos ataques sobre Active Directory te dan hashes Kerberos para crackear sin conexión. El Kerberoasting pide los tickets de los servicios y produce hashes `-m 13100` (RC4). El AS-REP Roasting ataca a los usuarios sin preautenticación y produce hashes `-m 18200`. Los extraes con [Impacket, el conjunto de herramientas en Python para SMB, Kerberos y AD](https://github.com/fortra/impacket).

![Kerberoasting, desde el ticket hasta la contraseña](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgQ29udHJvbGFkb3IgZGUgZG9taW5pbyB8IEhhc2hjYXQmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU29saWNpdHVkIGRlbCB0aWNrZXQgZGUgdW4gc2VydmljaW8mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVGlja2V0IGNpZnJhZG8gY29uIGxhIGNvbnRyYXNlw7FhIGRlbCBzZXJ2aWNpbyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBIYXNoIGVuIHRncy50eHQmcXVvdDssICZxdW90OzMgJmd0OyAxIHwgQ29udHJhc2XDsWEgZW5jb250cmFkYSwgc2luIG3DoXMgY29udGFjdG8gY29uIGxhIHJlZCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0ODciIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTUuNzg3OSIgeT0iMTE0IiB3aWR0aD0iMjY5Ljc1OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNvbGljaXR1ZCBkZWwgdGlja2V0IGRlIHVuPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c2VydmljaW88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjY5LjY1NTEiIHk9IjIxMCIgd2lkdGg9IjI0Mi4wMjMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUaWNrZXQgY2lmcmFkbyBjb24gbGE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jb250cmFzZcOxYSBkZWwgc2VydmljaW88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjEwNS4zMzMiIHkyPSIyODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE4OS40MTkiIHk9IjMwNiIgd2lkdGg9IjE4MS4xNjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggZW4gdGdzLnR4dDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1NSIgeDI9IjQ1NC42NjciIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ4LjA1MDgiIHk9IjM3OSIgd2lkdGg9IjQ2My44OTgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbnRyYXNlw7FhIGVuY29udHJhZGEsIHNpbiBtw6FzIGNvbnRhY3RvIGNvbjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+bGEgcmVkPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUxIiB4Mj0iMTA1LjMzMyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkthbGk8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbnRyb2xhZG9yPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+ZGUgZG9taW5pbzwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5IYXNoY2F0PC90ZXh0Pgo8L3N2Zz4K)

```bash
# Kerberoasting: tickets de los servicios, luego la búsqueda de la contraseña
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: usuarios sin preautenticación
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Ojo con el tipo de cifrado (encryption type). Si el dominio ha desactivado RC4 y usa AES, el `-m` cambia: para el TGS-REP AES256 es `19700`, para el AS-REP AES256 es `32200`, desde Hashcat 7. Revisa siempre el prefijo del hash (`$krb5tgs` o `$krb5asrep`) y el etype antes de lanzarlo; si no, Hashcat nunca encontrará una coincidencia. Los procedimientos completos están en las páginas sobre Kerberoasting, del SPN al Domain Admin y AS-REP Roasting sin credenciales.

## Hashes de Linux y handshake Wi-Fi

Los hashes de Linux salen del archivo shadow y llevan el nombre de usuario delante: `--username` lo salta. El tipo sha512crypt (que empieza por `$6$`) es `-m 1800`, lento por diseño. En los sistemas recientes el hash empieza por `$y$`: es yescrypt, todavía más lento, y necesita Hashcat 8 con `-m 36100`.

```bash
# Hash del archivo shadow, con el nombre de usuario delante
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Para el Wi-Fi WPA y WPA2 el tipo es `-m 22000`. La captura hay que convertirla antes en hash con `hcxpcapngtool`, que viene en el paquete hcxtools. La contraseña WPA va de 8 a 63 caracteres, así que la fuerza bruta pura rara vez es viable: cuentan las listas dirigidas.

```bash
# De la captura al hash, luego la búsqueda de la contraseña
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Crackear ZIP, PDF, Office y KeePass

Un archivo protegido no se pasa directamente a Hashcat: primero se extrae su hash y luego se busca la contraseña. Las herramientas que lo extraen vienen con John the Ripper, que ya está en Kali.

```bash
# Extrae el hash del archivo protegido
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Documento Office 2013, con el nombre del archivo delante del hash
hashcat -m 9600 --username office.txt rockyou.txt
```

El resultado empieza con el nombre del archivo y dos puntos: `--username` omite esa parte. El número de `-m` cambia según la versión del formato, así que compara el principio del hash con los ejemplos oficiales. En los ZIP antiguos el formato es PKZIP (`-m 17200` y similares); en los que usan AES es `-m 13600`.

## Usar las contraseñas encontradas: password spray

Una vez crackeadas, las contraseñas sirven para el paso siguiente: probarlas en las cuentas del dominio (password spray). Extraes las contraseñas del potfile y las reutilizas contra los servicios.

```bash
# Extrae solo las contraseñas de los hashes crackeados
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Las cuentas se bloquean tras pocos errores: prueba **una sola contraseña cada vez** con todos los usuarios y luego espera antes de la siguiente. NetExec lo hace con un comando:

```bash
# Una contraseña crackeada, probada una vez con cada usuario
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Donde aparezca `[+]`, el par es válido; si al lado aparece `Pwn3d!`, ese usuario también es administrador de esa máquina. Para abrir las carpetas compartidas con la cuenta encontrada, usa Smbclient. Hace falta una autorización por escrito: probar contraseñas en cuentas ajenas es delito.

## Errores de Hashcat: Token length exception y los demás

Algunos mensajes de Hashcat te dicen dónde estás, no que algo esté roto. Léelos así:

- `Exhausted`: se han probado todas las combinaciones sin encontrar todo. Cambia la lista, la máscara o las reglas.
- `Approaching final keyspace`: quedan pocas palabras y la velocidad baja. Es normal, estás al final.
- `No hashes loaded` o `Token length exception`: el `-m` es incorrecto, o el hash está cortado o tiene espacios y prefijos de más.
- `Separator unmatched`: falta o está mal el carácter que separa las partes del hash, normalmente los dos puntos entre el hash y la sal. Compara la línea con los ejemplos oficiales.
- `Temperature abort trigger`: la tarjeta ha llegado a 90 grados y se ha parado. Baja la carga con `-w 2`.

Y queda el límite de fondo: Hashcat adivina, no invierte. Una contraseña larga y de verdad aleatoria, fuera de cualquier lista y de cualquier patrón razonable, no cae. En nuestra prueba, `k9$Tz!q7Lw2` resistió frente a listas, reglas e híbridos. Este es también el punto de partida de la defensa.

## Cómo defenderse del cracking

Hashcat funciona en el ordenador de quien ataca: la búsqueda de la contraseña no deja rastro en los registros de la red. La defensa actúa antes (cuando se roba el hash) y consiste en hacer que el hash sea difícil de crackear.

Si gestionas un sitio web, no guardes nunca las contraseñas con MD5 o SHA-256: una tarjeta gráfica prueba demasiadas por segundo. OWASP, el proyecto de referencia en seguridad web, recomienda funciones lentas a propósito, en primer lugar Argon2id, y después scrypt, bcrypt o PBKDF2. Cada usuario debe tener además una sal (un valor aleatorio añadido a la contraseña), para que dos contraseñas iguales no den el mismo hash. Sube la dificultad de vez en cuando: las tarjetas de quien ataca mejoran.

En un dominio Windows, protege primero los objetivos de esta página. Las cuentas de servicio necesitan contraseñas muy largas, mejor si las gestiona Windows (gMSA, cuentas que cambian la contraseña solas). Desactiva RC4 y deja solo AES. Comprueba que ningún usuario tenga desactivada la preautenticación Kerberos y prohíbe las contraseñas más comunes. El robo del hash, en cambio, se nota: en el controlador de dominio, el evento 4769 con cifrado `0x17` indica un ticket pedido en RC4, la señal típica del Kerberoasting.

La regla que lo resume todo: la defensa no hace imposible el cracking, lo hace tan lento que no compensa. Hacen falta juntas una contraseña larga y única y una función de almacenamiento lenta. En nuestra prueba los hashes eran NTLM, rápidos de probar: solo resistió la contraseña aleatoria.

## Preguntas frecuentes

### Hashcat o John the Ripper: ¿cuál elegir?

Hashcat si tienes tarjeta gráfica y hashes comunes: está pensado para eso. John the Ripper si trabajas solo con el procesador, si tienes un formato poco común o si necesitas extraer el hash de un archivo. Muchos usan los dos: John extrae, Hashcat busca.

### ¿Es legal Hashcat?

Sí: el programa es libre y puedes instalarlo. Lo usas sin problemas con tus propias contraseñas, en laboratorio o en una prueba con autorización por escrito. En España, el acceso no autorizado a un sistema está castigado por el artículo 197 bis del Código Penal. Crackear hashes obtenidos de otra persona no está permitido.

### ¿Existe Hashcat online, para Android o con interfaz gráfica?

No hay una versión online oficial: el proyecto oficial es un programa de terminal para ordenador. Evita las webs que prometen crackear hashes: les confías a desconocidos una contraseña real, quizá de un cliente. En el móvil faltan potencia y drivers, así que conviene usarlo en un ordenador.

### ¿Funciona Hashcat sin tarjeta gráfica?

Sí, con solo el procesador, usando Intel CPU Runtime o PoCL, pero va mucho más lento. Nuestra prueba se hizo justo así, con CPU: sirve para pocos hashes y contraseñas débiles, mientras que para campañas serias la GPU marca la diferencia.

### ¿Cómo sé qué tipo de hash tengo?

No hay una forma segura de saberlo mirándolo: MD5 y NTLM tienen la misma forma. `hashcat --identify` lista los tipos posibles, pero la elección la haces sabiendo de dónde viene el hash (un volcado de base de datos, Windows, una captura Wi-Fi).

### ¿Puedo descargar Hashcat para Windows?

Sí. Desde la página oficial descargas el archivo de binarios, lo descomprimes y ejecutas `hashcat.exe` desde el Símbolo del sistema dentro de esa carpeta. Para ir rápido en Windows también necesitas los drivers de tu tarjeta (NVIDIA CUDA o AMD HIP SDK).

### ¿Cuánto tiempo se tarda en crackear una contraseña aleatoria de 8 caracteres?

Depende del tipo de hash. Con los 95 caracteres del teclado, las combinaciones son 95 elevado a 8, unos 6,6 miles de billones. A 100.000 millones de intentos por segundo, una cifra propia de varias tarjetas sobre un hash rápido como NTLM, bastan unas 18 horas. Con bcrypt, lento a propósito, la misma búsqueda se vuelve impracticable. Mide tu velocidad con `hashcat -b -m 1000` y haz la cuenta.

## Fuentes

- [Hashcat: página oficial](https://hashcat.net/hashcat/)
- [Hashcat: opciones y tipos de hash](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: ataque con máscara](https://hashcat.net/wiki/doku.php?id=mask_attack)
