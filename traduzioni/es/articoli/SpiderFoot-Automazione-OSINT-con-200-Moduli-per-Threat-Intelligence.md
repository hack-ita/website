---
title: "SpiderFoot: qué es, instalación y cómo usarlo para OSINT"
description: SpiderFoot reúne información pública sobre dominios, emails e IP. Instalación, sitio oficial, comandos, escaneo pasivo y lectura de los resultados OSINT.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
slug: spiderfoot
keyword: spiderfoot
ai_label: translated
---
SpiderFoot es un programa gratuito y de código abierto que automatiza el OSINT (la recopilación de información pública): le das un dominio, un email o una IP y consulta decenas de fuentes, conectando lo que encuentra. Funciona en tu equipo, con una página web local o desde el terminal. Los comandos de abajo valen para la versión 4.0, en Kali o desde el código fuente con Python 3. Úsalos en un laboratorio o contra objetivos para los que tengas una autorización por escrito.

## ¿Qué es SpiderFoot y para qué sirve?

Sirve para reunir información pública a partir de un solo dato: **cada resultado de un módulo se convierte en el punto de partida de los siguientes**. Un módulo es un componente que consulta una fuente o realiza una operación. El dato que produce se llama evento.

![De un dominio a los puertos](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBTcGlkZXJGb290IHwgRnVlbnRlcyBww7pibGljYXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRG9taW5pbyBleGFtcGxlLmNvbSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBDZXJ0aWZpY2Fkb3MgeSBETlMmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgU3ViZG9taW5pbyBkZXYuZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgRGlyZWNjacOzbiBJUCBkZWwgc3ViZG9taW5pbyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQdWVydG9zIGNvbm9jaWRvcyBlbiBTaG9kYW4mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUmVzdWx0YWRvcyB5IGNvcnJlbGFjaW9uZXMmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTY0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjU1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjU1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjY3LjM0MzkiIHk9IjExNCIgd2lkdGg9IjI0Ni42NDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBEb21pbmlvIGV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTcuOTUyIiB5PSIxODciIHdpZHRoPSIyMjIuNzYzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gQ2VydGlmaWNhZG9zIHkgRE5TPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTAuNzY1IiB5PSIyNjAiIHdpZHRoPSIzMTcuMTM3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU3ViZG9taW5pbyBkZXYuZXhhbXBsZS5jb208L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDkiIHgyPSIyODQiIHkyPSIzMDkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNy4xMjEiIHk9IjMzMyIgd2lkdGg9IjMwNC40MjYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBEaXJlY2Npw7NuIElQIGRlbCBzdWJkb21pbmlvPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODIiIHgyPSI0NTQuNjY3IiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMDkuOTk0IiB5PSI0MDYiIHdpZHRoPSIzMTguNjc4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUHVlcnRvcyBjb25vY2lkb3MgZW4gU2hvZGFuPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDU1IiB4Mj0iMjg0IiB5Mj0iNDU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0MC43NjUxIiB5PSI0NzkiIHdpZHRoPSIyOTkuODAzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjUwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gUmVzdWx0YWRvcyB5IGNvcnJlbGFjaW9uZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjUyOCIgeDI9IjEwNS4zMzMiIHkyPSI1MjgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Uw7o8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TcGlkZXJGb290PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RnVlbnRlczwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5ww7pibGljYXM8L3RleHQ+Cjwvc3ZnPgo=)

- **Qué puedes buscar:** dominio o subdominio, nombre de host, dirección IP, red en formato CIDR (un bloque de direcciones), ASN (el número que identifica la red de un operador), email, teléfono, nombre de usuario, nombre de persona, dirección de Bitcoin.
- **Qué puede encontrar:** subdominios, emails, perfiles en redes sociales, buckets en la nube (espacios de almacenamiento en línea), filtraciones de datos, puertos, metadatos de documentos y resultados en la [dark web](/es/articulos/dark-web/) a través de TOR.
- **A quién le sirve:** a quien hace un penetration test (ataque simulado y autorizado) y necesita recopilar información sobre el objetivo, y a quien defiende una empresa y quiere saber qué deja expuesto.

En nuestra prueba de laboratorio la versión 4.0.0 enumera 232 módulos. De estos, 85 requieren una clave API (un código personal para usar un servicio externo). Puedes empezar sin ella: la mayoría de los módulos funciona igualmente, y muchos servicios que piden la clave tienen un plan gratuito.

SpiderFoot no explota vulnerabilidades. Produce una lista de pistas que hay que verificar.

## Cómo descargar e instalar SpiderFoot

Para descargar SpiderFoot en Kali, usa el paquete: es el camino más corto. En otro sistema con Python 3 usa el código fuente. Lo que cambia es el nombre del comando, `spiderfoot` en Kali y `python3 ./sf.py` desde el código fuente, pero las opciones son las mismas.

### Kali Linux

```bash
# Instalación en Kali
sudo apt install spiderfoot

# Página web, accesible solo desde tu equipo
spiderfoot -l 127.0.0.1:5001
```

Deja abierto el terminal y entra con el navegador en `http://127.0.0.1:5001`. El paquete también instala `spiderfoot-cli`, que se conecta a un SpiderFoot que ya esté en ejecución: para lanzar escaneos desde el terminal te basta con `spiderfoot`.

### Desde el código fuente

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

El comando `pip3` instala las librerías necesarias. Si al arrancar un módulo no se carga, comprueba primero que este paso haya terminado sin errores.

### Docker

En Docker Hub no hay una imagen oficial del proyecto: las guías que escriben `docker pull spiderfoot/spiderfoot` remiten a un nombre que hoy no existe. La imagen (el paquete desde el que arranca el contenedor) se construye a partir del código fuente, con el archivo ya listo en la carpeta:

```bash
# Dentro de la carpeta spiderfoot-4.0
docker build -t spiderfoot .

# Puerto abierto solo en tu equipo, resultados guardados en un volumen
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

No quites `127.0.0.1` de `-p`: con solo `5001:5001`, Docker abre el puerto en todas las interfaces, y quien esté en tu red puede acceder a una página que de serie no tiene contraseña.

### Windows y Android

En Windows la vía sencilla es Kali en una máquina virtual o el contenedor Docker. Para el teléfono el proyecto no distribuye ni una app ni un archivo APK: si encuentras uno con ese nombre, no viene del proyecto. Sin embargo, puedes abrir desde el navegador del teléfono un SpiderFoot en ejecución en tu equipo, después de haberle puesto una contraseña.

## SpiderFoot en GitHub: sitio oficial, SpiderFoot online y SpiderFoot HX

El proyecto oficial está en [GitHub, en la página de smicallef](https://github.com/smicallef/spiderfoot), y el paquete más cómodo y seguro es el de Kali. En Google el primer resultado suele ser otro sitio, así que comprueba dónde estás:

| Dirección | Qué es |
| --- | --- |
| github.com/smicallef/spiderfoot | El código original, para descargar |
| spiderfoot.net | El sitio antiguo: hoy redirige a Intel 471, la empresa que adquirió SpiderFoot |
| spiderfoot.tools | Un servicio online que afirma no estar afiliado al proyecto |
| spiderfoot.xyz | Una guía independiente |

**SpiderFoot HX** era la versión online gestionada por la empresa: sus páginas ya no están. Hoy la versión original gratuita se instala, no se usa desde una web. Antes de escribir el dominio de un cliente o un email en un servicio online que lleva el mismo nombre, recuerda que la búsqueda queda en sus sistemas.

## Primer escaneo desde la GUI: qué modo elegir

Para el primer escaneo elige **Passive**: recopila datos sin tocar el objetivo ni sus afiliados.

1. Abre `New Scan` y ponle un nombre al escaneo.
2. Escribe el objetivo, por ejemplo `example.com`.
3. Elige el modo, o selecciona los módulos uno a uno.
4. Pulsa `Run Scan Now`.
5. Abre `Browse` para leer los resultados separados por tipo de dato.

| Modo | Qué hace | ¿Toca el objetivo? | Cuándo usarlo |
| --- | --- | --- | --- |
| Passive | Activa solo los módulos que no lo contactan | No | Primera ronda o reglas que prohíben el contacto directo |
| Footprint | Busca lo que el objetivo muestra en Internet | Sí, visita mucho sus páginas web | Mapear una empresa con la que tienes permiso para contactar |
| Investigate | Hace algo de recopilación y consulta listas negras y fuentes sobre sitios maliciosos | Posible: revisa los módulos | Dominio o IP sospechoso |
| All | Activa todos los módulos | Sí | Recopilación completa, cuando puedes esperar |

Footprint suena inocuo, pero genera visitas que el objetivo puede ver en sus registros. Incluso con Passive queda un rastro en otra parte: los servicios externos reciben tus consultas y pueden asociarlas a tu clave API. En un encargo usa claves dedicadas a ese cliente y revócalas al final.

La duración depende de los módulos activos, del tamaño del objetivo y de los límites de las API.

## Inicio de sesión en SpiderFoot: cómo poner una contraseña

SpiderFoot no tiene credenciales predefinidas: **la página web básica se abre sin contraseña**. Para activar el acceso crea un archivo llamado `passwd` en la carpeta de datos de SpiderFoot, con una línea en este formato:

`user:password`

Cuando el archivo existe, SpiderFoot pide usuario y contraseña. La contraseña queda en texto plano en el archivo, así que elige una que no uses en ningún otro sitio. Si trabajas solo, deja el programa escuchando en `127.0.0.1`: quien llegue a una página sin contraseña puede leer los resultados.

## Usar SpiderFoot desde el terminal y guardar los resultados

Para guardar un escaneo usa `>` seguido del nombre del archivo. **La opción `-f` no indica un archivo**: solo muestra los tipos de dato pedidos con `-t`.

```bash
# Escaneo pasivo desde el terminal, resultado en CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Solo los módulos elegidos: certificados, WHOIS y email
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Lista de módulos y tipos de dato
spiderfoot -M
spiderfoot -T
```

| Opción | Efecto |
| --- | --- |
| `-s` | El objetivo |
| `-u` | Elige los módulos por uso: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Usa solo los módulos que enumeres |
| `-t` | Pide ciertos tipos de dato; los módulos se eligen solos |
| `-f` | Muestra solo los tipos pedidos con `-t` |
| `-x` | Usa solo los módulos que aceptan el objetivo directamente |
| `-o` | Formato: `tab`, `csv` o `json` |
| `-q` | Oculta los mensajes, **incluidos los errores** |
| `-max-threads` | Cuántos módulos trabajan a la vez |

Un archivo vacío no demuestra que el objetivo esté limpio. Repite el comando sin `-q`: si había un error, ahora lo verás.

## Encontrar subdominios: de la ronda pasiva a la fuerza bruta sobre el DNS

Los subdominios muestran a quien ataca qué sistemas existen. Nombres como `dev`, `staging`, `admin` o `vpn` merecen la primera revisión, porque pueden indicar entornos de prueba o puntos de acceso.

De los tres comandos de abajo **solo el primero es pasivo**. El segundo puede activar también módulos que contactan con el objetivo; el tercero seguro que contacta con él.

```bash
# Primera ronda: solo módulos que no tocan el objetivo
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Solo subdominios, de los módulos que parten directamente del dominio: puede tocar el objetivo
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Prueba nombres comunes: este módulo toca el objetivo
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

El primer comando guarda todos los tipos de dato. En el segundo, `-f` muestra solo los nombres, mientras que `-t` elige los módulos según el tipo de dato, sin fijarse en si tocan el objetivo. La opción `-x` reduce el ruido, pero también frena la cadena: no usa los módulos que trabajan solo con los datos descubiertos por el camino. Si el contacto está prohibido, quédate en el primero.

Cada línea del CSV tiene cuatro partes: módulo, tipo de dato, dato de partida y dato encontrado. Con este comando conservas solo los subdominios, sin duplicados:

```bash
# Del CSV a una lista limpia de subdominios
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Módulo | Qué obtienes | ¿Toca el objetivo? |
| --- | --- | --- |
| `sfp_crt` | Nombres presentes en certificados antiguos de crt.sh | No |
| `sfp_certspotter` | Nombres de certificados de CertSpotter | No |
| `sfp_dnsbrute` | Subdominios con nombres comunes | Sí |
| `sfp_dnszonexfer` | La lista DNS completa, si el servidor permite la transferencia de zona | Sí |
| `sfp_spider` | Datos contenidos en las páginas web | Sí |
| `sfp_subdomain_takeover` | Subdominios que otro podría reclamar | Sí |
| `sfp_s3bucket` | Buckets de Amazon S3 con el nombre del objetivo; intenta listar su contenido | No, contacta con Amazon |
| `sfp_archiveorg` | Versiones antiguas de archivos y páginas interesantes de la Wayback Machine | No |

Un nombre hallado en un certificado antiguo puede no existir ya. Para ampliar la búsqueda, compara la lista con la de Amass, dedicado a la enumeración de subdominios.

## Buscar emails, nombres de usuario y filtraciones de datos

Para buscar un email con SpiderFoot, introdúcelo como objetivo en la página web o después de `-s`. Si partes de un dominio, en cambio, buscas las direcciones de la empresa.

- `sfp_email` recopila las direcciones de email.
- `sfp_hunter` pide a hunter.io los emails de un dominio.
- `sfp_accounts` busca el mismo nombre de usuario en casi 200 sitios.
- `sfp_github` busca repositorios públicos vinculados.
- La integración con [Have I Been Pwned](/es/articulos/have-i-been-pwned/) indica si un email aparece en filtraciones de datos conocidas.

Quien ataca usa estos datos para reconstruir el formato de las direcciones corporativas y elegir a sus víctimas. MITRE ATT&CK, el catálogo público de técnicas de ataque, llama a esta recopilación de identidades T1589.

Un email en una filtración de datos **no significa que la contraseña siga funcionando**. Comprueba la fecha y si el dato está en claro o es un hash (una huella de la contraseña). Un hash no se descifra: la contraseña se obtiene crackeándolo, es decir, probando contraseñas posibles hasta que una produce la misma huella. La reutilización solo se prueba si el encargo lo prevé. Incluso un nombre de usuario igual en dos sitios puede pertenecer a personas distintas.

## Leer los resultados: una correlación no es una prueba

Empieza por las correlaciones y luego vuelve al dato que las generó. Desde la versión 4.0, 37 reglas ya preparadas leen los resultados y señalan lo que merece atención. Cada aviso es una pista que hay que confirmar a mano.

| Regla | Qué sugiere | Qué verificar |
| --- | --- | --- |
| `database_exposed` | Base de datos abierta en Internet | Si sigue respondiendo y de quién es |
| `remote_desktop_exposed` | Escritorio remoto accesible | Si el puerto está abierto hoy |
| `cloud_bucket_open` | Almacenamiento en la nube abierto | Si de verdad pertenece al objetivo |
| `dns_zone_transfer_possible` | El DNS entrega la lista de nombres | Si el servidor acepta la petición |
| `dev_or_test_system` | Sistema de pruebas | Si está activo y contiene datos reales |
| `outlier_webserver` | Servidor distinto de los demás | Si es un sistema olvidado |
| `open_port_version` | El puerto revela la versión | Si la versión declarada es cierta |
| `email_in_multiple_breaches` | Email en varias filtraciones | Fechas y tipo de datos filtrados |

El nivel de riesgo está escrito en la regla, no medido en el objetivo. INFO no indica un fallo.

Dos tipos de dato engañan a menudo:

- `WEBSERVER_BANNER` es el texto con el que el servidor se presenta. Leer «Apache 2.4» indica qué comprobar, no que el servidor sea vulnerable.
- `CO_HOSTED_SITE` indica otro sitio en la misma IP. Puede ser un cliente del mismo hosting: sin una confirmación queda fuera de la prueba.

## SpiderFoot en el pentest: verificar hosts y puertos

Después de SpiderFoot comprueba qué subdominios responden y luego qué puertos y servicios están abiertos. Desde aquí contactas con el objetivo: es escaneo activo (T1595) y puede aparecer en sus registros.

Parte de `subdomains.txt`, creado antes, y quita los nombres fuera de la autorización.

```bash
# Qué subdominios responden, con título y tecnologías
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Puertos y versiones en un host autorizado
nmap -sV -Pn 192.168.56.20 -oA host
```

En `live.txt` encuentras los hosts que responden por web, con código de estado, título y tecnologías. Un nombre ausente puede tener igualmente otros servicios activos. Para filtrar listas largas está la guía de httpx para el probing HTTP.

En el resultado de Nmap fíjate en los puertos `open` y en la columna de la versión. Con `-Pn` el escaneo arranca aunque el host parezca apagado, así que puede durar más. Las demás opciones están en la página sobre los [comandos de Nmap para escanear puertos](/es/articulos/nmap/).

## Repetir el escaneo cada día

Un escaneo programado hace aparecer subdominios y exposiciones nuevos. Este script crea una carpeta para cada día y guarda ahí el CSV:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Guárdalo como `/opt/scripts/daily_osint_scan.sh`, hazlo ejecutable y añade esta línea con `crontab -e` para lanzarlo cada noche a las 2:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

El usuario que lo ejecuta debe poder escribir en `/var/scans`. Compara los archivos de dos días: un nombre nuevo hay que revisarlo, uno que ha desaparecido puede deberse a una fuente que no respondió.

## Crear módulos y reglas personalizadas

Escribe un módulo para consultar una fuente que SpiderFoot no conoce. Escribe una regla para señalar una combinación de datos ya recopilados.

### Módulo personalizado en Python

Guarda este código en la carpeta `modules` de SpiderFoot, en un archivo Python con el mismo nombre que la clase: `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` indica qué datos activan el módulo.
- `producedEvents` indica qué datos puede devolver.
- `handleEvent` hace el trabajo y omite los valores ya vistos.
- `notifyListeners` pasa el resultado a los demás módulos.

El código es un esqueleto: si la fuente responde, crea siempre el nombre `subdomain` seguido del dominio. Sustituye esa parte por la lectura de la respuesta real; si no, generarás un dato falso que los demás módulos usarán. Luego reinicia SpiderFoot y busca `sfp_custom_example` en la lista de `-M`. Si no está, vuelve a comprobar la carpeta y el nombre del archivo.

### Reglas de correlación en YAML

Una regla es una consulta a la base de datos de resultados, escrita en YAML (un formato de texto por campos). Tiene cuatro secciones principales:

| Sección | Para qué sirve | Ejemplo en palabras |
| --- | --- | --- |
| `collections` | Elige los datos | Toma los puertos abiertos |
| `aggregation` | Los agrupa | Únelos por host |
| `analysis` | Los evalúa | Conserva solo los grupos que interesan |
| `headline` | Escribe la frase que se muestra | Servicio que verificar en este host |

La forma más segura de empezar es copiar una regla ya hecha parecida y cambiar una parte cada vez. Algunos ejemplos que circulan usan en cambio las claves `trigger` y `action`: no siguen esta estructura y no funcionan, así que no partas de ellos.

Con `-C` aplicas las reglas a un escaneo ya hecho, sin recopilar otra vez los datos. Si la regla encuentra algo, lee la frase de `headline` y remóntate a los datos que la han disparado. El límite es la recopilación: si ningún módulo ha buscado los puertos, una regla sobre puertos no señala nada, aunque estén abiertos.

## Alternativas a SpiderFoot: qué herramienta elegir

Elige SpiderFoot cuando quieras cubrir muchas fuentes con poca configuración. Las otras herramientas convienen cuando necesitas más control o una búsqueda más acotada.

| Herramienta | Cómo funciona | Cuándo preferirla |
| --- | --- | --- |
| SpiderFoot | Recopilación y correlación automáticas | Mapa amplio y controles repetidos |
| Maltego | Grafo guiado a mano | Seguir los vínculos entre personas, dominios y empresas |
| Recon-ng | Módulos desde el terminal, adecuados para scripts | Controlar cada paso por separado |
| theHarvester | Recopilación rápida y dirigida | Una primera ronda de emails y subdominios |

También puedes combinarlas: recopila con SpiderFoot y luego sigue una relación concreta en el [grafo de Maltego](/es/articulos/maltego/). Si quieres un flujo repetible desde el terminal, mira Recon-ng, mientras que para una lista rápida de direcciones basta con theHarvester.

## Problemas comunes

- **El escaneo se queda en 0%:** los módulos elegidos quizá no acepten ese tipo de objetivo. Un módulo para dominios no arranca desde una IP.
- **Sin resultados:** comprueba que hayas escrito bien el dominio, quita `-q` y lee los errores.
- **Límite de peticiones superado:** la fuente ha bloqueado las consultas. Añade la clave API en la configuración o revisa tu plan.
- **Un módulo no se carga:** puede faltar una librería de Python. Repite la instalación de `requirements.txt`.
- **Resultados no guardados:** revisa el espacio en disco y los permisos de la carpeta de datos.

## Cómo detectar SpiderFoot y reducir lo que encuentra

Un escaneo pasivo es difícil de detectar, porque ocurre fuera de tu red. La defensa más útil es reducir los datos públicos: lanza SpiderFoot sobre tu dominio y corrige lo que aparezca, en este orden.

1. **Cierra los servicios expuestos.** Quita de Internet las bases de datos y el escritorio remoto, y pon el acceso remoto detrás de una VPN. Haz privados los buckets en la nube.
2. **Apaga los sistemas olvidados.** Da de baja los entornos de prueba y borra sus registros DNS. Un registro que apunta a un servicio abandonado puede permitir un subdomain takeover (que otro tome el control del subdominio).
3. **Bloquea la transferencia de zona.** Permítela solo a tus servidores DNS secundarios.
4. **Vuelve inútiles las contraseñas filtradas.** Activa la autenticación de varios factores, cambia las contraseñas que aparezcan en una filtración y evita reutilizarlas.
5. **Controla los certificados nuevos.** Los registros de certificados son públicos: un nombre interno escrito en un certificado se vuelve visible para todos.
6. **Limpia los documentos.** Quita los metadatos antes de publicarlos y limita los detalles técnicos en las ofertas de trabajo.

Los módulos activos, en cambio, dejan huellas. En los logs de DNS busca muchas peticiones a nombres inexistentes en poco tiempo e intentos de transferencia de zona. En los logs web busca una sola dirección que visita muchas páginas seguidas. Limita la frecuencia de las peticiones y crea una alerta sobre estas señales: indican que alguien ha escaneado, no qué programa lo ha hecho.

Algunos datos no se pueden retirar: el WHOIS histórico, los certificados antiguos y las filtraciones ya publicadas. Considéralos conocidos por quien ataca.

Protege también tu propio SpiderFoot. Su base de datos reúne emails, puntos débiles y datos de clientes: mantén la página web en local, ponle contraseña y borra los escaneos que ya no necesites.

## Preguntas frecuentes sobre SpiderFoot

### ¿SpiderFoot es gratuito?

Sí, SpiderFoot 4.0 es software libre con licencia MIT. Algunos servicios externos a los que consulta sí pueden costar dinero: muchos ofrecen un plan gratuito, con límites en el número de peticiones.

### ¿Usar SpiderFoot es legal?

Depende de qué busques, de quién sea el objetivo y con qué módulos. Consultar fuentes públicas no es lo mismo que contactar con los sistemas de otros, y también los datos personales públicos tienen sus propias reglas. Para una prueba hace falta una autorización por escrito que indique los objetivos y las actividades permitidas. En España el acceso no autorizado a un sistema está castigado por el artículo 197 bis del Código Penal.

### ¿SpiderFoot es seguro de instalar?

El código es abierto y Kali lo distribuye como paquete: descárgalo desde ahí o desde el proyecto oficial. El riesgo práctico es la configuración, porque la página web viene sin contraseña. Déjala accesible solo desde tu equipo.

### ¿Existe una forma de usar SpiderFoot online?

No en la versión original: se usa desde el navegador, pero el programa corre en tu máquina. Los sitios que ofrecen SpiderFoot online no forman parte del proyecto. Si quieres acceder desde fuera de casa, ponlo en un servidor tuyo con contraseña y limita quién puede entrar.

## Fuentes

- [SpiderFoot en Kali Linux: paquete y opciones](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: recopilación de información sobre el objetivo](https://attack.mitre.org/tactics/TA0043/)
