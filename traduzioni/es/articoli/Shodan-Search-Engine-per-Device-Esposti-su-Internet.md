---
title: "Shodan: qué es, cómo funciona y cómo se usa (con dorks)"
description: "Shodan localiza webcams, servidores y bases de datos expuestos en Internet. Guía: cuenta gratis, filtros, dorks, búsqueda por IP, API y cómo quitar tus datos."
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan es el buscador de dispositivos conectados a Internet: muestra qué puertos están abiertos y qué responde.** Aquí aprendes a usarlo desde cero: cuenta gratuita, filtros, dorks listos para usar y línea de comandos. Después ves cómo se usa en una prueba de penetración y cómo quitar de la vista tus máquinas.

## ¿Qué es Shodan y para qué sirve?

Google busca páginas web. Shodan busca **equipos y servicios**: servidores, routers, cámaras, impresoras, bases de datos, sistemas de control industrial. Se conecta a cada dirección de Internet, prueba los puertos más comunes y guarda la respuesta. Esa respuesta se llama **banner**: normalmente contiene el nombre del programa, la versión y algunos ajustes.

Quien ataca lo usa para encontrar un objetivo débil sin enviarle ni un solo paquete. Quien protege una red lo usa para descubrir antes que los demás qué ha dejado abierto.

## Cómo funciona Shodan

![Shodan recoge primero las respuestas, tú buscas en su base de datos](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQzOSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEaXNwb3NpdGl2byB8IFNob2RhbiB8IFTDuiZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBQcnVlYmEgbG9zIHB1ZXJ0b3MgbcOhcyBjb211bmVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJlc3BvbmRlIGNvbiBlbCBiYW5uZXImcXVvdDssICZxdW90OzMgJmd0OyAyIHwgQnVzY2FzIGNvbiB1biBmaWx0cm8mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgUmVjaWJlcyBsb3MgZGF0b3MgeWEgcmVjb2dpZG9zJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQzOSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNDI3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNDI3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI0MjciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1Ni45NDM1IiB5PSI4OSIgd2lkdGg9IjI2Ny40NDYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBQcnVlYmEgbG9zIHB1ZXJ0b3MgbcOhczwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNvbXVuZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjE2MSIgeDI9IjEwNS4zMzMiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU3LjMyODciIHk9IjE4NSIgd2lkdGg9IjI2Ni42NzYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSZXNwb25kZSBjb24gZWwgYmFubmVyPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjM0IiB4Mj0iMjc2IiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTQuMjkyIiB5PSIyNTgiIHdpZHRoPSIyMzAuMDgyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQnVzY2FzIGNvbiB1biBmaWx0cm88L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDciIHgyPSIyODQiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1MS43ODkiIHk9IjMzMSIgd2lkdGg9IjIzNS4wOSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFJlY2liZXMgbG9zIGRhdG9zIHlhPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM3NiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+cmVjb2dpZG9zPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0MDMiIHgyPSI0NTQuNjY3IiB5Mj0iNDAzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EaXNwb3NpdGl2bzwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2hvZGFuPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VMO6PC90ZXh0Pgo8L3N2Zz4K)

Cuando buscas, por tanto, consultas datos ya guardados: el dispositivo no ve tu dirección. Pero esos datos tienen fecha. Shodan vuelve a recorrer Internet al menos una vez por semana y la búsqueda muestra los últimos **30 días**: un puerto puede estar ya cerrado.

## ¿Shodan es gratis? Cuánto cuesta y cómo funcionan los créditos

Sí, para empezar basta una cuenta gratuita. Los límites llegan con los **créditos de búsqueda**: se gasta uno cuando usas un filtro o abres la segunda página. Un crédito equivale a 100 resultados y se renueva a principios de mes.

| Lo que usas | Lo que necesitas |
| --- | --- |
| Búsqueda con una palabra, primera página | Cuenta gratuita, sin créditos |
| InternetDB (puertos y CVE de una IP) | Nada, ni siquiera la cuenta |
| Filtros, páginas siguientes, descargas | Créditos de búsqueda |
| Nueva lectura de una IP | Créditos de escaneo, uno por IP |
| Filtro `vuln` | Plan que lo incluye o cuenta universitaria |

La **Membership** se paga una sola vez, 49 dólares, y da 100 créditos al mes: para estudiar es la opción más sensata. En el pasado se vendió varias veces por unos pocos dólares, también durante el Black Friday. Con un correo universitario puedes pedir gratis la actualización académica. Los precios cambian: consulta la página oficial antes de pagar.

## Cómo usar Shodan: la primera búsqueda

1. Regístrate en **shodan.io** e inicia sesión.
2. Escribe el nombre de un producto, por ejemplo `nginx`, y mira los resultados.
3. Añade un filtro: `nginx country:ES` muestra solo España.
4. Abre una IP: encuentras puertos, banners, certificado y fecha de la última lectura.
5. Usa la columna de la izquierda para ver los países, puertos y organizaciones más frecuentes.

Cuatro reglas bastan para casi todo:

- Un filtro se escribe `filtro:valor`, **sin espacios** después de los dos puntos.
- Si el valor contiene espacios necesitas comillas: `org:"Acme Corporation"`.
- Varios filtros juntos se aplican todos.
- El signo menos delante excluye: `-country:US`.

El filtro `country:ES` busca España, `city:` una ciudad. La ubicación se estima a partir de la dirección IP, así que puede no ser exacta.

### Mapas, imágenes y extensión para el navegador

Además de la búsqueda en shodan.io hay otras tres vías:

- **Shodan Maps** (`maps.shodan.io`) pone los resultados en un mapa: útil para ver dónde se concentra un problema.
- **Shodan Images** (`images.shodan.io`) muestra solo las capturas recogidas.
- **La extensión oficial** para Chrome y Firefox muestra la IP, el país y los puertos abiertos del sitio que estás visitando.

No hay ningún programa que descargar para empezar: bastan el sitio o el cliente de línea de comandos. Desconfía de las apps que te piden la clave API.

## Filtros de Shodan: la tabla para tener a mano

| Filtro | Ejemplo | Qué encuentra |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Todo lo que responde en tu red |
| `org` y `asn` | `org:"Acme Corporation"` | Direcciones de una empresa o de un operador |
| `hostname` | `hostname:example.com` | Máquinas con ese nombre DNS |
| `port` | `port:3389` | Un puerto concreto |
| `product` y `version` | `product:nginx version:1.18.0` | Programa y versión |
| `http.title` | `http.title:"Index of /"` | Título de la página |
| `http.html` | `http.html:"admin login"` | Texto dentro de la página |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Sitios con el mismo icono |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certificados emitidos para ese nombre |
| `has_screenshot` | `has_screenshot:true` | Servicios de los que existe una imagen |
| `after` y `before` | `after:01/12/2026` | Fecha de la lectura, día/mes/año |
| `hash` | `port:23 -hash:0` | Con el signo menos quita las respuestas vacías |

## Shodan dorks: las búsquedas que encuentran servicios abiertos

Un **dork** es una búsqueda ya preparada para un caso concreto. Los siguientes buscan servicios que responden sin contraseña o que muestran demasiado. En el reconocimiento de una prueba de penetración añade siempre `net:` o `org:` con el perímetro escrito en la autorización.

| Qué está expuesto | Dork | Por qué es grave |
| --- | --- | --- |
| Escritorio remoto VNC sin contraseña | `"authentication disabled" "RFB 003.008"` | Cualquiera ve y usa la pantalla |
| MongoDB sin contraseña | `"MongoDB Server Information" port:27017 -authentication` | Datos legibles y borrables |
| API de Docker | `"Docker Containers:" port:2375` | Se puede llegar a controlar el servidor |
| Carpetas compartidas de Windows | `"Authentication: disabled" port:445` | Archivos abiertos a todos |
| FTP anónimo | `"220" "230 Login successful." port:21` | Archivos descargables, a veces modificables |
| Depuración de Android | `"Android Debug Bridge" "Device" port:5555` | Comandos en el teléfono o en la TV |
| Jenkins sin login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Código y credenciales de los proyectos |
| Controladores industriales Siemens | `"Siemens, SIMATIC" port:161` | Un controlador industrial en Internet |

Un resultado no demuestra la vulnerabilidad. Algunos son **honeypots**, es decir, trampas puestas a propósito para observar a quien ataca, y otros ya se han corregido. Para los servicios concretos empieza por las guías sobre [RDP](/es/articulos/rdp-puerto-3389/), MongoDB y Elasticsearch.

## Shodan webcam y cámaras: encontrar las cámaras expuestas

Las cámaras acaban en Shodan porque el router las hace accesibles desde fuera, a menudo con la contraseña de fábrica. Estas búsquedas reconocen los modelos por el banner:

| Qué busca | Búsqueda |
| --- | --- |
| Flujos de vídeo RTSP con una imagen guardada | `port:554 has_screenshot:true` |
| Teléfonos usados como cámara | `"Server: IP Webcam Server" "200 OK"` |
| Programa Yawcam para PC | `"Server: yawcam" "Mime-Type: text/html"` |

**Encontrar una cámara no te autoriza a abrirla.** Probar una contraseña en una instalación ajena puede ser delito aunque la contraseña sea «admin». Para revisar tu casa, busca tu IP pública y mira si aparece el puerto 554 o la página de acceso. Cómo funciona ese protocolo está explicado en la guía sobre el puerto 554 RTSP.

## Buscar una IP en Shodan gratis con InternetDB

InternetDB es el servicio de Shodan para quien quiere una respuesta rápida. No necesitas cuenta ni clave:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` son los puertos vistos abiertos, `vulns` los CVE ligados a la versión encontrada. Es cómodo para ordenar una lista larga de IP antes de las pruebas de verdad.

## Shodan desde la línea de comandos

La **API key** (la clave personal para usar Shodan desde un programa) está en la página de tu cuenta. Ponla en la variable `SHODAN_API_KEY` y no la guardes nunca en un repositorio público.

```bash
# Entorno separado y cliente oficial
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Guarda la clave en el ordenador
shodan init "$SHODAN_API_KEY"
# Créditos restantes
shodan info
```

> Si aparece `No module named 'pkg_resources'`, falta setuptools: el cliente 1.31.0 lo necesita, pero las versiones recientes de Python ya no lo instalan solas. Por eso está ya en el comando de arriba.

Los comandos que conviene usar primero:

```bash
# Cuántos resultados hay, sin descargarlos
shodan count port:3389 country:ES
# Todo lo que Shodan sabe de una IP
shodan host 203.0.113.10
# También las lecturas pasadas
shodan host --history 203.0.113.10
```

`count` no consume créditos: empieza por ahí y reduce la búsqueda hasta que el número sea manejable. `--history` se remonta hasta 90 días atrás.

### Descargar los resultados sin malgastar créditos

Descarga una vez y luego trabaja con el archivo. `parse` y `convert` leen desde tu disco y no cuestan nada.

```bash
# Descarga una sola vez (100 resultados = 1 crédito)
shodan download --limit 500 acme net:203.0.113.0/24
# Luego filtra el archivo las veces que quieras, gratis
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Hoja de cálculo para el informe
shodan convert acme.json.gz xlsx
```

## Shodan en una prueba de penetración: del nombre de la empresa a los objetivos

Supón que solo tienes un dominio y una autorización firmada. El proceso es este:

1. **Encuentra las máquinas.** Parte del dominio, de los certificados y de la red de la empresa.
2. **Mira el conjunto.** Los puertos y productos raros salen a la luz en las estadísticas.
3. **Busca lo que nadie recuerda**: servidores de prueba, paneles, VPN antiguas.
4. **Confirma** con un escaneo tuyo: Shodan puede llevar días de retraso.
5. **Prueba la vulnerabilidad** solo en los objetivos confirmados y incluidos en el encargo.

```bash
# Subdominios y registros DNS, con los detalles de las IP
shodan domain --details example.com
# Puertos, productos y CVE más frecuentes en la red
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Si `stats` muestra pocas máquinas, amplía con Amass, que busca subdominios en muchas otras fuentes.

### Encontrar el servidor detrás de una CDN

Una CDN, por ejemplo Cloudflare, oculta la dirección real del sitio. Pero a menudo el servidor sigue respondiendo a todos con el mismo certificado o el mismo icono. En el primer caso basta con `ssl.cert.subject.cn:example.com`. En el segundo hace falta el número que Shodan calcula a partir del icono:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Guarda el script como `favicon_hash.py` y usa el número en el filtro `http.favicon.hash`. Una IP que no pertenece a la CDN es una candidata. Si de verdad responde, quien ataca puede saltarse el cortafuegos web: la defensa consiste en aceptar tráfico solo desde las direcciones de la CDN.

### Confirmar con Nmap y Nuclei

```bash
# Confirma con Nmap las direcciones encontradas
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

Desde aquí en adelante los paquetes salen de tu equipo y se ven en los logs. [Nmap](/es/articulos/nmap/) dice si el puerto sigue abierto, Nuclei comprueba las vulnerabilidades conocidas. Nmap también puede consultar solo los datos guardados por Shodan, sin tocar el objetivo:

```bash
# Consulta los datos de Shodan sin enviar paquetes al objetivo
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Cuidado con los **CVE** (los números que identifican una vulnerabilidad). Shodan los deduce casi siempre de la versión y los marca como no verificados. Una distribución Linux puede haber corregido el fallo sin cambiar el número de versión: en el informe escribe solo lo que has confirmado.

## Usar la API de Shodan con Python

Este script lista los servicios de tu red y se detiene en los primeros 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` pasa automáticamente a la página siguiente y consume un crédito cada 100 resultados: el límite en el código te evita gastarlos sin querer. Para muchas direcciones individuales conviene InternetDB.

## Alternativas a Shodan

| Servicio | Cuándo elegirlo |
| --- | --- |
| Censys | Certificados y hosts descritos en detalle |
| ZoomEye | Segunda opinión, con buena cobertura en Asia |
| FOFA | Búsqueda de paneles y aplicaciones web |
| InternetDB | Comprobación rápida de muchas IP, gratis |

Cada uno mira Internet en momentos distintos. En un encargo importante usa al menos dos: lo que falta en uno suele estar en el otro.

### Censys o Shodan: ¿cuál elegir?

Empieza por **Shodan** si buscas dispositivos, cámaras, instalaciones industriales o quieres dorks ya hechos: tiene más ejemplos públicos y un cliente sencillo. Empieza por **Censys** si trabajas con certificados o quieres reconstruir todas las máquinas ligadas a un dominio.

## Cómo quitar tus dispositivos de Shodan

Bloquear las direcciones de Shodan no basta: los demás siguen viéndote. Lo importante es cerrar lo que no se necesita.

| Lo que encuentras | Lo que haces |
| --- | --- |
| Escritorio remoto, SSH, paneles de administración | Acceso solo por VPN, con segundo factor |
| Bases de datos y API de Docker | Escucha solo en local o en la red interna, acceso con contraseña |
| Cámaras, NAS, impresoras | Quita la apertura del puerto en el router y desactiva UPnP (aperturas automáticas) |
| Sitio detrás de CDN | El cortafuegos acepta solo las direcciones de la CDN |
| Versión antigua | Actualiza: ocultarla en el banner no cierra la vulnerabilidad |

Tras la corrección pide una nueva lectura, que cuesta un crédito de escaneo por IP:

```bash
# Pide una nueva lectura tras cerrar el puerto
shodan scan submit 203.0.113.10
```

Si no tienes créditos, espera a la lectura siguiente. Un servicio cerrado desaparece de la búsqueda en un máximo de 30 días.

### Shodan Monitor: que te avisen cuando se abre un puerto

Shodan Monitor vigila tus redes y te escribe cuando algo cambia. Con la Membership cubres 16 direcciones IP.

```bash
# Crea el aviso sobre tu red y muestra su ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Avisos útiles: servicio nuevo, base de datos abierta, fallo, certificado caducado
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Lo mismo partiendo del dominio
shodan alert domain example.com
```

En lugar de `ALERT_ID`, pon el código que muestra `alert list`. El aviso más importante es `new_service`: señala cada puerto que antes no existía. Añade también el dominio, porque una máquina encendida en la nube puede quedar fuera de tu red.

## ¿Shodan es legal?

**Sí: buscar en Shodan es legal**, porque lees datos ya recogidos. Todo cambia cuando te conectas al dispositivo.

| Lo que haces | ¿Se puede? |
| --- | --- |
| Buscar y leer los resultados | Sí |
| Revisar tus IP o las de un cliente, con su autorización | Sí |
| Entrar en un servicio ajeno sin contraseña | No sin permiso: el artículo 197 bis del Código Penal castiga el acceso que vulnera las medidas de seguridad, y un servicio abierto tampoco es una invitación |
| Probar la contraseña de fábrica | No, vale la misma regla |

Si encuentras por casualidad un servicio expuesto y peligroso, no lo abras: avisa al propietario o a INCIBE-CERT con IP, puerto y fecha.

## Preguntas frecuentes sobre Shodan

### ¿Shodan puede encontrar mi ubicación o mi ordenador de casa?

La ubicación exacta, no: de una IP muestra país y ciudad, es decir, una estimación. Del ordenador de casa ve el router, o sea, la dirección pública. Un PC detrás del router aparece solo si alguien ha abierto un puerto hacia él.

### ¿Cada cuánto se actualiza Shodan?

Al menos una vez por semana. Las redes vigiladas con Shodan Monitor se releen varias veces al día.

### ¿Por qué un filtro no da resultados?

Normalmente hay un espacio después de los dos puntos, faltan las comillas o el filtro no está incluido en tu plan, como `vuln`.

### ¿Qué significa el nombre Shodan?

Viene de SHODAN, la inteligencia artificial enemiga del videojuego System Shock. En las artes marciales japonesas shodan es el primer dan del cinturón negro, pero con el motor de búsqueda no tiene nada que ver.

### ¿Shodan y Google son lo mismo?

No. Google lee el contenido de las páginas, Shodan la respuesta de los servicios, incluidos los que no tienen sitio web.

## Fuentes

- [Shodan Help Center: search syntax, credits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: network monitoring, timeframes, vulnerabilities](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: property hashes and favicon](https://help.shodan.io/mastery/property-hashes)
