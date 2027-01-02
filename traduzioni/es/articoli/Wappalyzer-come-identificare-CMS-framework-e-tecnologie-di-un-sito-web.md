---
title: "Wappalyzer: qué es, cómo se usa y qué hacer después"
description: Wappalyzer descubre con qué tecnologías está hecho un sitio web. Cómo instalarlo en Chrome y Firefox, usarlo en la terminal y pasar del resultado al test.
image: /wappalyzer.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
slug: wappalyzer
keyword: wappalyzer
ai_label: translated
---
Wappalyzer es una extensión gratuita que muestra las tecnologías de un sitio: CMS, servidor, librerías. Aquí aprendes a usarla en el navegador y desde la terminal, a reconocer los resultados erróneos y a elegir la comprobación adecuada para cada tecnología encontrada.

## ¿Qué hace Wappalyzer?

**Wappalyzer** es una extensión gratuita para el navegador que te dice **con qué está hecho un sitio web**. Abres una página, pulsas el icono y lees el CMS (el programa que gestiona los contenidos, como WordPress), el servidor web, las librerías de JavaScript y las herramientas de estadísticas.

Lo usan desarrolladores, agencias y quien se dedica a la seguridad. En una prueba de penetración es uno de los primeros pasos: si sabes qué hay debajo, sabes qué fallos buscar. Esta fase se llama **fingerprinting**, es decir, tomar la huella del sitio.

## Cómo instalar Wappalyzer en Chrome, Firefox y el móvil

| Dónde lo usas | Cómo se instala |
| --- | --- |
| Chrome, Brave y Opera | Desde la Chrome Web Store |
| Firefox | Desde los complementos de Mozilla |
| Edge | Desde la tienda de Edge |
| Android | Con Firefox, desde sus complementos: Chrome para Android no acepta extensiones |
| Safari, iPhone y iPad | Desde la App Store, con la app de Wappalyzer |

Empieza por la [página oficial de las apps](https://www.wappalyzer.com/apps/): te lleva a la tienda correcta y evitas las copias. No hace falta registrarse.

### Cómo usar Wappalyzer

1. Abre el sitio que quieres revisar y espera a que termine de cargarse.
2. Pulsa el icono de Wappalyzer. Si no lo ves, búscalo en el menú del icono de puzle y fíjalo a la barra.
3. Lee las tecnologías, divididas por categoría. Junto a algunas aparece la versión.
4. Abre otras páginas: el login, el carrito y el área de clientes pueden usar programas distintos de la portada.

El último paso es el que casi todos se saltan. Un blog en WordPress y una tienda con otro programa pueden estar bajo el mismo dominio.

## ¿Es Wappalyzer gratuito? Planes y precios

Sí, la extensión es gratuita y no caduca. Solo pagas si quieres datos de empresas o grandes volúmenes de sitios.

| Plan | Precio | Qué añade |
| --- | --- | --- |
| Gratis | 0 $ | Extensión y búsquedas individuales. Con una cuenta gratuita ves también el historial de 12 meses |
| Plus | 15 $ al mes, pago anual | Contactos y datos de la empresa |
| Pro | 200 $ al mes | Listas de sitios para equipos de ventas |
| Business | 375 $ al mes | Más volumen y más usuarios |
| API | Desde 49 $ por 500 créditos | Búsquedas hechas por un programa |

Para una prueba de penetración basta la versión gratuita junto con las herramientas de terminal que encontrarás más abajo.

## ¿Es seguro Wappalyzer? Qué datos envía

El análisis se hace **dentro de tu navegador**. Si el envío de datos está activo, sin embargo, la extensión envía de vez en cuando a Wappalyzer el **nombre del sitio** y las **tecnologías encontradas**. No envía el contenido de las páginas ni la dirección completa. Lo dice su [aviso de privacidad](https://www.wappalyzer.com/privacy/), que además prevé la venta de estos datos.

> ¿Estás trabajando en el sitio privado de un cliente? Desactiva antes el envío de datos en los ajustes de la extensión. Si no, el nombre de un servidor interno podría filtrarse.

## ¿Qué lenguaje de programación puede detectar Wappalyzer?

Puede detectar PHP o Java, por ejemplo, porque suelen dejar cookies o archivos característicos. En general, Wappalyzer compara las huellas de la página con su catálogo: cabeceras del servidor, cookies, nombres de archivos y textos dentro del código.

![Desde las huellas de la página hasta la siguiente prueba](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBXYXBwYWx5emVyIHwgU2l0aW8mcXVvdDssICZxdW90OzEgJmd0OyAzIHwgQWJyZSBsYSBww6FnaW5hJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IENhYmVjZXJhcywgY29va2llcywgYXJjaGl2b3MmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgV29yZFByZXNzLCBuZ2lueCwgUEhQJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IENvbnRyb2xlcyBlc3BlY8OtZmljb3MmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjE4OS44MDQiIHk9Ijg5IiB3aWR0aD0iMTgwLjM5MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQWJyZSBsYSBww6FnaW5hPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iNDU0LjY2NyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUyLjE3NCIgeT0iMTYyIiB3aWR0aD0iMjM0LjMxOSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIENhYmVjZXJhcywgY29va2llcyw8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5hcmNoaXZvczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjIzNCIgeDI9IjI4NCIgeTI9IjIzNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTcuNzEzOSIgeT0iMjU4IiB3aWR0aD0iMjY1LjkwNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFdvcmRQcmVzcywgbmdpbngsIFBIUDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzA3IiB4Mj0iMTA1LjMzMyIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTU0LjU1OSIgeT0iMzMxIiB3aWR0aD0iMjUwLjg4MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gQ29udHJvbGVzIGVzcGVjw61maWNvczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM4MCIgeDI9IjQ1NC42NjciIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlTDujwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2FwcGFseXplcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGlvPC90ZXh0Pgo8L3N2Zz4K)

Muchas también puedes reconocerlas por tu cuenta:

| Huella | Qué indica |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, es decir, Node.js |
| Ruta `/wp-json/` | WordPress |
| Ruta `/_next/static/` | Next.js |
| Ruta `/administrator/` | Joomla |

### Comprobar a mano con curl

Dos comandos bastan para ver los mismos indicios que lee la extensión:

```bash
# Cabeceras y cookies
curl -sI http://192.168.56.20
```

```bash
# Huellas de WordPress en el código de la página
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

En nuestro sitio de prueba responden así:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## ¿Es fiable Wappalyzer? La prueba con cuatro herramientas

Preparamos una página que declara WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 y jQuery 3.6.4, **sin ninguna base de datos**. Después la comprobamos con cuatro herramientas.

| Herramienta | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer desde la terminal | Sin versión | Sin versión | Indicado, pero no estaba |
| httpx | 7.4.33 | Sin versión | Indicado, pero no estaba |
| WhatWeb | 7.4.33 | 3.6.4 | No indicado |
| curl a mano | 7.4.33 | 3.6.4 | No indicado |

El programa marcó **MySQL con confianza 100**, pero nadie lo había visto: lo deduce porque WordPress normalmente lo usa. En el informe escribe solo lo que has verificado.

La versión también hay que tomarla con cautela. Un servidor puede declarar una falsa, y algunas distribuciones de Linux corrigen los fallos sin cambiar el número.

## Wappalyzer desde la terminal

Muchas guías te piden instalar el paquete `wappalyzer` desde npm: **ya no tiene soporte**. Hoy existe [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), un proyecto libre que usa las huellas de la extensión:

```bash
# Instalación en Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Análisis rápido, sin abrir un navegador
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Sin `--scan-type` arranca el modo `full`: abre un navegador oculto, así que es más lento, pero también ve las páginas construidas con JavaScript. Para muchos sitios, usa un archivo:

```bash
# Muchos sitios: una dirección por línea, resultado en CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Muchas aplicaciones solo muestran lo más interesante después de iniciar sesión. Con la cookie de tu sesión revisas también esas páginas:

```bash
# Página detrás de login: usa la cookie de tu sesión
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer en una prueba de penetración

La extensión sirve para un sitio. Con cien subdominios necesitas httpx, que usa el mismo catálogo de Wappalyzer con la opción `-td`:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Junto con Subfinder pasas del nombre de un dominio al mapa de todos los sitios activos:

```bash
# Del dominio a los sitios activos, con las tecnologías de cada uno
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Ahora consulta el archivo. El primer comando aísla los sitios WordPress, el segundo cuenta las tecnologías:

```bash
# Solo los sitios hechos con WordPress
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Lista de tecnologías, empezando por la más usada
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Fíjate sobre todo en **los casos únicos**. Si noventa sitios usan el mismo programa y uno no, ese suele ser el servidor olvidado, y por tanto el menos actualizado.

### De la tecnología al fallo: qué probar

El nombre de una tecnología vale poco si no lleva a una prueba. Esta tabla te da el primer paso:

| Lo que encuentras | Prueba enseguida | Qué puedes conseguir |
| --- | --- | --- |
| WordPress | WPScan sobre plugins y usuarios | Plugins con fallos conocidos, nombres para el login |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Usuario y contraseña de la base de datos |
| Drupal anterior a 7.58 u 8.5.1 | CVE-2018-7600 | Ejecución de comandos |
| Spring Boot | `/actuator/env` y `/actuator/heapdump` | Configuración y volcado de memoria |
| Laravel | `/.env` | Contraseña y clave de la aplicación |
| Next.js | CVE-2025-29927 | Páginas restringidas sin login |
| GraphQL | Introspección | Lista de tipos y campos |
| Twig, Jinja2 y similares | SSTI | Ejecución de código desde la plantilla de la página |
| JavaScript con archivos `.map` | Abrir los archivos `.map` | Código original, direcciones ocultas |

Con Nuclei puedes hacer que la tecnología encontrada elija las comprobaciones, o limitarlas tú:

```bash
# Nuclei elige las comprobaciones según las tecnologías encontradas
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Solo las comprobaciones de WordPress, sobre la lista de antes
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` mantiene bajo el número de peticiones por segundo: así corres menos riesgo de ralentizar el sitio.

### Los comandos listos para cada tecnología

**WordPress.** Busca plugins vulnerables (`vp`) y nombres de usuario (`u`):

```bash
# WordPress: plugins vulnerables y nombres de usuario
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Si la respuesta contiene `password`, el fallo existe:

```bash
# Joomla: configuración legible sin contraseña (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** La primera respuesta lista las páginas abiertas, la segunda la configuración:

```bash
# Spring Boot: variables y páginas de control
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Un `200` con la contraseña de la base de datos ya es un resultado grave:

```bash
# Laravel: archivos con contraseñas y claves
curl -s http://192.168.56.20/.env
```

**Next.js.** Si la primera respuesta te lleva al login y la segunda devuelve `200`, el control de acceso se puede saltar. Las versiones antiguas usan un valor distinto, así que un resultado negativo no descarta el problema:

```bash
# Next.js: compara las dos respuestas (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Si recibes la lista de tipos, tienes el mapa de la API:

```bash
# GraphQL: pide la lista de tipos
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Usa estos comandos solo en sistemas tuyos o con una autorización por escrito. Si encuentras contraseñas reales, detente, recoge la prueba mínima y avisa al cliente.

## Alternativas a Wappalyzer: BuiltWith, WhatRuns y WhatWeb

| Herramienta | Cómo funciona | Cuándo elegirla |
| --- | --- | --- |
| **BuiltWith** | Sitio web con búsquedas e historial | Ver qué usaba un sitio en el pasado |
| **WhatRuns** | Extensión para el navegador | Una segunda opinión mientras navegas |
| WhatWeb | Terminal, con pruebas más o menos agresivas | Leer bien las versiones |
| **httpx** | Terminal, usa el catálogo de Wappalyzer | Revisar cientos de sitios |

La mejor pareja es **Wappalyzer mientras navegas y WhatWeb para confirmar**: leen huellas distintas y se corrigen entre ellas.

## Wappalyzer no encuentra nada: por qué pasa

| Lo que ves | Causa probable | Qué hacer |
| --- | --- | --- |
| Solo Cloudflare u otra CDN | Hay un servicio delante del servidor | Mira los subdominios: a menudo uno responde directamente |
| Ninguna versión | El sitio la oculta | Busca `ver=` en el código de la página o compara los archivos públicos |
| Menos resultados que en el navegador | La página se genera con JavaScript | Cambia al modo `full` |
| El icono se queda vacío | La página ya estaba abierta | Recárgala |

## Cómo ocultar las tecnologías de tu sitio

Quita primero los números de versión, que son el dato más cómodo para quien ataca:

```bash
# nginx, dentro del bloque http
server_tokens off;
```

```bash
# PHP, en el archivo php.ini
expose_php = Off
```

```bash
# WordPress, en el archivo functions.php del tema hijo
remove_action('wp_head', 'wp_generator');
```

Después revisa el resultado con los dos comandos `curl` de antes. Recuerda, sin embargo, que **ocultar no es reparar**: un plugin viejo sigue siendo atacable aunque no tenga número.

- **Actualiza** programas, plugins y librerías, y quita los que no uses.
- **Cierra** `/actuator`, `/.env` y los archivos `.map` desde el servidor web.
- **Frena al robot** de Wappalyzer con una regla para `WappalyzerBot` en robots.txt. Quien visita el sitio con la extensión verá igualmente las tecnologías.
- **Lleva un registro** de lo que usas: cuando salga un fallo sabrás enseguida si te afecta.

### Cómo detectar quién está analizando tu sitio

Quien usa solo la extensión parece un visitante normal: **en los logs no se distingue**. En cambio se ve el paso siguiente, cuando empiezan las pruebas sobre muchas direcciones. Este comando cuenta las páginas inexistentes pedidas por cada IP:

```bash
# Direcciones que piden muchas páginas inexistentes
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Una IP con cientos de errores 404 en pocos minutos está buscando algo. Si entre las peticiones ves `/.env`, `/actuator/env` o `/wp-json/` en un sitio que no los usa, es un escaneo automático.

## Preguntas frecuentes

**¿Es legal usar Wappalyzer?** Sí: lee lo que el sitio envía a cualquier visitante. Las pruebas siguientes, como WPScan o Nuclei, en cambio requieren autorización.

**¿Se da cuenta el sitio de que uso Wappalyzer?** Con la extensión no, porque trabaja en tu navegador. Las herramientas de terminal, en cambio, envían peticiones que quedan en los logs.

**¿Wappalyzer encuentra vulnerabilidades?** No. Dice qué programas hay. Te toca a ti buscar si esa versión tiene fallos conocidos.

**¿Puedo ver qué tema de WordPress usa un sitio?** A menudo sí. En el código de la página el nombre aparece después de `wp-content/themes/`.

## Fuentes

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei y WPScan: de la tecnología a los controles](https://github.com/projectdiscovery/nuclei)
- [NVD: fallos ligados a la tecnología encontrada](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
