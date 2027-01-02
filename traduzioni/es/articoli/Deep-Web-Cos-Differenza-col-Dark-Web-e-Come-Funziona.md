---
title: "Deep Web: qué es, cómo entrar y diferencia con la Dark Web"
description: "Deep web: qué es, cómo entrar, qué buscadores usar y en qué se diferencia de la dark web. Con las técnicas para encontrar páginas ocultas y cómo protegerlas."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
La **deep web** es todo lo que está en línea pero que Google no muestra: tu correo, la banca online, los historiales médicos, los archivos con buscador interno. La usas a diario con un navegador normal, casi siempre después de iniciar sesión. La **dark web** es otra cosa: una parte pequeña escondida a propósito, a la que solo se llega con programas como Tor. Aquí encontrarás la diferencia, cómo entrar en la deep web, qué buscadores usar y cómo un hacker ético descubre las páginas que una empresa creía invisibles.

## Deep web: qué es y qué contiene

Lo que no aparece en Google es deep web. Un buscador trabaja en tres pasos: encuentra una página, la lee y la guarda en su índice, es decir, en la lista de la que saca los resultados. Si falla uno de los tres, la página existe pero no aparece en las búsquedas.

Pasa por motivos muy normales:

| Por qué queda fuera | Ejemplo |
| --- | --- |
| Hace falta iniciar sesión | Correo, banca online, área de clientes, chats privados |
| La página solo se genera tras una búsqueda | Horarios de trenes, catálogo de una biblioteca |
| Hace falta una suscripción | Artículos de pago, revistas científicas |
| El sitio pide que no se muestre | Páginas con la regla `noindex` |
| Nadie la ha enlazado nunca | Un archivo subido y olvidado en el servidor |

Los cuatro primeros casos son intencionados. El último suele ser un error, y es el que interesa a quien hace [OSINT](/es/articulos/maltego/) (búsqueda de información en fuentes abiertas) y pentest.

> «No sale en Google» no significa «está protegido». Si una página se abre sin login, cualquiera que conozca su dirección puede leerla.

## Diferencia entre surface web, deep web y dark web

| Aspecto | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| Qué es | Las páginas que encuentras con Google | Las páginas fuera del índice | Una parte pequeña escondida a propósito |
| Cómo se abre | Navegador normal | Navegador normal, normalmente con login | Tor Browser o programas parecidos |
| Direcciones | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Ejemplo | Un periódico online | Tu bandeja de correo | Un foro accesible solo con Tor |
| ¿Es legal? | Sí | Sí | Entrar, sí; comprar droga o datos robados, no |

Toda la dark web está fuera de Google, así que forma parte de la deep web. Lo contrario no vale: tu correo es deep web, pero no tiene nada que ver con la dark web. Para la parte escondida tienes la guía sobre la [dark web](/es/articulos/dark-web/).

### Iceberg de la deep web: ¿de verdad es el 90% de Internet?

Nadie lo sabe. La cifra circula junto a la imagen del iceberg, y casi todas las estimaciones vienen de un estudio de Michael Bergman publicado en 2001, cuando la web era otra cosa. Que la parte no indexada sea mucho mayor es razonable. Lo que no existe es una cifra precisa y actualizada.

## Cómo entrar en la deep web

No hace falta nada especial: no existe una puerta de entrada única. Depende de lo que busques:

1. Para tus datos, abre el sitio e inicia sesión: correo, banca, historial clínico electrónico.
2. Para documentos e investigación, usa los buscadores especializados de la siguiente sección.
3. Para una página borrada, busca la copia en la Wayback Machine.
4. Para un archivo público, entra en el sitio y usa su buscador interno: Google ve la caja de búsqueda, no todos los resultados.

Ninguno de estos pasos requiere un programa especial.

### ¿Hace falta Tor?

No. Tor Browser sirve para los sitios `.onion`, es decir, para la dark web. Es una versión de Firefox que hace pasar el tráfico por varios ordenadores de voluntarios. Usarlo para leer el correo no te lleva a ningún sitio nuevo.

### Entrar en la deep web desde Android

Igual que en el ordenador: navegador o app, y login. En las tiendas de apps hay algunas con «Deep Web» en el nombre que prometen accesos secretos. Son navegadores con una etiqueta llamativa: antes de instalar una, mira quién la publica y qué permisos pide. Para los sitios `.onion` en Android existe la versión oficial de Tor Browser.

### ¿Hay alguna página para entrar en la Deep Web?

No, y desconfía de quien te venda una. Las listas de «deep web links» contienen casi siempre direcciones `.onion`, o sea, de dark web, y muchas están caídas o son copias fraudulentas de otros sitios.

## Buscador deep web: las herramientas que conviene usar

Estas herramientas buscan donde Google no llega bien. Son legales, de consulta gratuita y se abren con el navegador que ya tienes.

| Herramienta | Qué encuentras |
| --- | --- |
| Wayback Machine | Versiones antiguas de sitios, incluso desaparecidos |
| Google Scholar y BASE | Artículos científicos y tesis |
| PubMed | Investigaciones médicas |
| WorldCat y Biblioteca Nacional de España | Catálogos de bibliotecas, en el mundo y en España |
| crt.sh | Certificados de los sitios, y por tanto sus subdominios |
| [Shodan](/es/articulos/shodan/) | Dispositivos y servicios conectados a Internet |
| Ahmia | Sitios `.onion`, es decir, de dark web |

## Cómo encuentran los hackers las páginas ocultas

Para quien ataca, la deep web interesante es la que nació por error: copias de seguridad, paneles antiguos, documentos internos. En los pentest esta fase se llama reconocimiento (recopilación de información antes del ataque). En los ejemplos, `example.com` es un marcador de posición: en su lugar pon solo un dominio tuyo o uno para el que tengas autorización por escrito.

![Desde una página olvidada hasta los datos](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IEZ1ZW50ZXMgcMO6YmxpY2FzIHwgU2l0aW8gZGUgbGEgZW1wcmVzYSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBCdXNjYSBkaXJlY2Npb25lcyBhbnRpZ3VhcyB5IHN1YmRvbWluaW9zJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFVuYSBydXRhIHF1ZSBHb29nbGUgbm8gbXVlc3RyYSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBBYnJlIGxhIHDDoWdpbmEgc2luIGxvZ2luJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgRWwgc2Vydmlkb3IgcmVzcG9uZGUgY29uIGxvcyBkYXRvcyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0NjQiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzIuNDgzMyIgeT0iMTE0IiB3aWR0aD0iMzE2LjM2NyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEJ1c2NhIGRpcmVjY2lvbmVzIGFudGlndWFzIHk8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zdWJkb21pbmlvczwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNjAuNzk1NSIgeT0iMjEwIiB3aWR0aD0iMjU5Ljc0MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFVuYSBydXRhIHF1ZSBHb29nbGUgbm88L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5tdWVzdHJhPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNDguMzk1IiB5PSIzMDYiIHdpZHRoPSIyNjMuMjA5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBYnJlIGxhIHDDoWdpbmEgc2luIGxvZ2luPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzU1IiB4Mj0iNDU0LjY2NyIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTQuNDY3NCIgeT0iMzc5IiB3aWR0aD0iMzcxLjA2NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gRWwgc2Vydmlkb3IgcmVzcG9uZGUgY29uIGxvcyBkYXRvczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQyOCIgeDI9IjEwNS4zMzMiIHkyPSI0MjgiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BdGFjYW50ZTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RnVlbnRlczwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnDDumJsaWNhczwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlNpdGlvIGRlIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmVtcHJlc2E8L3RleHQ+Cjwvc3ZnPgo=)

### Google dork: lo que el índice ya ha recogido

Un dork es una búsqueda con operadores que acotan los resultados. Encuentra los archivos que han acabado en el índice por error.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

La última línea muestra los subdominios distintos del principal. Hay miles de búsquedas ya hechas en la [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), mantenida por OffSec. Los documentos encontrados revelan además otras cosas: con FOCA lees nombres de usuario y programas que quedaron en los metadatos (la información oculta dentro de un archivo).

### robots.txt y sitemap: la lista que el sitio publica por sí mismo

El archivo `robots.txt` indica a los buscadores qué carpetas no visitar. Es público, así que a veces señala justo lo que se quería ocultar.

```bash
# Carpetas que el sitio pide no visitar
curl -s https://example.com/robots.txt | grep -i disallow
# Direcciones declaradas en el sitemap
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: las direcciones de ayer

Un panel quitado del menú puede seguir activo. El archivo conserva las direcciones vistas a lo largo de los años:

```bash
# Todas las direcciones archivadas del dominio, sin duplicados
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Solo los archivos que normalmente no deberían ser públicos
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certificados: los subdominios que nadie ha publicitado

Casi todo certificado HTTPS acaba en un registro público. Ahí encuentras nombres como `dev`, `vpn` o `staging`.

```bash
# Nombres presentes en los certificados del dominio
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Para ampliar la búsqueda a otras fuentes están Subfinder y Amass.

### Archivos JavaScript: las direcciones escritas en el código

El código que se ejecuta en el navegador contiene a menudo las rutas de las API (las puertas con las que las aplicaciones intercambian datos).

```bash
# Rutas escritas entre comillas dentro de un archivo JavaScript
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: probar los nombres uno a uno

Si ninguna fuente ayuda, se prueba una lista de nombres comunes y se mira cómo responde el servidor.

```bash
# Prueba los nombres de la lista y muestra solo las respuestas útiles
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Lo mismo para los archivos de copia de seguridad
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` elige los códigos que mostrar, y `-rate` limita las peticiones por segundo para no saturar el servidor. Filtros, subdominios y parámetros están en la guía de ffuf; como alternativa está Gobuster.

### De la página encontrada al acceso a los datos

Encontrar una dirección es la mitad del trabajo. La prueba seria es comprobar si de verdad está protegida:

| Lo que encuentras | Lo que pruebas | Si funciona |
| --- | --- | --- |
| Una página interna | Abrirla sin login | Falta el control de accesos |
| `/api/invoices?id=10` | Pasar de 10 a 11 con un usuario de prueba tuyo | Es un IDOR: ves datos de otros |
| Una carpeta `/.git/` | Leer `/.git/HEAD` | El código fuente se puede reconstruir |
| Un almacenamiento en la nube | Listar los archivos sin credenciales | El bucket (la carpeta en la nube) es público |
| Un panel antiguo | Buscar versión y credenciales de fábrica | Punto de entrada en la red |

```bash
# Código de respuesta de cada dirección encontrada: un 200 sin login merece atención
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Repositorio Git expuesto: si responde con «ref:», hay un problema
curl -s https://example.com/.git/HEAD
# Bucket S3 legible por cualquiera
aws s3 ls s3://example-bucket --no-sign-request
```

En una auditoría autorizada te detienes en la prueba mínima: un solo documento, nada de copias masivas. Para el almacenamiento en la nube está S3Scanner.

## Laboratorio: esconde una página y encuéntrala

Bastan cinco minutos y tu ordenador. Este sitio de prueba tiene una carpeta «secreta» citada solo en `robots.txt`.

```bash
# Crea el sitio de prueba
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Arráncalo, accesible solo desde tu ordenador
python3 -m http.server 8080 --bind 127.0.0.1
```

Desde una segunda terminal, haz de atacante:

```bash
# El propio sitio indica la carpeta
curl -s http://127.0.0.1:8080/robots.txt
# La respuesta es 200: el archivo se abre sin login
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Una lista de cuatro nombres basta para encontrarla aunque no haya robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

El primer comando muestra `Disallow: /old-backup/`, el segundo `200`, el último `old-backup` y `js`. Ninguna de estas páginas está en Google, y sin embargo todas están abiertas.

## Cómo proteger las páginas que no deben encontrarse

Solo hay una regla: **esconder no es proteger**. Cada página reservada debe exigir que te identifiques, aunque nadie conozca su dirección.

| Medida | Qué hace | ¿Basta por sí sola? |
| --- | --- | --- |
| Login y permisos controlados por el servidor | Bloquea a quien no debe entrar | Sí, es la base |
| `noindex` | Quita la página de los resultados de Google | No, la página sigue abierta |
| `robots.txt` | Pide a los buscadores que no la visiten | No, y además es público |
| Dirección larga y aleatoria | Dificulta adivinarla | No, puede acabar en un chat o en los logs |

Un detalle en el que fallan muchos: si bloqueas una página en `robots.txt`, Google no puede leer su `noindex` y la dirección puede aparecer igualmente. Lo explica la [documentación de Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing): para quitar una página del índice hace falta `noindex` sin bloqueo, o una contraseña.

En Nginx una carpeta se cierra así:

```nginx
# Contraseña obligatoria y ninguna presencia en los buscadores
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Nunca se sirven los archivos ocultos como .git y .env
location ~ /\.(?!well-known) {
    deny all;
}
```

Quien busca páginas ocultas deja rastro: cientos de errores 404 desde la misma dirección en pocos minutos. Para verlos:

```bash
# Direcciones IP que más páginas inexistentes han pedido
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Después repite cada mes contra tus propios sitios las búsquedas de esta guía: dorks, certificados y archivo. Lo que encuentras tú lo puede encontrar cualquiera.

## ¿Es delito entrar en la Deep Web? ¿Es peligrosa?

No es delito: la usas cuando lees el correo. Sí lo es entrar en un área protegida sin permiso: en España rige el artículo 197 bis del Código Penal. Una dirección adivinada no es una invitación: si encuentras datos ajenos expuestos, para y avisa a quien gestiona el sitio.

Los virus tampoco tienen que ver con que una página salga o no en Google. Los riesgos reales son dos: el phishing, es decir, páginas de login falsas que roban la contraseña, y tus datos que salen de un servicio hackeado. En el segundo caso, lee qué hacer después de una filtración de datos.

## Los niveles de la deep web y la leyenda de Mariana's Web

En Internet circula una imagen con cinco, siete u ocho niveles, hasta **Mariana's Web**, un fondo secreto al que solo se llega con ordenadores cuánticos. No existe ninguna red documentada con ese nombre, ni una clasificación técnica por niveles. Las distinciones reales son tres: indexado, no indexado y accesible solo con redes como Tor.

### Vídeos inquietantes y red room

Los «vídeos de la deep web» que encuentras en YouTube están, precisamente, en YouTube. Suelen ser películas de ficción o juegos de enigmas con un título llamativo. Las **red room**, transmisiones de violencia de pago, se consideran un bulo: nunca se ha demostrado ninguna. Los sitios que venden la entrada quieren tu dinero.

Lo mismo vale para los «experimentos humanos» y las «muñecas humanas»: son relatos de terror escritos como si fueran reales, copiados de un sitio a otro sin una fuente comprobable.

### ¿Son reales los payasos de la deep web?

No, son personajes. Duffy, Minimini y Dindon nacen en los vídeos del youtuber Fede Vigevani, que desde 2023 cuenta que los «compró» en la deep web. De esos vídeos han salido muñecos, disfraces y un [espectáculo en directo en Ciudad de México](https://www.timeoutmexico.mx/ciudad-de-mexico/teatro/la-carpa-del-terror-de-los-payasos-de-la-deep-web).

Quien busca la «tienda de payasos de la deep web» encuentra juguetes a la venta en tiendas normales, no un mercado escondido. Si un sitio pide criptomonedas para enviarte un payaso de verdad, es una estafa.

### Billetes falsos y otros anuncios

Los anuncios de billetes falsos están en la dark web, en Telegram y también en las redes sociales normales. Suelen ser estafas para quien compra, y comprar dinero falso para usarlo es delito de todos modos.

## Deep web y Telegram

Telegram no es la deep web. Pero los chats privados no aparecen en Google, así que la definición técnica sí los incluye. Los canales y grupos de «deep web» ofrecen a menudo archivos de contraseñas robadas o enlaces: dentro hay malware, estafas y datos de personas reales. Quien trabaja en ciberdefensa los observa para saber si su empresa ha sido nombrada, sin comprar ni descargar nada.

## Deep Web: el documental y el álbum

«Deep Web» es también el título de un documental de 2015 de Alex Winter. Cuenta la historia de Silk Road, el mercado oculto, y el juicio a Ross Ulbricht. Así que, pese al título, en realidad trata de la dark web. «No Love Deep Web», en cambio, es un álbum del grupo Death Grips, publicado en 2012.

## Preguntas frecuentes sobre la deep web

### ¿Cuál es la diferencia entre deep web y dark web?

La deep web es todo lo que los buscadores no muestran, como tu correo. La dark web es la parte pequeña que solo se abre con redes como Tor.

### ¿Cómo se accede a la deep web?

Con un navegador normal: abres el sitio e inicias sesión, o usas su buscador interno. Tor sirve solo para las direcciones `.onion`.

### ¿Puedo encontrar la deep web con Google?

Por definición no, pero Google puede llevarte al sitio correcto. Desde ahí usas el login o el buscador interno. Los dorks, en cambio, encuentran páginas que están en el índice y no deberían estar.

### ¿Cuál es el mejor buscador para la deep web?

Depende de lo que busques: Google Scholar o BASE para estudios, WorldCat para libros, Wayback Machine para sitios desaparecidos, Ahmia para sitios `.onion`.

### ¿Puede la policía ver lo que hago en la deep web?

Leer tu correo o tu banco es una actividad normal. En una investigación, los proveedores de servicios pueden tener que entregar los datos que conservan, como con cualquier otro sitio.

## Fuentes

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: reconocimiento, metafile; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Laboratorio local probado el 1/1/2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
