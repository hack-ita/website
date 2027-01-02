---
title: "Maltego: qué es, descarga, precio y cómo usarlo para OSINT"
description: "Maltego explicado fácil: qué es, si es gratis, cómo descargarlo y tu primera búsqueda. Transforms, Machines y ejemplos OSINT para pentest y cómo verificarlos."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**Maltego es un programa que busca información pública sobre dominios, emails, personas y redes y la muestra como un mapa de conexiones.** Hay una versión gratuita. Aquí verás cómo instalarlo, cómo hacer tu primera búsqueda y cómo usarlo en un test de seguridad sin confundir una pista con una prueba.

## ¿Qué es Maltego y para qué sirve?

Maltego es un programa de **OSINT**, es decir, de búsqueda en fuentes públicas. Partes de un dato, por ejemplo un dominio, un email o una dirección IP. Maltego consulta varias fuentes y dibuja un **mapa** de lo que está conectado.

Sirve cuando los datos son muchos e importan las relaciones: dos webs en el mismo servidor, la misma persona detrás de dos empresas, un subdominio antiguo olvidado. Un pentester lo usa para preparar una prueba autorizada. Quien defiende lo usa para ver qué se encuentra por ahí sobre su propia empresa.

Con cinco términos basta para entender el programa:

| Término | Qué significa | Ejemplo |
| --- | --- | --- |
| **Entity** | Un punto del mapa | `example.com`, una IP, un email |
| **Transform** | La búsqueda que parte de un punto y encuentra otros | Del dominio a sus IP |
| **Link** | La línea entre dos puntos | Este dominio usa esta IP |
| **Pivot** | Volver a partir de un punto recién encontrado | De la IP a los otros sitios alojados allí |
| **Machine** | Varias Transform lanzadas seguidas | Footprint L1 sobre un dominio |

![Maltego consulta las fuentes y dibuja los vínculos](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBNYWx0ZWdvIHwgRnVlbnRlcyBww7pibGljYXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgSW50cm9kdWNlIHVuIGRvbWluaW8mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVHJhbnNmb3JtOiDCv3F1w6kgc2FiZXM/JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IElQLCBlbWFpbCwgc3ViZG9taW5pb3MmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgTWFwYSBkZSBsb3MgdsOtbmN1bG9zJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBpdm90IGVuIHVuIHB1bnRvIG51ZXZvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ5MSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ3OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI3MS43NzM3IiB5PSIxMTQiIHdpZHRoPSIyMzcuNzg2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gSW50cm9kdWNlIHVuIGRvbWluaW88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzMy4xMDYiIHk9IjE4NyIgd2lkdGg9IjI3Mi40NTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm06IMK/cXXDqSBzYWJlcz88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNiIgeDI9IjQ1NC42NjciIHkyPSIyMzYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Mi43MzYiIHk9IjI2MCIgd2lkdGg9IjI1My4xOTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBJUCwgZW1haWwsIHN1YmRvbWluaW9zPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzA5IiB4Mj0iMjg0IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2OS4yNjk5IiB5PSIzMzMiIHdpZHRoPSIyNDIuNzk0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gTWFwYSBkZSBsb3MgdsOtbmN1bG9zPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODIiIHgyPSIxMDUuMzMzIiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1OS40NDczIiB5PSI0MDYiIHdpZHRoPSIyNjIuNDM5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUGl2b3QgZW4gdW4gcHVudG8gbnVldm88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0NTUiIHgyPSIyNzYiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Uw7o8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWx0ZWdvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RnVlbnRlczwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5ww7pibGljYXM8L3RleHQ+Cjwvc3ZnPgo=)

## ¿Maltego es gratis? Planes y precios

Sí, existe un plan gratuito sin caducidad. Se llama **Basic** e incluye la Community Edition, a menudo abreviada como Maltego CE. Estos son los precios leídos en el sitio oficial el 1 de enero de 2027:

| Plan | Precio | Créditos al mes |
| --- | --- | --- |
| Basic | 0 euros | 200 |
| Basic+ | 0 euros, con correo de un organismo público o de una organización | 1.000 |
| Entry | 3.000 euros al año | 10.000 |
| Professional | 7.500 euros al año | 20.000 o 40.000 |
| Enterprise | A consultar | A negociar |

La versión gratuita tiene dos límites que notarás pronto: **24 resultados por cada Transform** y **10.000 entities por grafo**. Los créditos sirven para los datos que vende Maltego, y los que no uses se pierden a fin de mes.

En las guías antiguas todavía encontrarás los nombres Classic y XL, pero hoy ya no están en la página de precios. Si necesitas usar el plan gratuito para trabajar, revisa antes el contrato en la web.

### Maltego license key, keygen y crack

No necesitas una clave de licencia para el plan gratuito: entras con una cuenta, el **Maltego ID**. Los «keygen» y los «crack» son programas de desconocidos que ejecutas en tu PC, es decir, la vía más clásica para infectarte con malware. Además, las búsquedas pasan por los servidores de Maltego y de otros proveedores, así que un programa modificado no te regala los datos de pago.

## Maltego download: descarga e instalación

Descárgalo solo desde **maltego.com**. Necesitas Java de 64 bits, versión 8, 11 o 17, y al menos 8 GB de RAM.

| Sistema | Qué elegir |
| --- | --- |
| Windows | El archivo EXE con Java incluido, si no tienes ya Java |
| Mac | El archivo DMG, para arrastrar a Aplicaciones |
| Linux | El paquete DEB, RPM o ZIP |
| Kali Linux | El paquete `maltego`, con `apt` |

En Kali:

```bash
sudo apt update
sudo apt install maltego
```

En Ubuntu y Debian descarga el DEB y, desde la misma carpeta, usa su nombre en lugar del que aparece en el ejemplo:

```bash
sudo apt install ./Maltego.deb
```

En el primer arranque elige **Maltego ID**, luego **Online Activation** y **Browser Login**. Inicia sesión en el navegador y vuelve al programa.

## ¿Cómo utilizar Maltego? Tu primera búsqueda

1. Abre un grafo nuevo.
2. Arrastra a la hoja una entity **Domain** y escribe el dominio: el tuyo, o uno para el que tengas permiso.
3. Haz clic derecho: aparece la lista de Transform adecuadas para un dominio.
4. Lanza primero las que trabajan con el DNS: encuentran nombres, servidores de correo y direcciones IP.
5. Elige un resultado interesante y vuelve a partir de ahí. Eso es el pivot.

Lanza una Transform cada vez. Con «todas a la vez» gastas créditos y llenas el grafo de datos que no pediste.

### Las Machine: una búsqueda ya preparada

Una Machine ejecuta varios pasos sola. Pulsa **Run Machine**, elige una, escribe el dominio y pulsa **Finish**. Estas ya vienen incluidas y son gratuitas:

| Machine | Cuándo usarla |
| --- | --- |
| Footprint L1 | Primer vistazo a un dominio |
| Footprint L2 y L3 | Búsqueda más amplia, con más resultados que depurar |
| Footprint XXL | Empresas con muchos dominios |
| Company Stalker | Emails relacionados con un dominio |
| Person - Email Address | Email de una persona |

Empieza por L1. Las demás amplían la búsqueda y, con ella, también los errores.

## Maltego OSINT: tres búsquedas útiles en un pentest

Los ejemplos usan `example.com`. Aplica los mismos pasos solo al perímetro que aparezca en tu encargo.

### Del dominio a los servidores olvidados

Es la búsqueda que más rinde. Parte del dominio, encuentra los subdominios y mira los nombres: `old`, `dev`, `staging` y `vpn` suelen indicar máquinas que nadie actualiza.

Una fuente excelente son los **certificados HTTPS**: cada certificado público acaba en un registro abierto a todos, con los nombres de los sitios. Puedes leerlo incluso sin Maltego:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

Desde las IP encontradas ve a [Shodan](/es/articulos/shodan/), que muestra puertos y servicios ya vistos por otros sin que tú toques el servidor.

### Del email a la persona

Desde una dirección de empresa puedes llegar al nombre, a los perfiles públicos y al esquema de los correos, por ejemplo nombre punto apellido. Ese esquema sirve para preparar la lista de usuarios de una prueba de contraseñas autorizada.

Si el email aparece en una filtración de datos, tienes una **pista, no una contraseña**. Hay que ver qué contiene esa filtración. Si hay un hash, pruébalo sin conexión con [Hashcat](/es/articulos/hashcat/); si solo está el email, sabes únicamente que esa cuenta existía.

### De la IP a otros sitios

Desde la IP puedes pasar a la red y a otras webs alojadas allí. Cuidado con los **hostings compartidos**: en una misma dirección pueden convivir cientos de sitios de otras personas. Estar cerca no significa pertenecer a la misma empresa.

## Comprobar un resultado antes de creerlo

Una línea en el grafo dice «una fuente ha conectado estos dos datos». No dice que sea verdad hoy. Antes de ponerlo en un informe hazte tres preguntas: ¿de qué fuente viene?, ¿de cuándo es?, ¿lo confirma una segunda fuente?

Para un dominio bastan tres comandos. Los dos primeros piden información a servicios públicos; el tercero **contacta de verdad con el servidor**, así que necesitas permiso:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Importar datos de theHarvester en Maltego

theHarvester es más rápido para recoger emails y subdominios; Maltego es mejor para mostrarlos. Úsalos juntos. Primero recoge y guarda en JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Después guarda este script como `harvest_to_csv.py`. Crea una tabla con el dominio en la primera columna y lo encontrado en la segunda:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Con un archivo de prueba el resultado es este:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

En Maltego abre la pestaña **Import | Export**, elige **Import a 3rd Party Table** e indica qué contiene cada columna. El programa dibuja las líneas solo.

## Crear una Transform en Python

Si tienes una fuente propia, por ejemplo un inventario interno, puedes conectarla. Muchas guías siguen usando `maltego-trx`, pero ese proyecto fue archivado en julio de 2026. El actual se llama **maltego-transforms** y necesita Python 3.11 o posterior.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Este `project.py` recibe un dominio y devuelve sus direcciones IP:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Arráncalo y, desde otra terminal, comprueba que la Transform esté:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

En el laboratorio la función, con el dominio `localhost`, devolvió `127.0.0.1`. Para usarla en el programa añade a Maltego la dirección del servidor local, que termina en `/seed`. Deja el servidor solo en tu PC: quien lo alcance puede usar tu fuente.

## ¿Maltego deja rastro?

Normalmente el objetivo no ve nada, porque Maltego consulta fuentes externas. Hay, sin embargo, dos excepciones:

- **algunas Transform contactan con el sitio**, por ejemplo las que hacen una copia o una captura;
- **el proveedor de datos sabe qué has buscado**, con qué cuenta y cuándo.

Para un cliente usa cuentas y claves separadas, lee la descripción de la Transform antes de lanzarla y, al terminar, borra grafos y claves. Recuerda también que estás recogiendo datos de personas reales: en Europa se aplica el RGPD, el reglamento europeo de protección de datos, aunque la información sea pública.

## Cómo defenderte: reducir lo que Maltego encuentra sobre ti

- **Haz la búsqueda sobre tu dominio** un par de veces al año y compara los mapas.
- **Da de baja los subdominios viejos** y borra también su registro DNS.
- **No pongas nombres internos en los certificados**: acaban en un registro público.
- **Comprueba si los emails de la empresa** aparecen en filtraciones de datos y cambia las contraseñas implicadas.
- **Quita los detalles técnicos** de ofertas de trabajo, perfiles y documentos publicados. El autor y los programas escondidos en los archivos se encuentran con FOCA.

## Alternativas a Maltego

| Programa | Opción adecuada cuando |
| --- | --- |
| theHarvester | Quieres emails y subdominios rápido |
| [SpiderFoot](/es/articulos/spiderfoot/) | Quieres lanzar muchas comprobaciones automáticas |
| Recon-ng | Trabajas desde la terminal y quieres repetir los mismos pasos |
| Maltego | Necesitas entender y mostrar las conexiones |

Todos se pueden usar gratis, al menos en alguna versión. Un camino cómodo es recoger con uno de los tres primeros, ordenar con Maltego y verificar a mano.

## Problemas comunes

| Problema | Causa probable | Solución |
| --- | --- | --- |
| Maltego no arranca | Falta Java o es de otra versión | Instala Java 17 de 64 bits, o el paquete de Windows con Java incluido |
| Cero resultados | Falta una clave, o se acabaron los créditos | Revisa la configuración de la Transform y tu cuenta |
| Siempre 24 resultados | Es el límite de la versión gratuita | Parte de un dato más preciso |
| Grafo ilegible | Demasiados puntos | Borra los que no tienen conexiones y divide en varios archivos |

## Preguntas frecuentes

**¿Maltego es seguro y fiable?** El programa oficial sí, si lo descargas desde su web. Los resultados, en cambio, hay que comprobarlos: dependen de las fuentes.

**¿Maltego es legal?** Sí. Depende de cómo lo uses: recopilar datos de una persona sin un motivo válido puede vulnerar su privacidad, e intentar acceder a sistemas encontrados sin permiso es delito.

**¿Se puede usar Maltego online?** Sí, existe una versión de Maltego Graph para el navegador. En tu cuenta ves si tu plan la incluye.

**¿Maltego escanea los puertos?** No, no es su función. Puede mostrarte datos ya recogidos por otros, como los de Shodan. Para un escaneo usa Nmap.

## Fuentes

- [Maltego Docs: límites de la Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: instalación, requisitos y activación](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machines e importación de tablas](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
