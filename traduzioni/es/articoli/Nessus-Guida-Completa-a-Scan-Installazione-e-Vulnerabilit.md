---
title: "Nessus: qué es, cómo usarlo y cómo instalarlo gratis"
description: "Guía de Nessus: descarga, instalación en Kali Linux y Windows, límites de la versión gratuita, escaneos con credenciales, informes y confirmación de fallos."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
slug: nessus
keyword: nessus
ai_label: translated
---
**Nessus es el programa de Tenable que busca fallos conocidos en ordenadores, servidores y equipos de red.** La versión gratuita, Nessus Essentials, cubre hoy 5 direcciones IP. Aquí lo instalas, haces el primer escaneo y aprendes a distinguir qué resultados importan, cómo confirmarlos y cómo evitar que alguien robe la cuenta que usas para escanear.

## ¿Qué es Nessus y para qué sirve?

Nessus es un **escáner de vulnerabilidades** (un programa que busca fallos conocidos) desarrollado por **Tenable**. Se conecta a las máquinas que le indiques, reconoce puertos, servicios y versiones, y los compara con miles de comprobaciones ya preparadas, llamadas **plugins**. Al final te da una lista ordenada por gravedad, con la explicación y la corrección.

Quien protege una red lo usa para saber qué actualizar primero. Quien hace evaluación de vulnerabilidades o pruebas de penetración lo usa para no olvidar nada en una red grande. Nessus encuentra los fallos, pero no los explota: entrar sigue siendo tarea tuya.

## Cómo funciona un escaneo con Nessus

![Del escaneo de Nessus a la comprobación final](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBNw6FxdWluYSB8IFTDuiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBCdXNjYSBwdWVydG9zIHkgc2VydmljaW9zIGFiaWVydG9zJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFJlc3BvbmRlIGNvbiBub21icmVzIHkgdmVyc2lvbmVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBydWViYSBsb3MgcGx1Z2lucyBhZGVjdWFkb3MgcGFyYSBlc29zIHNlcnZpY2lvcyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBJbmZvcm1lIG9yZGVuYWRvIHBvciBncmF2ZWRhZCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBDb25maXJtYXMgZWwgZmFsbG8gYSBtYW5vJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjUzNSIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI0Ni4xNTc5IiB5PSI4OSIgd2lkdGg9IjI4OS4wMTgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBCdXNjYSBwdWVydG9zIHkgc2VydmljaW9zPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+YWJpZXJ0b3M8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjUxLjkzNTkiIHk9IjE4NSIgd2lkdGg9IjI3Ny40NjIiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSZXNwb25kZSBjb24gbm9tYnJlcyB5PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dmVyc2lvbmVzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzNC43OTQ1IiB5PSIyODEiIHdpZHRoPSIzMTEuNzQ0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHJ1ZWJhIGxvcyBwbHVnaW5zPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+YWRlY3VhZG9zIHBhcmEgZXNvcyBzZXJ2aWNpb3M8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTMiIHgyPSIyNzYiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjExMC4wNjgiIHk9IjM3NyIgd2lkdGg9IjMzOS44NjQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEluZm9ybWUgb3JkZW5hZG8gcG9yIGdyYXZlZGFkPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDI2IiB4Mj0iNDU0LjY2NyIgeTI9IjQyNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjI5LjA2MiIgeT0iNDUwIiB3aWR0aD0iMjgwLjU0MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIENvbmZpcm1hcyBlbCBmYWxsbyBhIG1hbm88L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0OTkiIHgyPSIyODQiIHkyPSI0OTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5lc3N1czwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+TcOhcXVpbmE8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Uw7o8L3RleHQ+Cjwvc3ZnPgo=)

Los plugins están escritos en **NASL**, el lenguaje de Nessus. Cada resultado indica su número: guárdalo, porque sirve para buscar la ficha oficial y repetir solo esa comprobación.

## ¿Es gratuito Nessus? Essentials, Professional, Expert y precios

Sí, **Nessus Essentials es gratuito**, pero hoy cubre solo **5 direcciones IP**. Muchas guías siguen hablando de 16: era el límite antiguo. Sus plugins llegan con 30 días de retraso, así que no verá los fallos recién publicados.

| Versión | Direcciones IP | Precio | Para quién |
| --- | --- | --- | --- |
| Essentials | 5 | Gratis | Estudio y red de casa |
| Essentials Plus | 20 | 199 dólares al año, gratis para estudiantes y docentes verificados | Laboratorio, plugins en tiempo real |
| Professional | Ilimitadas | 4.790 dólares al año | Consultores y pentesters |
| Expert | Ilimitadas | En la web de Tenable | Quien también revisa webs, nube y dominios expuestos |

Las 5 direcciones cuentan en total, no por escaneo. Una dirección sale del cómputo si no la escaneas durante 90 días. Los escaneos que buscan solo los equipos encendidos no consumen licencia: úsalos para elegir las cinco que importan.

## Descargar Nessus: dónde conseguirlo

Descárgalo solo desde la página oficial `tenable.com/downloads/nessus`. El paquete correcto depende del sistema:

| Sistema | Archivo que elegir |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Evita las copias con crack y las webs que prometen Nessus Professional gratis: es un programa que funciona como administrador y conoce todos tus fallos.

## Cómo instalar Nessus en Kali Linux, Debian y Ubuntu

Los ejemplos usan la versión 10.12.7: cambia el número por el que hayas descargado. Compara antes el hash SHA256 con el de la página de descarga.

```bash
# Instala el paquete descargado
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Inicia Nessus y comprueba que esté activo
sudo systemctl start nessusd
systemctl status nessusd

# Inícialo también en cada arranque
sudo systemctl enable nessusd
```

1. Abre `localhost:8834` en el navegador, con https delante. **8834** es el puerto predeterminado de Nessus.
2. Acepta la advertencia del certificado: lo genera el propio programa.
3. Elige Nessus Essentials y regístrate para recibir por correo el **código de activación**.
4. Crea usuario y contraseña, y espera a que terminen de prepararse los plugins. Hasta entonces no puedes lanzar escaneos.

Si quieres introducir el código desde la terminal o comprobar la licencia:

```bash
# Código de activación y estado de la licencia
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus en Windows y macOS

Abre el instalador, acepta la licencia y deja la carpeta propuesta. Al final se abre el navegador en la página de Nessus. En Windows el servicio se llama **Tenable Nessus**: si la página no responde, reinícialo desde Servicios.

### Nessus con Docker

La imagen oficial está pensada para Nessus Professional o para un escáner conectado a las otras plataformas de Tenable:

```bash
# Imagen oficial para Docker
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

El contenedor no guarda los datos: si lo reemplazas, pierdes escaneos y configuración. Para aprender es más cómoda la instalación normal.

## Cómo usar Nessus: el primer escaneo

1. **Encuentra los equipos encendidos.** Haz clic en **New Scan**, elige **Host Discovery** y escribe la red, por ejemplo `192.168.56.0/24`.
2. **Elige los objetivos.** Abre el resultado y marca las direcciones que te interesan.
3. **Crea el escaneo de verdad.** Elige **Basic Network Scan** e introduce esas direcciones.
4. **Revisa los puertos.** En Discovery puedes pasar de los comunes a todos.
5. **Lanza y lee.** Pulsa **Launch** y abre la pestaña Vulnerabilities.

Por defecto Nessus prueba unos 4.790 puertos TCP comunes. El escaneo de puertos UDP está desactivado: si buscas SNMP o DNS, actívalo. Antes de empezar puedes mirar la red también con [Nmap](/es/articulos/nmap/).

### Qué modelo de escaneo elegir

| Modelo | Cuándo usarlo |
| --- | --- |
| Host Discovery | Saber qué equipos están encendidos |
| Basic Network Scan | Primera pasada en cualquier máquina |
| Advanced Scan | Decidir tú puertos, velocidad y plugins |
| Advanced Dynamic Scan | Buscar un fallo concreto, filtrando por CVE |
| Credential Validation | Probar las credenciales antes del escaneo largo |
| Credentialed Patch Audit | Listar las actualizaciones que faltan |
| Active Directory Starter Scan | Buscar Kerberoasting, contraseñas vacías y delegaciones peligrosas |

Para un fallo recién publicado crea un **Advanced Dynamic Scan** y filtra por el número CVE: compruebas toda la red en busca solo de ese problema.

## Escaneo con credenciales: por qué encuentra mucho más

Sin credenciales, Nessus ve lo que vería un extraño: puertos y versiones. Con una cuenta entra en la máquina y lee las actualizaciones realmente instaladas. Encuentra más y se equivoca menos.

| Escaneo | Qué ve | Cuándo sirve |
| --- | --- | --- |
| Sin credenciales | Servicios accesibles desde la red | Entender qué ve quien ataca |
| Con credenciales | Actualizaciones, programas y configuraciones | Saber qué corregir |

En un trabajo interno haz las dos: la diferencia muestra qué está expuesto de entrada y qué ayuda a quien ya ha entrado.

### Linux: acceso con clave SSH

Crea un usuario solo para Nessus, sin contraseña utilizable, que entre con una clave. Repite la segunda parte en cada servidor:

```bash
# Claves dedicadas a Nessus
ssh-keygen -t ed25519 -f nessus_key

# En el servidor Linux que vas a revisar
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

En Nessus abre **Credentials**, elige **SSH** y carga la clave privada `nessus_key`. Para las comprobaciones completas hacen falta permisos de root: se dan con `sudo`, elegido como método de elevación de privilegios. Si no conoces bien las claves, empieza por la guía de [SSH](/es/articulos/ssh/).

### Windows: qué debe estar abierto

- Una cuenta de administrador de la máquina, mejor si es de dominio y se usa solo para los escaneos.
- Puertos **139** y **445** accesibles desde Nessus.
- El servicio **Registro remoto** activo: Nessus puede iniciarlo por sí solo durante el escaneo.

Si la cuenta es local, Windows quita los privilegios de administrador a quien se conecta desde fuera. Tenable recomienda esta clave del registro:

```bash
:: Solo para las cuentas locales, no para las de dominio
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: Al terminar, deja todo como estaba
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Mientras siga activa, sin embargo, también ayuda a quien ataca: con un hash robado puede usar las cuentas locales por SMB. Quítala en cuanto termines, o usa una cuenta de dominio.

### Cómo saber si las credenciales han funcionado

Es el error más común: el escaneo termina, el informe parece limpio, pero Nessus nunca entró. Busca estos plugins entre los resultados:

| Plugin | Qué te dice |
| --- | --- |
| 19506 | Resumen del escaneo: puertos probados y comprobaciones con credenciales sí o no |
| 141118 | Las credenciales son válidas |
| 110095 | Acceso correcto, sin problemas de permisos |
| 104410 | Acceso fallido |
| 117887 | Ha leído las actualizaciones del sistema |

## Leer los resultados y descartar los falsos positivos

No empieces por el número de filas rojas. Cuatro preguntas ordenan casi todo:

- **¿Existe un exploit público?** El informe lo indica para cada fallo.
- **¿Qué probabilidad hay de que se use?** Mira el **VPR**, la puntuación de Tenable que tiene en cuenta los ataques reales, además del CVSS, que solo mide la gravedad.
- **¿Desde dónde se alcanza?** Un servicio en Internet va antes que uno interno.
- **¿Qué hay en esa máquina?** Un controlador de dominio pesa más que una impresora.

Un falso positivo suele nacer de una versión leída en el banner: la distribución Linux ha corregido el fallo sin cambiar el número. Lee **Plugin Output**, es decir, la prueba recogida, y después confirma. Si quieres ocultar un resultado erróneo usa las **Plugin Rules**: cambian solo el informe, la comprobación se ejecuta igual.

## Del informe de Nessus a los objetivos de una prueba de penetración

Desde **Export** elige el formato `.nessus`: es un archivo XML con todos los detalles. Este script se queda solo con los fallos altos y críticos y pone primero los que tienen un exploit público:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = alta, 4 = crítica
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# Primero los fallos con un exploit público
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Crea una tabla ordenada a partir del informe
python3 report.py scan.nessus > findings.csv
```

Guárdalo como `report.py`. Si el archivo `.nessus` llega de otra persona, trátalo como no fiable, porque estás abriendo un XML escrito por terceros.

### Confirmar los fallos a mano

En el informe final escribe solo lo que has confirmado. Algunos resultados frecuentes se comprueban en pocos segundos:

```bash
# Confirma los fallos SMB
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Confirma los cifrados débiles
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Resultado de Nessus | Qué permite |
| --- | --- |
| MS17-010 (plugin 97833) | Ejecutar comandos en Windows sin conocer credenciales (el fallo EternalBlue) |
| SMB Signing not required (57608) | Retransmitir a esa máquina la autenticación de otro usuario, es decir, el NTLM relay |
| SWEET32 (42873) | Cifrado débil: difícil de explotar, suele estar al final de la lista |

El segundo aparece marcado solo como de gravedad media, y sin embargo en una red Windows abre a menudo el camino hacia el administrador. El color no basta: importa lo que puedes encadenar. El paso a paso completo está en la guía de SMB.

### Llevar los resultados a Metasploit

```bash
# Importa el informe en Metasploit
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Después de `msfconsole`, los comandos se escriben dentro de Metasploit, con su base de datos activa. `vulns` lista los fallos importados, y `services -p 445 -R` pone los equipos con ese puerto abierto como objetivos del siguiente módulo.

## Nessus como objetivo: robar las credenciales del escaneo

Nessus entra en todas las máquinas con una cuenta potente. Para quien ataca es un regalo, y hay dos vías.

**Una máquina comprometida espera el escaneo.** Si Nessus accede por SSH con contraseña, un servidor controlado por el atacante puede registrarla. En Windows puede capturar el intento de acceso, como hace Responder. Esa misma cuenta abre después todas las demás.

**El servidor de Nessus.** Guarda credenciales, informes y la lista de fallos que aún no se han corregido. Una contraseña débil en el puerto 8834 vale lo mismo que un mapa de la red.

| Riesgo | Defensa |
| --- | --- |
| Contraseña SSH registrada por un servidor comprometido | Claves SSH protegidas con frase de paso, nunca contraseñas |
| Cuenta de Windows reutilizada en otro sitio | Cuenta dedicada, activa solo durante el escaneo, con Kerberos en lugar de NTLM |
| Una sola cuenta para todo | Cuentas distintas para servidores, PC y controladores de dominio |
| Interfaz accesible para cualquiera | Escucha solo en local y acceso mediante túnel SSH |
| Informes copiados en carpetas compartidas | Archivos cifrados y acceso solo para quien corrige |

```bash
# Nessus responde solo en local
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# Desde tu ordenador abre un túnel hacia el servidor
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Los dos últimos pasos dejan la página accesible solo desde el servidor: la abres desde tu ordenador, a través del túnel, en `localhost:8834`.

### Detectar un escaneo de Nessus en tu propia red

Un escaneo hace ruido: una sola dirección prueba miles de puertos en muchas máquinas y deja intentos de acceso en serie. Anota la dirección y los horarios de tu escáner. Si ves el mismo comportamiento desde otra dirección o fuera de horario, trátalo como un ataque.

## OpenVAS vs Nessus, Nmap y Nuclei

| Herramienta | Punto fuerte | Límite |
| --- | --- | --- |
| Nessus | Muchos fallos conocidos, comprobaciones con credenciales, informe listo | 5 IP en la versión gratuita |
| Nmap | Puertos, servicios y pruebas dirigidas | No es una base de datos completa de fallos |
| OpenVAS (Greenbone) | Alternativa libre, nacida del código de Nessus 2 | Más trabajo para instalarlo y mantenerlo |
| Nuclei | Fallos web y exposiciones recientes, muy rápido | Ve poco dentro del sistema |

Para estudiar bastan Nessus Essentials y Nmap. Para una web añade Nuclei; para una red grande sin presupuesto prueba OpenVAS. Nessus era libre hasta 2005: OpenVAS continúa desde esa versión.

## Problemas comunes de Nessus

| Problema | Solución |
| --- | --- |
| La página en el puerto 8834 no se abre | Revisa el servicio `nessusd` y usa `https`, no `http` |
| New Scan no está disponible | Los plugins todavía se están preparando: espera |
| Equipos encendidos marcados como apagados | Desactiva **Ping the remote host** en Host Discovery |
| Límite de equipos alcanzado | Ya has escaneado 5 direcciones: espera 90 días o cambia de licencia |
| Escaneo Linux muy lento | El prompt `PS1` del usuario debe tener al menos cuatro caracteres |

¿Has olvidado la contraseña? Se cambia desde la terminal, sin reinstalar:

```bash
# Busca tu usuario y cambia la contraseña
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus actualiza por sí solo los plugins cada día. Para hacerlo ya:

```bash
# Actualiza solo los plugins
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Preguntas frecuentes sobre Nessus

### ¿Cuál es la diferencia entre Nessus y Tenable?

Tenable es la empresa, Nessus su escáner. Tenable Vulnerability Management es en cambio la plataforma en la nube que reúne los resultados de muchos escáneres.

### ¿Qué es Nessus Agent?

Es un pequeño programa instalado en la máquina que se va a revisar, que hace las comprobaciones desde dentro y envía los resultados. Es útil para portátiles que a menudo están fuera de la red y no requiere introducir credenciales, pero no forma parte de la versión gratuita.

### ¿Puede Nessus bloquear un servidor?

Es raro, pero puede pasar con equipos antiguos o industriales. Deja activas las comprobaciones seguras, no aumentes la velocidad y acuerda un horario.

### ¿Funciona Nessus sin Internet?

Sí, con Professional y Expert, que tienen registro sin conexión. Nessus Essentials no lo admite.

### ¿Puedo escanear cualquier dirección?

No. Solo máquinas tuyas o de quien te haya autorizado por escrito: un escaneo no solicitado puede bloquear un servicio y traerte problemas legales.

### ¿Qué significa el nombre Nessus?

Es el nombre en inglés de Neso, el centauro al que mató Heracles en la mitología griega.

## Fuentes

- [Tenable Nessus: ediciones, límites, modelos de escaneo](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Instalar Tenable Nessus: Linux, Windows, Docker, sin conexión](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: crear un escaneo, discovery, plugins, gravedad](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
