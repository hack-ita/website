---
title: "Nmap: qué es, comandos y cómo escanear todos los puertos"
description: "Nmap explicado fácil: descarga, comandos listos para copiar y escaneo de todos los puertos. Luego scripts NSE, UDP, firewall y cómo detectar quién te escanea."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
slug: nmap
keyword: nmap
ai_label: translated
---
**Nmap es el programa gratuito que te dice qué equipos hay en una red y qué puertos tienen abiertos.** Aquí lo instalas, lanzas el primer escaneo y encuentras los comandos listos para copiar. Después ves el recorrido completo de un test de penetración, los scripts más útiles y las huellas que deja un escaneo.

## ¿Qué es Nmap y para qué sirve?

Nmap, o Network Mapper, es un programa gratuito y de código abierto que envía paquetes a un equipo y analiza cómo responde. Con esas respuestas averigua cuatro cosas:

- qué máquinas están encendidas;
- qué **puertos** están abiertos, es decir, qué servicios aceptan conexiones;
- qué programa responde en cada puerto y, a menudo, su versión;
- qué sistema operativo hay probablemente detrás.

Quien ataca lo usa para decidir por dónde entrar. Quien defiende, para saber qué ha dejado abierto. El comando es el mismo; lo que cambia es quién te ha dado permiso.

## Nmap download: descargar Nmap para Windows, Linux, Mac y Android

| Sistema | Cómo se instala |
| --- | --- |
| Windows | Descarga el archivo `setup.exe` desde **nmap.org**. Dentro encuentras también Zenmap y Npcap |
| Kali Linux | Ya viene instalado |
| Ubuntu y Debian | `sudo apt install nmap` |
| Mac | Paquete `.dmg` desde nmap.org |
| Android | En la app Termux: `pkg install nmap`. Sin root, algunos escaneos no funcionan |

En Linux actualiza la lista de paquetes e instala así, y luego comprueba la versión:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

En Windows ejecuta el instalador de nmap.org y después abre el Símbolo del sistema o PowerShell. Los comandos de Nmap de esta guía son los mismos, sin `sudo`. Los escaneos avanzados necesitan una ventana abierta como administrador.

### Zenmap y Nmap online

**Zenmap** es la interfaz gráfica oficial: eliges un perfil, escribes la dirección y ves el comando que usa. Es una buena forma de empezar.

**Nmap online** son sitios que lanzan el escaneo desde sus servidores. Sirven para ver los puertos abiertos de tu dirección pública. No ven tu red interna y conocen tanto el objetivo como el resultado, así que no los uses con los sistemas de un cliente.

## ¿Cómo se usa Nmap? Tu primer escaneo

Para escanear una red basta con escribir nmap seguido del objetivo. En los ejemplos el objetivo es `192.168.56.20`, una máquina de laboratorio. Empieza por aquí:

```bash
nmap 192.168.56.20
```

Sin más opciones, Nmap revisa los 1.000 puertos TCP más usados. Si en cambio no sabes qué máquinas hay, busca antes las que están encendidas:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` encuentra los dispositivos sin mirar sus puertos. El segundo comando guarda solo las direcciones activas y el tercero las escanea todas. En la red local Nmap usa ARP, que funciona también cuando el ping está bloqueado.

## Comandos de Nmap: el cheat sheet que conviene tener a mano

| Opción | Qué hace | Cuándo sirve |
| --- | --- | --- |
| `-p 22,80` | Revisa solo esos puertos | Ya sabes qué buscas |
| `-p-` | Revisa los 65535 puertos TCP | Siempre, en una prueba seria |
| `-F` | Solo los 100 puertos más comunes | Tienes prisa |
| `-sS` | Escaneo SYN, rápido; requiere `sudo` | Es la opción por defecto como root |
| `-sT` | Conexión completa, sin privilegios | No eres root o pasas por un proxy |
| `-sU` | Puertos UDP | DNS, SNMP, TFTP |
| `-sV` | Programa y versión | Puerto abierto, no sabes quién responde |
| `-sC` | Scripts básicos | Primera información sin riesgos particulares |
| `-O` | Sistema operativo | Necesitas saber si es Windows, Linux u otro |
| `-A` | `-O`, `-sV`, `-sC` y traceroute juntos | Laboratorio: hace mucho ruido |
| `-Pn` | Salta la comprobación «¿está encendido?» | El ping está bloqueado |
| `-n` | No busca los nombres DNS | Quieres ir más rápido |
| `-T4` | Acelera | Red estable |
| `--open` | Muestra solo los puertos abiertos | Demasiados resultados |
| `--reason` | Explica por qué un puerto tiene ese estado | Un resultado no te convence |
| `-oA scan` | Guarda en tres formatos | Siempre |

## ¿Cómo ver los puertos abiertos con el comando Nmap?

Indica a Nmap el puerto o los puertos que quieras revisar y verás su estado. Estos son los casos más habituales: uno, varios, un rango o todos.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Para buscar el mismo puerto en toda la red, por ejemplo SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed y filtered: qué significan

| Estado | Qué ha pasado |
| --- | --- |
| `open` | Un programa ha aceptado la conexión |
| `closed` | La máquina responde, pero no hay ningún programa en ese puerto |
| `filtered` | Ninguna respuesta: normalmente hay un firewall |
| `open / filtered` | Nmap no consigue distinguirlo. Pasa a menudo con UDP |
| `unfiltered` | Se puede llegar al puerto, pero este escaneo no dice si está abierto |

Con `--reason` ves la prueba. En este escaneo de laboratorio el puerto 8888 estaba bloqueado a propósito por un firewall:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

El nombre de la columna **SERVICE** sin `-sV` es solo el habitual de ese puerto: aquí `sun-answerbook` no tiene nada que ver.

### Escaneo SYN y connect scan: la diferencia

![En el escaneo SYN la conexión nunca llega a completarse](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgT2JqZXRpdm8mcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU1lOOiDCv3B1ZWRvIGNvbmVjdGFybWU/JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFNZTiBBQ0s6IHB1ZXJ0byBhYmllcnRvJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJTVDogZMOpamFsbyBlc3RhciZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzMjAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMzUuMjk5IiB5PSI4OSIgd2lkdGg9IjI4OS40MDMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNZTjogwr9wdWVkbyBjb25lY3Rhcm1lPzwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNDEuMDc3IiB5PSIxNjIiIHdpZHRoPSIyNzcuODQ3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTWU4gQUNLOiBwdWVydG8gYWJpZXJ0bzwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzUuNTUyIiB5PSIyMzUiIHdpZHRoPSIyMDguODk2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSU1Q6IGTDqWphbG8gZXN0YXI8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjI4NCIgeDI9IjQxMCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5tYXA8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PYmpldGl2bzwvdGV4dD4KPC9zdmc+Cg==)

`-sS` se detiene a medias: es más rápido y muchos programas no registran la conexión. `-sT` la completa, así que acaba más fácilmente en los registros. En los dos casos un firewall o un IDS ve los paquetes: «stealth» es un nombre, no una garantía.

## Escanear todos los puertos con Nmap en un test de penetración

Escanear de golpe todo con scripts y versiones es lento. Conviene hacerlo en dos tiempos: primero encuentras todos los puertos TCP y luego profundizas solo en los abiertos.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

La segunda línea guarda los puertos abiertos en una variable. Esta es una parte del resultado en una máquina de prueba:

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

Se lee así: el sitio lista los archivos de la carpeta, así que merece la pena abrirlo. En SMB la firma no es obligatoria, así que esa máquina puede ser objetivo de NTLM relay.

> `--min-rate 1000` es adecuado para un laboratorio. En una red lenta puede perder puertos: si el resultado te parece raro, repite sin esa opción.

### Escaneo UDP con Nmap

Muchos se quedan en TCP y se les escapan SNMP, DNS y TFTP. UDP es lento, porque los puertos abiertos a menudo no responden. Empieza por los puertos útiles:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Añadir `-sV` ayuda a saber si un puerto dudoso está realmente abierto.

## Scripts de Nmap (NSE) para cada servicio

Los scripts, llamados **NSE**, hacen preguntas precisas a un servicio: si el FTP acepta usuarios anónimos, qué archivos hay en un sitio, qué dominio Windows hay detrás. Este es el mapa del puerto al siguiente paso:

| Puerto | Comando | Luego |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Puerto 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/es/articulos/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Puerto 25 |
| 80 y 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf y [Burp Suite](/es/articulos/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB y NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Puerto 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Monta la carpeta compartida |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Puerto 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Puerto 3389](/es/articulos/rdp-puerto-3389/) |

Otros tres controles útiles: la transferencia de zona DNS, los cifrados TLS débiles y la información SNMP.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Para encontrar un script y leer qué hace antes de usarlo:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Buscar vulnerabilidades con Nmap

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` revisa los viejos problemas de SMB, incluido MS17-010, el de EternalBlue. La categoría `vuln` sí prueba algunas debilidades de verdad y puede tumbar un servicio frágil: en producción, consúltalo antes.

`vulners`, en cambio, compara la versión con una base de datos en línea de CVE. Ojo con los falsos positivos: muchas distribuciones corrigen el fallo sin cambiar el número de versión. Ten en cuenta además que el script envía nombres y versiones de los programas a un servicio externo.

### Encontrar los controladores de dominio

En una red Windows busca las máquinas con estos puertos abiertos a la vez: Kerberos, LDAP, SMB y Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap a través de un túnel

Si llegas a la red interna solo pasando por una máquina ya comprometida, usa proxychains. Hace falta `-sT`, porque el proxy transporta conexiones completas y no paquetes construidos a mano. El ping no pasa, así que añade `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall e IDS: qué funciona de verdad

Antes de probar trucos, averigua si hay filtro. El ACK scan no busca puertos abiertos: dice qué puertos deja pasar el firewall.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Técnica | Comando | Cuánto ayuda |
| --- | --- | --- |
| Ralentizar | `nmap -T2 --max-rate 10 192.168.56.20` | Es la más útil: se mantiene por debajo de los umbrales de muchas alarmas |
| Puerto de origen | `sudo nmap --source-port 53 192.168.56.20` | Solo contra firewalls mal configurados |
| Fragmentar | `sudo nmap -f 192.168.56.20` | Poco: los firewalls modernos reensamblan los paquetes |
| Señuelos | `sudo nmap -D RND:5 192.168.56.20` | Confunde los registros, pero tu dirección está en la lista |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Oculta tu IP, pero necesitas un equipo intermedio ya difícil de encontrar |

Hay además un detalle que delata a casi todos: los scripts web se presentan con el nombre de Nmap. En el laboratorio, un solo escaneo con `-sV`, `http-title` y `http-enum` dejó **2.212 solicitudes firmadas como «Nmap»** en el registro del servidor. El nombre se cambia así:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

Pero el número de solicitudes sigue siendo el mismo, y aun así se nota.

## Guardar los resultados y compararlos

Nmap no guarda nada por sí solo. Con `-oA` obtienes tres archivos: texto, XML y una versión cómoda para `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` retoma un escaneo interrumpido. `xsltproc` convierte el XML en una página para abrir en el navegador. `ndiff` compara dos escaneos y muestra qué ha cambiado: es la forma más sencilla de detectar un puerto nuevo.

### myNmap: todo el recorrido en un comando

Para CTF y laboratorios hemos escrito **myNmap**, un script de código abierto que lanza en secuencia el escaneo completo, las versiones, los scripts, el sistema operativo y UDP. El motor sigue siendo Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Cómo detectar un escaneo de Nmap

Esto es lo que ve quien está al otro lado:

- **En el firewall**: una sola dirección que toca decenas de puertos o de máquinas en poco tiempo.
- **En el servidor web**: una ráfaga de errores 404 y el texto `Nmap Scripting Engine`.
- **En Wireshark**: muchos paquetes SYN sin una conexión completa.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Para defenderte:

- **Cierra lo que no necesitas.** Un puerto cerrado no se puede atacar.
- **Pon un firewall** que bloquee todo y abra solo lo necesario, también entre redes internas.
- **Escanea tu propia red** una vez a la semana y compara los resultados con `ndiff`.
- **No confíes en un puerto cambiado**: mover SSH a otro puerto reduce el ruido, pero `-p-` lo encuentra igualmente.

## ¿Es legal Nmap?

El programa sí. Puedes usarlo en tus máquinas, en laboratorios y donde tengas un permiso por escrito. Escanear sistemas ajenos sin permiso es terreno delicado: las leyes cambian de un país a otro, el proveedor puede bloquearte y, si después del escaneo entras en un sistema, el delito está claro.

Los propios autores de Nmap recomiendan tener siempre una autorización por escrito. Para probar sin problemas está **scanme.nmap.org**, una máquina que el proyecto pone a disposición para algunos escaneos de prueba.

## Errores comunes

| Problema | Causa probable | Solución |
| --- | --- | --- |
| `Host seems down` | El ping está bloqueado | Añade `-Pn` |
| Todos los puertos `filtered` | Firewall, o VPN desconectada | Revisa la red y luego prueba `--reason` |
| El escaneo no termina nunca | `-p-` con scripts y versiones juntos | Divídelo en dos tiempos |
| Falta un servicio que sabes que existe | Está en un puerto alto o en UDP | `-p-`, luego `-sU` |
| Error de permisos | `-sS`, `-sU` y `-O` requieren privilegios | Usa `sudo`, o bien `-sT` |

## Preguntas frecuentes

**¿Nmap es un riesgo para la seguridad?** Tenerlo en el PC no. Puede dar problemas a equipos viejos y a los industriales, que a veces se bloquean incluso con un escaneo sencillo.

**¿Nmap o Masscan?** Masscan es más rápido en redes enormes; Nmap es más preciso y reconoce los servicios. A menudo se usan uno detrás del otro.

**¿Cuánto tarda un escaneo?** De unos segundos a horas: depende de cuántos puertos revises, de cuántas máquinas y del firewall. Pulsa Intro durante el escaneo para ver en qué punto está.

**¿Nmap sustituye a un escáner de vulnerabilidades?** No. Encuentra servicios y algún fallo conocido; para una revisión completa hace falta un programa específico.

## Fuentes

- [Nmap Reference Guide: todas las opciones](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: estados de los puertos, descubrimiento de hosts y técnicas](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: descargas y Zenmap](https://nmap.org/download.html)
