---
title: "Wireshark: qué es, descargar, filtros y cómo usarlo"
description: "Wireshark explicado fácil: descarga, primera captura y filtros por IP, puerto y protocolo. Luego contraseñas en claro, hashes NTLM, HTTPS y señales de ataque."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wireshark es el programa gratuito que muestra todo lo que pasa por tu red, paquete a paquete.** Aquí lo instalas, haces la primera captura y aprendes los filtros que de verdad sirven. Después vemos cómo se usa en un penetration test para encontrar contraseñas, archivos y hashes, y cómo reconocer un ataque en curso.

## ¿Qué es Wireshark y para qué sirve?

Wireshark es un **sniffer**, es decir, un programa que registra los paquetes que pasan por la tarjeta de red y te los muestra en claro, uno por uno. Es gratuito, de código abierto, y a la versión que descargas no le falta nada. Antes se llamaba Ethereal.

Sirve para tres cosas:

- **Entender una avería**: ves qué paquete se pierde y quién no responde.
- **Atacar en una prueba autorizada**: encuentras contraseñas en claro, hashes y archivos que circulan por la red.
- **Defender**: reconoces escaneos, ARP spoofing y malware que llama a casa.

Los hackers lo usan para la segunda: en una red donde ya han entrado, escuchan y recogen credenciales sin hacer ruido.

Lo que Wireshark no hace es colarse en ningún sitio por sí solo. Solo lee lo que llega a tu tarjeta.

## Descargar Wireshark: Windows, Mac, Linux y Portable

Descárgalo solo desde la web oficial, **wireshark.org**. Ahora mismo la versión estable es la 5.0.1.

| Sistema | Qué descargar |
| --- | --- |
| Windows | Windows x64 Installer, o Arm64 si tienes procesador ARM |
| Mac | macOS Universal Disk Image |
| Linux | El paquete de tu distribución |
| Memoria USB | Windows x64 PortableApps |

En Windows acepta también **Npcap** durante la instalación: es el componente que captura los paquetes. Sin él puedes abrir archivos ya guardados, pero no capturar en directo.

### Instalar Wireshark en Ubuntu, Debian y Kali Linux

En Kali suele venir ya instalado. En Ubuntu y Debian bastan estos comandos:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

El segundo comando te pregunta si también los usuarios normales pueden capturar: responde **Sí**. El tercero te añade al grupo correcto. Luego cierra la sesión y vuelve a entrar; si no, no verás las interfaces.

### Wireshark Portable, Android, iPhone y online

| Lo que buscas | Cómo se hace |
| --- | --- |
| Wireshark Portable | Es la versión PortableApps para Windows. Para capturar en directo hace falta igualmente Npcap |
| Wireshark para Android | No existe una app oficial. PCAPdroid captura el tráfico del teléfono sin root y guarda un archivo para abrir en el PC |
| Wireshark para iPhone | Hace falta un Mac: conectas el teléfono por USB y creas la interfaz `rvi0` con `rvictl` |
| Wireshark online | Hay sitios que analizan un archivo subido. Evítalos con tráfico real: dentro puede haber contraseñas |

En Mac, con el iPhone conectado:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Desconfía de los APK que se llaman «Wireshark»: no vienen del proyecto.

## Cómo usar Wireshark: la primera captura

1. Abre Wireshark y haz doble clic en la interfaz que muestre tráfico: Wi-Fi, `eth0` o `tun0` si usas una VPN de laboratorio.
2. Abre una web o lanza el comando que quieres observar.
3. Pulsa el cuadrado rojo para parar la captura.
4. Escribe un filtro arriba, por ejemplo `dns`, y pulsa Intro.
5. Guarda con **File**, **Save As**: obtienes un archivo `.pcapng` que puedes volver a abrir cuando quieras.

La ventana tiene tres partes. Arriba está la lista de paquetes. Debajo, el detalle del paquete elegido, dividido por capas: Ethernet, IP, TCP, aplicación. En la última ves los bytes reales.

Antes de leer paquetes sueltos, mira el panorama general en el menú **Statistics**:

- **Protocol Hierarchy** te dice qué protocolos hay. Si aparece FTP o Telnet, empieza por ahí.
- **Conversations** muestra quién habla con quién y cuánto.
- **Endpoints** lista todas las máquinas vistas.

## ¿Por qué solo veo mi tráfico?

Porque el switch entrega a cada puerto solo los paquetes dirigidos a esa máquina. Desde un ordenador cualquiera ves tu tráfico más los mensajes enviados a todos, como ARP y LLMNR. El modo **promiscuo**, que acepta también paquetes dirigidos a otros, no basta: esos paquetes ni llegan.

Para ver el resto tienes tres caminos:

| Camino | Cuándo se usa |
| --- | --- |
| Puerto espejo del switch | Eres quien gestiona la red: el switch copia el tráfico a un puerto |
| Captura en la máquina adecuada | Ya tienes acceso al servidor o al PC que te interesa |
| ARP spoofing | En una prueba autorizada: convences a la víctima de que el router eres tú |

![Con el ARP spoofing, el tráfico pasa antes por ti](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw61jdGltYSB8IFTDuiBjb24gV2lyZXNoYXJrIHwgUm91dGVyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IERpY2VzIHF1ZSBlcmVzIGVsIHJvdXRlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBUZSBtYW5kYSBzdSB0csOhZmljbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBMbyByZWVudsOtYXMmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUmVzcHVlc3RhIGRlbCBzZXJ2aWRvciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBMYSBlbnRyZWdhcyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTQuMDU0NSIgeT0iMTE0IiB3aWR0aD0iMjczLjIyNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIERpY2VzIHF1ZSBlcmVzIGVsIHJvdXRlcjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTYzIiB4Mj0iMTA1LjMzMyIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNzUuNjI1NyIgeT0iMTg3IiB3aWR0aD0iMjMwLjA4MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFRlIG1hbmRhIHN1IHRyw6FmaWNvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjM2IiB4Mj0iMjc2IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyODcuODA1IiB5PSIyNjAiIHdpZHRoPSIxNjMuMDU3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gTG8gcmVlbnbDrWFzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzMDkiIHgyPSI0NTQuNjY3IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzguNDk5IiB5PSIzMzMiIHdpZHRoPSIyNjEuNjY4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmVzcHVlc3RhIGRlbCBzZXJ2aWRvcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM4MiIgeDI9IjI4NCIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTExLjY0MiIgeT0iNDA2IiB3aWR0aD0iMTU4LjA1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gTGEgZW50cmVnYXM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1NSIgeDI9IjEwNS4zMzMiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ww61jdGltYTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VMO6IGNvbjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldpcmVzaGFyazwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Sb3V0ZXI8L3RleHQ+Cjwvc3ZnPgo=)

El primer comando reenvía los paquetes hacia el router, para que la víctima no se quede sin red. El segundo pone en marcha el engaño: aquí `192.168.56.20` es la víctima y `192.168.56.1` el router.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

Las demás técnicas están en la guía sobre sniffing de red.

## Filtros de Wireshark: captura y visualización

Wireshark tiene dos tipos de filtro con dos sintaxis distintas. Confundirlos es el error más común.

| Tipo | Cuándo actúa | Ejemplo |
| --- | --- | --- |
| Filtro de captura | Antes: lo que excluyes no se guarda | `host 192.168.56.20 and port 80` |
| Filtro de visualización | Después: oculta, pero los paquetes siguen en el archivo | `ip.addr == 192.168.56.20 && tcp.port == 80` |

En caso de duda, captura todo y filtra después. El filtro de captura sirve cuando la red va muy cargada o cuando quieres excluir tu propia sesión [SSH](/es/articulos/ssh/) con `not port 22`.

### Filtrar por dirección IP

| Lo que quieres ver | Filtro |
| --- | --- |
| Todo el tráfico de una IP | `ip.addr == 192.168.56.20` |
| Solo IP de origen | `ip.src == 192.168.56.20` |
| Solo IP de destino | `ip.dst == 192.168.56.20` |
| Una subred entera | `ip.addr == 192.168.56.0/24` |
| La conversación entre dos máquinas | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Filtrar por puerto y por protocolo

| Lo que quieres ver | Filtro |
| --- | --- |
| Un puerto TCP | `tcp.port == 443` |
| Puerto de origen | `tcp.srcport == 443` |
| Puerto de destino | `tcp.dstport == 80` |
| Un puerto UDP | `udp.port == 53` |
| Varios puertos a la vez | `tcp.port in {80, 443, 8080}` |
| Un protocolo | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Si buscas HTTPS, el nombre del filtro es `tls`. Pero parte de los sitios usa HTTP/3, que viaja sobre UDP: añade `quic` o no lo verás.

### Filtrar por MAC, texto y con AND, OR, NOT

| Lo que quieres ver | Filtro |
| --- | --- |
| Una dirección MAC | `eth.addr == 02:00:00:00:00:01` |
| Un fabricante de tarjetas | `eth.addr[0:3] == 02:00:00` |
| Una palabra en el paquete | `frame contains "password"` |
| Una palabra, con mayúsculas o minúsculas | `frame matches "(?i)passw"` |
| Dos condiciones a la vez (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Una de las dos (OR) | `tcp.port == 80 or tcp.port == 443` |
| Todo menos el ruido (NOT) | `!(arp or dns)` |

Los primeros tres bytes de la MAC se llaman **OUI** e indican quién fabricó la tarjeta. Wireshark ya muestra el nombre del fabricante; para una sola dirección está la herramienta OUI Lookup en wireshark.org. Una MAC se puede falsificar, así que tómala como una pista.

> **Cuidado con `!=`**: desde la versión 3.6, `ip.addr != 192.168.56.20` sí excluye de verdad esa dirección. En las guías antiguas encontrarás lo contrario.

## Encontrar contraseñas en claro con Wireshark

Algunos protocolos envían usuario y contraseña sin cifrarlos. Estos filtros te llevan directo al paquete correcto:

| Protocolo | Filtro | Qué encuentras |
| --- | --- | --- |
| HTTP, formulario de login | `http.request.method == "POST"` | Los campos del formulario |
| HTTP Basic | `http.authbasic` | Usuario y contraseña ya decodificados |
| Cookie | `http.cookie or http.set_cookie` | La sesión que se puede reutilizar |
| FTP | `ftp.request.command in {"USER", "PASS"}` | Las credenciales |
| Telnet | `telnet` | Todo lo que se escribe |
| POP3 | `pop.request.command == "PASS"` | La contraseña del correo |
| IMAP | `imap.request contains "LOGIN"` | Usuario y contraseña |
| SMTP | `smtp.req.command == "AUTH"` | Credenciales en Base64 |
| SNMP | `snmp.community` | La community string, que vale como contraseña |
| LDAP | `ldap.simple` | Contraseña del bind simple |

Cuando encuentres el paquete, clic derecho, **Follow**, **TCP Stream**: Wireshark reconstruye toda la conversación. Esta es una sesión FTP de laboratorio:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Con un archivo grande conviene TShark, la versión de terminal. El primer comando lista las credenciales encontradas, el segundo extrae los formularios de login:

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

La primera columna es el número de paquete: ábrelo en Wireshark y lee la contraseña.

## Extraer archivos de una captura

Si un archivo ha pasado sin cifrar, Wireshark lo reconstruye. Ve a **File**, **Export Objects** y elige HTTP, SMB, FTP-DATA o TFTP. Desde la terminal:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Busca scripts, configuraciones y copias de seguridad: a menudo contienen más contraseñas. El filtro `smb2.filename` muestra los nombres de los archivos abiertos en los recursos compartidos SMB. Abre lo que extraigas en una máquina virtual: puede ser malware.

## Sacar un hash NTLMv2 de Wireshark

Cuando Windows se autentica con NTLM, la contraseña no viaja en claro. Sí viaja, en cambio, una respuesta calculada a partir de la contraseña, y esa se puede atacar sin conexión. Hacen falta dos paquetes: el desafío del servidor y la respuesta del cliente, que encuentras con `ntlmssp.messagetype == 0x00000003`.

Estos comandos juntan las piezas y las ponen en el formato de [Hashcat](/es/articulos/hashcat/). Sirven para un archivo con **una sola** autenticación; si hay más, aísla antes la conversación.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

En laboratorio, con TShark 4.2.2, el hash obtenido así se crackeó con Hashcat y devolvió la contraseña usada en la prueba. Si la contraseña es larga y aleatoria, en cambio, no saldrá.

Dos filtros parecidos, útiles en Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` muestra los tickets de servicio con cifrado RC4, los que busca el Kerberoasting. El resto está en la guía sobre Kerberos.
- `llmnr or nbns or mdns` muestra los equipos que preguntan por un nombre a toda la red: ahí Responder puede contestar en lugar del servidor real.

## ¿Puede Wireshark ver el tráfico HTTPS?

Ve con qué sitios hablas, no las páginas que abres ni lo que escribes. Incluso sin claves sacas bastante:

| Filtro | Qué dice |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | El nombre del sitio pedido, si no lo oculta ECH |
| `tls.handshake.ja4` | La huella del programa que se conecta: útil para reconocer un malware |
| `dns.qry.name contains "example"` | El nombre buscado poco antes, si el DNS no está cifrado |

Para leer el contenido hacen falta las claves de la sesión. Firefox, Chrome y curl las guardan en un archivo cuando existe la variable `SSLKEYLOGFILE`. Cierra el navegador y luego:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Inicia la captura y visita el sitio desde el navegador recién abierto.
2. Ve a **Edit**, **Preferences**, **Protocols**, **TLS**.
3. En **(Pre)-Master-Secret log filename** elige el archivo `keys.log`.
4. Filtra con `http or http2`: ahora lees peticiones y respuestas.

Funciona en tu navegador o en una máquina que controlas. Las claves de otro ordenador no se adivinan capturando tráfico. Borra el archivo cuando termines: quien lo tenga puede descifrar todo.

## ¿Puede Wireshark capturar Wi-Fi?

Sí, pero no con cualquier tarjeta. Normalmente en Wi-Fi solo ves tu propio tráfico. Para escuchar a los demás necesitas una tarjeta en **modo monitor**, que recibe todo lo que pasa por el canal. En Linux muchas tarjetas lo soportan; en Windows, pocas.

Una red WPA2 sigue cifrada. Wireshark la descifra solo si tienes la contraseña y has capturado los cuatro paquetes iniciales, el **handshake**, que encuentras con `eapol`. La clave se introduce en **Preferences**, **Protocols**, **IEEE 802.11**: escribe la contraseña, dos puntos y el nombre de la red. Con WPA3, tener la contraseña no basta para leer el tráfico de los demás.

El filtro `wlan.fc.type_subtype == 0x0c` muestra los paquetes de desconexión: si son muchísimos, alguien puede estar echando a los clientes.

## Capturar en un equipo remoto

En una prueba a menudo tienes una shell en un servidor sin interfaz gráfica. Con SSH capturas allí y ves el tráfico en tiempo real en tu PC:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` es importante: sin él, capturarías también la conexión que transporta la captura. Si quieres dejarla en marcha mucho tiempo, `dumpcap` conserva solo los últimos diez archivos de unos 100 MB y no llena el disco:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Reconocer un ataque con Wireshark

Estas mismas herramientas desde el lado de quien defiende. Cada filtro da una pista, que hay que comprobar.

| Sospecha | Filtro | Qué mirar |
| --- | --- | --- |
| Escaneo de puertos | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Una sola IP hacia muchísimos puertos |
| ARP spoofing | `arp.duplicate-address-detected` | Dos MAC para la misma IP, a menudo la del router |
| Túnel DNS | `dns.qry.name.len > 50` | Nombres largos y aleatorios bajo el mismo dominio |
| Malware que llama a casa | `tls.handshake.type == 1` | Conexiones al mismo sitio a intervalos regulares |
| Fuerza bruta en la web | `http.response.code >= 400` | Ráfaga de errores en la página de login |
| Red con problemas | `tcp.analysis.retransmission` | Paquetes reenviados: normalmente es una avería, no un ataque |

Para el malware abre **Statistics**, **I/O Graph**: un pico exacto cada 60 segundos se ve enseguida, en una lista de paquetes no. Sobre los nombres DNS sospechosos encontrarás más en la guía sobre túnel DNS.

## Cómo protegerte de quien usa Wireshark

- **Cifra todo**: HTTPS, SSH, SFTP y LDAPS en lugar de HTTP, Telnet, FTP y LDAP simple.
- **Usa SNMPv3** con cifrado en lugar de SNMP v1 y v2c.
- **Activa Dynamic ARP Inspection y DHCP Snooping** en los switches: bloquean el ARP spoofing.
- **Desactiva LLMNR y NetBIOS** y haz obligatoria la firma SMB.
- **Usa WPA3** en el Wi-Fi, y una VPN en las redes públicas.

Quien solo escucha no envía paquetes, así que es casi imposible de descubrir. [Nmap](/es/articulos/nmap/) puede intentar averiguar si una tarjeta de la misma red está en modo promiscuo, pero el resultado es una pista y no una prueba:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## ¿Es mejor Wireshark o tcpdump?

Depende de lo que necesites. Con el ratón gana Wireshark; en un servidor remoto, tcpdump.

| Programa | Úsalo cuando |
| --- | --- |
| Wireshark | Necesitas entender y seguir una conversación con el ratón |
| TShark | Quieres los mismos filtros dentro de un script |
| tcpdump | Estás en un servidor remoto y solo quieres registrar |
| dumpcap | Necesitas capturar durante horas con poca memoria |

La combinación más cómoda es esta: registras con tcpdump en el servidor y luego abres el archivo con Wireshark en tu PC.

## ¿Es legal usar Wireshark?

Sí, el programa es legal y puedes usarlo en tu red y en las máquinas que administras. Todo cambia si interceptas las comunicaciones de otros sin permiso: en España, el **artículo 197** del Código Penal castiga con prisión de uno a cuatro años y multa.

Vale también para el Wi-Fi de un bar o de un hotel: que la red esté abierta no te autoriza a leer el tráfico de los clientes. En una empresa hace falta un encargo por escrito que diga qué redes puedes capturar y durante cuánto tiempo guardas los archivos.

## Errores comunes

| Problema | Causa probable | Solución |
| --- | --- | --- |
| Ninguna interfaz en Windows | Falta Npcap | Reinstala Wireshark y deja marcada la opción Npcap |
| Ninguna interfaz en Linux | No estás en el grupo `wireshark` | Repite los comandos de instalación, luego cierra sesión y vuelve a entrar |
| Barra de filtro roja | Has escrito un filtro de captura en lugar de uno de visualización | Usa `tcp.port == 80`, no `port 80` |
| Ningún paquete HTTP | El sitio usa HTTPS | Filtra con `tls` o `quic` |
| Solo ves tu PC | Hay un switch de por medio | Puerto espejo, o captura en la máquina adecuada |

## Dónde practicar

Empieza por tu red: captura mientras abres una web y busca la petición DNS, el handshake TCP y el TLS. Después pasa a archivos ya preparados: la página **SampleCaptures** de la wiki de Wireshark tiene ejemplos de casi todos los protocolos, y **malware-traffic-analysis.net** propone casos de infecciones reales con ejercicios. Los archivos del segundo sitio pueden contener malware: usa una máquina virtual aislada.

## Preguntas frecuentes

**¿Wireshark es gratis?** Sí, también para uso empresarial. No existe una versión de pago con más funciones.

**¿Es difícil de aprender?** Lo básico no: con cinco filtros (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) resuelves ya muchos casos. Lo que lleva tiempo es conocer los protocolos.

**¿Puede ChatGPT analizar una captura de Wireshark?** Puede ayudarte a leer una parte exportada como texto o a escribir un filtro, pero puede equivocarse con los nombres de los campos: Wireshark pinta de rojo un filtro mal escrito. No subas tráfico real, porque puede contener contraseñas y datos personales.

**¿Se puede detectar que usas Wireshark?** Capturar en silencio no deja rastro en la red. Lo que sí deja rastro es el ARP spoofing, y el programa instalado en un equipo de empresa que alguien controla.

## Fuentes

- [Wireshark User Guide: instalación, filtros de captura y de visualización](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, descargas y versión estable](https://www.wireshark.org/faq.html)
- [Wireshark Wiki: TLS y Wi-Fi, cómo descifrar](https://wiki.wireshark.org/TLS)
