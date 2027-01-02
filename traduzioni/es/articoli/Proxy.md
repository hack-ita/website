---
title: "Proxy: qué es, cómo se configura y cómo lo usan los hackers"
description: Qué es un proxy, cómo configurarlo en Windows, Android e iPhone y por qué de los gratuitos solo funcionó el 34,5%. Luego SOCKS5 y pivoting, con pruebas.
image: /proxy.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - proxy
  - socks5
  - pivoting
  - tunneling
  - mitmproxy
slug: proxy
keyword: proxy
ai_label: translated
---
Un **proxy** es un equipo que se pone en medio entre tú e Internet: tú le mandas la petición, él se la reenvía al sitio y te devuelve la respuesta. El sitio ve la IP del proxy, no la tuya. **No es una VPN**: normalmente vale para un solo programa y no cifra el tráfico por sí solo, y quien lo gestiona ve al menos qué sitios abres. Aquí tienes cómo se configura, cuánto arriesgas con los gratuitos y cómo se usa un proxy para atacar: Burp, SOCKS, pivoting y robo de sesiones.

## ¿Qué es y para qué sirve un proxy?

Sirve para que otro haga las peticiones en tu lugar. «Proxy» significa en inglés **delegado**, y en informática un servidor proxy hace exactamente eso. La palabra se usa también fuera de los ordenadores: una «guerra por poderes» es una proxy war, y en estadística un indicador proxy es un dato que sustituye a otro difícil de medir.

![Una petición que pasa por un proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBQcm94eSB8IFNpdGlvJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFF1aWVybyBsYSBww6FnaW5hIGRlbCBzaXRpbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBMYSBwaWRlIGNvbiBzdSBkaXJlY2Npw7NuIElQJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFJlc3BvbmRlIGFsIHByb3h5JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFRlIGVudHJlZ2EgbGEgcMOhZ2luYSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTMuMjg0MSIgeT0iODkiIHdpZHRoPSIyNzQuNzY1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gUXVpZXJvIGxhIHDDoWdpbmEgZGVsIHNpdGlvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iMjc2IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjAuMDEiIHk9IjE2MiIgd2lkdGg9IjI5OC42NDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBMYSBwaWRlIGNvbiBzdSBkaXJlY2Npw7NuIElQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMTEiIHgyPSI0NTQuNjY3IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjAuNDU2IiB5PSIyMzUiIHdpZHRoPSIyMTcuNzU2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUmVzcG9uZGUgYWwgcHJveHk8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIyODQiIHgyPSIyODQiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjczLjEyMTkiIHk9IjMwOCIgd2lkdGg9IjIzNS4wOSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFRlIGVudHJlZ2EgbGEgcMOhZ2luYTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzU3IiB4Mj0iMTA1LjMzMyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VMO6PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qcm94eTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGlvPC90ZXh0Pgo8L3N2Zz4K)

Se usa por motivos muy distintos:

- **Empresa y colegio:** bloquear sitios, registrar la navegación, revisar los archivos descargados.
- **Ubicación:** ver un sitio como aparece desde otro país.
- **Velocidad:** guardar una copia de las páginas que se piden a menudo (caché).
- **Sitios web:** ponerse delante de los servidores, repartir las visitas y gestionar HTTPS.
- **Pruebas de seguridad:** detener una petición, cambiarla y ver cómo reacciona la aplicación.
- **Ataque:** ocultar desde dónde se llega o entrar en una red interna pasando por un equipo ya comprometido.

### Qué ve quien gestiona el proxy

| Tráfico | Qué ve el proxy |
| --- | --- |
| Sitio en HTTP | Todo: páginas, formularios, cookies, contraseñas. Incluso puede modificar la respuesta |
| Sitio en HTTPS | Nombre del sitio, horarios y cantidad de datos. No el contenido |
| HTTPS con un certificado suyo instalado en tu dispositivo | Otra vez todo, como en el primer caso |

La última fila es la más importante. Si un servicio te pide instalar un **certificado** para usar su proxy, le estás dando el poder de abrir el tráfico cifrado. Es normal en un equipo de empresa gestionado o en un laboratorio. No lo es en un servicio gratuito.

## Tipos de servidor proxy

| Tipo | Dónde está | Para qué sirve |
| --- | --- | --- |
| **Forward proxy** | Delante de quien navega | Es el proxy clásico: sale a Internet en nombre de los usuarios |
| **Reverse proxy** | Delante de los servidores | Recibe las visitas y las reparte entre los servidores que hay detrás |
| **Proxy transparente** | En la red | Intercepta el tráfico sin que hayas configurado nada |
| **Proxy web** | En una página | Escribes una dirección en la página y el sitio se abre ahí dentro |
| **Proxy SOCKS5** | En un programa o en un servidor | Transporta conexiones de todo tipo, no solo páginas web |
| **Proxy residencial** | En casas | Sale por la línea de un usuario normal, así parece un visitante cualquiera |
| **Proxy de centro de datos** | En un servidor alquilado | Rápido y barato, pero su dirección se reconoce fácilmente |

Los vendedores hablan también de servidores proxy «anónimos» y de «alto anonimato» (elite). La diferencia está en las cabeceras, las líneas que acompañan a la petición. Un proxy puede declararse con `Via` y escribir tu dirección en `X-Forwarded-For`. Uno anónimo no escribe tu dirección; uno elite ni siquiera dice que es un proxy. Aun así, sigue siendo él quien te conoce.

### HTTP o SOCKS5: cuál elegir

Un **proxy HTTP** entiende la web. Para un sitio HTTPS recibe el comando `CONNECT` y abre un túnel hacia el servidor. Un **proxy SOCKS5** no mira qué transporta: sirve para navegadores, SSH, correo y escaneos. Ninguno de los dos cifra el tramo entre tú y el proxy, salvo que ya lo haga el programa que usas.

Con SOCKS5 hay un detalle que traiciona a muchos: **quién traduce el nombre del sitio a dirección**. Con `curl` se ve bien.

```bash
# El nombre lo resuelve tu equipo: quien gestiona tu DNS lo ve
curl --socks5 127.0.0.1:1080 http://intranet.example/
# El nombre lo resuelve el proxy: desde tu equipo no sale
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

En nuestra prueba con un nombre inexistente, el primer comando se detuvo enseguida, sin tocar el proxy. Con el segundo, el error apareció en el servidor del otro lado. En Firefox esa misma elección es la casilla **DNS proxy usando SOCKS v5**.

## Proxy, VPN y Tor: las diferencias

| Pregunta | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| ¿Qué pasa por ahí? | Normalmente un programa | Todo el dispositivo | El navegador Tor o los programas configurados |
| ¿Cifra el tramo hasta el servidor? | No por sí solo | Sí | Sí, por capas |
| ¿Quién sabe quién eres y adónde vas? | El gestor del proxy | El gestor de la VPN | Ningún nodo por sí solo |
| Velocidad | Alta, si el servidor es bueno | Alta | Baja |
| Cuándo elegirlo | Una prueba, una app, una red de empresa | Wi-Fi público, acceso al trabajo | Anonimato frente al sitio |

Elige el **proxy** si solo necesitas que un programa salga desde otra dirección. Elige una VPN si quieres proteger todo el tráfico en una red en la que no confías. Elige **Tor** si nadie, ni siquiera quien gestiona el servicio, debe poder relacionarte con el sitio: su funcionamiento se explica en la guía sobre la [dark web](/es/articulos/dark-web/).

Ninguno de los tres te oculta si entras con tu cuenta. Las cookies, los inicios de sesión y las características del navegador te reconocen aunque la IP haya cambiado.

## ¿Cuál es el mejor proxy gratuito?

El mejor es el que gestionas tú; los gratuitos de terceros traen riesgos que conviene conocer antes de usarlos.

Un **proxy web** (proxy site, proxy online) es una página con un campo: escribes la dirección y el sitio se abre dentro. No instalas nada, y para ver una página pública desde otro país puede bastar. Los límites llegan pronto: vídeos que no cargan, accesos que fallan y controles de «no soy un robot» constantes.

El riesgo está en cómo funciona: la página la descarga y la reescribe **él**, y después te la envía. Por eso puede leer también lo que escribes en los formularios de un sitio HTTPS, porque la conexión cifrada termina en su servidor.

Las listas de **free proxy** son otra cosa: direcciones y puertos que se introducen en la configuración. Un grupo de investigadores los probó cada día durante 30 meses. De más de 640.600 proxies gratuitos recopilados de 11 listas:

- solo el **34,5%** funcionó al menos una vez;
- **16.923** modificaban el contenido de las páginas;
- **42.206** parecían ejecutarse en routers MikroTik, es decir, en equipos que quizá su propietario no sabe que están compartiendo.

En concreto: uno que gestiones tú, por ejemplo en un servidor propio con `ssh -D`, o el plan gratuito de un proveedor con nombre, sede y política de privacidad clara. Nunca una dirección anónima sacada de una lista. Si de verdad necesitas uno, hazlo sin entrar en ninguna cuenta, solo en sitios HTTPS, sin instalar certificados ni programas. Si el navegador avisa de que el certificado no es válido, cierra.

### Proxies residenciales: cuando la salida es la casa de alguien

Un **proxy residencial** vende la dirección de líneas domésticas. Algunas personas aceptan a cambio de poco dinero. Muchas no lo saben: el código llega dentro de apps gratuitas, VPN gratuitas o cajas de TV ya infectadas cuando las compras.

En enero de 2026 Google golpeó una de estas redes, **IPIDEA**, y contó más de 600 apps Android con su código dentro. Para quien se encuentra en una red así el daño es real: las acciones de un desconocido salen desde su dirección, y su dispositivo se convierte en una puerta hacia la red de casa.

Desconfía de las apps que pagan por el «ancho de banda sin usar» y de las cajas que prometen todo el streaming gratis.

### ¿Un proxy abre los sitios bloqueados?

A veces sí, si el bloqueo solo mira la dirección o el DNS. Normalmente no: las plataformas de vídeo, los juegos y los servicios de streaming reconocen las direcciones de los proxies y las rechazan. En una red de colegio o de empresa, saltarse el filtro puede infringir el reglamento. Y un contenido ilegal sigue siéndolo aunque se vea a través de un proxy.

### ¿Un proxy sirve para YouTube?

A veces, pero tiene dos límites concretos. El primero es la velocidad: para un vídeo en HD 1080p, YouTube [recomienda 5 Mbps constantes](https://support.google.com/youtube/answer/3037019), y con un proxy todos esos datos pasan por su servidor. Si el vídeo se detiene, baja la calidad: a 480p bastan 1,1.

El segundo es la dirección compartida. Cuando desde una red llega tráfico que parece automático, Google puede [pedirte un reCAPTCHA](https://support.google.com/websearch/answer/86640) en la Búsqueda, y dice que también pasa con las VPN.

No entres en tu cuenta de Google desde un proxy web: la página la reescribe él, así que también puede leer la contraseña.

## ¿Cómo se activa el proxy?

Se activa con dos datos: **dirección** (o nombre) y **puerto**, por ejemplo `proxy.example` y `8080`. Te los da el administrador de la red o el servicio. Si tienes una dirección que termina en `.pac`, es un script que elige el proxy solo: va en la opción de configuración automática.

### Proxy en Windows

1. Abre **Configuración**, **Red e Internet**, **Proxy**.
2. En **Configuración manual del proxy**, junto a **Usar un servidor proxy**, elige **Configurar**.
3. Activa el interruptor, escribe dirección y puerto, y luego **Guardar**.
4. Si hay sitios que abrir sin proxy, ponlos en las excepciones separados por punto y coma.

Las conexiones VPN tienen una configuración de proxy aparte, como indica la [guía de Microsoft](https://support.microsoft.com/es-es/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1). Desde la terminal lo compruebas así:

```powershell
# Proxy del usuario: ProxyEnable a 0 significa desactivado
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Dirección y puerto escritos en la configuración
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy de los programas que usan WinHTTP, que es otra configuración
netsh winhttp show proxy
```

### Proxy en Android

1. Abre **Ajustes**, **Red e Internet**, **Internet**.
2. Toca la red Wi-Fi a la que estás conectado: se abren los **Detalles de la red**. Después elige **Editar**.
3. Abre las **Opciones avanzadas**, busca **Proxy** y elige **Manual**.
4. Rellena **Nombre de host del proxy** y **Puerto del proxy**, y guarda.

Estos son los nombres de Android sin personalizar: tu marca puede haberlos cambiado, en ese caso busca «proxy» en los ajustes. Es el propio Android el que avisa de que el proxy lo usa el navegador y de que **otras apps podrían ignorarlo**.

### Proxy en iPhone

1. Abre **Ajustes**, **Wi-Fi**.
2. Toca la **(i)** junto a la red a la que estás conectado.
3. Desplázate hasta la opción para configurar el proxy y pasa al modo manual.
4. Escribe servidor y puerto, y guarda.

Aquí también vale solo para esa red. Con los datos móviles no se usa el proxy.

### Proxy en el navegador y en el Mac

**Chrome** sigue por norma el proxy del sistema. **Firefox** puede tener uno propio: en los ajustes, panel **General**, busca la sección de red y elige **Configuración manual del proxy**. Por eso resulta cómodo en las pruebas, porque el resto del equipo sigue saliendo con normalidad.

En el **Mac** abre **Ajustes del Sistema**, **Red**, elige el servicio, luego **Detalles** y **Proxies**.

Chrome también admite un proxy al iniciarse, útil para un perfil separado:

```bash
# Un perfil aparte que sale por un proxy SOCKS5 local
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy desde la terminal en Linux

```bash
# Un solo comando
curl -x http://proxy.example:8080 http://example.com/
# Todos los programas de esta ventana que leen estas variables
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Direcciones a las que llegar sin proxy
export no_proxy=localhost,127.0.0.1
# Desactiva todo
unset http_proxy https_proxy no_proxy
```

Si `curl` parece ignorar el proxy que le has dado, revisa `no_proxy`: en nuestra prueba una dirección incluida en esa lista fue directa incluso con el proxy escrito en el comando. `curl --noproxy ''` anula la lista.

### Cómo quitar el proxy y cuándo preocuparse

Vuelve a la misma pantalla y apaga el interruptor, o elige **Ninguno** en Android. En iPhone apaga el proxy desde la misma opción en la que lo activaste; en Firefox elige **Sin proxy**. Si el navegador dice que no puede conectarse al servidor proxy, normalmente queda una dirección antigua en la configuración.

Si en casa encuentras un proxy que **no has puesto tú**, tómatelo en serio. Algunos malwares configuran uno para que la navegación pase por un programa suyo. Apágalo, revisa los programas y las extensiones instalados hace poco, haz un análisis y mira si ha aparecido un certificado que no conoces. Si se vuelve a encender solo, algo lo está restableciendo. En un equipo de la empresa, en cambio, es normal: pregunta antes de tocarlo.

## Proxy de interceptación: Burp Suite y mitmproxy

De aquí en adelante, solo se trabaja en sistemas propios o con un permiso por escrito. Las salidas que ves proceden de un laboratorio aislado nuestro, con las versiones indicadas donde importa.

Un **proxy de interceptación** se sitúa entre tu navegador y la aplicación que pruebas. Detiene cada petición, te la muestra en claro y te deja cambiarla antes de que salga. Es la forma más rápida de comprobar que un control hecho solo en la página no protege nada: basta cambiar el precio, el identificador o el rol después de que el navegador ya haya dado el visto bueno.

- [Burp Suite](/es/articulos/burp-suite/) escucha en `127.0.0.1:8080` y tiene la interfaz más completa para aplicaciones web.
- OWASP ZAP es gratuito y libre.
- mitmproxy funciona desde la terminal y se controla con scripts de Python.

```bash
# Proxy normal en el puerto 8080, que muestra las peticiones
mitmdump -p 8080
# Guarda todo el tráfico en un archivo para reabrirlo después
mitmdump -p 8080 -w traffic.mitm
# Se pone delante de un solo servidor, sin configurar el cliente
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Captura un solo programa del mismo equipo
mitmproxy --mode local:curl
```

### Por qué HTTPS da error y cómo se soluciona

Para leer HTTPS, el proxy crea al vuelo un certificado falso para cada sitio. El cliente lo rechaza hasta que confía en la autoridad que lo ha firmado. Con `curl` y mitmproxy 12.3.2 vimos esto:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

Y en la ventana del proxy, lo mismo visto desde el otro lado:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

Indicando el certificado del proxy, la petición pasa, y quien emite el certificado del sitio pasa a ser mitmproxy:

```bash
# Confía en el certificado de mitmproxy solo para este comando
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

En un teléfono de prueba configuras el proxy de la Wi-Fi y abres `mitm.it` para descargar el certificado. En iPhone hay que activar además la confianza total en **Ajustes**, **General**, **Información**, **Ajustes de confianza de los certificados**. Todos los pasos están en la [documentación de mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

Si el navegador funciona y una app no, los motivos típicos son tres: la app ignora el proxy, no confía en los certificados añadidos por el usuario o usa **certificate pinning** (acepta solo un certificado elegido de antemano). Una app que se niega a hablar con tu proxy, en ese punto, está bien hecha.

> Quita el certificado de prueba cuando termines. Quien robe la clave privada de ese proxy puede hacerse pasar por cualquier sitio ante tu dispositivo.

## Proxy SOCKS y pivoting: entrar en una red interna

El **pivoting** consiste en usar un equipo comprometido como paso hacia una red a la que desde fuera no llegas. En nuestro laboratorio hay tres máquinas:

| Máquina | Dirección | Qué alcanza |
| --- | --- | --- |
| Atacante | `10.10.14.5` | Solo el pivot |
| Pivot | `10.10.14.20` y `172.16.5.1` | Las dos redes |
| Servidor interno | `172.16.5.10` | Solo la red interna |

Desde el atacante, el servidor interno no responde. Cada técnica de abajo lo hace alcanzable.

![Un proxy SOCKS a través del pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFjYW50ZSB8IFBpdm90IHwgU2Vydmlkb3IgaW50ZXJubyZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEFicmUgZWwgdMO6bmVsIHkgdW4gcHJveHkgU09DS1MgbG9jYWwmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDIgfCBQaWRlIGxhIHDDoWdpbmEgZGVsIHNlcnZpZG9yIGludGVybm8mcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBTZSBjb25lY3RhIGRlc2RlIGxhIHJlZCBpbnRlcm5hJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFJlc3BvbmRlIGFsIHBpdm90JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IExhIHJlc3B1ZXN0YSB2dWVsdmUgcG9yIGVsIHTDum5lbCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1ODMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTYuNTU4MyIgeT0iMTE0IiB3aWR0aD0iMjY4LjIxNyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIEFicmUgZWwgdMO6bmVsIHkgdW4gcHJveHk8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TT0NLUyBsb2NhbDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNDIuODgzNyIgeT0iMjEwIiB3aWR0aD0iMjk1LjU2NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIFBpZGUgbGEgcMOhZ2luYSBkZWwgc2Vydmlkb3I8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5pbnRlcm5vPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjgyIiB4Mj0iMjc2IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMzUuNjEiIHk9IjMwNiIgd2lkdGg9IjI2Ny40NDYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBTZSBjb25lY3RhIGRlc2RlIGxhIHJlZDwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmludGVybmE8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM3OCIgeDI9IjQ1NC42NjciIHkyPSIzNzgiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI2NS40NjMiIHk9IjQwMiIgd2lkdGg9IjIwNy43NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFJlc3BvbmRlIGFsIHBpdm90PC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUxIiB4Mj0iMjg0IiB5Mj0iNDUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0My4yNjg5IiB5PSI0NzUiIHdpZHRoPSIyOTQuNzk2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQ5NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gTGEgcmVzcHVlc3RhIHZ1ZWx2ZSBwb3IgZWw8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNTIwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj50w7puZWw8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjU0NyIgeDI9IjEwNS4zMzMiIHkyPSI1NDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5BdGFjYW50ZTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBpdm90PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2Vydmlkb3I8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+aW50ZXJubzwvdGV4dD4KPC9zdmc+Cg==)

### ssh -D: un proxy SOCKS con lo que ya tienes

Si tienes acceso [SSH](/es/articulos/ssh/) al pivot, no tienes que subir nada.

```bash
# Proxy SOCKS en el puerto 1080 de tu equipo, sin abrir una shell
ssh -D 1080 -N -f james@10.10.14.20
# Prueba: la página interna llega a través del pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` crea el proxy, `-N` no ejecuta comandos, `-f` envía SSH al segundo plano. Si en cambio encuentras un SOCKS ya abierto en una máquina, empieza por la guía sobre el puerto 1080. Si el pivot puede salir pero tú no puedes entrar, se hace al revés:

```bash
# Desde el pivot: el proxy SOCKS se abre en la máquina del atacante
ssh -R 1080 -N -f james@10.10.14.5
```

Con solo el puerto tras `-R`, SSH hace de SOCKS: el puerto se abre desde tu lado y las conexiones salen del pivot. Usa una cuenta creada para esto: ese pivot guarda una clave que permite entrar en tu equipo.

### proxychains: hacer que también pasen los programas que no conocen los proxies

Proxychains intercepta las conexiones de un programa y las envía al proxy. Al final de `/etc/proxychains4.conf` pon el tuyo y quita la línea de ejemplo:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Escaneo completo de tres puertos a través del pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

Desde nuestro laboratorio, con proxychains 4.17 y Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Lo que suele salir mal:

- **Escaneo SYN (`-sS`)**: no pasa. Construye los paquetes a mano y se salta el proxy. En nuestra prueba respondió `failed to determine route`. Usa `-sT`.
- **Ping y UDP**: proxychains transporta solo TCP. Hace falta `-Pn`; si no, el host parece apagado.
- **Puertos cerrados o filtrados**: no te fíes de la diferencia, a través de un proxy ambos casos se confunden.
- **Programas compilados de forma estática**, como muchos escritos en Go: ignoran proxychains. Busca su opción para el proxy.
- **Lentitud**: elige pocos puertos o sube el escáner al pivot.

### chisel: un SOCKS dentro de HTTP

Chisel es un único programa que hace de cliente y de servidor. El túnel viaja por una conexión web, útil cuando desde el pivot solo se sale hacia puertos de navegador.

```bash
# Atacante: espera al pivot y acepta túneles inversos
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: se conecta hacia fuera y abre un SOCKS en la máquina del atacante
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

El servidor confirma con una línea que termina en `R:127.0.0.1:1080=>socks: Listening`. A partir de ahí, curl y proxychains se usan como antes. Sin `--auth`, cualquiera que encuentre tu puerto puede usar el servidor: ponlo siempre. Sin TLS, la primera petición es legible en la red, y lleva escrito `chisel-v3`.

### ligolo-ng: una ruta en lugar de un proxy

Ligolo-ng no usa SOCKS. Crea una tarjeta de red virtual en tu equipo: la red interna pasa a ser una ruta, y los programas funcionan sin proxychains.

```bash
# Atacante: inicia el servidor con un certificado generado por él
sudo ./proxy -selfcert
# Pivot: se conecta, no hacen falta permisos de administrador
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

La huella del certificado la muestra el comando `certificate_fingerprint` en la consola del servidor. Después, en la misma consola:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

En nuestra prueba, `nmap -sS` dio el mismo resultado que el escaneo con proxychains, en menos tiempo. Sin embargo, el servidor debe crear la tarjeta de red, así que en **tu** equipo hacen falta permisos de administrador. Al arrancar también avisa de que el nombre predefinido `ligolo` en el certificado es una pista para quien defiende.

### Cuál usar

| Herramienta | Qué subir al pivot | ¿Funciona con `nmap -sS`? | Cuándo conviene |
| --- | --- | --- | --- |
| `ssh -D` | Nada | No | Ya tienes una clave o contraseña SSH |
| chisel | Un archivo | No | Solo se sale con tráfico web |
| ligolo-ng | Un archivo | Sí | Red grande, muchas herramientas, prueba larga |

El método completo, con varios saltos encadenados, está en la guía sobre pivoting.

## Encontrar un proxy abierto

Un **proxy abierto** acepta peticiones de cualquiera. Si está en una máquina con un pie en la red interna, es un pivot ya listo: ningún exploit, basta con pedirlo. Los puertos que mirar son `3128` (Squid), `8080`, `8888` y `1080` (SOCKS).

```bash
# Busca proxies en la red autorizada
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Comprueba si el proxy abre de verdad una dirección interna
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# La misma prueba a mano
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

En nuestra prueba, Nmap respondió `Potentially OPEN proxy`, y `curl` mostró la página interna. Los argumentos importan: sin ellos, el script intenta llegar a un sitio de Internet y puede no darse cuenta de un proxy que solo llega a la red interna.

En el informe escribe qué se alcanza: paneles, servicios que escuchan en `127.0.0.1` del proxy, direcciones de la nube. Es el mismo daño que una SSRF (un servidor convencido de hacer peticiones por ti). Squid tiene su propia guía: puerto 3128.

## Reverse proxy: para qué sirve y cómo se abusa de él

Un **reverse proxy** se sitúa delante de los servidores de un sitio. Nginx, HAProxy, Traefik y redes como Cloudflare hacen este trabajo: reciben la visita, gestionan HTTPS y pasan la petición a la aplicación. **Nginx Proxy Manager** es un panel que permite hacerlo desde el navegador, muy usado en servidores domésticos.

El problema surge cuando proxy y aplicación **no entienden lo mismo**.

### X-Forwarded-For: hacerse pasar por otra dirección

La aplicación que está detrás del proxy siempre ve la dirección del proxy. La real llega escrita en una cabecera, que sin embargo también puede enviarla el visitante.

```bash
# El visitante declara una dirección inventada
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Con la configuración de Nginx más copiada, `$proxy_add_x_forwarded_for`, en nuestra prueba la aplicación recibió esto:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

El valor falso es el **primero**, el verdadero el último. Una aplicación que lee el primero se deja engañar: se saltan los límites de intentos, las listas de direcciones permitidas y los registros. Prueba con `127.0.0.1` en un panel que responde solo en local.

Se corrige así: el primer proxy de la cadena **sobrescribe** la cabecera, y la aplicación solo confía en los proxies que conoce.

```nginx
# Descarta lo que ha escrito el visitante
proxy_set_header X-Forwarded-For $remote_addr;
```

### Una barra olvidada en proxy_pass

```nginx
# Incorrecto: falta la barra después de /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

En nuestra prueba, al pedir `/api../admin`, el servidor de atrás recibió `/v1/../admin`. Si la aplicación resuelve esa ruta relativa, se sale de la carpeta publicada y se llega a `/admin`. Con `location /api/` el truco no funciona.

```bash
# --path-as-is impide que curl corrija la ruta por su cuenta
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Cuando, en cambio, proxy y servidor no están de acuerdo sobre **dónde termina** una petición, se llega al HTTP request smuggling. Y si descubres la dirección real del servidor, quizá por un registro DNS antiguo, intentas hablarle sin pasar por el proxy ni por sus protecciones. Por eso el servidor debe aceptar conexiones solo de su reverse proxy.

## Adversary-in-the-middle: el proxy que roba la sesión

En el **adversary-in-the-middle** (AiTM), el sitio falso no es una copia: es un reverse proxy delante del sitio **verdadero**. La víctima ve la página auténtica, escribe la contraseña y supera también el segundo factor. El proxy se queda con la cookie de sesión, es decir, la prueba de que el acceso ya se ha producido.

![El robo de la sesión con un reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYzMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw61jdGltYSB8IFNpdGlvIGRlbCBhdGFjYW50ZSB8IFNpdGlvIHJlYWwmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQWJyZSBlbCBlbmxhY2UgeSBlc2NyaWJlIGxhIGNvbnRyYXNlw7FhJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUmVlbnbDrWEgbGEgY29udHJhc2XDsWEgYWwgc2l0aW8gcmVhbCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQaWRlIGVsIHNlZ3VuZG8gZmFjdG9yJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEludHJvZHVjZSBlbCBjw7NkaWdvJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUmVlbnbDrWEgZWwgY8OzZGlnbyZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IExhIGNvb2tpZSBkZSBzZXNpw7NuIHNlIHF1ZWRhIGNvbiBlbCBhdGFjYW50ZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI2MzMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNjIxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNjIxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDIuODgzNyIgeT0iMTE0IiB3aWR0aD0iMjk1LjU2NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEFicmUgZWwgZW5sYWNlIHkgZXNjcmliZSBsYTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNvbnRyYXNlw7FhPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzAuMjE3IiB5PSIyMTAiIHdpZHRoPSIyNzguMjMyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUmVlbnbDrWEgbGEgY29udHJhc2XDsWEgYWw8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5zaXRpbyByZWFsPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSI0NTQuNjY3IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNDMuNTA3IiB5PSIzMDYiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUGlkZSBlbCBzZWd1bmRvIGZhY3RvcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODAuMDU1NSIgeT0iMzc5IiB3aWR0aD0iMjIxLjIyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEludHJvZHVjZSBlbCBjw7NkaWdvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDI4IiB4Mj0iMjc2IiB5Mj0iNDI4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjIuOTU5IiB5PSI0NTIiIHdpZHRoPSIyMTIuNzQ4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ3NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gUmVlbnbDrWEgZWwgY8OzZGlnbzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTAxIiB4Mj0iNDU0LjY2NyIgeTI9IjUwMSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjQxLjAwMyIgeT0iNTI1IiB3aWR0aD0iMjU2LjY2MSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI1NDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjYuIExhIGNvb2tpZSBkZSBzZXNpw7NuIHNlPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU3MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+cXVlZGEgY29uIGVsIGF0YWNhbnRlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNTk3IiB4Mj0iMjg0IiB5Mj0iNTk3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VsOtY3RpbWE8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlNpdGlvIGRlbDwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmF0YWNhbnRlPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGlvIHJlYWw8L3RleHQ+Cjwvc3ZnPgo=)

Microsoft describió una campaña de este tipo contra más de 10.000 organizaciones, hecha con Evilginx2. Con la cookie robada, los atacantes entraban en el correo sin volver a iniciar sesión y se colaban en las conversaciones sobre pagos.

El punto débil es uno: **la dirección de la barra no es la correcta**. El candadito no ayuda, porque el proxy también tiene un certificado válido. Los códigos por SMS y las apps de códigos no bastan. Una [passkey](/es/articulos/passkey/) o una llave de seguridad física sí, porque solo responde al dominio para el que se creó.

En una prueba autorizada se acuerdan antes los destinatarios, la duración y el final de las sesiones recogidas. Cómo se prepara está en la guía de Evilginx.

## Cómo detectar un proxy o un túnel en la red

| Señal | Qué puede ser | Dónde mirar |
| --- | --- | --- |
| `sshd` que abre conexiones hacia muchos hosts internos | `ssh -D` | Conexiones del servidor, registro de SSH |
| Una conexión web que queda abierta durante horas | chisel o similares | Registros del proxy corporativo y del firewall |
| `chisel-v3` en una petición con `Upgrade: websocket` | chisel sin TLS | IDS, captura de red |
| Certificado con nombre `ligolo`, puerto `11601` | ligolo-ng con los valores predefinidos | Registros TLS |
| Un solo servidor que prueba muchos puertos internos | Escaneo a través de un pivot | Firewall interno |
| Acceso correcto desde un lugar o proveedor nuevo, y después reglas extrañas en el correo | Cookie robada con AiTM | Registros de accesos, correo |

Los nombres y los puertos se cambian en un minuto. Aguanta mejor mirar el **comportamiento**: un servidor que no tiene motivo para hablar con equipos internos y empieza a hacerlo.

### Ver un túnel SSH desde el pivot

```bash
# Conexiones abiertas con el programa que las usa
sudo ss -tnp state established
# Intentos de reenvío fallidos o rechazados por SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

En nuestra prueba, con el proxy en uso, en el pivot se veía el **mismo proceso** `sshd` con dos conexiones: una desde el atacante y otra hacia el servidor interno.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Tras el escaneo, en el registro de nuestro pivot también aparecían los puertos cerrados:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Cerrar el camino

1. Donde no hagan falta los reenvíos SSH, pon `AllowTcpForwarding no` en `sshd_config`. En nuestra prueba el proxy seguía abriéndose en el equipo del atacante, pero cada petición se rechazaba y se escribía en el registro. Quien tiene una shell puede subir igualmente otra cosa: es un obstáculo, no un muro.
2. **Limita las salidas.** Un servidor debe alcanzar solo las direcciones que necesita. Chisel y ligolo-ng se inician desde dentro hacia fuera.
3. **Separa las redes**, para que un pivot no lo vea todo.
4. En el proxy corporativo exige autenticación y prohíbe los destinos internos y `127.0.0.1`.
5. Contra el AiTM, usa passkeys o llaves físicas y acepta los accesos solo desde dispositivos gestionados. Si una cuenta ha caído, **revoca las sesiones**: cambiar la contraseña puede no bastar.

## Preguntas frecuentes sobre proxies

### ¿Es bueno activar un proxy?

Normalmente no: en casa, mejor dejarlo desactivado. Si no tienes uno que usar, no te falta nada. En la empresa deja el que ha puesto el administrador. La opción de Windows que **detecta automáticamente** la configuración es otra cosa y no significa que estés usando un proxy.

### ¿Usar un proxy es legal?

El proxy es una herramienta de red normal: Windows incluso tiene una pantalla para configurarlo. Lo que importa es qué haces con él: entrar en un sistema sin permiso en España es delito según el artículo 197 bis del Código Penal, aunque pases por diez proxies. Para un caso concreto, consulta con un abogado. El gestor puede tener registros que lleguen hasta ti.

### ¿Cómo saber si mi Internet tiene VPN o proxy?

Mira la configuración de red del dispositivo y la de Firefox, que pueden ser distintas. Luego compara tu IP pública en una web que la muestre, con el navegador y con el teléfono en datos móviles. Un proxy transparente no aparece en la configuración: una pista es el certificado de un sitio conocido emitido por tu empresa en lugar de por una autoridad pública.

## Fuentes

- [MDN: servidor proxy y túneles](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: usar un servidor proxy en Windows, con las páginas oficiales de los demás sistemas](https://support.microsoft.com/es-es/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: certificados, modos y opciones](https://docs.mitmproxy.org/stable/concepts/certificates/)
