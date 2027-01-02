---
title: "Dark Web: qué es, cómo entrar y cómo funciona de verdad"
description: Qué es la dark web, en qué se diferencia de la deep web y de Tor, la economía criminal que circula por ella y qué hay de cierto en leyendas como las Red Room.
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
slug: dark-web
keyword: dark web
ai_label: translated
---

# Dark web: deep web, legalidad y seguridad

La dark web comprende servicios y contenidos alojados en redes diseñadas para no ser accesibles directamente desde la web tradicional, como los servicios .onion de la red Tor, y que solo se abren con programas específicos. No es de por sí un nido de criminales ni simplemente «la parte peligrosa de internet»: es una capa de red con propiedades técnicas precisas, como el anonimato para quien publica y para quien navega, que puede servir tanto para proteger a un periodista como para vender datos robados. Es el uso que se hace de ella lo que determina la legalidad, no el acceso en sí.

**En resumen:**

* **[Deep web](/es/articulos/deep-web/)** — todo lo que los buscadores no indexan (correos, intranets, bases de datos): en su mayor parte legal y cotidiano
* **Dark web** — la parte de la deep web accesible solo con software específico, diseñada para el anonimato
* **Darknet** — en rigor, la red superpuesta (Tor es la más extendida) sobre la que funciona la dark web; en el lenguaje común, sin embargo, ambos términos se usan como sinónimos
* **Tor** — la red de anonimización más usada para llegar a ella, mediante el onion routing
* **.onion** — la dirección de los sitios accesibles solo dentro de la red Tor
* **Legalidad** — usar Tor y entrar en la dark web no es delito; lo son las actividades ilícitas que se realicen allí

## Diferencia entre deep web y dark web: las tres capas

La diferencia entre deep web y dark web está en el nivel: casi en todas partes se usan como sinónimos, pero describen niveles distintos de un mismo esquema de tres capas.

| Nivel | Qué incluye | Cómo se accede |
| --- | --- | --- |
| Surface web | Las páginas indexadas por Google y otros buscadores: lo que navegas cada día | Navegador normal |
| Deep web | Todo lo que NO está indexado: tu correo, la banca online, los historiales médicos en línea, una base de datos interna de una empresa, un artículo tras un muro de pago | Acceso directo o inicio de sesión, sin software especial |
| Dark web | Una parte concreta y mucho más pequeña de la deep web, diseñada a propósito para quedar inaccesible sin un software específico y para garantizar el anonimato a quien publica y a quien visita | Software específico como Tor Browser |

La deep web es, en la gran mayoría de los casos, contenido perfectamente legal y cotidiano, simplemente no público: tu webmail no es «dark web» solo porque Google no lo indexe. Toda dark web es deep web, pero la deep web es casi por completo otra cosa.

## Cómo funciona: Tor y el onion routing

La forma más habitual de llegar a la dark web es **Tor** (The Onion Router), una red de anonimización nacida de un proyecto de la Marina de Estados Unidos y hoy mantenida por el Tor Project, una organización sin ánimo de lucro. El mecanismo que le da nombre es el **onion routing**: el tráfico se envuelve en varias capas de cifrado, una por cada nodo que va a atravesar. Para un sitio web normal, el circuito pasa por tres relays: un nodo de entrada, uno intermedio y un nodo de salida que da al resto de la red. Cada nodo quita una capa de cifrado y solo conoce el paso anterior y el siguiente, nunca el recorrido completo.

Para los servicios .onion el mecanismo cambia: tanto el cliente como el servicio construyen cada uno su propio circuito de tres relays hasta un **punto de encuentro** (rendezvous) elegido al azar, para un total de unos seis saltos, y no existe nodo de salida, porque la conexión nunca sale de la red Tor. Por eso los servicios onion siguen protegidos también por el lado de quien los publica, no solo de quien los visita.

Tor **no garantiza un anonimato perfecto**: proteger de verdad la identidad exige no iniciar sesión con cuentas personales, no introducir datos identificativos en formularios, no instalar plugins ni extensiones en el navegador (pueden saltarse las protecciones) y no usar servicios como los torrents a través de la red, que de todos modos exponen la IP real.

Los sitios accesibles solo dentro de esta red usan direcciones que terminan en **.onion** en lugar de .com o .es: cadenas generadas a partir de la clave criptográfica del propio servicio, no registradas ante una autoridad como los dominios normales. No forman parte del sistema DNS normal: un navegador tradicional ni siquiera sabe resolverlas, y solo se alcanzan pasando por la red Tor.

## ¿Cómo se entra a la dark web con seguridad?

Se entra descargando **[Tor Browser](https://www.torproject.org/)** desde la web oficial del Tor Project, y solo de ahí: las copias modificadas que circulan por otros sitios son una vía habitual de malware. La instalación es igual que la de cualquier navegador; una vez abierto, envía automáticamente todo el tráfico por la red Tor y permite visitar tanto los sitios .com/.es normales (de forma anónima) como los sitios .onion. En iPhone, el Tor Project no publica una app oficial: la alternativa que recomienda es **Onion Browser**, desarrollada por terceros pero respaldada explícitamente por el proyecto Tor para iOS.

Unas pocas reglas prácticas reducen la mayoría de los riesgos reales:

* **No descargues archivos** de sitios .onion desconocidos: es el vector de infección más común en este contexto.
* **No uses tus credenciales reales** ni inicies sesión en cuentas personales mientras navegas por la dark web.
* **No instales plugins ni extensiones** en Tor Browser: pueden comprometer el anonimato que la red garantiza de base.
* **No te fíes de lo que lees**: la ausencia de cualquier control sobre quien publica convierte la dark web en terreno fértil para estafas, más que para contenidos ilegales propiamente dichos.

Sobre la VPN, una aclaración que desmiente un consejo muy extendido en internet: el propio Tor Project **desaconseja** combinar una VPN con Tor salvo que sepas exactamente cómo configurar ambas, porque una combinación mal hecha puede reducir el anonimato en lugar de aumentarlo. Para navegar normalmente con Tor Browser, usarlo solo ya es la configuración pensada para ser segura por defecto.

### Tor vs VPN: no son lo mismo

| | Tor | VPN |
| --- | --- | --- |
| Enruta el tráfico a través de | Tres (o más) relays independientes | Un único servidor del proveedor |
| Accede a los sitios .onion | Sí | No |
| En quién hay que confiar | Ningún nodo por sí solo ve todo el recorrido | El proveedor de VPN ve todo tu tráfico |
| Velocidad | Más lenta | Generalmente más rápida |
| Objetivo principal | Anonimato y resistencia a la censura | Privacidad de la conexión frente a tu ISP |

Una VPN oculta tu tráfico a tu proveedor de internet, pero el propio proveedor de VPN sí puede verlo; Tor reparte la confianza entre varios nodos independientes, pero es más lento y, por sí solo, no oculta a tu ISP que estás usando Tor. Son herramientas con objetivos distintos, y ninguna sustituye a la otra.

### Cómo entrar en la dark web desde el móvil

En **Android** está el Tor Browser oficial: se instala desde Google Play Store o desde la web del Tor Project. En **iPhone** se usa Onion Browser, la app que recomienda el Tor Project.

En las tiendas de apps encontrarás muchas que se llaman «dark web browser» y no tienen nada que ver con Tor: comprueba siempre quién las publica. Desde el móvil valen las mismas reglas que en el ordenador, con una más: no abras los archivos descargados con otras apps, porque esas se conectan sin Tor.

### Comprobar que Tor Browser es original

El Tor Project firma cada archivo. Con estos comandos en Linux obtienes su clave y compruebas el instalador. Los nombres de los archivos cambian con cada versión, así que usa los que hayas descargado:

```bash
# Importa la clave de los desarrolladores de Tor Browser
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Guarda la clave en un archivo
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Comprueba la firma del archivo descargado
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Si lees `Good signature` el archivo es el original. Con cualquier otro resultado no lo instales.

### Niveles de seguridad adicionales

Tor Browser tiene un control deslizante de seguridad integrado (Ajustes → Privacidad y seguridad → Nivel de seguridad) que, en el nivel más alto, desactiva JavaScript en todos los sitios: reduce bastante la superficie de ataque para exploits del navegador, a costa de romper algunas funciones interactivas de las páginas. Quien tenga necesidades de anonimato más altas suele ir más allá de Tor Browser: **Whonix** enruta todo el tráfico del sistema (no solo el del navegador) a través de Tor usando dos máquinas virtuales separadas, de modo que incluso una aplicación comprometida no pueda revelar la IP real saltándose Tor por error. Para un uso más ocasional, **Tails**, un sistema operativo en vivo que arranca desde una memoria USB y no deja rastro en el ordenador usado, es la alternativa más extendida.

## Qué son los sitios .onion

Una dirección .onion se genera automáticamente a partir de la clave pública del servicio cuando se crea: por eso aparece como una cadena aleatoria de caracteres (en la versión actual del protocolo, 56 caracteres) en lugar de un nombre elegido libremente. Este diseño elimina la necesidad de una autoridad central que asigne las direcciones, porque cualquiera puede crear un servicio .onion sin registrarlo en ningún sitio, pero tiene una consecuencia directa en cómo se encuentran estos sitios: no existe un registro público consultable, y una dirección hay que compartirla directamente o encontrarla con un buscador específico.

## Cómo encontrar sitios .onion

No existe un registro público consultable de direcciones .onion, así que la forma de encontrarlas varía. El método más fiable es la fuente directa: muchos servicios publican su dirección .onion en su web oficial a la vista, o la señalan mediante **Onion-Location**, una cabecera que Tor Browser reconoce automáticamente y que ofrece redirigirte a la versión .onion de un sitio cuando lo visitas desde la web normal.

**Los buscadores de la dark web.** Como alternativa existen buscadores específicos que rastrean dentro de la red Tor. **Ahmia** es de los más conocidos porque aplica filtros explícitos contra contenidos como el material de abuso sexual infantil, una decisión de diseño que no todos los buscadores de la dark web comparten. El límite estructural sigue siendo el de siempre: un buscador solo puede indexar lo que alcanza siguiendo enlaces conocidos, y muchos servicios .onion siguen sin ser alcanzables precisamente porque están diseñados para no serlo.

Otro nombre que aparece a menudo es **The Hidden Wiki**, uno de los directorios .onion más conocidos y longevos de la historia de la dark web. A diferencia de Ahmia, sin embargo, no aplica ningún filtro: mezcla sin distinción enlaces a servicios legítimos y enlaces a contenidos ilegales, y ha sido clonada en varias ocasiones por versiones falsas destinadas a robar datos de quienes la visitan. Por eso no es un punto de partida recomendable: un buscador filtrado o la fuente directa de un servicio siguen siendo opciones más seguras.

## Sitios .onion seguros para visitar

**No existe un sitio oficial de la dark web.** La dark web no tiene propietario, así que quien se presenta como «sitio oficial» o «dark web .com» está usando el nombre para atraer visitas. Existen, en cambio, sitios conocidos que tienen también una versión .onion:

| Sitio | Qué encuentras |
| --- | --- |
| BBC News y Deutsche Welle | Noticias, legibles también donde están censuradas |
| ProPublica, The Guardian, The New York Times | Periodismo e investigaciones |
| SecureDrop | Los buzones con los que las redacciones reciben documentos de forma anónima |
| Ahmia | Un buscador que filtra los peores contenidos |
| Tor Project | Programas y guías oficiales |

Para llegar, abre la web normal con Tor Browser. Si existe la versión .onion, aparece en la barra un botón para pasar a ella. Es más seguro que copiar una dirección de un listado, porque las copias falsas cambian pocos caracteres de los 56.

## Qué se encuentra en la dark web

El contenido se divide, a grandes rasgos, en dos categorías, y la segunda ocupa mucho más espacio mediático que la primera aunque no sea necesariamente la más habitual:

**Uso legítimo.** Plataformas de denuncia anónima como SecureDrop, usadas por medios como The New York Times y The Guardian para recibir documentos de fuentes anónimas con seguridad, y **GlobaLeaks**, una plataforma similar usada también en el ámbito de la lucha contra la corrupción; **OnionShare**, una herramienta de código abierto para compartir archivos de forma anónima a través de la red Tor sin pasar por un servidor de terceros; réplicas .onion de sitios que quieren seguir siendo accesibles incluso bajo censura (BBC News, ProPublica e incluso Facebook mantienen un servicio .onion propio por este motivo); foros de activistas, disidentes políticos y periodistas que operan bajo regímenes que limitan la propia red Tor (China, Rusia, Irán, Turquía). Una curiosidad técnica poco conocida: no todos los sitios .onion son públicos de la misma manera. Un servicio puede exigir una clave de autenticación además de la dirección, quedando invisible e inaccesible para cualquiera que no la haya recibido directamente de quien lo gestiona.

**Uso ilícito.** Mercados que venden datos robados, credenciales comprometidas (a menudo el punto final de una campaña de phishing exitosa), malware listo para usar, drogas, armas y bienes falsificados; foros de black hat donde se compran y venden exploits y accesos comprometidos. Los mercados de este tipo que se hicieron más conocidos por el gran público, Silk Road y AlphaBay sobre todo, fueron desmantelados por operaciones policiales internacionales, con los administradores detenidos y los fondos incautados; Dream Market, en cambio, cesó su actividad en 2019 en circunstancias menos claras. Estos casos evidencian la naturaleza inestable de los mercados criminales, que pueden cerrar de repente por operaciones de las fuerzas de seguridad, incautaciones o decisiones de sus propios administradores. La dark web alberga también contenidos y actividades de extrema gravedad, entre ellos material de explotación sexual infantil, objeto de investigaciones y operaciones de lucha a escala internacional. Se trata de fenómenos que quedan fuera de los objetivos de este artículo y que se mencionan únicamente por completitud.

## Sitios de la dark web

**Nota:** Los mercados de la dark web que se mencionan en este artículo aparecen únicamente con fines informativos, educativos y de investigación en ciberseguridad y Threat Intelligence. El objetivo es documentar la evolución de la actividad delictiva en línea, analizar sus riesgos y concienciar a lectores y profesionales sobre las amenazas informáticas. HackITA no promueve, respalda ni fomenta el uso de estas plataformas ni la compra de bienes y servicios ilegales. No se facilitan enlaces de acceso, direcciones onion ni indicaciones para realizar transacciones.

### Mercados de la dark web monitorizados en 2026

En la dark web existen numerosos mercados que se usan para actividades comerciales ilegales. Algunos operan a escala internacional, mientras que otros se dirigen sobre todo a zonas geográficas o comunidades lingüísticas concretas.

A continuación se recogen algunos de los mercados más citados en los seguimientos y análisis publicados en 2026. Su inclusión tiene una finalidad exclusivamente documental y de investigación: no es una recomendación, una valoración de su fiabilidad ni una invitación a usarlos.

### Mercados occidentales e internacionales

| Mercado | Zona y características generales | Estado según los seguimientos |
| --- | --- | --- |
| **TorZon Market** | Mercado generalista con presencia internacional. | Detectado en línea en los seguimientos de noviembre de 2026; citado por la UNODC entre los principales mercados occidentales que quedan. |
| **WeTheNorth** | Mercado orientado sobre todo a Canadá. | Detectado en línea el 24 de noviembre de 2026. |
| **Black Ops** | Mercado generalista, con un peso importante de los productos digitales. | Detectado en línea el 24 de noviembre de 2026. |
| **Catharsis** | Mercado presente en el ecosistema internacional de los mercados clandestinos. | Detectado en línea el 24 de noviembre de 2026. |
| **Mars Market** | Mercado surgido en el ecosistema posterior a la fragmentación de los grandes mercados anteriores. | Detectado en línea el 24 de noviembre de 2026. |
| **Vortex** | Mercado presente en varios directorios de seguimiento. | Detectado en línea el 19 de noviembre de 2026. |
| **Omega** | Mercado presente en los seguimientos del ecosistema clandestino. | Detectado en línea el 19 de noviembre de 2026. |
| **CannaExpress (CannaEx)** | Mercado de nicho recogido en los directorios especializados. | Detectado en línea el 19 de noviembre de 2026; clasificación comercial por verificar. |
| **Atlas Market** | Mercado presente en los sistemas de seguimiento de plataformas clandestinas. | Detectado en línea el 24 de noviembre de 2026; información pública limitada. |
| **Flugsvamp 4.0** | Mercado sueco, documentado también en el informe del CAN, el Consejo Sueco de Información sobre el Alcohol y Otras Drogas. | Presencia documentada en un informe de 2026 y detectado en línea el 24 de noviembre de 2026. |
| **DrugHub** | Mercado asociado sobre todo al comercio de sustancias ilegales. | Estado dudoso: algunos seguimientos lo dan en línea, mientras que otros lo daban por caído en noviembre de 2026. |
| **Awazon** | Mercado surgido en 2025 y citado todavía por algunos directorios especializados. | Figura como activo en DNM Watch, pero está poco documentado y no cuenta con suficientes confirmaciones independientes. |

### Mercados del ecosistema rusófono

Los mercados clandestinos no se limitan a las plataformas occidentales. Una parte muy importante de la economía criminal de la dark web la forman mercados mayoritariamente rusófonos.

Según un análisis publicado por TRM Labs en octubre de 2026, este ecosistema representó alrededor del 95 % del volumen económico detectado en los mercados de la darknet analizados entre enero y septiembre de 2026, sin contar las transacciones en Monero.

| Mercado | Zona y características generales | Actividad documentada |
| --- | --- | --- |
| **Kraken Market** | Uno de los principales mercados rusófonos, con una fuerte presencia en la economía sumergida de Europa del Este. | Señalado por TRM Labs como el mayor mercado de la darknet en funcionamiento en su análisis de octubre de 2026. |
| **Blacksprut** | Mercado perteneciente al ecosistema rusófono. | Unos 140 millones de dólares en volumen de transacciones detectados por TRM Labs entre enero y septiembre de 2026. |
| **Mega Darknet Market** | Mercado del ecosistema rusófono, surgido tras el cierre de Hydra. | Unos 90 millones de dólares en volumen de transacciones detectados en el mismo periodo. |
| **OMG!OMG!** | Mercado asociado sobre todo al ecosistema rusófono. | Unos 50 millones de dólares en volumen de transacciones detectados en el mismo periodo. |

Los datos económicos de estos últimos mercados describen transacciones observadas en el periodo indicado y no sirven para comprobar en tiempo real si las plataformas están accesibles.

### Volatilidad y fiabilidad de los mercados

Que un mercado aparezca en los directorios especializados no garantiza que siga funcionando, que sus administradores sean auténticos ni que la actividad comercial continúe con normalidad.

También hay que tener en cuenta los cierres repentinos, las incautaciones y los llamados *exit scams*, en los que los administradores cesan la actividad y se quedan con los fondos de los usuarios.

Entre los ejemplos más significativos de los últimos años están:

* **Abacus Market**: cese de la actividad en julio de 2025, probablemente por un exit scam.
* **Archetyp Market**: desmantelado en junio de 2025 en una operación dirigida por la policía alemana.
* **DarkMatter**: señalado como exit scam en 2026.
* **Nexus Market**: señalado como exit scam en septiembre de 2026.

Estos casos demuestran lo inestable que es este ecosistema y lo rápido que puede cambiar el equilibrio entre las plataformas.

Para quienes se dedican a la ciberseguridad y la Threat Intelligence, el seguimiento de estos entornos puede aportar información útil sobre la evolución de las amenazas, la circulación de datos comprometidos y las dinámicas del cibercrimen organizado.

###### *Nota metodológica: los estados indicados reflejan observaciones y avisos disponibles en fechas concretas de noviembre de 2026. La información procede de fuentes públicas de seguimiento y análisis, no de una certificación de las plataformas. No se facilitan direcciones onion, mirrors ni instrucciones de acceso.*

## La economía sumergida: no solo droga

La imagen de mercados que venden solo sustancias ilegales ya se queda corta. Buena parte del cibercrimen moderno gira en torno a accesos y datos, no a bienes físicos, y entender cómo funciona ayuda a entender por qué ciertos ataques ocurren en cadena en lugar de ser obra aislada de un único delincuente.

| Lo que se vende | Qué significa |
| --- | --- |
| Credenciales y cookies de sesión | Usuarios, contraseñas y tokens de sesión robados mediante malware, phishing o filtraciones de datos: una cookie de sesión válida permite reutilizar un acceso ya autenticado sin conocer siquiera la contraseña |
| Acceso inicial | Un acceso ya obtenido a una red corporativa (VPN, RDP, cuenta privilegiada), vendido por quien la comprometió a quien lo explotará después: quien entra y quien ataca suelen ser personas distintas |
| Exploits y vulnerabilidades | Código o información para explotar fallos aún no corregidos (0-day) o ya conocidos (n-day); el valor varía mucho según la gravedad y la difusión del software afectado |
| Sitios de filtración de ransomware | Páginas .onion donde un grupo publica, o amenaza con publicar, datos robados a una empresa que se negó a pagar: el modelo conocido como doble extorsión |

Esta separación de roles (quién consigue el acceso, quién lo compra, quién lleva a cabo el ataque, quién gestiona la extorsión) es uno de los aspectos más concretos de cómo funciona hoy de verdad el cibercrimen organizado: una cadena con especializaciones distintas, no el trabajo de un hacker aislado en una habitación oscura.

### Telegram y dark web: qué hay de verdad

Parte de este comercio se ha trasladado a **Telegram**: canales y bots venden tarjetas robadas, contraseñas y malware barato. Kaspersky siguió más de 800 canales bloqueados entre 2021 y 2024 y vio crecer los cierres. Las ventas de mayor valor siguen en los foros de la dark web, donde importa la reputación. Pero Telegram no es la dark web: se abre con una app normal y está vinculado a un número de teléfono.

## ¿Cómo saber si mis datos están en la dark web?

No hace falta entrar en la dark web para saberlo. Escribe tu correo en **[Have I Been Pwned](/es/articulos/have-i-been-pwned/)** (`haveibeenpwned.com`), un servicio gratuito: te dice en qué filtraciones de datos aparece. El **informe de la dark web de Google ya no existe**: los escaneos se detuvieron el 15 de enero de 2026 y el servicio se cerró el 16 de febrero.

Si encuentras tu correo:

1. Cambia la contraseña de ese sitio y de todos aquellos donde la hubieras reutilizado.
2. Activa el segundo factor, empezando por el correo.
3. Cierra las sesiones abiertas en otros dispositivos: una contraseña nueva no siempre las interrumpe.
4. Si hay datos de la tarjeta, bloquéala con tu banco.

Borrar los datos de la dark web no es posible, y quien lo prometa a cambio de pago no puede cumplirlo. Solo puedes hacer que dejen de ser útiles. Qué hacer después de una filtración de datos se explica en la guía sobre filtraciones de datos.

## El mito del anonimato total: dos cosas que casi nadie sabe

Dos creencias muy extendidas sobre la dark web son, en la práctica, erróneas, y entenderlas es quizá la parte más instructiva de este artículo.

**Pagar en bitcoin no significa ser anónimo.** Cada transacción queda registrada para siempre, a la vista, en la blockchain pública: cualquiera puede consultarla. Empresas de análisis forense especializadas colaboran de forma rutinaria con las fuerzas de seguridad para reconstruir el flujo de fondos entre wallets, y el punto débil suele aparecer cuando alguien convierte las criptomonedas en euros o dólares en un exchange regulado, que por ley debe identificar a sus usuarios. Varios casos judiciales relevantes, Silk Road incluido, se resolvieron siguiendo el dinero en la blockchain, no vulnerando Tor.

**Un mercado que funciona con normalidad no garantiza nada.** El caso más llamativo es el de Hansa Market: cuando la policía neerlandesa tomó el control en junio de 2017, no lo cerró. Lo mantuvo en funcionamiento de forma encubierta durante alrededor de un mes, justo cuando miles de usuarios de AlphaBay, recién cerrado (operación coordinada bajo el nombre Operation Bayonet), se refugiaban en él creyéndolo seguro. En esas semanas la policía neerlandesa registró las contraseñas en texto claro, interceptó los pedidos antes de que los mensajes se cifraran con PGP y recopiló más de 10.000 direcciones de entrega reales, compartidas después con Europol. Un sitio que acepta el inicio de sesión y procesa un pedido con normalidad puede, en ese momento, estar gestionado por quien ya investiga a quienes lo usan.

## Laboratorio: crear un sitio .onion de prueba

Para entender de verdad cómo funciona, crea uno propio. Hace falta una máquina Linux con un servidor web que responda solo en local:

```bash
sudo apt install tor nginx
```

Añade estas dos líneas al archivo `/etc/tor/torrc`. Indican dónde guardar las claves y a qué puerto enviar las visitas:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Comprueba la configuración, reinicia Tor y lee la dirección que ha creado:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

En la misma carpeta está la clave privada: quien la copie puede hacerse pasar por tu sitio. Fíjate también en que no has abierto ningún puerto en el router, porque Tor solo usa conexiones salientes. Es cómodo para quien publica, y es el motivo por el que un atacante puede usar el mismo sistema para mantener un acceso a una red.

## Tor en la empresa: cómo detectarlo y limitarlo

Los atacantes usan Tor para ocultar desde dónde llegan y para comunicarse con los equipos infectados. En [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/) es la técnica **T1090.003**, [proxy](/es/articulos/proxy/) de múltiples saltos.

Quien **llega** a tu sitio desde Tor se reconoce, porque los nodos de salida son públicos:

```bash
# Descarga las direcciones de los nodos de salida de Tor
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Cuenta las visitas que llegan desde esos nodos, dirección por dirección
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

Muchos intentos de acceso desde esos nodos merecen un bloqueo en la página de inicio de sesión. Bloquear todo el sitio, en cambio, deja fuera también a quien usa Tor por su privacidad.

Quien **sale** hacia Tor desde la red interna se busca en los equipos: un programa `tor` o `proxychains` que nadie ha instalado, o conexiones cifradas continuas hacia muchas direcciones nunca vistas. En un servidor casi nunca hay un motivo válido.

## Leyendas de la dark web: qué es verdad y qué no

Alrededor de la dark web circulan desde hace años historias que le han forjado una fama siniestra, pero que no aguantan una verificación de los hechos.

**Las «Red Room».** La leyenda más extendida habla de sitios ocultos donde sería posible presenciar en directo actos de violencia extrema pagando en criptomonedas. Pese a decenas de relatos en internet, no existen pruebas públicas y fiables de que una Red Room de este tipo haya funcionado jamás como se describe: la mayoría de los casos documentados resultaron ser una estafa, en la que se pide a la víctima un pago por una transmisión que luego no existe, seguido de nuevas peticiones de dinero.

**Sicarios de pago.** Varios sitios .onion han afirmado a lo largo del tiempo ofrecer asesinatos por encargo. Las investigaciones que los siguieron nunca han documentado un caso en que un asesinato se haya llevado a cabo realmente mediante uno de estos servicios: casi todos resultaron ser engaños para sacar dinero a quien se lo creía, y en algunos casos quien intentó encargarlos acabó procesado igualmente por el mero intento.

**Los «niveles secretos» de internet.** Una historia muy popular en foros y vídeos describe la web como dividida en capas cada vez más ocultas y peligrosas. No corresponde a ninguna estructura técnica real (internet no está organizado en niveles) y nació como puro creepypasta, la misma categoría de leyenda urbana de internet a la que pertenecen las Red Room.

El hilo conductor es siempre el mismo: el miedo y la curiosidad son el cebo perfecto para una estafa. Quien entra en la dark web esperando lo peor descubre a menudo que el riesgo real es mucho más banal (ser engañado, infectado o identificado), no las historias de terror que circulan en línea.

## ¿Es delito entrar en la dark web?

No, y conviene dejarlo claro, porque es el punto más malinterpretado de todo el tema. Usar Tor y acceder a la dark web no constituye delito en España ni en la mayoría de países del mundo, con la excepción de Estados como China, Rusia, Irán y Turquía, donde la propia red Tor está limitada o prohibida. Lo que sigue siendo ilícito son las actividades concretas que eventualmente se realicen una vez dentro: comprar bienes o servicios ilegales, acceder o difundir contenidos prohibidos, cometer fraudes o accesos ilícitos a sistemas informáticos. Son exactamente los mismos delitos que siguen siéndolo en el resto de internet, no reglas nuevas creadas por el contexto. «Lo encontré por casualidad» no es una defensa legal válida si, una vez encontrado contenido ilegal, se descarga, conserva o redistribuye a sabiendas.

### ¿Puede la policía localizarte?

Sí, y normalmente sin vulnerar Tor. Las investigaciones conocidas aprovechan los errores: el correo propio usado una vez de más, una dirección de entrega, un pago en bitcoin o un sitio gestionado en secreto por la policía, como Hansa. Abrir una página .onion legal no te mete en problemas. Comprar, vender o descargar material ilegal, sí.

### Silk Road, el mercado más famoso

Silk Road es el caso que dio a conocer la dark web a todo el mundo. Ross Ulbricht lo abrió en 2011 y vendía sobre todo droga, pagada en bitcoin. En 2013 las autoridades estadounidenses cerraron el sitio y lo arrestaron en una biblioteca pública de California. En 2015 fue condenado a cadena perpetua y el 21 de enero de 2025 recibió el indulto del presidente Trump. Lo traicionaron sobre todo los rastros dejados fuera de Tor: en los primeros mensajes sobre el proyecto había usado una dirección de correo con su nombre.

## ¿La película «Unfriended: Dark Web» cuenta la verdad?

No, es una película de terror de 2018: un chico coge un portátil que no es suyo y acaba en el punto de mira de un grupo criminal. Usa nombres y miedos reales, pero la violencia en directo de pago pertenece a las leyendas explicadas arriba.

## FAQ

**¿Qué es la dark web?** Es la parte de internet accesible solo con software específico como Tor, diseñada para garantizar el anonimato tanto a quien publica como a quien navega: una pequeña parte de la deep web más amplia (todo lo que los buscadores no indexan).

**¿Cuál es la diferencia entre deep web y dark web?** La deep web es todo el contenido no indexado por Google (correos, bases de datos, intranets de empresas) y en su mayoría es completamente legal y cotidiano. La dark web es una parte concreta de ella, accesible solo con Tor o software similar y diseñada para un anonimato avanzado.

**¿Cómo se entra a la dark web?** Descargando Tor Browser desde la web oficial del Tor Project, la única fuente segura, y navegando como con un navegador normal hacia direcciones .onion.

**¿Usar Tor es legal en España?** Sí, con la misma base jurídica que cualquier otro software: usar Tor no convierte en ilegal por sí mismo ninguna actividad. Lo que puede ser delito es la conducta concreta, no la herramienta con la que se lleva a cabo.

**¿Qué se encuentra realmente en la dark web?** Una mezcla de servicios legítimos de privacidad y libertad de información (denuncias anónimas, réplicas de medios censurados en otros lugares) y mercados o foros dedicados a actividades ilegales. La percepción mediática exagera la segunda categoría más de lo que refleja el uso real de la red.

**¿Es peligroso navegar por la dark web?** El riesgo principal no es legal sino práctico: malware distribuido mediante descargas, estafas en mercados sin ninguna garantía y la ausencia total de moderación o control de calidad en cualquier contenido que se encuentre.

**¿Hace falta una VPN para entrar en la dark web?** No, no es necesaria: Tor Browser por sí solo ya está pensado para ser seguro por defecto, y el propio Tor Project desaconseja combinar una VPN a menos que sepas configurarla bien junto a Tor.

**¿Tor oculta por completo la identidad?** No. Reduce muchísimo la trazabilidad del tráfico, pero un inicio de sesión con cuentas personales, datos introducidos en un formulario o un plugin del navegador pueden identificarte igualmente. El anonimato depende también del comportamiento, no solo de la herramienta.

**¿Se puede usar Tor sin entrar en la dark web?** Sí. La mayoría de quienes usan Tor Browser lo hacen para navegar de forma anónima por la web normal, sin visitar nunca un sitio .onion: Tor y dark web no son sinónimos.

**¿Google indexa la dark web?** No. Los sitios .onion no forman parte del sistema DNS tradicional y no son alcanzables por los rastreadores de los buscadores estándar: hacen falta buscadores específicos que rastreen dentro de la red Tor.

**¿Existen de verdad las Red Room?** No hay pruebas públicas y fiables que demuestren la existencia de una Red Room en funcionamiento como la describe la leyenda. La mayoría de los casos documentados relacionados con ese nombre resultó ser una estafa con fines de extorsión.

**¿Cuál es la diferencia entre Tor y la dark web?** Tor es el software y la red que se usan para llegar a la dark web de forma anónima; la dark web es el conjunto de contenidos y servicios accesibles a través de esa red. Se puede usar Tor sin tocar nunca la dark web, pero no se puede acceder a ella sin un software como Tor.
