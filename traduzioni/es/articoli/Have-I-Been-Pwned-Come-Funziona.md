---
title: "Have I Been Pwned: ¿es seguro? Cómo funciona y qué hacer"
description: Have I Been Pwned te dice si tu email aparece en una filtración de datos. Cómo reconocer el sitio real, leer el resultado y qué hacer si estás en la lista.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned** es un sitio gratuito que te dice si tu email aparece en una filtración de datos ya conocida. Abre `haveibeenpwned.com`, escribe tu dirección y lee la lista de servicios afectados: no hace falta registrarse y nadie te pedirá la contraseña del correo. Aquí verás cómo leer el resultado, qué hacer si estás en la lista y cómo se usa el mismo archivo en un penetration test.

## ¿Quién está detrás de Have I Been Pwned?

Lo gestiona Troy Hunt, un experto en seguridad australiano que lo creó en 2013 y sigue al frente. Cuando un sitio sufre una filtración y los datos acaban en circulación, Have I Been Pwned (a menudo escrito HIBP) registra qué direcciones de email estaban dentro. A 1 de enero de 2027 contaba con **1.068 filtraciones** y más de **18 mil millones** de direcciones. La misma persona puede aparecer muchas veces.

El nombre significa «¿me han hackeado?». *Pwned* viene de la jerga de los videojugadores: es *owned*, es decir, derrotado o poseído, escrito con una errata que se hizo famosa. Se lee como *owned* con una p delante, más o menos «pond».

## ¿Es seguro Have I Been Pwned?

Sí, si estás en el sitio verdadero. Buscas una dirección de email, que no es un secreto, y el sitio responde con los nombres de las filtraciones. No muestra las contraseñas robadas ni te las envía.

Dos cosas que conviene saber antes de usarlo:

- Cualquiera puede buscar tu dirección. Por eso las filtraciones delicadas, como las de sitios de citas, no aparecen en la búsqueda pública: solo las ve quien demuestra que es dueño de esa cuenta de correo.
- Puedes quitarte de la búsqueda pública con la página **Opt-out**, confirmando el email.

No hay constancia de que el propio sitio haya sido comprometido. Pero en marzo de 2025 el propio Troy Hunt cayó en una trampa de phishing: le robaron la lista de unos 16.000 suscriptores de la newsletter de su blog. Lo contó él mismo [el mismo día](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) y subió esas direcciones a su archivo. Moraleja: le puede pasar a cualquiera.

### Cómo reconocer el sitio verdadero

La dirección es `https://haveibeenpwned.com`, con la terminación `.com`. En 2022 ESET describió una copia con el mismo nombre y otra terminación, que además pedía la contraseña para robarla. La regla es sencilla: la búsqueda de email **nunca** pide la contraseña de tu correo. Escribe la dirección tú mismo y desconfía de los enlaces que lleguen por correo.

### ¿Have I Been Pwned en español?

No, el sitio está en inglés. Para usarlo bastan unas pocas palabras, que tienes traducidas al español en la tabla de más abajo. El traductor del navegador funciona, pero también cambia los nombres de los servicios: si un nombre te suena raro, mira la versión original.

## Cómo usar Have I Been Pwned para comprobar si tu email ha sido filtrado

1. Abre `haveibeenpwned.com` y escribe la dirección en el navegador.
2. Introduce tu email y pulsa el botón de búsqueda.
3. Lee la lista: por cada filtración verás el nombre del servicio, la fecha y los tipos de datos que salieron.
4. Repite con todas tus direcciones, también las antiguas.
5. Activa **Notify me**: te llega un aviso si tu dirección aparece en una filtración futura.

### Cómo leer el resultado

| Qué lees | Qué significa | Qué hacer |
| --- | --- | --- |
| Ninguna filtración | No estás en los archivos que conoce el sitio | Mantén activos los avisos: no es una garantía |
| Breach | Un servicio sufrió una filtración que incluía tu email | Cambia la contraseña de ese servicio |
| Compromised data | Los tipos de datos que salieron: contraseña, teléfono, dirección | Decide según estos |
| Stealer logs | Tu email estaba en datos robados por un malware en un ordenador | Revisa y limpia el ordenador, luego cambia todo |
| Unverified | Los datos parecen en parte reales, pero el origen no está probado | Precaución, sin pánico |
| Paste | La dirección estaba en un texto publicado en internet | Puede que no sea una filtración |
| Spam list | La dirección estaba en una lista usada para spam | Prepárate para recibir más correos fraudulentos |

### «Oh no, pwned»: ¿me han hackeado?

No necesariamente. Significa que un **servicio** donde tenías una cuenta perdió sus datos, no que alguien haya entrado en tu correo. El peligro aparece si usabas la misma contraseña en otros sitios. Quien ataca prueba de forma automática los pares email y contraseña en muchos sitios: se llama credential stuffing.

Hay una excepción: la entrada *stealer logs*. En ese caso los datos vienen de un infostealer, es decir, un malware que copia contraseñas y cookies del ordenador de una persona. Si la dirección es tuya, el dispositivo infectado puede ser el tuyo.

### ¿Se puede buscar el teléfono en Have I Been Pwned?

Ya no desde el sitio. La búsqueda por teléfono y por nombre de usuario se quitó en mayo de 2025, con la versión 2.0. Solo servía en dos casos: los números filtrados de Facebook en 2021 y los nombres de usuario de Snapchat. Sigue en las API (las puertas que usan los programas), pero Troy Hunt avisa de que no conviene esperar datos nuevos de este tipo. Allí el número se escribe en formato internacional: prefijo del país y número, sin el cero inicial.

Si te preocupa tu número, mira la entrada **Phone numbers** entre los datos expuestos en las filtraciones de tu email.

## Qué hacer si apareces como «pwned»

Empieza por los tipos de datos filtrados, no por el número de filtraciones:

1. **Contraseña**: cámbiala en ese servicio y en todos los sitios donde la habías reutilizado. Empieza por el correo, porque con él se restablecen todos los demás.
2. **Email**: cuenta con recibir phishing que mencione ese servicio. No hagas clic: entra en el sitio por tu cuenta.
3. **Teléfono**: cuidado con los SMS y las llamadas de falsos empleados del banco.
4. **Documentos, DNI o NIE**: guarda la prueba y comprueba que nadie contrate nada a tu nombre.
5. **Tarjeta de pago**: llama al banco y pide que te la sustituyan.

Después activa la verificación en dos pasos, empezando por el correo, y usa un [gestor de contraseñas](/es/articulos/gestor-de-contrasenas/). Tener una contraseña distinta para cada sitio convierte una filtración en una molestia. En la guía sobre data breach encontrarás tus derechos y lo que debe hacer la empresa que perdió los datos.

> Si recibes un email de chantaje con una de tus contraseñas antiguas, casi siempre viene de una de estas filtraciones. No demuestra que alguien te esté espiando. No pagues.

### ¿Se puede borrar tu email de las filtraciones?

Del archivo de Have I Been Pwned sí, con el opt-out. De los ficheros que circulan entre delincuentes no: ningún servicio puede recuperarlos. Quien te prometa «borrarte de la dark web» a cambio de dinero vende algo que no puede hacer.

## ¿Es seguro poner tu contraseña en Have I Been Pwned?

Sí, el sitio no la recibe. La página **Passwords** indica cuántas veces ha aparecido una contraseña en robos de datos. Escribirla en una web suena a pésima idea, pero aquí el navegador calcula su huella (hash SHA-1) y envía solo los primeros **5 caracteres**. El servidor responde con todas las huellas que empiezan así, y la comparación se hace en tu ordenador. El método se llama *k-anonymity*.

![Cómo se comprueba una contraseña sin enviarla](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBUdSBuYXZlZ2Fkb3IgfCBQd25lZCBQYXNzd29yZHMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRXNjcmliZXMgbGEgY29udHJhc2XDsWEmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgU29sbyBsb3MgcHJpbWVyb3MgNSBjYXJhY3RlcmVzIGRlIGxhIGh1ZWxsYSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBUb2RhcyBsYXMgaHVlbGxhcyBxdWUgZW1waWV6YW4gYXPDrSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBDb21wYXJhY2nDs24gaGVjaGEgZW4gbG9jYWwsIGFxdcOtIGVzdMOhIGVsIHJlc3VsdGFkbyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0ODciIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTkuODMyNSIgeT0iMTE0IiB3aWR0aD0iMjYxLjY2OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEVzY3JpYmVzIGxhIGNvbnRyYXNlw7FhPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTAuODI2IiB5PSIxODciIHdpZHRoPSIyMzcuMDE2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gU29sbyBsb3MgcHJpbWVyb3MgNTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNhcmFjdGVyZXMgZGUgbGEgaHVlbGxhPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTkiIHgyPSI0NTQuNjY3IiB5Mj0iMjU5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDYuMzk2IiB5PSIyODMiIHdpZHRoPSIyNDUuODc1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gVG9kYXMgbGFzIGh1ZWxsYXMgcXVlPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZW1waWV6YW4gYXPDrTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzQuOTg3MSIgeT0iMzc5IiB3aWR0aD0iMzExLjM1OSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbXBhcmFjacOzbiBoZWNoYSBlbiBsb2NhbCw8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5hcXXDrSBlc3TDoSBlbCByZXN1bHRhZG88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1MSIgeDI9IjEwNS4zMzMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Uw7o8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5UdSBuYXZlZ2Fkb3I8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qd25lZDwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QYXNzd29yZHM8L3RleHQ+Cjwvc3ZnPgo=)

También puedes hacerlo desde la terminal, sin cuenta y sin clave. Este script pide la contraseña sin mostrarla:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# Huella SHA-1 en mayúsculas, calculada en tu ordenador
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Solo sale el prefijo de 5 caracteres
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Con la contraseña `Password1`, el 1 de enero de 2027, la respuesta fue esta:

```text
Password:
Found in breaches: 3462096
```

La cabecera `Add-Padding: true` añade líneas falsas con recuento 0: quien observe la red no puede adivinar el prefijo por el tamaño de la respuesta.

### Las contraseñas más robadas

Así de repetidas estaban algunas contraseñas el 1 de enero de 2027. Son las primeras que prueba quien ataca, así que no las uses nunca:

| Contraseña | Veces en filtraciones |
| --- | --- |
| `123456` | más de 210 millones |
| `12345678` | más de 70 millones |
| `password` | más de 52 millones |
| `qwerty` | más de 30 millones |
| `realmadrid` | 665 mil |
| `estrella` | 445 mil |

Un **cero** no quiere decir que una contraseña sea fuerte. Solo significa que todavía no ha aparecido: nombre, año y ciudad se adivinan igual con las reglas de [Hashcat](/es/articulos/hashcat/).

## Have I Been Pwned en un penetration test

Las filtraciones públicas son de las primeras cosas que mira quien ataca una empresa. En un test autorizado, el mismo archivo sirve para tres cosas: entender qué direcciones están expuestas, elegir los nombres de usuario más prometedores y medir cuántas contraseñas internas ya son conocidas.

> Las búsquedas sobre direcciones de otras personas solo se hacen si entran en el encargo por escrito. Son datos personales aunque sean públicos.

### Buscar filtraciones relacionadas con una empresa

El listado de filtraciones es público y no pide clave:

```bash
# Descarga la lista completa de filtraciones
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Sitios españoles filtrados: fecha, dominio, cuenta
jq -r '.[] | select(.Domain | endswith(".es")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort
# Las cinco últimas filtraciones añadidas
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Solo los archivos que vienen de infostealers
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

El segundo comando, el 1 de enero de 2027, daba un solo sitio con el dominio `.es`:

```text
2021-04-08	phonehouse.es	5223350
```

El archivo solo recoge las filtraciones que llegaron a Troy Hunt. Que una empresa no aparezca no demuestra que nunca haya sido vulnerada.

### Buscar una dirección con la API

La búsqueda por email desde la API es de pago: hace falta una clave, desde 4,39 dólares al mes con pago anual para 10 peticiones por minuto. Para probar tus scripts hay una clave de prueba, con direcciones falsas:

```bash
# Clave de prueba oficial: solo funciona con las direcciones de prueba
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Código | Significado |
| --- | --- |
| 200 | Encontrado: la respuesta lista las filtraciones |
| 401 | Clave ausente o no válida |
| 403 | Falta la cabecera `user-agent` |
| 404 | Sin resultados públicos |
| 429 | Demasiadas peticiones: espera los segundos indicados en `Retry-After` |

Un `404` no demuestra que la dirección esté limpia: las filtraciones delicadas siguen ocultas.

En la práctica se recogen direcciones con theHarvester, se miran las filtraciones y se da prioridad a quien aparece en los *stealer logs*. Have I Been Pwned no facilita contraseñas. La lista sí indica contra quién tiene sentido probar un password spraying lento y acordado, o una simulación de phishing.

### Comprobar todo el dominio de tu empresa

Si administras un dominio puedes ver todas las direcciones corporativas afectadas. Entras en el panel, añades el dominio y demuestras que es tuyo con un registro DNS, un fichero en el sitio, una metaetiqueta o un email a una dirección como `security@`. Hasta 10 direcciones filtradas, la comprobación es gratuita.

### Buscar contraseñas ya conocidas en hashes NTLM

Después de un volcado autorizado con secretsdump puedes decirle al cliente cuántas contraseñas del dominio ya circulan, sin craquear ninguna. Pwned Passwords también acepta las huellas NTLM, las que usa Windows:

```bash
# hashes.txt: líneas usuario:rid:lm:nt::: generadas por secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Con dos cuentas de laboratorio, la primera con la contraseña `password`, el resultado es:

```text
LAB\alice 52373976
LAB\bob 0
```

También aquí salen solo 5 caracteres cada vez. Para un cliente, en cualquier caso, es mejor trabajar sin red: la herramienta oficial descarga los rangos NTLM en tu ordenador. Requiere .NET SDK 10 o superior.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

En el informe escribe solo los números, nunca las contraseñas en claro: cuántas cuentas, cuántos administradores, cuántas cuentas de servicio. Es una prueba que los directivos también entienden.

## Cómo defender una empresa con estos datos

- **Bloquea las contraseñas ya filtradas** en el momento en que alguien intente elegirlas, con la misma API o con las funciones de tu sistema de identidad. Las [directrices del NIST](https://pages.nist.gov/800-63-4/sp800-63b.html) piden justo esta comprobación.
- **Activa los avisos del dominio**, para saber de una filtración antes de que llegue el phishing.
- **Trata los stealer logs como un ordenador infectado**: aísla la máquina, cierra las sesiones y después cambia las contraseñas. Si las cambias antes, en la máquina infectada, se las regalas otra vez.
- **Usa [passkeys](/es/articulos/passkey/) o llaves de seguridad físicas** en las cuentas importantes: una contraseña robada ya no basta por sí sola.
- **Limita los intentos de acceso** y revisa los inicios de sesión fallidos en muchas cuentas desde la misma dirección.

## Alternativas a Have I Been Pwned

| Servicio | Qué aporta | Qué debes saber |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Interfaz sencilla y avisos | Usa los datos de Have I Been Pwned |
| Identity Leak Checker (HPI) | Archivo reunido por un instituto universitario alemán | El sitio está pensado para quien lee en alemán |
| Comprobador de contraseñas de Chrome, Apple y Firefox | Compara todas las contraseñas guardadas | Solo funciona con las guardadas allí |
| Servicios de pago que muestran contraseñas | Datos más en bruto | Manejar datos robados puede ser delito: solo con encargo y asesoramiento legal |

Para una persona bastan Have I Been Pwned y la comprobación de tu gestor de contraseñas. Si quieres saber qué pasa con los datos después del robo, lee la guía sobre la [dark web](/es/articulos/dark-web/).

## Preguntas frecuentes sobre Have I Been Pwned

### ¿Have I Been Pwned es gratis?

Sí: la búsqueda en el sitio, los avisos, la comprobación de contraseñas y los dominios pequeños son gratuitos. Se pagan las búsquedas por API y los dominios con muchas direcciones filtradas.

### ¿Por qué aparezco en un sitio donde nunca me registré?

Puede ser una recopilación de varios robos, una lista de spam, un servicio que cambió de nombre o una empresa que compró tus datos. A veces alguien escribió tu email por error.

### He cambiado la contraseña, ¿por qué sigo apareciendo?

Porque el listado cuenta el pasado. La filtración sigue registrada aunque ya hayas resuelto el problema, y no hay nada que «marcar».

### ¿Hay una app oficial?

Se usa desde el navegador, también en el móvil. No descargues apps que copien su nombre y pidan contraseñas o pagos.

### ¿Cada cuánto conviene comprobarlo?

Basta una vez, si activas los avisos. Sin avisos, cada tres o cuatro meses.

## Fuentes

- [NIST SP 800-63B: contraseñas](https://pages.nist.gov/800-63-4/sp800-63b.html)
