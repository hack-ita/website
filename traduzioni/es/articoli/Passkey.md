---
title: "Passkey: qué es, cómo crearla y cómo la atacan los hackers"
description: Qué es una passkey, cómo crearla y eliminarla en Google, Amazon y iPhone, y cómo un sitio falso puede devolverte a la contraseña. Con una prueba en local.
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: passkey
ai_label: translated
---
Con una **passkey** entras con el mismo gesto con el que desbloqueas el dispositivo: huella, cara o PIN. No hay nada que recordar ni que teclear, así que un sitio falso no puede hacer que la escribas. Aquí tienes cómo se crea, dónde se encuentra y cómo se elimina en Google, Amazon, Microsoft, Apple y WhatsApp, y qué pasa si pierdes el teléfono. Si buscas el código que piden los auriculares o el coche, ve a la passkey Bluetooth: tiene el mismo nombre, pero es otra cosa. Después viene la parte ofensiva. La passkey aguanta bien, así que quien ataca le da la vuelta: te devuelve a la contraseña, roba la sesión que ya está abierta o pasa por la recuperación de la cuenta. Veamos cómo, y cómo se prueba en un test autorizado.

## ¿Qué es una passkey?

Es una clave digital que sustituye a la contraseña y vive en tu teléfono, en el ordenador o en un gestor de contraseñas. Al crearla, el dispositivo genera dos claves vinculadas entre sí. La **privada** se queda en el dispositivo o en tu gestor. La **pública** se envía al sitio. El sitio nunca recibe un secreto: si le roban su base de datos, con las claves públicas no se entra en ningún sitio.

Un ejemplo. Abres una tienda online, tocas el campo del nombre de usuario, aparece tu cuenta, apoyas el dedo y ya estás dentro. Sin contraseña y, normalmente, sin código por SMS.

La huella y la cara **no se envían al sitio**. Sirven solo para decirle al dispositivo: «soy yo, usa la clave».

### Diferencia entre contraseña y passkey

| Pregunta | Contraseña | Passkey |
| --- | --- | --- |
| Quién la conoce | Tú y, en forma protegida, el sitio | Nadie: la clave privada no se ve |
| Se puede escribir en un sitio falso | Sí | No, está ligada al dominio real |
| Se puede reutilizar en otro sitio | Sí, y es el problema más común | No, cada sitio tiene la suya |
| Si roban la base de datos del sitio | Hay que cambiarla | La clave pública no sirve para entrar |
| Si pierdes el teléfono | No cambia nada | Depende de dónde estaba guardada |
| Punto débil | Robo y reutilización | Desbloqueo del dispositivo y recuperación de la cuenta |

### Passkey sincronizada o ligada al dispositivo

- **Sincronizada**: está en un gestor como Contraseñas de Apple, Gestor de contraseñas de Google, Microsoft Password Manager o Bitwarden. La encuentras en los demás dispositivos vinculados a la misma cuenta.
- **Ligada al dispositivo**: se queda en un solo sitio, por ejemplo una llave de seguridad USB o Windows Hello. Es más difícil de copiar, pero si pierdes el objeto pierdes la passkey.

Para casi todo el mundo sirve la primera. Quien administra sistemas importantes prefiere la segunda, con una llave de respaldo.

## Cómo funciona una passkey

Por debajo está **WebAuthn**, el estándar que permite a un sitio pedirle una firma al navegador. El conjunto de WebAuthn y del protocolo que habla con teléfonos y llaves físicas se llama FIDO2. En cada acceso el sitio envía un reto, es decir, un número aleatorio que se usa una sola vez. El dispositivo lo firma y el sitio comprueba la firma con la clave pública.

![Qué pasa cuando entras con una passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYxMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUw7ogfCBOYXZlZ2Fkb3IgfCBEaXNwb3NpdGl2byB8IFNpdGlvJnF1b3Q7LCAmcXVvdDsxICZndDsgNCB8IEFicmVzIGxhIHDDoWdpbmEgZGUgYWNjZXNvJnF1b3Q7LCAmcXVvdDs0ICZndDsgMiB8IFJldG8gYWxlYXRvcmlvIHkgbm9tYnJlIGRlbCBkb21pbmlvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFBpZGUgbGEgY2xhdmUgZGUgZXNlIGRvbWluaW8mcXVvdDssICZxdW90OzEgJmd0OyAzIHwgSHVlbGxhLCBjYXJhIG8gUElOJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFJldG8gZmlybWFkbyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDQgfCBGaXJtYSB5IGRpcmVjY2nDs24gcmVhbCBkZSBsYSBww6FnaW5hJnF1b3Q7LCAmcXVvdDs0ICZndDsgMSB8IEZpcm1hIHbDoWxpZGE6IGRlbnRybyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI2MTIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMjE1LjQ5MSIgeT0iODkiIHdpZHRoPSIyODkuMDE4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBYnJlcyBsYSBww6FnaW5hIGRlIGFjY2VzbzwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIxMzgiIHgyPSI2MTciIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1Ny44MDgiIHk9IjE2MiIgd2lkdGg9IjM3OC4zODQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFJldG8gYWxlYXRvcmlvIHkgbm9tYnJlIGRlbCBkb21pbmlvPC90ZXh0PgogIDxsaW5lIHgxPSI2MjEiIHkxPSIyMTEiIHgyPSIyNzciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwNi40MzkiIHk9IjIzNSIgd2lkdGg9IjMwNy4xMjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFBpZGUgbGEgY2xhdmUgZGUgZXNlIGRvbWluaW88L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjI4NCIgeDI9IjQ0MyIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTY1LjY2MyIgeT0iMzA4IiB3aWR0aD0iMjE0LjY3NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSHVlbGxhLCBjYXJhIG8gUElOPC90ZXh0PgogIDxsaW5lIHgxPSI5OSIgeTE9IjM1NyIgeDI9IjQ0MyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjc3LjcwMSIgeT0iMzgxIiB3aWR0aD0iMTY0LjU5OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjQwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUmV0byBmaXJtYWRvPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0MzAiIHgyPSIyNzciIHkyPSI0MzAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI2MC42OTciIHk9IjQ1NCIgd2lkdGg9IjM3Mi42MDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI0NzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIEZpcm1hIHkgZGlyZWNjacOzbiByZWFsIGRlIGxhIHDDoWdpbmE8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjUwMyIgeDI9IjYxNyIgeTI9IjUwMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQyLjA3IiB5PSI1MjciIHdpZHRoPSIyMzUuODYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI1NDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjcuIEZpcm1hIHbDoWxpZGE6IGRlbnRybzwvdGV4dD4KICA8bGluZSB4MT0iNjIxIiB5MT0iNTc2IiB4Mj0iMTAzIiB5Mj0iNTc2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9Ijk5IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Uw7o8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OYXZlZ2Fkb3I8L3RleHQ+CiAgPHJlY3QgeD0iMzY4IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EaXNwb3NpdGl2bzwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGlvPC90ZXh0Pgo8L3N2Zz4K)

Dos detalles marcan la diferencia. El navegador escribe en los datos firmados **la dirección real** de la página. Y un reto ya usado ya no vale, así que grabar el tráfico y repetirlo no sirve de nada.

## Generador de passkeys: ¿existe uno?

No, no necesitas un generador de passkeys. La passkey la crea **tu dispositivo** en el momento en que el sitio te la propone, y ya es aleatoria y distinta para cada cuenta. No la ves, no la copias ni la eliges.

Un sitio que promete «generar una passkey» para pegarla en otro lado está hablando de otra cosa:

- una **contraseña aleatoria**: en ese caso usa el generador de un [gestor de contraseñas](/es/articulos/gestor-de-contrasenas/);
- un código para **Bluetooth** o para una red Wi-Fi;
- una página de prueba para desarrolladores, útil solo para ellos.

Si una página te pide que teclees tu passkey, ciérrala. Una passkey de verdad no se teclea.

## Passkey de Google: cómo crearla, encontrarla y eliminarla

En los menús de Google y Apple la passkey se llama «llave de acceso»; en los de Microsoft, «clave de paso». Necesitas al menos Windows 10, macOS Ventura, Android 9 o iOS 16, un navegador actualizado y el bloqueo de pantalla activado. Crea la passkey **solo en un dispositivo tuyo**: quien consiga desbloquearlo puede entrar en tu cuenta de Google, aunque hayas cerrado sesión.

### ¿Cómo crear una passkey de Google?

Créala desde tu cuenta de Google en cuatro pasos:

1. Abre `myaccount.google.com/signinoptions/passkeys` e inicia sesión.
2. Toca **Crear llave de acceso**. Para guardarla en una llave física elige **Usar otro dispositivo**.
3. Desbloquea el dispositivo con huella, cara o PIN.
4. Repite en un segundo dispositivo, así tienes una de respaldo.

Si no funciona a la primera, no es necesariamente un error: Google avisa de que una passkey nueva puede tardar hasta 7 días en valer para el acceso. En la navegación de incógnito puede que no te deje crearla.

### Dónde encontrar la passkey de Google

Tu passkey de cuenta está en la página de arriba: Cuenta de Google, **Seguridad e inicio de sesión**, **Llaves de acceso y llaves de seguridad**. Ojo, hay dos listas distintas y es fácil confundirlas:

- **La passkey de tu cuenta de Google** es la de esa página.
- **Las passkeys de otros sitios** guardadas con Google están en el **Gestor de contraseñas de Google**: en Chrome abre el menú y luego **Contraseñas y Autocompletar**.

La página muestra el nombre de la passkey, nunca la clave. Es lo correcto.

### Eliminar una passkey de Google

1. Abre tu Cuenta de Google y toca **Seguridad e inicio de sesión**.
2. En la sección «Cómo inicias sesión en Google» toca **Llaves de acceso y llaves de seguridad**.
3. Elige la passkey y toca **Quitar**.

¿Quieres conservarla pero entrar antes con la contraseña? En la misma sección desactiva **Saltar contraseña cuando sea posible**. La guía oficial es la página de Google sobre las [passkeys de la cuenta](https://support.google.com/accounts/answer/13548313?hl=es).

Chrome también puede crear passkeys por su cuenta cuando entras en un sitio con una contraseña guardada. Se desactiva en los ajustes del Gestor de contraseñas, en la opción **Crear automáticamente una llave de acceso para iniciar sesión más rápido**.

### Entrar desde un ordenador con la passkey del teléfono

Escribe el nombre de usuario, elige **Probar otra manera** y luego la passkey. En el ordenador aparece un código QR: escanéalo con el teléfono y confirma con huella o PIN. El **Bluetooth tiene que estar activado** en los dos, porque sirve para comprobar que están cerca. La passkey no se copia al ordenador.

## Passkey Bluetooth: dónde está el código

La passkey Bluetooth es el **código de emparejamiento** entre dos dispositivos, por ejemplo el teléfono y el coche. No tiene nada que ver con las passkeys de los sitios y no abre ninguna cuenta.

- **Un código en pantalla**: es un número de seis cifras, de 000000 a 999999, creado en ese momento. Escríbelo en el otro dispositivo o confirma si es igual en los dos.
- **Sin pantalla** (auriculares, altavoces, accesorios antiguos): si pide un código, búscalo en el manual. Si no lo encuentras, [Google sugiere](https://support.google.com/android/answer/9075925?hl=es) probar los más comunes, 0000 y 1234.
- **Coche**: inicia el emparejamiento desde el menú del teléfono del coche y mira la pantalla. El código aparece allí o en el móvil.

Si te piden un código Bluetooth y **no estás emparejando nada**, rechaza: la petición puede venir de un dispositivo ajeno.

## Crear y eliminar una passkey en Amazon, Microsoft, iPhone y WhatsApp

La regla vale en todas partes: la passkey se borra **en dos sitios**. En el sitio, para que deje de valer. En el gestor donde está guardada, para que el dispositivo deje de proponerla. Si la quitas solo del teléfono, el sitio sigue aceptándola desde otro dispositivo sincronizado.

### Passkey de Amazon

- **Crear**: Mi cuenta, **Inicio de sesión y seguridad**, luego **Configurar** junto a Passkey.
- **Eliminar**: misma página, abre **Passkey**, toca el icono de la papelera y confirma. Después bórrala también del gestor.
- **Ten en cuenta**: Amazon permite una por cada gestor de passkeys. En un Amazon de otro país puede hacer falta otra. La contraseña sigue funcionando.

### Passkey de Microsoft, Outlook y Windows

- **Crear**: abre `account.live.com/proofs/manage`, elige añadir una nueva forma de acceder y luego rostro, huella, PIN o llave de seguridad. Vale también para Outlook, porque la cuenta es la misma.
- **Elegir dónde guardarla**: gestor de contraseñas, teléfono, llave física o Windows Hello. Con **Windows Hello queda solo en ese ordenador** y no se recupera si lo pierdes o reinstalas el sistema.
- **Ver las de Windows 11**: Configuración, **Cuentas**, **Claves de paso**.
- **Cuentas de trabajo o de estudios**: `mysignins.microsoft.com/security-info`, si la organización lo permite.

### Passkey de Apple en iPhone

- **Activar**: hacen falta el Llavero de iCloud y la autenticación de dos factores. No hay un interruptor de «passkey» que encender.
- **Crear**: entra en el sitio o la app, abre los ajustes de la cuenta y, cuando te proponga guardar una passkey, toca **Continuar**.
- **Encontrarla**: app **Contraseñas**, sección **Llaves de acceso**.
- **Eliminar**: app Contraseñas, **Llaves de acceso**, elige la cuenta, **Editar**, **Eliminar**, **Eliminar llave de acceso**.

### Passkey de WhatsApp

WhatsApp usa las passkeys para dos cosas distintas.

- **Acceder a tu cuenta**: busca «passkey» en los ajustes de la app. Si aparece la opción, desde ahí la creas y la gestionas. Los nombres y la ubicación pueden cambiar según la versión.
- **Proteger la copia de seguridad de los chats**: Ajustes, **Chats**, **Copia de seguridad de chats**, **Copia de seguridad cifrada de extremo a extremo**. Se anunció el 30 de octubre de 2025 y sustituye a la contraseña o a la clave de 64 dígitos.

La passkey **no frena** a quien te convence de vincular a tu cuenta un dispositivo suyo con un QR. Si ya te ha pasado, sigue la guía sobre [WhatsApp hackeado](/es/articulos/whatsapp-hackeado/).

### ¿Cómo crear una passkey en Android?

En **Android** creas la passkey cuando aceptas la propuesta del sitio, y suele acabar en el Gestor de contraseñas de Google. En **Facebook** se crea y se gestiona desde el Centro de cuentas, y vale también para Messenger. En los teléfonos **Samsung** el gestor puede ser Samsung Pass. Fíjate en el nombre que aparece en la ventana de guardado: es el lugar donde la volverás a encontrar.

## Mover una passkey a un teléfono nuevo

No se copia un archivo. Tienes tres caminos:

1. **Mismo ecosistema**: inicia sesión en el teléfono nuevo con la misma cuenta de Apple o de Google. Las passkeys sincronizadas llegan solas. Google puede pedirte el PIN del Gestor de contraseñas o el bloqueo de pantalla del Android antiguo.
2. **De iPhone a Android o al revés**: entra en el sitio con la passkey antigua, usando el QR, y **crea una nueva** en el teléfono nuevo. Sirve entre marcas distintas.
3. **Transferencia entre gestores**: existe un estándar de la FIDO Alliance para pasar passkeys y contraseñas de un gestor a otro de forma protegida. Solo funciona si los dos gestores lo han adoptado.

Borra el teléfono antiguo **después** de haber probado el acceso desde el nuevo.

## He perdido el teléfono con las passkeys: qué hacer

Quien lo encuentre tiene que desbloquearlo antes, así que un PIN largo importa más que antes. Haz esto:

1. **Bloquea o borra el teléfono** desde otro dispositivo, con Buscar de Apple o Localizador de Google.
2. **Entra en tu cuenta principal** desde un dispositivo que todavía tengas, o con contraseña y segundo factor.
3. **Quita la passkey del teléfono perdido** en Google, Microsoft, Amazon y los demás sitios importantes.
4. **Recupera las demás** vinculando el teléfono nuevo al mismo gestor.

Con el Llavero de iCloud, la recuperación pide la cuenta y la contraseña de Apple, un SMS a tu número y el código del dispositivo. Hay un máximo de diez intentos: después, la copia se destruye.

Si la passkey estaba solo en ese dispositivo, no se recupera. Entras con otro método y creas una nueva. Por eso hacen falta **dos en lugares distintos** para las cuentas que importan.

## Por qué el phishing no funciona contra una passkey

Cada passkey pertenece a un nombre de dominio, llamado **RP ID** (el identificador del sitio). Es el navegador quien lo compara con la página abierta, no tú. Una dirección que se parece a la real engaña a una persona, pero para el navegador es otro nombre, y ya está.

![Una página falsa intenta usar la passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ4NSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWw61jdGltYSB8IE5hdmVnYWRvciB8IFNpdGlvIGZhbHNvIHwgU2l0aW8gcmVhbCZxdW90OywgJnF1b3Q7ISAzICZndDsgNCB8IEFicmUgdW4gYWNjZXNvIHkgcmVjaWJlIHVuIHJldG8gcmVhbCZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IFBpZGUgdW5hIGZpcm1hIHBhcmEgZWwgc2l0aW8gcmVhbCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBSZWNoYXpvOiBlbCBkb21pbmlvIG5vIGNvaW5jaWRlJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgTXVlc3RyYSB1biBlcnJvciB5IHByb3BvbmUgbGEgY29udHJhc2XDsWEmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI3MjAiIGhlaWdodD0iNDg1IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iNzUiIHgyPSI5OSIgeTI9IjQ3MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyNzMiIHkxPSI3NSIgeDI9IjI3MyIgeTI9IjQ3MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NDciIHkxPSI3NSIgeDI9IjQ0NyIgeTI9IjQ3MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI2MjEiIHkxPSI3NSIgeDI9IjYyMSIgeTI9IjQ3MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjM4NC4wOTgiIHk9Ijg5IiB3aWR0aD0iMjk5LjgwMyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI1MzQiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQWJyZSB1biBhY2Nlc28geSByZWNpYmUgdW48L3RleHQ+CiAgPHRleHQgeD0iNTM0IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnJldG8gcmVhbDwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMTYxIiB4Mj0iNjE3IiB5Mj0iMTYxIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMTEuNDQ3IiB5PSIxODUiIHdpZHRoPSIyOTcuMTA3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBQaWRlIHVuYSBmaXJtYSBwYXJhIGVsIHNpdGlvPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5yZWFsPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSIyNTciIHgyPSIyNzciIHkyPSIyNTciIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIzMS4yODQiIHk9IjI4MSIgd2lkdGg9IjI1Ny40MzEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFJlY2hhem86IGVsIGRvbWluaW8gbm88L3RleHQ+CiAgPHRleHQgeD0iMzYwIiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNvaW5jaWRlPC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSIzNTMiIHgyPSI0NDMiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEwOC4wNzYiIHk9IjM3NyIgd2lkdGg9IjMyOS44NDkiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIE11ZXN0cmEgdW4gZXJyb3IgeSBwcm9wb25lIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjI3MyIgeT0iNDIyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5jb250cmFzZcOxYTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDQ5IiB4Mj0iMTAzIiB5Mj0iNDQ5IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9Ijk5IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ww61jdGltYTwvdGV4dD4KICA8cmVjdCB4PSIxOTQiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5hdmVnYWRvcjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlNpdGlvIGZhbHNvPC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2l0aW8gcmVhbDwvdGV4dD4KPC9zdmc+Cg==)

Por eso también cae el phishing en tiempo real, ese en el que un proxy como Evilginx se interpone y reenvía todo al sitio real. Las contraseñas y los códigos pasan, la firma no. Fíjate, sin embargo, en la última línea del diagrama: el ataque no termina ahí, cambia de puerta.

## Passkey hackeada: cómo se entra igualmente en una cuenta

Casi nadie ataca la criptografía. Se ataca lo que la rodea. Estos son los caminos que conviene conocer y meter en una prueba de toma de control de cuenta.

| Camino | Qué necesita quien ataca | Qué lo frena |
| --- | --- | --- |
| Vuelta a contraseña o SMS | Un método débil todavía activo | Quitar ese método |
| Cookie de sesión | Malware o un fallo en el sitio | Sesiones cortas y ligadas al dispositivo |
| Extensión maliciosa | Una extensión con acceso a las páginas | Lista de extensiones permitidas |
| Código de dispositivo | Que escribas un código en una página real | Bloquear ese flujo |
| Recuperación de la cuenta | Correo, SIM o atención al cliente | Recuperación tan fuerte como el acceso |
| Passkey añadida a escondidas | Una sesión ya abierta | Nueva verificación antes de añadirla |

### Downgrade: devolverte a la contraseña o al SMS

Es la vía más directa. La página falsa dice que la passkey «no está disponible» y ofrece otro método. Si eliges contraseña y código, el proxy se los queda junto con la cookie.

Proofpoint lo mostró en agosto de 2025 contra Microsoft Entra ID. El proxy declaraba un navegador que para ese servicio no admite FIDO, como Safari en Windows, y la página de acceso proponía los métodos débiles. Los investigadores aclararon que **no lo habían visto usar** en ataques reales hasta ese momento.

Así se prueba, en una cuenta de prueba con passkey y código por app, ambos activos:

1. Abre el acceso con el navegador normal y anota los métodos que ofrece.
2. En [Burp Suite](/es/articulos/burp-suite/) añade una regla que sustituye la cabecera `User-Agent` por la de un navegador no compatible.
3. Repite y compara. Si la passkey desaparece y aparece un código, la vía alternativa existe.
4. Completa el acceso con el método débil. La prueba es la sesión obtenida **sin passkey**, no la pantalla.
5. Cancela la petición de la passkey y mira qué propone el sitio: a menudo basta con eso.

### Robo de la cookie de sesión

La passkey protege el momento del acceso. Después, el sitio te reconoce por una **cookie** (un pequeño archivo que dice «este navegador ya ha entrado»). Quien la copia entra sin huella y sin passkey.

La roban los programas que vacían los navegadores, o un fallo de la página. En la prueba abre una sesión con la passkey, copia la cookie en un segundo navegador y verifica si funciona. Después cierra sesión en el primero y vuelve a probar: si el segundo sigue dentro, el cierre de sesión no cierra la sesión en el servidor. Técnicas y payloads están en secuestro de sesión.

### Extensiones maliciosas del navegador

Una extensión que puede leer y modificar las páginas trabaja **dentro del sitio real**, donde el dominio es el correcto. Puede sustituir las funciones que la página usa para pedir la passkey, mostrar un error falso y empujarte a la contraseña, o actuar en la sesión ya abierta.

Chrome tiene además un permiso dedicado, `webAuthenticationProxy`, nacido para los programas de escritorio remoto: la extensión que lo usa recibe las peticiones WebAuthn en lugar del navegador. En una auditoría corporativa es una de las primeras cosas que buscar:

```bash
# Busca las extensiones de Chrome que piden permiso sobre las passkeys (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Un resultado no es una prueba de malware: puede ser una herramienta de asistencia remota. Hay que compararlo con la lista de las aprobadas.

### Phishing del código de dispositivo

Aquí la passkey **funciona y se usa de verdad**, pero para otro. Quien ataca inicia un acceso pensado para televisores y terminales, recibe un código y te lo manda con una excusa: una reunión, un documento. Tú abres la página auténtica de Microsoft, escribes el código y confirmas con la passkey. Los tokens (las claves temporales de la sesión) van a él.

Microsoft describió una campaña así, activa desde agosto de 2024, atribuida al grupo Storm-2372, con falsas invitaciones a reuniones de Teams. El dominio es el real, así que el control del navegador no puede ayudarte. Regla simple: **nunca escribas un código que te haya enviado otra persona**. Los demás cebos están en la guía sobre phishing.

### Recuperación de la cuenta y atención al cliente

Una cuenta vale lo que su recuperación más débil. Si «ya no tengo la passkey» lleva a un SMS, quien consiga tu número con un cambio de SIM entra por ahí. Si lleva a un correo, se ataca ese correo. En una empresa se llama a la atención al cliente haciéndose pasar por un compañero que ha cambiado de teléfono.

En la prueba, recorre cada «no puedo acceder» y anota qué prueba pide. Los casos clásicos están en ataque de restablecimiento de contraseña.

### Añadir una passkey del atacante

Quien tiene una sesión abierta intenta registrar **su propia** passkey. Desde ese momento, cambiar la contraseña no lo echa fuera. Qué comprobar: ¿el sitio pide una nueva verificación antes de añadirla? ¿Envía un aviso? ¿La muestra en la lista con fecha y nombre?

### El código QR y la cercanía

El acceso con QR comprueba por Bluetooth que el teléfono y el ordenador estén cerca, así que un QR enviado por correo desde lejos no basta. Un fallo, CVE-2024-9956, permitía que una página abierta en el teléfono iniciara esa petición con un solo toque, si el dispositivo de quien ataca estaba dentro del alcance del Bluetooth. Chrome, Safari y Firefox para móviles lo corrigieron. Los demás engaños con QR están en la guía sobre quishing.

## Probar passkeys con un autenticador virtual

No hacen falta huellas ni llaves USB. Chrome tiene un **autenticador virtual**, es decir, un dispositivo falso que crea y firma passkeys de prueba. Úsalo solo en sitios tuyos o incluidos en un encargo por escrito.

### Desde el navegador, con DevTools

1. Abre las herramientas para desarrolladores, menú **More tools**, luego **WebAuthn**.
2. Marca **Enable virtual authenticator environment**.
3. Añade un autenticador: protocolo `ctap2`, transporte `internal`, con claves residentes y verificación de usuario.
4. Registra una passkey en el sitio. Aparece en la tabla, con el contador de firmas.

Desde ahí también puedes exportar la credencial y borrarla para probar el camino «he perdido el dispositivo».

### Ver lo que realmente pide el sitio

Pega esto en la consola antes de acceder. Muestra las opciones que pide el sitio y los bits de la respuesta:

```javascript
// Envuelve la función original y registra la petición y la respuesta
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** vale 1 si alguien estaba presente. **UV** vale 1 si se comprobó la huella o el PIN. **BE** y **BS** indican si la passkey puede sincronizarse y si lo está.
- Con un autenticador sin verificación de usuario, en nuestra prueba `preferred` respondió `UP: 1 | UV: 0`, mientras que `required` fue rechazado por el navegador.
- Si el sitio presenta la passkey como acceso de dos factores pero acepta UV a 0, has encontrado un problema: basta con tener el dispositivo.

La misma prueba muestra el riesgo de las extensiones: unas pocas líneas dentro de la página ven y pueden cambiar cada petición.

### Probar el sitio falso en local

Este script crea una passkey en un sitio de prueba y luego la pide desde un sitio con otro nombre. Necesitas:

- **Node.js** y **Python 3**;
- **Google Chrome**: el script lo busca en `/usr/bin/google-chrome`, cambia la ruta si la tuya está en otro lugar;
- un **usuario normal**: no lo ejecutes como root.

Prepara una carpeta vacía:

```bash
# Instala la biblioteca que controla Chrome
npm install playwright-core
# Sirve la carpeta actual en el puerto 8000, solo en este ordenador
python3 -m http.server 8000 --bind 127.0.0.1
```

Guarda el código en `passkey-lab.js` y ejecútalo desde otra terminal con `node passkey-lab.js`. Los nombres que terminan en `.localhost` apuntan a tu ordenador.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Activa el autenticador virtual: ninguna huella real, ninguna llave física
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Pide al navegador una firma para el dominio indicado
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Sitio real: crea la passkey, ML-DSA-44 primero y P-384 como reserva
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Sitio falso: primero pide la passkey del sitio real, luego una para su propio nombre
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Este es el resultado con Chrome 158 y playwright-core 1.66.1. El reto cambia en cada arranque:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Sitio real**: la firma contiene `origin`, la dirección escrita por el navegador.
- **Sitio falso que pide el nombre real**: rechazo inmediato, antes incluso de buscar la clave.
- **Sitio falso que pide su propio nombre**: ninguna passkey coincide.

El error cita también `.well-known/webauthn`. Es el archivo con el que una empresa autoriza a otros de sus dominios a usar la misma passkey. En la prueba léelo en el objetivo: un dominio olvidado o caducado en esa lista **anula la protección**.

### Qué debe comprobar el servidor

El navegador hace la mitad del trabajo. La otra mitad es del servidor, y ahí es donde aparecen los errores. Repite la petición de acceso en Burp y cambia un elemento cada vez:

| Prueba | Respuesta correcta | Si la acepta |
| --- | --- | --- |
| Reenviar la misma respuesta dos veces | Rechazo, el reto ya se usó | Se entra repitiendo una petición grabada |
| Usar un reto de otra sesión | Rechazo | El reto no está ligado a quien accede |
| Respuesta obtenida desde otro origen | Rechazo | Cae la defensa frente al phishing |
| Verificación de usuario ausente | Rechazo, si se exige | El segundo factor no existe |
| Identificador de la passkey de otra cuenta | Rechazo | Posible acceso a la cuenta equivocada |
| Añadir una passkey con una sesión antigua | Nueva verificación | Una cookie robada se convierte en acceso estable |
| Usar una passkey recién eliminada | Rechazo | La eliminación es solo visual |

Cambiar `origin` en el texto rompe la firma, así que un rechazo en ese caso no dice qué control ha saltado. Para probar de verdad el origen hace falta una respuesta firmada en otra dirección, en laboratorio.

## Passkeys y P-256: qué cambia en 2027

Muchas passkeys de hoy usan una firma sobre una curva elíptica llamada **P-256** (en el código ES256, número -7). El 30 de diciembre de 2026, el NIST, el organismo estadounidense de estándares, la puso entre los algoritmos **que hay que abandonar**, junto con Ed25519. Recomienda migrar ya y no la admitirá después del 31 de diciembre de 2027, salvo para verificar firmas ya existentes. Estas fechas valen para quien debe seguir los estándares estadounidenses; para los demás son una indicación fuerte, no un bloqueo. La [tabla del NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) admite todavía P-256 dentro de una firma doble, junto a un algoritmo aprobado. Las nuevas fechas nacen de los avances de los ordenadores cuánticos y de investigaciones recientes sobre criptografía.

**Si usas passkeys**, sigue así: siguen siendo mucho mejores que una contraseña. El algoritmo se decide al crearla, así que una passkey antigua no se actualiza sola. Cuando un sitio te proponga crear una nueva, acéptala, prueba el acceso y luego elimina la anterior.

**Si gestionas un sitio**:

1. Registra el algoritmo de cada passkey guardada, con `getPublicKeyAlgorithm()`.
2. Pon primero ML-DSA, la firma resistente a los ordenadores cuánticos (-48, -49, -50), y luego ES384 (-35).
3. Quita P-256 y Ed25519 de los nuevos registros en cuanto los usuarios tengan una alternativa probada. OWASP indica el 30 de junio de 2027.
4. Haz que se registre la sustituta antes de revocar la antigua.

Cuidado con la compatibilidad: hay llaves físicas que solo conocen ES256 y que, con una lista sin ese valor, no se pueden registrar. En nuestra prueba, el autenticador virtual de Chrome 158 aceptó ML-DSA-44 y rechazó ES384 cuando iba solo.

## Cómo darse cuenta de que alguien se salta la passkey

Los eventos útiles no son los errores de firma. Son los cambios de costumbre:

- una cuenta que siempre usa la passkey entra con contraseña y SMS;
- una **passkey nueva** añadida poco después de un acceso desde un lugar o un dispositivo inusual;
- un acceso con código de dispositivo por parte de quien no usa televisores, terminales ni salas de reuniones;
- la misma sesión usada desde dos redes o dos navegadores distintos;
- una recuperación de la cuenta seguida de la eliminación de las passkeys existentes;
- un contador de firmas que retrocede: puede indicar una copia, pero con passkeys sincronizadas también ocurre sin ataque.

## Cómo proteger una cuenta con passkey

### Para ti

1. **Crea dos passkeys** en lugares distintos para el correo, el banco y el gestor de contraseñas.
2. **Quita los métodos débiles** que el sitio te deje quitar, empezando por los SMS. Una passkey añadida junto a una contraseña débil no la elimina.
3. **Protege la cuenta que sincroniza** (Apple, Google, Microsoft o el gestor) y usa un código de desbloqueo largo.
4. **Si la passkey no aparece, para.** Comprueba la dirección antes de elegir la contraseña, porque puede ser una página falsa.
5. **Ten pocas extensiones** y no escribas códigos que te hayan enviado otros.
6. **Revisa de vez en cuando la lista** de passkeys y de sesiones abiertas.

### Para un sitio o una empresa

- **Nada de vuelta silenciosa**: si la passkey falla, no propongas por tu cuenta un método más débil.
- **En Microsoft Entra ID** impón con acceso condicional la fuerza de autenticación «Phishing-resistant MFA» para administradores y datos sensibles. Así el truco del navegador no compatible acaba en un bloqueo.
- **Bloquea el código de dispositivo**: en las condiciones de la directiva abre **Authentication Flows**, elige **Device code flow** y luego **Block access**. Empieza en modo solo informe para ver quién lo usa.
- **Pide una nueva verificación** antes de añadir o quitar una passkey y avisa al usuario por un canal ya conocido.
- **Acorta las sesiones** y revoca las abiertas tras una recuperación. En Chrome, las Device Bound Session Credentials vinculan la sesión a una clave del dispositivo, así que la cookie copiada caduca pronto.
- **Usa una biblioteca mantenida** para WebAuthn y un RP ID estricto: un subdominio comprometido dentro de ese nombre puede pedir las mismas passkeys.

## Preguntas frecuentes sobre las passkeys

### ¿La passkey es segura?

Sí, para casi todos es más segura que una contraseña con código por SMS, porque no se puede entregar a un sitio falso. No protege frente a un dispositivo infectado, una sesión robada o una recuperación débil.

### ¿La passkey sustituye a la verificación en dos pasos?

A menudo, sí. Combina algo que tienes, el dispositivo, con algo que eres o sabes, la huella o el PIN. Google omite el segundo paso cuando entras con una passkey. En los sitios que la ofrecen solo como segundo factor, en cambio, la contraseña se mantiene.

### ¿Puedo compartir una passkey?

Con Apple sí, mediante los grupos de contraseñas compartidas de la app Contraseñas. Quien está en el grupo entra en tu cuenta, así que solo vale para personas de confianza. Si cambias de opinión, sácala del grupo y crea una passkey nueva.

### ¿Por qué el sitio no me propone la passkey o dice que no hay ninguna?

El mensaje «no hay passkey disponible» significa que **este dispositivo** no encuentra ninguna para ese sitio. Revisa en este orden:

1. **Cuenta**: ¿el teléfono usa la misma cuenta de Google o de Apple con la que la creaste?
2. **Gestor**: puede estar en otro gestor de contraseñas, que hay que activar para el autocompletado.
3. **Bloqueo de pantalla e incógnito**: el primero debe estar activado y el segundo desactivado.
4. **Bluetooth**: tiene que estar activado en los dos si entras con el QR.
5. **Sistema y navegador**: actualízalos. Google pide al menos Android 9 o iOS 16.

Si no la encuentras, entra con otro método y crea una nueva. Si en cambio antes aparecía y ahora no, **mira la dirección**: puede ser un sitio falso.

### ¿Cuáles son las desventajas de las passkeys?

- **Dependes del gestor**: las passkeys sincronizadas siguen a tu cuenta de Apple o de Google. Si la pierdes, pierdes también esas.
- **Quien desbloquea el dispositivo entra**: quien conozca el PIN del teléfono puede usar tus passkeys. No las crees en un dispositivo compartido.
- **Cada servicio lo hace a su manera**: en Amazon, por ejemplo, solo puedes crear una por gestor y la contraseña sigue funcionando.

### ¿La passkey es obligatoria? ¿Cuánto cuesta?

No tienes que comprar nada si el teléfono o el ordenador la admiten: basta con el bloqueo de pantalla. La llave física es opcional y se compra aparte. Normalmente es una elección: si no la configuras, sigues con contraseña y segundo factor, y sigues expuesto al phishing. Algunos servicios, sin embargo, la están haciendo obligatoria.

### ¿Se pueden robar las passkeys del ordenador?

Un programa malicioso que se ejecuta con tus permisos es un problema serio también con las passkeys: puede esperar a que desbloquees o usar la sesión abierta. Las claves custodiadas por un chip o una llave física son mucho más difíciles de copiar. Tras una infección, limpia el ordenador, cierra todas las sesiones y vuelve a crear las passkeys.

## Fuentes

- [Microsoft: crear y guardar una passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: transición acelerada de algoritmos](https://csrc.nist.gov/projects/crypto-transitions/timelines)
