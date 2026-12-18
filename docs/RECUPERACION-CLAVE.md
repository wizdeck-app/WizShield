# Recuperación y custodia de la clave de firma — WizShield ThreatDb

Procedimiento operativo para la clave que firma la base de amenazas
(`threatdb-latest`). Este documento es público a propósito: contiene solo
procedimiento y datos públicos. **Nunca** debe contener la clave privada,
ni ningún fragmento de ella, ni contraseñas.

## Identidad vigente (datos públicos)

| Dato | Valor |
|---|---|
| Clave firmante actual | `wizshield-db-2027`, época **1**, ECDSA P-256 |
| Huella SHA-256 de la pública (DER X.509) | `e28f2de12162c558845901983b09d55187c98531bfc7bb705b89fe97d3790a67` |
| Clave raíz fijada en la app | `wizshield-db-2026`, época 0 |
| Transición raíz → actual | Línea `key-transition:` en `manual/threatdb-payload.txt`, ventana 2026-12-18 → **2029-12-18** |
| Secret en GitHub Actions | `THREATDB_SIGNING_KEY` (solo lo lee el paso de firma, vía `WIZSHIELD_THREATDB_KEY`) |

Cómo se verifica una base, en corto: la app Android solo confía de serie
en la raíz época 0; acepta la clave época 1 porque cada base lleva la
transición firmada por la raíz, y comprueba firma ECDSA, checksum,
vigencia, versión y época (anti-rollback) antes de importar. El workflow
hace la misma comprobación con `backend/verify_dist.py` **antes** de
publicar: si la firma no corresponde a la clave de la transición, no se
publica nada y la última base válida sigue disponible.

> **Fecha límite:** la ventana de la transición actual termina el
> **2029-12-18**. Una base emitida después de esa fecha y firmada con
> `wizshield-db-2027` sería rechazada. Antes de esa fecha hay que rotar
> (ver «Rotación futura») o publicar una app con nueva raíz fijada.

## Custodia de la clave privada

La privada de `wizshield-db-2027` pertenece a su propietario y vive solo
en estos sitios:

1. **Original** en su dispositivo (generada en Android/Termux con
   OpenSSL), con permisos restrictivos (`chmod 600`).
2. **Al menos una copia cifrada fuera del teléfono**: nota segura de un
   gestor de contraseñas, o fichero cifrado (p. ej. con contraseña fuerte
   distinta de la del gestor) en un USB guardado en casa. La contraseña
   de esa copia no debe viajar junto a la copia.
3. **El secret `THREATDB_SIGNING_KEY`** de GitHub Actions, que es una
   copia operativa para firmar: GitHub no permite volver a leerlo, así
   que **no sirve como copia de seguridad**.

Reglas que no se rompen nunca:

- Nunca pegar la privada en un chat, correo, issue, commit, fichero del
  repo, APK o log. Solo se pega en el campo del secret de GitHub.
- Nunca enviarla a nadie para «que la guarde»: quien la tenga puede
  firmar bases que la app aceptará.
- Sin copia fuera del teléfono, perder el teléfono = perder la
  capacidad de firmar y de rotar (ver escenarios). La copia cifrada es
  el paso más importante de este documento.
- Comprobar la copia al crearla y una vez al año (huella, abajo), sin
  exponerla: la comprobación se hace en el propio dispositivo.

## Comprobar una copia sin exponerla (huella)

En el dispositivo donde está la copia (Termux/Linux, OpenSSL), sin
mostrar la clave a nadie:

```sh
# 1) La clave es válida:
openssl pkey -in clave.pem -noout -check
#    Debe decir: Key is valid

# 2) Huella de la pública derivada:
openssl pkey -in clave.pem -pubout -outform DER | sha256sum
#    Debe ser exactamente:
#    e28f2de12162c558845901983b09d55187c98531bfc7bb705b89fe97d3790a67
```

Si la huella no coincide, esa copia **no** es la clave vigente: no la
uses para recrear el secret. La huella es un dato público; compartirla
no compromete nada. Lo que nunca se comparte es la salida de
`cat clave.pem`.

Opcional, prueba de firma desechable en el propio dispositivo:

```sh
printf 'prueba' > /tmp/prueba.txt
openssl dgst -sha256 -sign clave.pem -out /tmp/prueba.sig /tmp/prueba.txt
openssl pkey -in clave.pem -pubout -out /tmp/clave.pub.pem
openssl dgst -sha256 -verify /tmp/clave.pub.pem \
    -signature /tmp/prueba.sig /tmp/prueba.txt
#    Debe decir: Verified OK. Borra /tmp/prueba.* al terminar.
```

## Recrear el secret `THREATDB_SIGNING_KEY`

Cuándo: el secret se borró, se sospecha que contiene otra cosa, o tras
una rotación. Quién: solo el propietario de la clave, desde su cuenta
de GitHub. Nadie más debe ver ni pegar el valor.

1. Comprueba primero la huella de tu copia (arriba). Si no coincide,
   para: ese material no sirve.
2. En el repo `wizdeck-app/WizShield`: **Settings → Secrets and
   variables → Actions**. Si `THREATDB_SIGNING_KEY` existe, edítalo; si
   no, **New repository secret** con ese nombre exacto.
3. Valor: la clave privada completa, y nada más. Formatos que el
   generador acepta (probados con `openssl genpkey` EC P-256):
   - PEM PKCS#8 completo, con sus saltos de línea:
     `-----BEGIN PRIVATE KEY-----` … `-----END PRIVATE KEY-----`.
   - Solo el cuerpo base64 del PEM (sin líneas BEGIN/END), en una o
     varias líneas. Es el formato menos frágil al pegar desde el móvil.
   - Base64 del DER (PKCS#8 o SEC1).
   No vale: la clave pública, una ruta a un fichero, un prefijo
   `THREATDB_SIGNING_KEY=…`, JSON, ni una clave cifrada con contraseña
   (el pipeline no pasa contraseña).
4. Guarda. GitHub no vuelve a mostrar el valor: si dudas de lo pegado,
   repite el paso con el cuerpo base64.
5. Verificación (cuando se decida ejecutarla): **Actions → threatdb →
   Run workflow**. Debe terminar en verde; el paso de verificación
   (`verify_dist.py`) rechaza publicar si el secret no corresponde a la
   pública de la transición. Después, comprueba en la release
   `threatdb-latest` que `manifest.json` declara
   `key_id: wizshield-db-2027`, `key_epoch: 1` y versión nueva, y que la
   app importa la base. Hasta completar esto, no des la recuperación
   por buena.
6. Si la ejecución falla con «no es PEM ni base64 DER válido» o
   «openssl no pudo firmar», el contenido del secret no es la privada
   en un formato aceptado: recrea el secret (paso 3) sin tocar nada
   más. La release anterior no se ha modificado.

## Escenarios de pérdida o compromiso

### A. Secret borrado o corrupto, privada conservada

El caso fácil: recrea el secret como arriba y verifica con una
ejecución manual. Mientras tanto el cron fallará sin publicar y la
última base válida seguirá sirviendo (vigencia de 14 días por base).

### B. Privada perdida, secret aún vivo en GitHub

La automatización **sigue firmando** (el secret contiene la clave),
pero ya no puedes recuperarla ni firmar una transición de rotación:
GitHub no deja leer secrets. Salida planificada, sin prisa mientras el
cron publique: publicar una versión de la app con una **nueva raíz
fijada** y migrar la firma a esa clave antes de que la ventana de la
transición actual caduque (2029-12-18) o de que el secret se pierda.
Por eso la copia cifrada fuera del teléfono es crítica **antes** de
que esto pase.

### C. Privada perdida y secret perdido

Nadie puede firmar bases nuevas que la app acepte. La última base
válida caduca a los 14 días de su emisión; la app seguirá funcionando
con ella marcada como caducada y con la heurística local. Recuperación:
versión nueva de la app con raíz nueva fijada y backend firmando con la
clave nueva. No hay atajo: cualquier «base de emergencia» sin la firma
correcta será rechazada, y eso es lo deseado.

### D. Privada comprometida (o sospecha seria)

Trátala como comprometida aunque no haya prueba de uso:

1. **No** intentes «rotar» firmando una transición con la clave
   comprometida: quien la tenga podría firmar la suya y la app no
   distinguiría. Con el código actual, además, una transición solo se
   acepta si la firma la raíz fijada (ver «Rotación futura»).
2. Detén la publicación: desactiva el workflow (**Actions → threatdb →
   ··· → Disable workflow**) y borra el secret
   `THREATDB_SIGNING_KEY`.
3. Publica una versión de la app con **raíz nueva fijada** y genera una
   clave de firma nueva para el backend; actualiza el secret solo
   cuando el nuevo circuito esté verificado.
4. Revisa la release vigente: si el manifest declara una versión o
   fecha que no reconoces, asume publicación hostil y avisa en la
   descripción de la release y en la app nueva. Las bases firmadas con
   la clave comprometida son indistinguibles de las legítimas para las
   apps antiguas: la única defensa real es la raíz nueva.

### E. Dispositivo perdido o robado

Si la privada estaba solo en ese dispositivo, es el escenario B (o C si
también se pierde el secret). Si además el dispositivo podía estar
desbloqueado o la clave sin cifrar, trátalo como compromiso (D).

## Rotación futura (antes de 2029-12-18)

Limitación real del código actual, comprobada en `ThreatDb.java` y en
`backend/verify_dist.py`: la app solo confía de serie en la raíz
`wizshield-db-2026` (época 0) y solo acepta **una** transición, firmada
por esa raíz, hacia la clave firmante. No hay cadenas de transiciones:
una transición firmada por `wizshield-db-2027` hacia una época 2 sería
rechazada hoy tanto por la app como por el verificador previo a
publicar. Por tanto, rotar a época 2 exige **antes** uno de estos dos
cambios, aprobados y probados como cambio de código separado:

- **Opción 1 (recomendada):** publicar una versión de la app cuyo
  almacén de confianza incluya también `wizshield-db-2027` (época 1), y
  extender `verify_dist.py` para aceptar la cadena raíz → época 1 →
  época 2. Entonces la rotación la firma la clave vigente.
- **Opción 2:** que la raíz época 0 firme directamente la transición a
  la clave época 2. Solo es viable si la privada raíz sigue disponible
  y bajo custodia segura; no debe asumirse sin comprobarlo.

Con la opción elegida ya desplegada, la rotación en sí es:

1. Generar el par nuevo en el dispositivo del propietario:
   `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out nueva.pem`
   y guardar copia cifrada fuera del teléfono antes de seguir.
2. Registrar la huella pública nueva
   (`openssl pkey -in nueva.pem -pubout -outform DER | sha256sum`) y
   actualizar la tabla de este documento al completar la rotación.
3. Generar la transición firmada por la clave anterior con
   `manual/make_key_transition.py` (`--from-id`, `--to-id` nuevo,
   `--epoch` = época anterior + 1, ventana `--not-before`/`--not-after`
   en días epoch, máximo 5×366 días, con solape amplio).
4. Sustituir la línea `key-transition:` de
   `manual/threatdb-payload.txt` por la nueva (una sola línea; el
   workflow extrae de ella la identidad con la que firma).
5. Actualizar el secret `THREATDB_SIGNING_KEY` con la privada nueva
   (solo el propietario, como en «Recrear el secret»).
6. Ejecutar el workflow a mano una vez y verificar: run en verde,
   `manifest.json` con el nuevo `key_id`/época, e importación correcta
   en la app. Si algo falla, no se publica nada: revierte la línea de
   transición y el secret a la clave anterior y diagnostica.
7. Conservar la privada anterior bajo custodia hasta que la ventana de
   su transición caduque y ninguna app en uso la necesite; después,
   destruirla de forma segura y anotarlo aquí.

Nunca se rota «a ciegas»: sin la verificación del paso 6, la rotación
no se da por hecha, y la clave anterior sigue siendo la vigente.

## Qué no hacer nunca

- No pegar la privada en chats, issues, commits ni ficheros del repo.
- No desactivar la verificación de firma para «salir del paso».
- No publicar una base firmada con otra clave esperando que la app la
  acepte: la rechazará, y el anti-rollback puede dejar dispositivos
  por delante de la release.
- No declarar recuperado el sistema sin una ejecución verde y una
  importación comprobada en la app.
