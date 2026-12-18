# Despliegue — WizShield ThreatDb (0 €)

Objetivo: que cada 6 horas se regenere la base firmada y quede publicada
en una URL fija que la app descarga y verifica:

```
https://github.com/wizdeck-app/WizShield/releases/download/threatdb-latest/threatdb.wizdb.gz
https://github.com/wizdeck-app/WizShield/releases/download/threatdb-latest/manifest.json
```

## Costes: 0 € y cuándo dejaría de serlo

| Pieza | Coste | Límite relevante |
|---|---|---|
| GitHub Actions en **repo público** | **0 €** | Minutos gratuitos sin límite práctico para repos públicos; cada ejecución dura ~1 min. |
| GitHub Releases (assets) | **0 €** | Ficheros de ~1 MB; sin coste de descarga. |
| Fuentes CERT.PL / abuse.ch CC0 / tranco CC0 | **0 €** | Sin clave ni registro. |

Dejaría de ser 0 € si:

- El repo pasa a **privado**: los minutos de Actions consumen la cuota
  gratuita mensual (2.000 min/mes en Free) y luego se pagan. Con 4
  ejecuciones/día de ~1 min seguiría dentro de la cuota, pero el repo
  público es lo simple y además transparente para una lista de seguridad.
- Se quisieran **URLhaus/ThreatFox** en uso comercial: suscripción
  Spamhaus (de pago).
- Se migrara a Cloudflare Workers de pago: Workers Paid son 5 $/mes.

**Alternativa considerada (no necesaria):** Cloudflare Pages/Worker
estático gratuito (100.000 peticiones/día en el plan free) serviría el
mismo `.gz`. **R2 se evita**: en esta cuenta exige método de pago según
la experiencia previa con el OTA de WizDeck. GitHub Releases basta y no
añade otra cuenta ni otro secreto.

## Custodia de la clave de firma

- La clave privada ECDSA P-256 vive **solo** en dos sitios: tu copia
  segura local y el secret `THREATDB_SIGNING_KEY` de GitHub Actions.
  **Nunca** en el repositorio, ni en un commit, ni por chat, ni en el APK.
- El workflow la pasa al pipeline por entorno; el pipeline la escribe en
  un temporal `0600`, firma con `openssl` y lo borra. No se imprime en
  logs (GitHub además enmascara los secrets).
- La clave pública está fijada en la app (`wizshield-db-2026`, época 0).
  Sin la privada nadie puede firmar una base que la app acepte, aunque
  comprometa el repo: podría borrar la release, no envenenarla.
- **Rotación** (si se sospecha exposición): generar par nuevo, firmar
  una transición `key-transition:` con la clave anterior (la app ya la
  soporta: época +1, ventana de vigencia), publicar bases con
  `--key-id <nuevo> --key-epoch 1` y cambiar el secret. La transición
  debe viajar en el payload curado durante el periodo de solape.
- Haz copia de seguridad de la clave fuera del PC (gestor de
  contraseñas/caja fuerte): si se pierde, hay que publicar una versión
  de la app con clave pública nueva.

## Pasos de despliegue

1. **Crear el repositorio público** en GitHub: organización
   `wizdeck-app`, nombre `WizShield`, visibilidad **Public**, sin
   README inicial (o con él, da igual).
2. **Subir estos ficheros** respetando rutas dentro del repo:
   ```
   backend/pipeline.py
   backend/README.md
   backend/DESPLIEGUE.md
   backend/tests/…                 (tests + fixtures)
   manual/threatdb-payload.txt     (base curada: reglas/hash propios)
   .github/workflows/threatdb.yml  ← OJO: en la RAÍZ del repo,
                                      no dentro de backend/
   ```
   No subir `backend/dist/` (se genera solo), ni ninguna clave `.pem`.
3. **Crear el secret:** en el repo, `Settings → Secrets and variables →
   Actions → New repository secret`. Nombre exacto:
   `THREATDB_SIGNING_KEY`. Valor: el contenido PEM completo de la clave
   privada (desde `-----BEGIN … PRIVATE KEY-----` hasta
   `-----END … PRIVATE KEY-----`). Pégalo solo ahí, nunca en un chat.
4. **Ejecutar a mano la primera vez:** pestaña `Actions → threatdb →
   Run workflow`. Debe terminar en verde: tests, generación y
   publicación.
5. **Verificar la release:** en `Releases` debe existir
   `threatdb-latest` con `threatdb.wizdb.gz` y `manifest.json`. Abre el
   manifest y comprueba fecha, conteos y que las fuentes están en
   `status: ok`. La URL de descarga de arriba debe funcionar sin login.
6. A partir de ahí corre solo cada 6 horas (cron `17 */6 * * *` UTC).
   La app 0.9.5 descargará de esa URL, verificará firma/checksum y
   vigencia (14 días) antes de aplicar nada.

## Operación diaria

- **Actualizar reglas propias:** edita `manual/threatdb-payload.txt`
  (reglas/hash curados), haz commit y, si quieres efecto inmediato,
  `Actions → threatdb → Run workflow`. Los indicadores CC0 y dominios
  CERT.PL se regeneran solos; no los edites a mano en el payload.
- **Si una ejecución falla:** mira el log del paso «Generar y firmar».
  Si CERT.PL caído abortó la publicación, no pasa nada: la release
  anterior sigue vigente hasta su caducidad de 14 días. Si Feodo/SSLBL
  fallaron, se publicó con fallback y el manifest lo declara.
- **Vigilar:** de vez en cuando, que la release se actualiza (fecha del
  manifest) y que los conteos son razonables (~130.000 dominios CERT.PL,
  ~11.000 certificados SSLBL, unos pocos IP Feodo).
- **Pausar:** `Actions → threatdb → ··· → Disable workflow`.

## Qué NO hace este backend

- No recibe consultas de la app ni datos de usuarios (solo distribuye
  una lista general firmada).
- No usa fuentes sin licencia comercial (ver lista de excluidas en
  `README.md`).
- No sustituye la verificación en la app: aunque el repo o la release se
  comprometieran, sin la clave privada no hay base válida nueva.
