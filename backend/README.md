# WizShield Threat Intelligence Cloud — backend

Genera cada 6 horas la base de amenazas firmada de WizShield (ThreatDb v2)
a partir de fuentes cuya licencia permite uso comercial, la fusiona con
las reglas propias curadas y la publica como asset de una release de
GitHub. La app descarga siempre la misma URL, verifica checksum y firma
ECDSA P-256 contra la clave pública fijada en el APK y solo entonces la
aplica.

```
CERT.PL (dominios phishing) ─┐
abuse.ch Feodo (IP C2, CC0) ─┤
abuse.ch SSLBL (certs, CC0) ─┼─> pipeline.py ─> threatdb.wizdb(.gz) firmado
tranco10k CC0 (anti-FP) ─────┤        │         manifest.json (conteos)
manual/threatdb-payload.txt ─┘        │
   (reglas/hash propios)              └─> release threatdb-latest (GitHub)
                                              │
                        app: descarga, verifica firma, aplica en local
```

**Privacidad:** el servidor solo distribuye una lista general idéntica
para todo el mundo. No recibe consultas, dominios visitados ni ningún
dato del móvil; toda la comprobación ocurre en el dispositivo.

## Ficheros

| Fichero | Qué es |
|---|---|
| `pipeline.py` | Descarga, filtrado, fusión y firma. Solo stdlib de Python 3 + `openssl`. |
| `tests/test_pipeline.py` | 21 tests sin red (fixtures sintéticos en `tests/fixtures/`). |
| `.github/workflows/threatdb.yml` | Cron cada 6 h + manual; publica la release. En el repo va en `/.github/workflows/`. |
| `DESPLIEGUE.md` | Costes, custodia de la clave y pasos exactos de puesta en marcha. |
| `dist/` | Salida generada: `threatdb.wizdb`, `threatdb.wizdb.gz`, `manifest.json`. |

## Fuentes activas (licencia verificada 2026-12-18)

| Fuente | Datos | Licencia | Caducidad aplicada |
|---|---|---|---|
| [CERT Polska Warning List](https://cert.pl/en/warning-list/) | Dominios phishing verificados (`hole.cert.pl/domains/v2/domains.json`) | «May be used by any user for any purpose, including commercial purposes», sin clave; atribución no requerida (sin implicar respaldo de CERT.PL) | Inserción + 183 días (CERT los mantiene 6 meses); solo activos (`DeleteDate` nulo) |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | IP de C2 bancarios online | CC0, comercial y no comercial ([términos §3.4](https://abuse.ch/terms-of-use/)) | `last_online` + 30 días, confianza 90 |
| [abuse.ch SSLBL](https://sslbl.abuse.ch/) | SHA1 de certificados SSL de C2 | CC0 (mismos términos) | Emisión + 90 días, confianza 85 |
| [MISP warninglists tranco10k](https://github.com/MISP/misp-warninglists) | Top-10k de dominios populares, solo como filtro anti-falsos-positivos en servidor (no se redistribuye) | CC0 | — |

Sin claves de API de ninguna fuente. Descargas HTTPS con User-Agent
descriptivo, timeout y tope de tamaño por fuente; si una fuente devuelve
algo vacío o desmesurado se trata como fallo, no se publica basura.

## Fuentes excluidas por licencia (no usar sin resolver antes)

- **URLhaus / ThreatFox / MalwareBazaar (abuse.ch):** gratuitas solo para
  uso no comercial; el uso comercial va por suscripción Spamhaus.
- **OpenPhish:** prohíbe uso comercial y redistribución en el feed libre.
- **PhishTank:** uso comercial de la API permitido, pero la
  redistribución del feed no está confirmada/permitida según los
  términos de Cisco, y el registro está cerrado.
- **Phishing Army** (CC BY-NC), **DShield** (CC BY-NC-SA),
  **Spamhaus DROP** (restricciones comerciales).
- **Agregadores MIT/GPL que reempaquetan fuentes restringidas**
  (Phishing.Database, HaGeZi y similares): la licencia del agregador no
  limpia la de las fuentes originales.
- **phishunt:** CC0, pero son sospechosos sin verificar y su upstream es
  restringido; candidata débil futura, no activa.

## Filtrado anti-falsos-positivos (dominios CERT.PL)

1. Normalización IDNA a punycode minúsculas y validación estricta
   (sin IPs, sin TLD internos, etiquetas válidas).
2. Caducados y borrados fuera; duplicados se quedan con la caducidad
   más tardía.
3. Si el dominio listado **es** un dominio de **tranco10k** o de la
   lista de **legítimos conocidos** (Google, PayPal, bancos españoles,
   gob.es…), se descarta: bloquearlo con sus subdominios sería un falso
   positivo grave.
4. **Alojamiento compartido o padre popular** (github.io, pages.dev,
   storage.googleapis.com, eu.cc, lovable.app, blogspot.com,
   sites.google.com, duckdns.org, o cualquier subdominio de un dominio
   tranco/legítimo): el host listado se conserva solo como **exacto**
   (`exactOnly=1`, confianza 75 en vez de 90) para no tumbar la
   plataforma entera sin perder el phishing verificado que se aloja en
   ella; el sufijo compartido pelado se descarta. En la lista real del
   2026-12-18 esto rescató ~2.800 hosts que un filtro tranco ingenuo
   habría tirado.
5. Dedupe entre fuentes quedándose con la mayor confianza; si varias
   fuentes corroboran un indicador, +5 de confianza por fuente extra
   (tope 99). Hoy solo CERT.PL aporta dominios, así que la corroboración
   de dominios queda preparada para futuras fuentes.

La app además bloquea subdominios del dominio listado (recomendación de
CERT.PL) pero no el padre, y los caducados no bloquean.

## Formato emitido (ThreatDb v2)

```
version:YYYY.MM.DD.N
meta:format=2|issued=<epochDay>|expires=<+14d>|key-id=wizshield-db-2026|key-epoch=0
source:<id>|<nombre>|<licencia>
hash:/rule:/rule2:/entry2:…        (curados propios, intactos)
domsrc:<id>|<categoría>|<confianza>|<exactOnly 0/1>|<nombre>|<licencia>
dom:<id>|<expiraEpochDay>|<dominio1,dominio2,…>   (líneas ≤8000 chars)
intel:<tipo>|<valor>|<fuente>|<licencia>|<expiraEpochDay>|<confianza>
checksum:<sha256 del payload>
signature:<key-id>|<época>|<ECDSA P-256 base64 del payload>
```

Determinista: ordenación estable en todo y gzip con `mtime=0` (la firma
ECDSA es lo único que cambia entre ejecuciones idénticas).

## Fallos y fallback (nunca publicar peor que lo anterior)

- **CERT.PL falla** y la base curada no trae dominios anteriores: se
  **aborta sin publicar**; la release anterior sigue sirviendo.
- **Feodo/SSLBL fallan:** se conservan sus indicadores anteriores de la
  base curada (sin caducar) y el `manifest.json` lo declara como
  `fallback` con nota.
- **tranco10k falla:** se sigue sin ese filtro y queda registrado como
  `unavailable` en el manifest.
- **Sin clave de firma:** no se publica nada.

## Ejecutar en local

```bash
# Tests (sin red, clave efímera)
python3 -m unittest discover -s backend/tests -v

# Generación real (la clave por ruta, nunca dentro del repo)
python3 backend/pipeline.py --key /ruta/segura/threatdb-signing-key.pem \
    --curated manual/threatdb-payload.txt --out backend/dist --sequence 1

# Sin red, con fixtures
python3 backend/pipeline.py --offline-fixtures backend/tests/fixtures \
    --key /ruta/segura/clave.pem --today 2026-12-18
```

Despliegue, costes (0 €) y custodia de la clave: ver `DESPLIEGUE.md`.
