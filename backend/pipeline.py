#!/usr/bin/env python3
"""WizShield Threat Intelligence Cloud — pipeline de la base firmada.

Descarga indicadores de fuentes con licencia compatible con uso comercial
(CERT Polska Warning List, abuse.ch Feodo Tracker y SSLBL bajo CC0),
los filtra contra falsos positivos, los fusiona con la base curada
propia (reglas/hash) y emite una base ThreatDb v2 firmada ECDSA P-256:

    threatdb.wizdb      payload + checksum + signature
    threatdb.wizdb.gz   el mismo fichero comprimido (mtime=0, determinista)
    manifest.json       versión, vigencia, sha256/tamaños y conteos
                        (sin ningún dominio ni indicador)

Solo biblioteca estándar de Python 3. La clave privada de firma nunca se
lee ni se imprime aquí: se pasa por ruta (--key) a `openssl`, o llega por
la variable de entorno WIZSHIELD_THREATDB_KEY (ruta, PEM o base64 DER
sin cabecera, p. ej. desde un secret de GitHub Actions) y en ese caso
se materializa en un temporal
0600 que se borra al firmar. Nunca debe estar en el repositorio.

Uso:
    pipeline.py --key /ruta/clave.pem [--sequence N] [--out DIR]
    pipeline.py --offline-fixtures DIR --key /ruta/clave.pem   (sin red)

En modo fixtures, DIR debe contener certpl.json, feodo.csv, sslbl.csv y
opcionalmente tranco.json; un fichero ausente simula el fallo de esa
fuente (para probar el fallback a la base curada).
"""
import argparse
import base64
import csv
import datetime
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zlib

USER_AGENT = ("WizShield-ThreatDb/0.9.5 "
              "(+https://github.com/wizdeck-app/WizShield; "
              "actualizador de inteligencia de amenazas)")
EPOCH = datetime.date(1970, 1, 1)

# ---------------------------------------------------------------- fuentes
SOURCES = {
    "certpl": {
        "name": "CERT Polska Warning List",
        "license": "Uso libre incluido comercial (cert.pl, sin clave)",
        "url": "https://hole.cert.pl/domains/v2/domains.json",
        "info_url": "https://cert.pl/en/warning-list/",
        "fixture": "certpl.json",
        "max_bytes": 64 * 1024 * 1024,
        "max_entries": 500_000,
    },
    "feodo": {
        "name": "abuse.ch Feodo Tracker",
        "license": "CC0-1.0",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "info_url": "https://abuse.ch/terms-of-use/",
        "fixture": "feodo.csv",
        "max_bytes": 4 * 1024 * 1024,
        "max_entries": 10_000,
    },
    "sslbl": {
        "name": "abuse.ch SSLBL",
        "license": "CC0-1.0",
        "url": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        "info_url": "https://abuse.ch/terms-of-use/",
        "fixture": "sslbl.csv",
        "max_bytes": 16 * 1024 * 1024,
        "max_entries": 200_000,
    },
    "tranco": {
        "name": "MISP warninglists tranco10k (filtro anti-FP)",
        "license": "CC0-1.0",
        "url": ("https://raw.githubusercontent.com/MISP/misp-warninglists/"
                "master/lists/tranco10k/list.json"),
        "info_url": "https://github.com/MISP/misp-warninglists",
        "fixture": "tranco.json",
        "max_bytes": 8 * 1024 * 1024,
        "max_entries": 100_000,
    },
}

CERTPL_CONFIDENCE = 85        # oficial CERT; <90: no crítico, lista blanca puede anular
CERTPL_EXACT_CONFIDENCE = 75  # host exacto en alojamiento compartido
FEODO_CONFIDENCE = 90
SSLBL_CONFIDENCE = 85
CERTPL_TTL_DAYS = 183         # CERT mantiene el dominio 6 meses
FEODO_TTL_DAYS = 30           # desde last_online
SSLBL_TTL_DAYS = 90           # desde la emisión de esta base
DB_VALIDITY_DAYS = 14
MAX_DOM_LINE = 8000

# Sufijos de alojamiento compartido / plataformas multiusuario: bloquear el
# sufijo tumbaría miles de sitios legítimos. Un dominio listado bajo uno de
# estos sufijos se conserva solo como host exacto (exactOnly=1, confianza
# menor); el sufijo pelado se descarta.
SHARED_SUFFIXES = {
    "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "r2.dev", "herokuapp.com", "appspot.com",
    "firebaseapp.com", "web.app", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "blogspot.com", "wordpress.com", "sites.google.com",
    "wixsite.com", "weebly.com", "square.site", "notion.site",
    "framer.website", "webflow.io", "glitch.me", "replit.dev", "repl.co",
    "deno.dev", "fly.dev", "railway.app", "onrender.com", "streamlit.app",
    "hf.space", "pythonanywhere.com", "duckdns.org", "no-ip.org",
    "no-ip.com", "dyndns.org", "ddns.net", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "githubusercontent.com", "gitlab.io",
    "bitbucket.io", "sourceforge.io", "readthedocs.io", "gitbook.io",
    "surge.sh", "000webhostapp.com", "infinityfreeapp.com", "rf.gd",
    "epizy.com", "byethost.com", "awardspace.com", "freehostia.com",
    "hostingerapp.com", "webhostapp.com",
    # Plataformas observadas en la lista real de CERT.PL (2026-12-18):
    # subdominios gratuitos/de cliente donde se aloja phishing real.
    "eu.cc", "it.com", "us.com", "eu.com", "lovable.app",
    "storage.googleapis.com", "googleapis.com", "amazonaws.com",
    "b-cdn.net", "tw1.ru", "home.pl", "windows.net", "awstrack.me",
    "mybluehost.me", "dpdns.org", "cloudwaysapps.com", "myshopify.com",
    "amplifyapp.com", "sendgrid.net", "main.jp", "digitaloceanspaces.com",
    "azurefd.net", "awsapprunner.com", "sakura.ne.jp",
    "meusitehostgator.com.br", "inmotionhosting.com", "firebaseapp.com",
}

# Dominios legítimos conocidos que jamás deben bloquearse (ni ellos ni sus
# subdominios; los hosts compartidos tipo sites.google.com se tratan antes
# como exactOnly). Red de seguridad además del filtro tranco10k.
LEGIT_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "microsoft.com", "live.com",
    "outlook.com", "office.com", "apple.com", "icloud.com", "amazon.com",
    "amazon.es", "facebook.com", "instagram.com", "whatsapp.com",
    "whatsapp.net", "meta.com", "paypal.com", "netflix.com", "spotify.com",
    "github.com", "gitlab.com", "wikipedia.org", "mozilla.org",
    "cloudflare.com", "telegram.org", "t.me", "x.com", "twitter.com",
    "linkedin.com", "twitch.tv", "steampowered.com", "steamcommunity.com",
    "epicgames.com", "xbox.com", "playstation.com", "nintendo.com",
    "bbva.es", "santander.es", "caixabank.es", "bankinter.com",
    "ing.es", "openbank.es", "sabadell.es", "unicaja.es", "kutxabank.es",
    "abanca.com", "ibercaja.es", "correos.es", "dgt.es", "gob.es",
    "agenciatributaria.gob.es", "seg-social.es", "example.com",
    "example.org", "example.net",
}

REJECTED_TLDS = {"local", "internal", "lan", "onion", "invalid", "test",
                 "example", "localhost", "home", "corp", "intranet"}
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")


class SourceError(Exception):
    """Una fuente falló (red, tamaño, formato o vacío sospechoso)."""


def epoch_day(d):
    return (d - EPOCH).days


def parse_date(value):
    """Fecha ISO (con hora opcional) o dd.mm.yyyy -> date | None."""
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime.date(int(m.group(1)), int(m.group(2)),
                                 int(m.group(3)))
        except ValueError:
            return None
    m = re.match(r"^(\d{2})\.(\d{2})\.(\d{4})", s)
    if m:
        try:
            return datetime.date(int(m.group(3)), int(m.group(2)),
                                 int(m.group(1)))
        except ValueError:
            return None
    return None


# ------------------------------------------------------------- dominios
def normalize_domain(raw):
    """Dominio en punycode minúsculas o None si no es válido."""
    if raw is None:
        return None
    s = str(raw).strip().lower()
    if s.startswith("*."):
        s = s[2:]
    s = s.strip(".")
    if not s or len(s) > 253 or any(c in s for c in " /:@_\\|,*'\"<>"):
        return None
    if "." not in s:
        return None
    # Rechazar IPs literales como dominio.
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass
    try:
        ascii_domain = s.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return None
    tld = labels[-1]
    if tld in REJECTED_TLDS or tld.isdigit() or len(tld) < 2:
        return None
    if not (tld.isalpha() or tld.startswith("xn--")):
        return None
    for label in labels:
        if not LABEL_RE.match(label):
            return None
    return ascii_domain


def parent_suffixes(domain):
    """domain y sus sufijos padre con al menos 2 etiquetas."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def shared_suffix_of(domain):
    for suffix in parent_suffixes(domain)[1:]:
        if suffix in SHARED_SUFFIXES:
            return suffix
    return None


def classify_domain(domain, tranco):
    """-> 'block' | 'exact' | motivo de descarte (str).

    Solo se descarta si el dominio listado ES el dominio popular/legítimo
    o el sufijo compartido pelado. Un host listado bajo un padre popular
    o compartido (p. ej. phishing en storage.googleapis.com, eu.cc o
    lovable.app, muy frecuente en CERT.PL) se conserva como exacto:
    bloquear solo ese host verificado no tumba la plataforma.
    """
    if domain in SHARED_SUFFIXES:
        return "shared-suffix"
    if domain in tranco:
        return "tranco"
    if domain in LEGIT_DOMAINS:
        return "legit"
    if shared_suffix_of(domain):
        return "exact"
    for suffix in parent_suffixes(domain)[1:]:
        if suffix in tranco or suffix in LEGIT_DOMAINS:
            return "exact"
    return "block"


# --------------------------------------------------------------- parsers
def parse_certpl(data, today):
    """JSON de CERT.PL -> (entradas, stats). Entrada: dict dominio/expira."""
    try:
        rows = json.loads(data.decode("utf-8"))
    except Exception as e:
        raise SourceError(f"CERT.PL: JSON no válido ({e})")
    if not isinstance(rows, list):
        raise SourceError("CERT.PL: la raíz JSON no es una lista")
    if len(rows) > SOURCES["certpl"]["max_entries"]:
        raise SourceError("CERT.PL: demasiadas filas, fuente sospechosa")
    stats = {"rows": len(rows), "deleted": 0, "expired": 0, "invalid": 0,
             "duplicates": 0}
    best = {}
    for row in rows:
        if not isinstance(row, dict):
            stats["invalid"] += 1
            continue
        if row.get("DeleteDate") is not None:
            stats["deleted"] += 1
            continue
        domain = normalize_domain(row.get("DomainAddress"))
        inserted = parse_date(row.get("InsertDate"))
        if domain is None or inserted is None:
            stats["invalid"] += 1
            continue
        expires = inserted + datetime.timedelta(days=CERTPL_TTL_DAYS)
        if expires <= today:
            stats["expired"] += 1
            continue
        if domain in best:
            stats["duplicates"] += 1
            if expires <= best[domain]["expires"]:
                continue
        best[domain] = {"domain": domain, "expires": expires}
    if not best:
        raise SourceError("CERT.PL: cero dominios activos, fuente sospechosa")
    return sorted(best.values(), key=lambda e: e["domain"]), stats


def parse_feodo(data, today):
    """CSV de Feodo Tracker -> (intel ip online, stats)."""
    text = data.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        raise SourceError("Feodo: CSV vacío")
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    fields = {f.strip().lower() for f in (reader.fieldnames or [])}
    if not {"dst_ip", "c2_status"} <= fields:
        raise SourceError(f"Feodo: columnas inesperadas {sorted(fields)}")
    stats = {"rows": 0, "offline": 0, "expired": 0, "invalid": 0,
             "duplicates": 0}
    best = {}
    for row in reader:
        stats["rows"] += 1
        if stats["rows"] > SOURCES["feodo"]["max_entries"]:
            raise SourceError("Feodo: demasiadas filas, fuente sospechosa")
        row = {(k or "").strip().lower(): (v or "").strip()
               for k, v in row.items()}
        if row.get("c2_status", "").lower() != "online":
            stats["offline"] += 1
            continue
        try:
            ip = ipaddress.ip_address(row.get("dst_ip", ""))
        except ValueError:
            stats["invalid"] += 1
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            stats["invalid"] += 1
            continue
        seen = (parse_date(row.get("last_online"))
                or parse_date(row.get("first_seen_utc")) or today)
        expires = seen + datetime.timedelta(days=FEODO_TTL_DAYS)
        if expires <= today:
            stats["expired"] += 1
            continue
        value = str(ip)
        if value in best:
            stats["duplicates"] += 1
            if expires <= best[value]["expires"]:
                continue
        best[value] = {"type": "ip", "value": value,
                       "source": "abuse.ch-feodo-tracker",
                       "license": "CC0-1.0", "expires": expires,
                       "confidence": FEODO_CONFIDENCE}
    return sorted(best.values(), key=lambda e: e["value"]), stats


def parse_sslbl(data, today):
    """CSV de SSLBL (certificados SHA1) -> (intel cert-sha1, stats)."""
    text = data.decode("utf-8", errors="replace")
    stats = {"rows": 0, "invalid": 0, "duplicates": 0}
    expires = today + datetime.timedelta(days=SSLBL_TTL_DAYS)
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        row = next(csv.reader(io.StringIO(line)), [])
        stats["rows"] += 1
        if stats["rows"] > SOURCES["sslbl"]["max_entries"]:
            raise SourceError("SSLBL: demasiadas filas, fuente sospechosa")
        sha1 = row[1].strip().lower() if len(row) >= 2 else ""
        if not SHA1_RE.match(sha1):
            stats["invalid"] += 1
            continue
        if sha1 in seen:
            stats["duplicates"] += 1
            continue
        seen.add(sha1)
    if not seen:
        raise SourceError("SSLBL: cero certificados, fuente sospechosa")
    entries = [{"type": "cert-sha1", "value": s, "source": "abuse.ch-sslbl",
                "license": "CC0-1.0", "expires": expires,
                "confidence": SSLBL_CONFIDENCE} for s in sorted(seen)]
    return entries, stats


def parse_tranco(data):
    """warninglist MISP tranco10k -> set de dominios normalizados."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except Exception as e:
        raise SourceError(f"tranco: JSON no válido ({e})")
    raw = doc.get("list") if isinstance(doc, dict) else doc
    if not isinstance(raw, list) or not raw:
        raise SourceError("tranco: lista vacía o formato inesperado")
    if len(raw) > SOURCES["tranco"]["max_entries"]:
        raise SourceError("tranco: lista demasiado grande")
    out = set()
    for item in raw:
        value = item.get("domain") if isinstance(item, dict) else item
        domain = normalize_domain(value)
        if domain:
            out.add(domain)
    if not out:
        raise SourceError("tranco: ningún dominio válido")
    return out


# ------------------------------------------------------------------ red
def decode_body(data, encoding, max_bytes, source_id):
    """Descomprime gzip/deflate con tope sobre el tamaño descomprimido."""
    encoding = (encoding or "").lower().strip()
    if encoding in ("", "identity"):
        return data
    try:
        if encoding == "gzip":
            out = gzip.decompress(data)
        elif encoding == "deflate":
            out = zlib.decompress(data)
        else:
            raise SourceError(
                f"{source_id}: Content-Encoding no soportado ({encoding})")
    except SourceError:
        raise
    except Exception as e:
        raise SourceError(f"{source_id}: cuerpo comprimido no válido ({e})")
    if len(out) > max_bytes:
        raise SourceError(f"{source_id}: supera el tope de {max_bytes} bytes")
    return out


def fetch(source_id, timeout, attempts=2):
    cfg = SOURCES[source_id]
    last_error = None
    for _ in range(attempts):
        req = urllib.request.Request(cfg["url"], headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/csv, text/plain, */*",
            # Sin compresión, el JSON de CERT.PL (23 MB) puede llegar
            # truncado por proxies intermedios; comprimido baja entero.
            "Accept-Encoding": "gzip, deflate",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if not resp.geturl().lower().startswith("https://"):
                    raise SourceError(f"{source_id}: redirección no HTTPS")
                chunks, total = [], 0
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > cfg["max_bytes"]:
                        raise SourceError(
                            f"{source_id}: supera el tope de "
                            f"{cfg['max_bytes']} bytes")
                    chunks.append(chunk)
                declared = resp.headers.get("Content-Length")
                if declared is not None and int(declared) != total:
                    raise SourceError(
                        f"{source_id}: descarga truncada "
                        f"({total}/{declared} bytes)")
                return decode_body(b"".join(chunks),
                                   resp.headers.get("Content-Encoding"),
                                   cfg["max_bytes"], source_id)
        except SourceError as e:
            last_error = e
        except Exception as e:
            last_error = SourceError(f"{source_id}: descarga fallida ({e})")
    raise last_error


def load_source(source_id, fixtures_dir, timeout):
    if fixtures_dir:
        path = os.path.join(fixtures_dir, SOURCES[source_id]["fixture"])
        if not os.path.isfile(path):
            raise SourceError(f"{source_id}: fixture ausente ({path})")
        with open(path, "rb") as f:
            data = f.read(SOURCES[source_id]["max_bytes"] + 1)
        if len(data) > SOURCES[source_id]["max_bytes"]:
            raise SourceError(f"{source_id}: fixture supera el tope")
        return data
    return fetch(source_id, timeout)


# --------------------------------------------------------- base curada
def read_curated(path):
    """Separa la base curada en: líneas propias a conservar, fuentes
    propias, intel anterior por fuente y dominios anteriores (fallback)."""
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    kept, own_sources, transitions = [], [], []
    prev_intel = {"feodo": [], "sslbl": []}
    prev_dom_sources, prev_domains = {}, []
    intel_source_of = {"abuse.ch-feodo-tracker": "feodo",
                       "abuse.ch-sslbl": "sslbl"}
    for line in lines:
        if line.startswith(("#", "version:", "meta:", "checksum:",
                            "signature:")):
            continue
        if line.startswith("key-transition:"):
            transitions.append(line)
        elif line.startswith("source:"):
            sid = line[7:].split("|", 1)[0].strip()
            if sid not in ("feodo", "sslbl", "certpl", "cert-pl"):
                own_sources.append(line)
        elif line.startswith("intel:"):
            f = line[6:].split("|")
            if len(f) == 6 and f[2].strip() in intel_source_of:
                prev_intel[intel_source_of[f[2].strip()]].append({
                    "type": f[0].strip(), "value": f[1].strip().lower(),
                    "source": f[2].strip(), "license": f[3].strip(),
                    "expires": EPOCH + datetime.timedelta(days=int(f[4])),
                    "confidence": int(f[5])})
            else:
                kept.append(line)  # intel propio curado: se conserva
        elif line.startswith("domsrc:"):
            f = line[7:].split("|")
            if len(f) == 6:
                prev_dom_sources[f[0].strip()] = {
                    "id": f[0].strip(), "category": f[1].strip(),
                    "confidence": int(f[2]), "exact_only": f[3].strip() == "1",
                    "name": f[4].strip(), "license": f[5].strip()}
        elif line.startswith("dom:"):
            f = line[4:].split("|", 2)
            if len(f) == 3:
                expires = EPOCH + datetime.timedelta(days=int(f[1]))
                for domain in f[2].split(","):
                    domain = domain.strip()
                    if domain:
                        prev_domains.append({"domain": domain,
                                             "source_id": f[0].strip(),
                                             "expires": expires})
        else:
            kept.append(line)  # hash:/rule:/rule2:/entry2:/cert:/package:…
    return {"kept": kept, "own_sources": own_sources,
            "transitions": transitions, "prev_intel": prev_intel,
            "prev_dom_sources": prev_dom_sources,
            "prev_domains": prev_domains}


# ------------------------------------------------------------ fusión
def merge_domains(entries):
    """Dedupe entre fuentes: gana la mayor confianza; si varias fuentes
    corroboran el mismo dominio, +5 por fuente extra (tope 99) en una
    fuente sintética '<id>-corro' para que la confianza viaje en domsrc."""
    by_domain = {}
    for e in entries:
        by_domain.setdefault(e["domain"], []).append(e)
    merged, corroborated = [], 0
    for domain in sorted(by_domain):
        group = sorted(by_domain[domain],
                       key=lambda e: (-e["confidence"], e["source_id"]))
        best = dict(group[0])
        best["expires"] = max(e["expires"] for e in group)
        distinct = {e["source_id"] for e in group}
        if len(distinct) > 1:
            corroborated += 1
            best["confidence"] = min(99, best["confidence"]
                                     + 5 * (len(distinct) - 1))
            best["source_id"] = best["source_id"] + "-corro"
            best["name"] = best["name"] + " (corroborado)"
        merged.append(best)
    return merged, corroborated


def merge_intel(entries):
    """Dedupe (tipo, valor): mayor confianza, caducidad más tardía y
    +5 por fuente extra que corrobore (tope 99)."""
    by_key = {}
    for e in entries:
        by_key.setdefault((e["type"], e["value"]), []).append(e)
    merged, corroborated = [], 0
    for key in sorted(by_key):
        group = sorted(by_key[key],
                       key=lambda e: (-e["confidence"], e["source"]))
        best = dict(group[0])
        best["expires"] = max(e["expires"] for e in group)
        distinct = {e["source"] for e in group}
        if len(distinct) > 1:
            corroborated += 1
            best["confidence"] = min(99, best["confidence"]
                                     + 5 * (len(distinct) - 1))
        merged.append(best)
    return merged, corroborated


def dom_lines(domains):
    """domsrc:/dom: agrupados por fuente y caducidad, líneas ≤8000."""
    sources = {}
    for e in domains:
        sources[e["source_id"]] = {
            "id": e["source_id"], "category": e["category"],
            "confidence": e["confidence"], "exact_only": e["exact_only"],
            "name": e["name"], "license": e["license"]}
    lines = []
    for sid in sorted(sources):
        s = sources[sid]
        lines.append("domsrc:{}|{}|{}|{}|{}|{}".format(
            s["id"], s["category"], s["confidence"],
            1 if s["exact_only"] else 0, s["name"], s["license"]))
    groups = {}
    for e in domains:
        groups.setdefault((e["source_id"], e["expires"]), []).append(
            e["domain"])
    for (sid, expires) in sorted(groups):
        prefix = f"dom:{sid}|{epoch_day(expires)}|"
        chunk = []
        length = len(prefix)
        for domain in sorted(groups[(sid, expires)]):
            extra = len(domain) + (1 if chunk else 0)
            if chunk and length + extra > MAX_DOM_LINE:
                lines.append(prefix + ",".join(chunk))
                chunk, length = [], len(prefix)
                extra = len(domain)
            chunk.append(domain)
            length += extra
        if chunk:
            lines.append(prefix + ",".join(chunk))
    return lines, sources


# ---------------------------------------------------------------- firma
def _key_pem_candidates(key_arg):
    """PEM(s) candidatos desde el valor recibido, sin imprimirlo nunca.

    Acepta PEM completo (con saltos reales o literales \\n) y base64 DER
    sin cabecera PEM (PKCS#8 o SEC1, tal como sale de Termux/openssl al
    copiar solo el cuerpo), incluido base64 de un PEM completo. Devuelve
    [] si el valor no tiene ninguno de esos formatos; openssl decide
    después si el candidato es una clave privada válida."""
    value = key_arg.strip().strip("\"'")
    if "-----BEGIN" in value:
        return [value.replace("\\r\\n", "\n").replace("\\n", "\n")]
    compact = re.sub(r"\s+", "", value.replace("\\n", ""))
    compact = compact.translate(str.maketrans("-_", "+/"))
    compact += "=" * (-len(compact) % 4)
    try:
        der = base64.b64decode(compact, validate=True)
    except Exception:
        return []
    if b"-----BEGIN" in der:
        try:
            return [der.decode("utf-8")]
        except UnicodeDecodeError:
            return []
    encoded = base64.b64encode(der).decode("ascii")
    body = "\n".join(encoded[i:i + 64]
                     for i in range(0, len(encoded), 64))
    return ["-----BEGIN {}-----\n{}\n-----END {}-----\n".format(
        label, body, label)
        for label in ("PRIVATE KEY", "EC PRIVATE KEY")]


def sign_payload(payload_bytes, key_arg):
    """Firma ECDSA P-256 con openssl. La clave se pasa por ruta; si el
    valor es un PEM o base64 DER (secret de CI), se escribe en temporal
    0600 y se borra. Nunca se imprime ni se copia a ningún sitio."""
    if not key_arg or not key_arg.strip():
        raise SourceError("falta la clave de firma (--key o "
                          "WIZSHIELD_THREATDB_KEY); sin clave no se publica")
    if os.path.isfile(key_arg):
        candidates = [None]  # None = usar la ruta tal cual
    else:
        candidates = _key_pem_candidates(key_arg)
    if not candidates:
        raise SourceError(
            "la clave de firma recibida no es PEM ni base64 DER válido "
            "(revisa el secret THREATDB_SIGNING_KEY: debe ser la clave "
            "privada completa); sin clave válida no se publica")
    payload_fd, payload_path = tempfile.mkstemp(prefix="wizshield-payload-")
    sig_path = payload_path + ".sig"
    try:
        with os.fdopen(payload_fd, "wb") as f:
            f.write(payload_bytes)
        for pem in candidates:
            temp_key = None
            try:
                if pem is None:
                    key_path = key_arg
                else:
                    fd, temp_key = tempfile.mkstemp(
                        prefix="wizshield-key-")
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.write(pem if pem.endswith("\n") else pem + "\n")
                    key_path = temp_key
                subprocess.run(
                    ["openssl", "dgst", "-sha256", "-sign", key_path,
                     "-out", sig_path, payload_path],
                    check=True, capture_output=True)
                with open(sig_path, "rb") as f:
                    return base64.b64encode(f.read()).decode("ascii")
            except subprocess.CalledProcessError:
                continue
            finally:
                if temp_key and os.path.exists(temp_key):
                    os.unlink(temp_key)
        raise SourceError(
            "openssl no pudo firmar: la clave recibida no es una clave "
            "privada válida (¿se pegó la pública en el secret "
            "THREATDB_SIGNING_KEY?); no se publica nada")
    finally:
        for p in (payload_path, sig_path):
            if p and os.path.exists(p):
                os.unlink(p)


# ----------------------------------------------------------------- main
def build(args):
    today = (parse_date(args.today) if args.today
             else datetime.datetime.now(datetime.timezone.utc).date())
    if today is None:
        raise SourceError(f"--today no válido: {args.today}")
    curated = read_curated(args.curated)
    report = {"sources": {}, "filters": {}}
    notes = []

    # Filtro anti-FP (si falla, se sigue sin él pero queda registrado).
    tranco = set()
    try:
        tranco = parse_tranco(load_source("tranco", args.offline_fixtures,
                                          args.timeout))
        report["sources"]["tranco"] = {"status": "ok", "count": len(tranco)}
    except SourceError as e:
        report["sources"]["tranco"] = {"status": "unavailable", "count": 0}
        notes.append(f"Filtro tranco10k no disponible: {e}")

    # CERT.PL -> dominios (con fallback a dominios anteriores si los hay).
    domains = []
    try:
        raw_domains, stats = parse_certpl(
            load_source("certpl", args.offline_fixtures, args.timeout),
            today)
        report["filters"]["certpl"] = stats
        counts = {"block": 0, "exact": 0, "tranco": 0, "legit": 0,
                  "shared-suffix": 0}
        for e in raw_domains:
            verdict = classify_domain(e["domain"], tranco)
            counts[verdict] += 1
            if verdict == "block":
                domains.append({
                    "domain": e["domain"], "expires": e["expires"],
                    "source_id": "certpl", "category": "phishing",
                    "confidence": CERTPL_CONFIDENCE, "exact_only": False,
                    "name": SOURCES["certpl"]["name"],
                    "license": SOURCES["certpl"]["license"]})
            elif verdict == "exact":
                domains.append({
                    "domain": e["domain"], "expires": e["expires"],
                    "source_id": "certpl-exact", "category": "phishing",
                    "confidence": CERTPL_EXACT_CONFIDENCE,
                    "exact_only": True,
                    "name": SOURCES["certpl"]["name"]
                            + " (host exacto compartido)",
                    "license": SOURCES["certpl"]["license"]})
        report["filters"]["certpl_classification"] = counts
        if not domains:
            raise SourceError("CERT.PL: todos los dominios filtrados")
        report["sources"]["certpl"] = {"status": "ok",
                                       "count": len(domains)}
    except SourceError as e:
        previous = [d for d in curated["prev_domains"]
                    if d["expires"] > today
                    and d["source_id"] in curated["prev_dom_sources"]]
        if not previous:
            raise SourceError(
                f"CERT.PL falló y no hay dominios anteriores en la base "
                f"curada; se aborta sin publicar. Causa: {e}")
        for d in previous:
            src = curated["prev_dom_sources"][d["source_id"]]
            domains.append({"domain": d["domain"], "expires": d["expires"],
                            "source_id": src["id"],
                            "category": src["category"],
                            "confidence": src["confidence"],
                            "exact_only": src["exact_only"],
                            "name": src["name"], "license": src["license"]})
        report["sources"]["certpl"] = {"status": "fallback",
                                       "count": len(domains)}
        notes.append(f"CERT.PL falló ({e}); se conservan los dominios "
                     f"anteriores de la base curada.")

    domains, dom_corroborated = merge_domains(domains)

    # Feodo + SSLBL -> intel (fallback a los intel anteriores curados).
    intel = []
    parsers = {"feodo": parse_feodo, "sslbl": parse_sslbl}
    for sid in ("feodo", "sslbl"):
        try:
            entries, stats = parsers[sid](
                load_source(sid, args.offline_fixtures, args.timeout),
                today)
            report["filters"][sid] = stats
            report["sources"][sid] = {"status": "ok", "count": len(entries)}
            intel.extend(entries)
        except SourceError as e:
            previous = [i for i in curated["prev_intel"][sid]
                        if i["expires"] > today]
            report["sources"][sid] = {"status": "fallback",
                                      "count": len(previous)}
            notes.append(f"{SOURCES[sid]['name']} falló ({e}); se "
                         f"conservan {len(previous)} indicadores "
                         f"anteriores de la base curada.")
            intel.extend(previous)
    intel, intel_corroborated = merge_intel(intel)

    # ------------------------------------------------------ payload v2
    version = f"{today:%Y.%m.%d}.{args.sequence}"
    issued, expires = today, today + datetime.timedelta(
        days=DB_VALIDITY_DAYS)
    lines = [
        "# WizShield base de amenazas firmada (ThreatDb v2).",
        "# Reglas propias curadas + inteligencia de fuentes con licencia "
        "comercial: CERT Polska, abuse.ch Feodo/SSLBL (CC0).",
        f"version:{version}",
        "meta:format=2|issued={}|expires={}|key-id={}|key-epoch={}".format(
            epoch_day(issued), epoch_day(expires), args.key_id,
            args.key_epoch),
    ]
    lines.extend(curated["transitions"])
    lines.extend(curated["own_sources"])
    lines.append("source:certpl|{}|{}".format(
        SOURCES["certpl"]["name"], SOURCES["certpl"]["license"]))
    lines.append("source:feodo|{}|{}".format(
        SOURCES["feodo"]["name"], SOURCES["feodo"]["license"]))
    lines.append("source:sslbl|{}|{}".format(
        SOURCES["sslbl"]["name"], SOURCES["sslbl"]["license"]))
    lines.extend(curated["kept"])
    dom_payload_lines, dom_sources = dom_lines(domains)
    lines.extend(dom_payload_lines)
    for e in intel:
        lines.append("intel:{}|{}|{}|{}|{}|{}".format(
            e["type"], e["value"], e["source"], e["license"],
            epoch_day(e["expires"]), e["confidence"]))

    payload = ("\n".join(lines) + "\n").encode("utf-8")
    checksum = hashlib.sha256(payload).hexdigest()
    signature = sign_payload(payload, args.key)
    wizdb = payload + (f"checksum:{checksum}\n"
                       f"signature:{args.key_id}|{args.key_epoch}|"
                       f"{signature}\n").encode("utf-8")
    gz = gzip.compress(wizdb, compresslevel=9, mtime=0)

    # ------------------------------------------------------------ salida
    os.makedirs(args.out, exist_ok=True)
    outputs = {"threatdb.wizdb": wizdb, "threatdb.wizdb.gz": gz}
    for name, blob in outputs.items():
        tmp = os.path.join(args.out, name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, os.path.join(args.out, name))

    by_source, by_category = {}, {}
    for e in domains:
        by_source[e["source_id"]] = by_source.get(e["source_id"], 0) + 1
        by_category[e["category"]] = by_category.get(e["category"], 0) + 1
    intel_by_type = {}
    for e in intel:
        intel_by_type[e["type"]] = intel_by_type.get(e["type"], 0) + 1
    manifest = {
        "product": "WizShield ThreatDb",
        "format": 2,
        "version": version,
        "issued": issued.isoformat(),
        "expires": expires.isoformat(),
        "issued_epoch_day": epoch_day(issued),
        "expires_epoch_day": epoch_day(expires),
        "key_id": args.key_id,
        "key_epoch": args.key_epoch,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": {name: {"bytes": len(blob),
                         "sha256": hashlib.sha256(blob).hexdigest()}
                  for name, blob in sorted(outputs.items())},
        "counts": {
            "domains_total": len(domains),
            "domains_by_source": dict(sorted(by_source.items())),
            "domains_by_category": dict(sorted(by_category.items())),
            "domains_corroborated": dom_corroborated,
            "intel_total": len(intel),
            "intel_by_type": dict(sorted(intel_by_type.items())),
            "intel_corroborated": intel_corroborated,
            "curated_lines_kept": len(curated["kept"]),
        },
        "sources": [
            {"id": sid, "name": SOURCES[sid]["name"],
             "license": SOURCES[sid]["license"], "url": SOURCES[sid]["url"],
             "info_url": SOURCES[sid]["info_url"],
             "status": report["sources"][sid]["status"],
             "count": report["sources"][sid]["count"]}
            for sid in ("certpl", "feodo", "sslbl", "tranco")],
        "filters": report["filters"],
        "notes": notes,
    }
    manifest_path = os.path.join(args.out, "manifest.json")
    with open(manifest_path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2,
                  sort_keys=False)
        f.write("\n")
    os.replace(manifest_path + ".tmp", manifest_path)
    return manifest


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--curated",
                    default=os.path.join(here, "..", "manual",
                                         "threatdb-payload.txt"),
                    help="base curada propia (reglas/hash + fallback)")
    ap.add_argument("--out", default=os.path.join(here, "dist"),
                    help="directorio de salida")
    ap.add_argument("--key", default=os.environ.get(
        "WIZSHIELD_THREATDB_KEY"),
        help="ruta a la clave privada ECDSA P-256, o PEM/base64 DER "
             "por entorno WIZSHIELD_THREATDB_KEY (secret de CI); "
             "nunca en el repo")
    ap.add_argument("--key-id", default="wizshield-db-2026")
    ap.add_argument("--key-epoch", type=int, default=0)
    ap.add_argument("--sequence", type=int, default=1,
                    help="secuencia del día para version YYYY.MM.DD.N")
    ap.add_argument("--today", help="fecha de emisión YYYY-MM-DD "
                                    "(defecto: hoy UTC; para pruebas)")
    ap.add_argument("--offline-fixtures", metavar="DIR",
                    help="sin red: leer certpl.json/feodo.csv/sslbl.csv/"
                         "tranco.json de DIR")
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args(argv)
    if args.sequence < 1:
        print("ERROR: --sequence debe ser >= 1", file=sys.stderr)
        return 2
    try:
        manifest = build(args)
    except SourceError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 3
    except FileNotFoundError as e:
        print(f"ERROR: fichero no encontrado: {e.filename}",
              file=sys.stderr)
        return 3
    c = manifest["counts"]
    print(f"version {manifest['version']}  dominios {c['domains_total']} "
          f"{c['domains_by_source']}  intel {c['intel_total']} "
          f"{c['intel_by_type']}")
    for name, info in manifest["files"].items():
        print(f"{name}: {info['bytes']} bytes  sha256 {info['sha256']}")
    for note in manifest["notes"]:
        print(f"AVISO: {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
