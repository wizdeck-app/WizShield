#!/usr/bin/env python3
"""Guarda de versionado estrictamente monotónico para la ThreatDb.

La versión pública tiene formato ``YYYY.MM.DD.N`` donde N era la hora UTC
(HHMM) de la ejecución. Una ejecución manual repetida o un cron retrasado
podían generar una versión igual o inferior a la ya publicada, que el
anti-rollback de Android rechazaría (y sobrescribiría la release válida).

Este módulo consulta el manifest público vigente de ``threatdb-latest`` y
calcula la secuencia N a usar hoy garantizando que la versión resultante
es estrictamente mayor que la publicada. Ante cualquier duda (manifest
ausente, ilegible, mal formado o fallo de red) falla de forma cerrada:
sale con código != 0 y el workflow no publica nada.

Uso en el workflow:
    SEQ=$(python3 backend/version_guard.py --candidate-seq "$CANDIDATE")
"""

import argparse
import datetime
import json
import re
import sys
import urllib.error
import urllib.request

MANIFEST_URL = (
    "https://github.com/wizdeck-app/WizShield/releases/download/"
    "threatdb-latest/manifest.json"
)

_VERSION_RE = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})\.(\d+)$")


class VersionGuardError(Exception):
    """Error que debe abortar la publicación (fallo cerrado)."""


def parse_version(text):
    """Devuelve (date, n) de una versión YYYY.MM.DD.N o lanza error."""
    if not isinstance(text, str):
        raise VersionGuardError(f"versión no es texto: {type(text).__name__}")
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise VersionGuardError(f"versión con formato inválido: {text!r}")
    year, month, day, n = (int(g) for g in m.groups())
    try:
        fecha = datetime.date(year, month, day)
    except ValueError as exc:
        raise VersionGuardError(f"fecha de versión inválida: {text!r}") from exc
    if n < 1:
        raise VersionGuardError(f"secuencia de versión inválida: {text!r}")
    return fecha, n


def format_version(fecha, n):
    return f"{fecha:%Y.%m.%d}.{n}"


def compute_sequence(previous_version, today, candidate_seq):
    """Secuencia N de hoy estrictamente mayor que la versión publicada.

    - Día nuevo respecto a la publicada: basta la candidata (>= 1).
    - Mismo día: max(candidata, N_publicada + 1); cubre la ejecución
      manual repetida y el cron retrasado/desordenado.
    - Publicada con fecha futura (reloj desajustado): fallo cerrado.
    """
    if candidate_seq < 1:
        raise VersionGuardError("la secuencia candidata debe ser >= 1")
    prev_fecha, prev_n = parse_version(previous_version)
    if prev_fecha > today:
        raise VersionGuardError(
            f"la versión publicada {previous_version} es futura respecto a "
            f"hoy ({today.isoformat()}); no se publica"
        )
    if prev_fecha == today:
        seq = max(candidate_seq, prev_n + 1)
    else:
        seq = candidate_seq
    nueva = format_version(today, seq)
    if parse_version(nueva) <= (prev_fecha, prev_n):
        raise VersionGuardError(
            f"la versión calculada {nueva} no supera a la publicada "
            f"{previous_version}; no se publica"
        )
    return seq


def version_from_manifest(raw):
    """Extrae y valida 'version' de los bytes del manifest público."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VersionGuardError("manifest público ilegible (JSON inválido)") from exc
    if not isinstance(data, dict) or "version" not in data:
        raise VersionGuardError("manifest público sin campo 'version'")
    version = data["version"]
    parse_version(version)  # valida formato y fecha; lanza si es inválida
    return version


def fetch_published_version(url=MANIFEST_URL, timeout=30, opener=None):
    """Descarga el manifest público; cualquier fallo es fallo cerrado."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "wizshield-version-guard"}
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            raw = response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise VersionGuardError(
            f"no se pudo consultar el manifest público vigente: {exc}"
        ) from exc
    if not raw:
        raise VersionGuardError("manifest público vacío")
    return version_from_manifest(raw)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate-seq", type=int, required=True,
                    help="secuencia candidata de hoy (HHMM UTC)")
    ap.add_argument("--manifest-url", default=MANIFEST_URL)
    ap.add_argument("--today", default=None,
                    help="fecha YYYY-MM-DD (solo para pruebas)")
    args = ap.parse_args(argv)

    if args.today:
        try:
            today = datetime.date.fromisoformat(args.today)
        except ValueError:
            print(f"ERROR: --today inválido: {args.today!r}", file=sys.stderr)
            return 2
    else:
        today = datetime.datetime.now(datetime.timezone.utc).date()

    try:
        published = fetch_published_version(args.manifest_url)
        seq = compute_sequence(published, today, args.candidate_seq)
    except VersionGuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(seq)
    return 0


if __name__ == "__main__":
    sys.exit(main())
