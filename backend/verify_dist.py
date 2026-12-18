#!/usr/bin/env python3
"""Verifica una ThreatDb generada antes de publicarla.

Falla (exit != 0) si el manifest no corresponde a los assets, si el
checksum interno no coincide, si la firma ECDSA no verifica contra la
clave raíz fijada en la app (o contra una sucesora cuya transición
firme esa raíz), si la base está caducada o si el conteo de dominios
es anómalo. El workflow lo ejecuta antes de tocar la release: una
base inválida nunca sustituye a la última válida.
"""
import argparse
import base64
import datetime
import gzip
import hashlib
import json
import os
import subprocess
import sys
import tempfile

# Misma clave pública raíz fijada en ThreatDb.PUBLIC_KEY_B64 (Android).
ROOT_KEY_ID = "wizshield-db-2026"
ROOT_PUBLIC_KEY_B64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+kvyXJOUT9UsHns6SRMDEL+QrNpr"
    "LmWPNNEv9MwKpp2XCRQp6CJXiV92gNla/OtbA3X72U8YZuGGZ/qOL7maSg==")


class VerifyError(Exception):
    pass


def _verify_signature(payload, signature_b64, public_key_b64):
    try:
        der = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:
        raise VerifyError("clave pública o firma no es base64 válido")
    with tempfile.TemporaryDirectory(prefix="wizshield-verify-") as tmp:
        pub_der = os.path.join(tmp, "pub.der")
        pub_pem = os.path.join(tmp, "pub.pem")
        payload_path = os.path.join(tmp, "payload")
        sig_path = os.path.join(tmp, "sig")
        with open(pub_der, "wb") as f:
            f.write(der)
        with open(payload_path, "wb") as f:
            f.write(payload)
        with open(sig_path, "wb") as f:
            f.write(signature)
        conv = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER",
             "-in", pub_der, "-out", pub_pem],
            capture_output=True)
        if conv.returncode != 0:
            raise VerifyError("clave pública EC no válida")
        check = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pub_pem,
             "-signature", sig_path, payload_path],
            capture_output=True)
        if check.returncode != 0:
            raise VerifyError("firma ECDSA no verifica")


def _parse_meta(lines):
    for line in lines:
        if line.startswith("meta:"):
            fields = {}
            for part in line[5:].split("|"):
                key, sep, value = part.partition("=")
                if not sep or key in fields:
                    raise VerifyError("meta no válida")
                fields[key] = value
            return fields
    raise VerifyError("sin línea meta")


def verify(dist_dir, min_domains=50000, today=None,
           root_key_id=ROOT_KEY_ID, root_public_key_b64=ROOT_PUBLIC_KEY_B64):
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    with open(os.path.join(dist_dir, "manifest.json"),
              encoding="utf-8") as f:
        manifest = json.load(f)

    blobs = {}
    for name in ("threatdb.wizdb", "threatdb.wizdb.gz"):
        with open(os.path.join(dist_dir, name), "rb") as f:
            blobs[name] = f.read()
        info = manifest.get("files", {}).get(name, {})
        if info.get("bytes") != len(blobs[name]):
            raise VerifyError(f"{name}: tamaño no coincide con manifest")
        if info.get("sha256") != hashlib.sha256(blobs[name]).hexdigest():
            raise VerifyError(f"{name}: SHA-256 no coincide con manifest")
    try:
        raw_from_gz = gzip.decompress(blobs["threatdb.wizdb.gz"])
    except Exception:
        raise VerifyError("threatdb.wizdb.gz no descomprime")
    if raw_from_gz != blobs["threatdb.wizdb"]:
        raise VerifyError("el .gz no reproduce el .wizdb")

    certpl = [s for s in manifest.get("sources", [])
              if s.get("id") == "certpl"]
    if not certpl or certpl[0].get("status") != "ok":
        raise VerifyError("CERT.PL no está ok: no publicar")
    domains_total = manifest.get("counts", {}).get("domains_total", 0)
    if domains_total < min_domains:
        raise VerifyError(
            f"conteo de dominios anómalo: {domains_total} < {min_domains}")

    text = blobs["threatdb.wizdb"].decode("utf-8")
    lines = text.splitlines()
    if len(lines) < 3 or not lines[-2].startswith("checksum:") \
            or not lines[-1].startswith("signature:"):
        raise VerifyError("faltan checksum/firma finales")
    payload = ("\n".join(lines[:-2]) + "\n").encode("utf-8")
    if lines[-2][len("checksum:"):] != hashlib.sha256(payload).hexdigest():
        raise VerifyError("checksum interno no coincide")

    meta = _parse_meta(lines)
    try:
        issued = int(meta["issued"])
        expires = int(meta["expires"])
        key_epoch = int(meta["key-epoch"])
    except Exception:
        raise VerifyError("meta incompleta")
    key_id = meta.get("key-id", "")
    today_day = (today - datetime.date(1970, 1, 1)).days
    if meta.get("format") != "2" or issued > today_day + 1 \
            or expires < today_day or expires - issued > 366:
        raise VerifyError("vigencia de la base no válida")
    if manifest.get("key_id") != key_id \
            or manifest.get("key_epoch") != key_epoch:
        raise VerifyError("manifest y meta discrepan en clave/época")
    versions = [ln[len("version:"):] for ln in lines
                if ln.startswith("version:")]
    if versions != [manifest.get("version")]:
        raise VerifyError("manifest y payload discrepan en versión")

    # Conteo real de dominios en el payload, no solo el declarado.
    counted = 0
    for line in lines:
        if line.startswith("dom:"):
            parts = line.split("|", 2)
            if len(parts) != 3:
                raise VerifyError("línea dom: no válida")
            counted += len([d for d in parts[2].split(",") if d])
    if counted != domains_total:
        raise VerifyError(
            f"dominios en payload ({counted}) != manifest ({domains_total})")

    sig_parts = lines[-1][len("signature:"):].split("|")
    if len(sig_parts) != 3 or sig_parts[0] != key_id \
            or int(sig_parts[1]) != key_epoch:
        raise VerifyError("la firma no declara la clave/época de meta")

    if key_id == root_key_id and key_epoch == 0:
        signer_public_b64 = root_public_key_b64
    else:
        transitions = []
        for line in lines:
            if line.startswith("key-transition:"):
                f = line[len("key-transition:"):].split("|")
                if len(f) == 7 and f[1] == key_id:
                    transitions.append(f)
        if len(transitions) != 1:
            raise VerifyError("sin transición única a la clave firmante")
        f = transitions[0]
        if f[0] != root_key_id or int(f[2]) != key_epoch or key_epoch <= 0:
            raise VerifyError("transición no parte de la raíz o no sube época")
        not_before, not_after = int(f[3]), int(f[4])
        if not_before > issued or issued > not_after \
                or not_after - not_before > 5 * 366:
            raise VerifyError("clave sucesora fuera de ventana")
        canonical = (
            "wizshield-threatdb-key-transition-v1\n"
            f"from={f[0]}\nto={f[1]}\nepoch={f[2]}\n"
            f"not-before={f[3]}\nnot-after={f[4]}\n"
            f"public-key={f[5]}\n").encode("utf-8")
        _verify_signature(canonical, f[6], root_public_key_b64)
        signer_public_b64 = f[5]

    _verify_signature(payload, sig_parts[2], signer_public_b64)
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dist", nargs="?", default="backend/dist")
    ap.add_argument("--min-domains", type=int, default=50000)
    args = ap.parse_args(argv)
    try:
        manifest = verify(args.dist, min_domains=args.min_domains)
    except (VerifyError, OSError, ValueError, KeyError) as e:
        print(f"ERROR verificación: {e}", file=sys.stderr)
        return 3
    print("Verificación OK:", manifest["version"],
          manifest["counts"]["domains_total"], "dominios, clave",
          manifest["key_id"], "época", manifest["key_epoch"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
