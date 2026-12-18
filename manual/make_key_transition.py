#!/usr/bin/env python3
"""Genera una línea key-transition firmada por la clave anterior.

La clave sucesora solo se acepta si esta transición la firma la clave de
confianza anterior y la época sube. Uso:
  make_key_transition.py --old-key VIEJA.pem --from-id wizshield-db-2026 \
      --to-id wizshield-db-2027 --epoch 1 --not-before 20819 \
      --not-after 21915 --new-public-key NUEVA.pub.pem [--out linea.txt]

Las fechas son días epoch (días desde 1970-01-01), como en la base.
"""
import argparse
import base64
import subprocess
import sys
import tempfile
import os


def public_key_b64(path):
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8", "ignore").strip()
    if "BEGIN PUBLIC KEY" not in text:
        # Ya es DER en base64 en una línea.
        return "".join(text.split())
    proc = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", path, "-outform", "DER"],
        check=True, capture_output=True)
    return base64.b64encode(proc.stdout).decode("ascii")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--old-key", required=True)
    ap.add_argument("--from-id", required=True)
    ap.add_argument("--to-id", required=True)
    ap.add_argument("--epoch", required=True, type=int)
    ap.add_argument("--not-before", required=True, type=int)
    ap.add_argument("--not-after", required=True, type=int)
    ap.add_argument("--new-public-key", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    if args.epoch <= 0 or args.not_after < args.not_before:
        print("Época/ventana de vigencia no válidas", file=sys.stderr)
        return 2
    pub_b64 = public_key_b64(args.new_public_key)
    canonical = (
        "wizshield-threatdb-key-transition-v1\n"
        f"from={args.from_id}\n"
        f"to={args.to_id}\n"
        f"epoch={args.epoch}\n"
        f"not-before={args.not_before}\n"
        f"not-after={args.not_after}\n"
        f"public-key={pub_b64}\n"
    ).encode("utf-8")
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(canonical)
        tmp_path = tmp.name
    sig_path = tmp_path + ".sig"
    try:
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", args.old_key,
             "-out", sig_path, tmp_path],
            check=True)
        with open(sig_path, "rb") as f:
            signature = base64.b64encode(f.read()).decode("ascii")
    finally:
        for p in (tmp_path, sig_path):
            if os.path.exists(p):
                os.unlink(p)
    line = (f"key-transition:{args.from_id}|{args.to_id}|{args.epoch}|"
            f"{args.not_before}|{args.not_after}|{pub_b64}|{signature}")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(line + "\n")
        print(args.out)
    else:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
