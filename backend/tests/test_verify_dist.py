#!/usr/bin/env python3
"""Tests del verificador previo a publicar (sin red)."""
import base64
import datetime
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
sys.path.insert(0, BACKEND)
import pipeline  # noqa: E402
import verify_dist  # noqa: E402

TODAY = datetime.date(2026, 12, 18)


def make_key(tmp, name):
    ec = os.path.join(tmp, name + "-ec.pem")
    key = os.path.join(tmp, name + ".pem")
    pub = os.path.join(tmp, name + ".pub.pem")
    subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1",
                    "-noout", "-out", ec], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt",
                    "-in", ec, "-out", key],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "ec", "-in", key, "-pubout", "-out", pub],
                   check=True, capture_output=True)
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER"],
        check=True, capture_output=True).stdout
    return key, pub, base64.b64encode(der).decode("ascii")


class VerifyDistTest(unittest.TestCase):
    def build(self, tmp, curated_extra="", key=None, key_id="root-test",
              epoch=0):
        curated = os.path.join(tmp, "curated.txt")
        with open(curated, "w", encoding="utf-8") as f:
            f.write("# curada de prueba\n"
                    "source:wizshield-rules|Reglas propias|Propias\n"
                    + curated_extra)
        out = os.path.join(tmp, "dist")
        args = pipeline.argparse.Namespace(
            curated=curated, out=out, key=key, key_id=key_id,
            key_epoch=epoch, sequence=7, today=TODAY.isoformat(),
            offline_fixtures=FIXTURES, timeout=5)
        pipeline.build(args)
        return out

    def test_raiz_directa_ok_y_manipulada_rechazada(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, _, pub_b64 = make_key(tmp, "root")
            out = self.build(tmp, key=key)
            manifest = verify_dist.verify(
                out, min_domains=1, today=TODAY,
                root_key_id="root-test", root_public_key_b64=pub_b64)
            self.assertEqual(manifest["key_epoch"], 0)
            path = os.path.join(out, "threatdb.wizdb")
            with open(path, "r+b") as f:
                f.seek(100)
                original = f.read(1)
                f.seek(100)
                f.write(bytes([original[0] ^ 1]))
            with self.assertRaises(verify_dist.VerifyError):
                verify_dist.verify(
                    out, min_domains=1, today=TODAY,
                    root_key_id="root-test", root_public_key_b64=pub_b64)

    def test_clave_equivocada_no_publica(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, _, _ = make_key(tmp, "root")
            _, _, other_pub = make_key(tmp, "other")
            out = self.build(tmp, key=key)
            with self.assertRaises(verify_dist.VerifyError):
                verify_dist.verify(
                    out, min_domains=1, today=TODAY,
                    root_key_id="root-test", root_public_key_b64=other_pub)

    def test_transicion_a_sucesora_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root_key, _, root_pub = make_key(tmp, "root")
            new_key, new_pub_path, _ = make_key(tmp, "new")
            today_day = (TODAY - datetime.date(1970, 1, 1)).days
            transition_path = os.path.join(tmp, "transition.txt")
            script = os.path.join(BACKEND, "..", "manual",
                                  "make_key_transition.py")
            if not os.path.isfile(script):
                self.skipTest("make_key_transition.py no está en el paquete")
            subprocess.run(
                [sys.executable, script, "--old-key", root_key,
                 "--from-id", "root-test", "--to-id", "next-test",
                 "--epoch", "1", "--not-before", str(today_day - 1),
                 "--not-after", str(today_day + 1095),
                 "--new-public-key", new_pub_path,
                 "--out", transition_path],
                check=True, capture_output=True)
            with open(transition_path, encoding="utf-8") as f:
                transition = f.read()
            out = self.build(tmp, curated_extra=transition, key=new_key,
                             key_id="next-test", epoch=1)
            manifest = verify_dist.verify(
                out, min_domains=1, today=TODAY,
                root_key_id="root-test", root_public_key_b64=root_pub)
            self.assertEqual(manifest["key_id"], "next-test")
            self.assertEqual(manifest["key_epoch"], 1)


if __name__ == "__main__":
    unittest.main()
