#!/usr/bin/env python3
"""Tests del pipeline ThreatDb (solo stdlib, sin red).

Ejecutar:  python3 -m unittest discover -s backend/tests -v
       o:  python3 backend/tests/test_pipeline.py
"""
import base64
import datetime
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zlib
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
sys.path.insert(0, BACKEND)
import pipeline  # noqa: E402

TODAY = datetime.date(2026, 12, 18)

CURATED = """\
# base curada de prueba
version:2026.12.18.4
source:wizshield-rules|Reglas propias WizShield|Propias
source:eicar|Archivo de prueba EICAR|Solo prueba
source:feodo|abuse.ch Feodo Tracker|CC0
hash:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f|Archivo de prueba EICAR|100
rule:banker|30|ANY|Patrón de prueba|cadena-de-prueba
intel:ip|91.198.174.99|abuse.ch-feodo-tracker|CC0-1.0|{feodo_exp}|90
intel:cert-sha1|{sha1}|abuse.ch-sslbl|CC0-1.0|{sslbl_exp}|85
"""

CURATED_WITH_DOMAINS = CURATED + """\
domsrc:certpl|phishing|85|0|CERT Polska Warning List|Uso libre
dom:certpl|{dom_exp}|anterior.example-phish.com
"""


def epoch(d):
    return (d - datetime.date(1970, 1, 1)).days


def curated_text(template=CURATED):
    return template.format(
        feodo_exp=epoch(TODAY + datetime.timedelta(days=10)),
        sslbl_exp=epoch(TODAY + datetime.timedelta(days=10)),
        dom_exp=epoch(TODAY + datetime.timedelta(days=30)),
        sha1="c" * 40)


class ParsersTest(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(FIXTURES, name), "rb") as f:
            return f.read()

    def test_certpl_activos_caducidad_y_dedupe(self):
        entries, stats = pipeline.parse_certpl(
            self.read("certpl.json"), TODAY)
        domains = {e["domain"]: e for e in entries}
        self.assertEqual(stats["deleted"], 1)
        self.assertEqual(stats["expired"], 1)
        self.assertEqual(stats["duplicates"], 1)
        self.assertGreaterEqual(stats["invalid"], 2)  # bad_domain + IP
        self.assertNotIn("borrado.example-phish.com", domains)
        self.assertNotIn("caducado.example-phish.com", domains)
        # Duplicado: manda la inserción más reciente (12-12 + 183 días).
        self.assertEqual(
            domains["phishing-banco.example-phish.com"]["expires"],
            datetime.date(2026, 12, 12) + datetime.timedelta(days=183))
        # IDNA: el dominio con ñ sale en punycode.
        self.assertTrue(any(d.startswith("xn--") for d in domains))

    def test_certpl_vacio_es_fallo(self):
        with self.assertRaises(pipeline.SourceError):
            pipeline.parse_certpl(b"[]", TODAY)

    def test_feodo_solo_online_y_caducidad(self):
        entries, stats = pipeline.parse_feodo(self.read("feodo.csv"), TODAY)
        self.assertEqual([e["value"] for e in entries], ["91.198.174.2"])
        self.assertEqual(stats["offline"], 1)
        self.assertEqual(stats["expired"], 1)
        self.assertEqual(stats["invalid"], 1)  # IP privada
        self.assertEqual(entries[0]["confidence"], 90)
        self.assertEqual(entries[0]["expires"],
                         datetime.date(2026, 12, 18)
                         + datetime.timedelta(days=30))

    def test_sslbl_dedupe_y_validez(self):
        entries, stats = pipeline.parse_sslbl(self.read("sslbl.csv"), TODAY)
        self.assertEqual(len(entries), 2)
        self.assertEqual(stats["duplicates"], 1)
        self.assertEqual(stats["invalid"], 1)
        self.assertEqual(entries[0]["expires"],
                         TODAY + datetime.timedelta(days=90))
        self.assertEqual(entries[0]["confidence"], 85)

    def test_tranco(self):
        tranco = pipeline.parse_tranco(self.read("tranco.json"))
        self.assertEqual(tranco, {"google.com", "ejemplo-popular.com"})

    def test_decode_body_gzip_y_deflate(self):
        raw = b'[{"DomainAddress": "evil.example.com"}]'
        self.assertEqual(pipeline.decode_body(
            gzip.compress(raw), "gzip", 1024, "certpl"), raw)
        self.assertEqual(pipeline.decode_body(
            zlib.compress(raw), "deflate", 1024, "certpl"), raw)
        self.assertEqual(pipeline.decode_body(raw, None, 1024, "x"), raw)
        with self.assertRaises(pipeline.SourceError):
            pipeline.decode_body(gzip.compress(raw), "gzip", 4, "certpl")
        with self.assertRaises(pipeline.SourceError):
            pipeline.decode_body(b"basura", "gzip", 1024, "certpl")

    def test_normalize_domain(self):
        self.assertEqual(pipeline.normalize_domain("*.Evil.COM."),
                         "evil.com")
        self.assertIsNone(pipeline.normalize_domain("192.168.1.1"))
        self.assertIsNone(pipeline.normalize_domain("sin-punto"))
        self.assertIsNone(pipeline.normalize_domain("algo.local"))
        self.assertIsNone(pipeline.normalize_domain("-mal.com"))
        self.assertIsNone(pipeline.normalize_domain("con_underscore.com"))


class ClassificationTest(unittest.TestCase):
    def setUp(self):
        self.tranco = {"google.com", "ejemplo-popular.com"}

    def test_filtro_tranco_y_legitimos(self):
        self.assertEqual(pipeline.classify_domain("google.com",
                                                  self.tranco), "tranco")
        # Host bajo padre popular: exacto, no descarte (phishing real
        # en plataformas compartidas no debe perderse).
        self.assertEqual(pipeline.classify_domain(
            "login.ejemplo-popular.com", self.tranco), "exact")
        self.assertEqual(pipeline.classify_domain("paypal.com", set()),
                         "legit")
        self.assertEqual(pipeline.classify_domain(
            "secure.paypal.com", set()), "exact")

    def test_alojamiento_compartido_exact_only(self):
        self.assertEqual(pipeline.classify_domain(
            "estafa.evil-host.github.io", self.tranco), "exact")
        self.assertEqual(pipeline.classify_domain("github.io",
                                                  self.tranco),
                         "shared-suffix")
        # Un host compartido que es popular no se bloquea ni exacto.
        self.assertEqual(pipeline.classify_domain(
            "google.com", self.tranco), "tranco")

    def test_bloqueo_normal(self):
        self.assertEqual(pipeline.classify_domain(
            "phishing-banco.example-phish.com", self.tranco), "block")


class MergeTest(unittest.TestCase):
    def dom(self, domain, source, confidence, exact=False):
        return {"domain": domain, "source_id": source,
                "category": "phishing", "confidence": confidence,
                "exact_only": exact, "name": source, "license": "CC0",
                "expires": TODAY + datetime.timedelta(days=30)}

    def test_dedupe_gana_mayor_confianza(self):
        merged, corro = pipeline.merge_domains([
            self.dom("evil.example.com", "a", 70),
            self.dom("evil.example.com", "a", 70)])
        self.assertEqual(len(merged), 1)
        self.assertEqual(corro, 0)

    def test_corroboracion_sube_confianza_con_tope(self):
        merged, corro = pipeline.merge_domains([
            self.dom("evil.example.com", "a", 90),
            self.dom("evil.example.com", "b", 80)])
        self.assertEqual(corro, 1)
        self.assertEqual(merged[0]["confidence"], 95)
        self.assertEqual(merged[0]["source_id"], "a-corro")
        merged, _ = pipeline.merge_domains([
            self.dom("evil.example.com", "a", 98),
            self.dom("evil.example.com", "b", 97),
            self.dom("evil.example.com", "c", 96)])
        self.assertEqual(merged[0]["confidence"], 99)

    def test_merge_intel(self):
        base = {"type": "ip", "value": "91.198.174.2", "license": "CC0",
                "expires": TODAY, "confidence": 90,
                "source": "abuse.ch-feodo-tracker"}
        other = dict(base, source="otra-fuente", confidence=80)
        merged, corro = pipeline.merge_intel([base, other, dict(base)])
        self.assertEqual(len(merged), 1)
        self.assertEqual(corro, 1)
        self.assertEqual(merged[0]["confidence"], 95)

    def test_dom_lines_troceadas_y_ordenadas(self):
        domains = [self.dom(f"d{i:05d}.example-phish.com", "certpl", 90)
                   for i in range(2000)]
        lines, _ = pipeline.dom_lines(domains)
        self.assertTrue(lines[0].startswith("domsrc:certpl|phishing|90|0|"))
        for line in lines:
            self.assertLessEqual(len(line), 8000)
        emitted = []
        for line in lines[1:]:
            emitted.extend(line.split("|", 2)[2].split(","))
        self.assertEqual(emitted, sorted(emitted))
        self.assertEqual(len(emitted), 2000)


class EndToEndTest(unittest.TestCase):
    """Pipeline completo con fixtures, clave efímera y verificación
    de firma con openssl (la misma que hace la app con ECDSA P-256)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wizshield-test-")
        cls.key = os.path.join(cls.tmp, "key.pem")
        cls.pub = os.path.join(cls.tmp, "pub.pem")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1",
                        "-genkey", "-noout", "-out", cls.key],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "ec", "-in", cls.key, "-pubout",
                        "-out", cls.pub], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_pipeline(self, fixtures_dir, curated=CURATED, extra=()):
        work = tempfile.mkdtemp(dir=self.tmp)
        curated_path = os.path.join(work, "curated.txt")
        with open(curated_path, "w", encoding="utf-8") as f:
            f.write(curated_text(curated))
        out = os.path.join(work, "dist")
        proc = subprocess.run(
            [sys.executable, os.path.join(BACKEND, "pipeline.py"),
             "--curated", curated_path, "--out", out,
             "--key", self.key, "--today", TODAY.isoformat(),
             "--sequence", "7", "--offline-fixtures", fixtures_dir,
             *extra],
            capture_output=True, text=True)
        return proc, out

    def test_pipeline_completo_firma_y_manifest(self):
        proc, out = self.run_pipeline(FIXTURES)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "threatdb.wizdb"), "rb") as f:
            wizdb = f.read()
        text = wizdb.decode("utf-8")
        lines = text.splitlines()
        self.assertIn("version:2026.12.18.7", lines)
        meta = [ln for ln in lines if ln.startswith("meta:")][0]
        self.assertIn(f"issued={epoch(TODAY)}", meta)
        self.assertIn(
            f"expires={epoch(TODAY + datetime.timedelta(days=14))}", meta)
        self.assertIn("key-id=wizshield-db-2026", meta)
        # Reglas/hash propios conservados; intel CC0 sustituido.
        self.assertTrue(any(ln.startswith("rule:banker|") for ln in lines))
        self.assertTrue(any(ln.startswith("hash:275a") for ln in lines))
        self.assertIn("intel:ip|91.198.174.2|abuse.ch-feodo-tracker|"
                      "CC0-1.0|{}|90".format(
                          epoch(datetime.date(2027, 1, 17))), lines)
        self.assertNotIn("91.198.174.99", text)  # intel anterior fuera
        # Dominios: bloqueo normal + exacto compartido, sin FP.
        self.assertTrue(any(ln.startswith("domsrc:certpl|phishing|85|0|")
                            for ln in lines))
        self.assertTrue(any(ln.startswith(
            "domsrc:certpl-exact|phishing|75|1|") for ln in lines))
        dom_text = "\n".join(ln for ln in lines if ln.startswith("dom:"))
        self.assertIn("phishing-banco.example-phish.com", dom_text)
        self.assertIn("estafa-banco.evil-host.github.io", dom_text)
        for fp in ("google.com", "paypal.com",
                   "borrado.example-phish.com",
                   "caducado.example-phish.com"):
            self.assertNotIn(fp, dom_text)
        # login.ejemplo-popular.com va como exacto, no se descarta.
        self.assertIn("login.ejemplo-popular.com", dom_text)
        for ln in lines:
            self.assertLessEqual(len(ln), 8000)
        # Checksum y firma verificables.
        payload = ("\n".join(lines[:-2]) + "\n").encode("utf-8")
        self.assertEqual(lines[-2], "checksum:"
                         + hashlib.sha256(payload).hexdigest())
        sig_line = lines[-1]
        self.assertTrue(sig_line.startswith(
            "signature:wizshield-db-2026|0|"))
        sig = base64.b64decode(sig_line.split("|", 2)[2])
        payload_path = os.path.join(self.tmp, "payload.bin")
        sig_path = os.path.join(self.tmp, "payload.sig")
        with open(payload_path, "wb") as f:
            f.write(payload)
        with open(sig_path, "wb") as f:
            f.write(sig)
        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", self.pub,
             "-signature", sig_path, payload_path],
            capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn("Verified OK", verify.stdout)
        # gz = mismo contenido, determinista.
        with open(os.path.join(out, "threatdb.wizdb.gz"), "rb") as f:
            gz = f.read()
        self.assertEqual(gzip.decompress(gz), wizdb)
        # Manifest coherente y sin dominios.
        with open(os.path.join(out, "manifest.json"),
                  encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["version"], "2026.12.18.7")
        self.assertEqual(manifest["files"]["threatdb.wizdb"]["bytes"],
                         len(wizdb))
        self.assertEqual(manifest["files"]["threatdb.wizdb"]["sha256"],
                         hashlib.sha256(wizdb).hexdigest())
        self.assertEqual(manifest["files"]["threatdb.wizdb.gz"]["sha256"],
                         hashlib.sha256(gz).hexdigest())
        self.assertEqual(manifest["counts"]["domains_total"], 4)
        self.assertEqual(manifest["counts"]["intel_by_type"],
                         {"cert-sha1": 2, "ip": 1})
        statuses = {s["id"]: s["status"] for s in manifest["sources"]}
        self.assertEqual(statuses, {"certpl": "ok", "feodo": "ok",
                                    "sslbl": "ok", "tranco": "ok"})
        self.assertNotIn("example-phish", json.dumps(manifest))

    def test_determinista(self):
        _, out1 = self.run_pipeline(FIXTURES)
        _, out2 = self.run_pipeline(FIXTURES)
        for name in ("threatdb.wizdb.gz",):
            with open(os.path.join(out1, name), "rb") as f:
                a = f.read()
            with open(os.path.join(out2, name), "rb") as f:
                b = f.read()
            # La firma ECDSA es aleatoria: el payload sí es idéntico.
            payload_a = gzip.decompress(a).rsplit(b"signature:", 1)[0]
            payload_b = gzip.decompress(b).rsplit(b"signature:", 1)[0]
            self.assertEqual(payload_a, payload_b)

    def copy_fixtures(self, omit=()):
        dest = tempfile.mkdtemp(dir=self.tmp)
        for name in os.listdir(FIXTURES):
            if name not in omit:
                shutil.copy(os.path.join(FIXTURES, name),
                            os.path.join(dest, name))
        return dest

    def test_fallo_feodo_usa_fallback_curado(self):
        fixtures = self.copy_fixtures(omit={"feodo.csv"})
        proc, out = self.run_pipeline(fixtures)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "threatdb.wizdb"),
                  encoding="utf-8") as f:
            text = f.read()
        self.assertIn("intel:ip|91.198.174.99|", text)  # anterior
        with open(os.path.join(out, "manifest.json"),
                  encoding="utf-8") as f:
            manifest = json.load(f)
        statuses = {s["id"]: s["status"] for s in manifest["sources"]}
        self.assertEqual(statuses["feodo"], "fallback")
        self.assertTrue(manifest["notes"])

    def test_fallo_tranco_sigue_sin_el(self):
        fixtures = self.copy_fixtures(omit={"tranco.json"})
        proc, out = self.run_pipeline(fixtures)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "manifest.json"),
                  encoding="utf-8") as f:
            manifest = json.load(f)
        statuses = {s["id"]: s["status"] for s in manifest["sources"]}
        self.assertEqual(statuses["tranco"], "unavailable")

    def test_fallo_certpl_sin_anterior_aborta(self):
        fixtures = self.copy_fixtures(omit={"certpl.json"})
        proc, out = self.run_pipeline(fixtures)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(
            os.path.join(out, "threatdb.wizdb.gz")))

    def test_fallo_certpl_con_anterior_usa_fallback(self):
        fixtures = self.copy_fixtures(omit={"certpl.json"})
        proc, out = self.run_pipeline(fixtures,
                                      curated=CURATED_WITH_DOMAINS)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "threatdb.wizdb"),
                  encoding="utf-8") as f:
            text = f.read()
        self.assertIn("anterior.example-phish.com", text)
        with open(os.path.join(out, "manifest.json"),
                  encoding="utf-8") as f:
            manifest = json.load(f)
        statuses = {s["id"]: s["status"] for s in manifest["sources"]}
        self.assertEqual(statuses["certpl"], "fallback")

    def test_sin_clave_no_publica(self):
        work = tempfile.mkdtemp(dir=self.tmp)
        curated_path = os.path.join(work, "curated.txt")
        with open(curated_path, "w", encoding="utf-8") as f:
            f.write(curated_text())
        env = dict(os.environ)
        env.pop("WIZSHIELD_THREATDB_KEY", None)
        proc = subprocess.run(
            [sys.executable, os.path.join(BACKEND, "pipeline.py"),
             "--curated", curated_path, "--out", os.path.join(work, "d"),
             "--today", TODAY.isoformat(),
             "--offline-fixtures", FIXTURES],
            capture_output=True, text=True, env=env)
        self.assertNotEqual(proc.returncode, 0)

    def _verify_sig(self, payload, sig_b64):
        payload_path = os.path.join(self.tmp, "sign-check.bin")
        sig_path = os.path.join(self.tmp, "sign-check.sig")
        with open(payload_path, "wb") as f:
            f.write(payload)
        with open(sig_path, "wb") as f:
            f.write(base64.b64decode(sig_b64))
        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", self.pub,
             "-signature", sig_path, payload_path],
            capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0,
                         verify.stdout + verify.stderr)

    def test_clave_secret_formatos(self):
        # El secret de CI puede llegar como PEM completo o como base64
        # DER sin cabecera (PKCS#8 o SEC1); todos deben firmar igual.
        payload = b"payload de prueba wizshield"
        with open(self.key, encoding="utf-8") as f:
            sec1_pem = f.read()
        pkcs8 = subprocess.run(
            ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", self.key],
            check=True, capture_output=True, text=True).stdout

        def body(pem):
            return "".join(ln.strip() for ln in pem.splitlines()
                           if ln and not ln.startswith("-----"))

        for value in (sec1_pem, pkcs8, body(sec1_pem), body(pkcs8),
                      base64.b64encode(pkcs8.encode()).decode()):
            self._verify_sig(payload,
                             pipeline.sign_payload(payload, value))

    def test_clave_publica_o_basura_no_firma_ni_se_imprime(self):
        pub_der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", self.pub,
             "-outform", "DER"],
            check=True, capture_output=True).stdout
        for value in (base64.b64encode(pub_der).decode(),
                      "esto-no-es-una-clave", ""):
            with self.assertRaises(pipeline.SourceError) as ctx:
                pipeline.sign_payload(b"payload", value)
            if value:
                self.assertNotIn(value, str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
