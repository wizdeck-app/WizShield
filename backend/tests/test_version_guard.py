import datetime
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.version_guard import (
    VersionGuardError,
    compute_sequence,
    fetch_published_version,
    format_version,
    main,
    parse_version,
    version_from_manifest,
)

HOY = datetime.date(2026, 12, 19)


class ComputeSequenceTest(unittest.TestCase):
    def test_ejecucion_normal(self):
        # Publicada ayer, candidata HHMM de hoy: se usa la candidata.
        self.assertEqual(compute_sequence("2026.12.18.2142", HOY, 617), 617)

    def test_manual_repetida_mismo_dia(self):
        # Ya se publicó hoy con la misma secuencia candidata: +1.
        self.assertEqual(compute_sequence("2026.12.19.617", HOY, 617), 618)

    def test_ejecucion_retrasada(self):
        # El cron de las 06:17 corre tras una manual de las 21:42 del
        # mismo día: la secuencia salta por encima de la publicada.
        self.assertEqual(compute_sequence("2026.12.19.2142", HOY, 617), 2143)

    def test_cambio_de_dia(self):
        # Publicada el 31 a las 23:59; hoy es día 1: cualquier N >= 1
        # ya es mayor por la fecha.
        self.assertEqual(
            compute_sequence("2026.12.31.2359", datetime.date(2027, 1, 1), 17),
            17,
        )

    def test_anterior_superior_a_la_calculada(self):
        self.assertEqual(compute_sequence("2026.12.19.9999", HOY, 17), 10000)

    def test_publicada_futura_falla_cerrado(self):
        with self.assertRaises(VersionGuardError):
            compute_sequence("2026.12.20.17", HOY, 2359)

    def test_candidata_invalida_falla_cerrado(self):
        with self.assertRaises(VersionGuardError):
            compute_sequence("2026.12.18.2142", HOY, 0)

    def test_nunca_igual_ni_inferior(self):
        for prev_n in (1, 17, 617, 2142, 2359, 9999):
            for candidata in (1, 17, 617, 2142, 2359):
                seq = compute_sequence(f"2026.12.19.{prev_n}", HOY, candidata)
                nueva = parse_version(format_version(HOY, seq))
                self.assertGreater(nueva, (HOY, prev_n))


class ParseVersionTest(unittest.TestCase):
    def test_formatos_invalidos(self):
        for texto in ("", "2026.12.19", "2026-12-19.1", "v2026.12.19.1",
                      "2026.13.19.1", "2026.12.19.0", "2026.12.19.x",
                      None, 20261219):
            with self.assertRaises(VersionGuardError, msg=repr(texto)):
                parse_version(texto)


class ManifestTest(unittest.TestCase):
    def test_manifest_valido(self):
        raw = json.dumps({"version": "2026.12.18.2142"}).encode()
        self.assertEqual(version_from_manifest(raw), "2026.12.18.2142")

    def test_manifest_ausente_o_mal_formado(self):
        for raw in (b"", b"no es json", b"{}", b'{"version": 3}',
                    b'{"version": "ayer"}', b"[1, 2]"):
            with self.assertRaises(VersionGuardError, msg=repr(raw)):
                version_from_manifest(raw)


class FetchTest(unittest.TestCase):
    def test_descarga_ok(self):
        cuerpo = json.dumps({"version": "2026.12.18.2142"}).encode()
        opener = mock.Mock(return_value=io.BytesIO(cuerpo))
        self.assertEqual(
            fetch_published_version("https://example.invalid/m.json",
                                    opener=opener),
            "2026.12.18.2142",
        )

    def test_fallo_de_consulta_github_falla_cerrado(self):
        opener = mock.Mock(
            side_effect=urllib.error.URLError("sin red"))
        with self.assertRaises(VersionGuardError):
            fetch_published_version("https://example.invalid/m.json",
                                    opener=opener)

    def test_http_404_falla_cerrado(self):
        opener = mock.Mock(side_effect=urllib.error.HTTPError(
            "https://example.invalid/m.json", 404, "Not Found", None, None))
        with self.assertRaises(VersionGuardError):
            fetch_published_version("https://example.invalid/m.json",
                                    opener=opener)

    def test_respuesta_vacia_falla_cerrado(self):
        opener = mock.Mock(return_value=io.BytesIO(b""))
        with self.assertRaises(VersionGuardError):
            fetch_published_version("https://example.invalid/m.json",
                                    opener=opener)


class MainTest(unittest.TestCase):
    def test_main_ok_imprime_solo_la_secuencia(self):
        with mock.patch("backend.version_guard.fetch_published_version",
                        return_value="2026.12.19.617"), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            codigo = main(["--candidate-seq", "617",
                           "--today", "2026-12-19"])
        self.assertEqual(codigo, 0)
        self.assertEqual(out.getvalue().strip(), "618")

    def test_main_fallo_cerrado_no_imprime_secuencia(self):
        with mock.patch(
                "backend.version_guard.fetch_published_version",
                side_effect=VersionGuardError("sin manifest")), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            codigo = main(["--candidate-seq", "617",
                           "--today", "2026-12-19"])
        self.assertNotEqual(codigo, 0)
        self.assertEqual(out.getvalue().strip(), "")


if __name__ == "__main__":
    unittest.main()
