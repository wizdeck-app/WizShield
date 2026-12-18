#!/usr/bin/env python3
"""Tests del watchdog interno (sin red, sin secrets)."""
import datetime
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import watchdog  # noqa: E402

NOW = datetime.datetime(2026, 12, 19, 12, 0, tzinfo=datetime.timezone.utc)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def manifest(age_hours, **extra):
    base = {"version": "2026.12.19.617",
            "generated_at": iso(NOW - datetime.timedelta(hours=age_hours)),
            "expires": "2027-01-02"}
    base.update(extra)
    return base


def run(event="schedule", conclusion="success", age_hours=1,
        status="completed"):
    return {"event": event, "conclusion": conclusion, "status": status,
            "run_started_at": iso(NOW - datetime.timedelta(hours=age_hours))}


class ManifestTest(unittest.TestCase):
    def test_fresco_ok(self):
        alerts, warnings, info = watchdog.evaluate_manifest(manifest(5), NOW)
        self.assertEqual(alerts, [])
        self.assertEqual(warnings, [])
        self.assertEqual(info["version"], "2026.12.19.617")

    def test_24h_mas_un_minuto_alerta(self):
        alerts, _, _ = watchdog.evaluate_manifest(manifest(24 + 1 / 60), NOW)
        self.assertEqual(len(alerts), 1)
        self.assertIn("sin actualizarse", alerts[0])

    def test_escalado_72h(self):
        alerts, _, _ = watchdog.evaluate_manifest(manifest(80), NOW)
        self.assertIn("ESCALADO", alerts[0])

    def test_sin_generated_at_alerta(self):
        bad = manifest(1)
        del bad["generated_at"]
        alerts, _, _ = watchdog.evaluate_manifest(bad, NOW)
        self.assertEqual(len(alerts), 1)

    def test_manifest_ausente_o_no_dict(self):
        for value in (None, [], "x"):
            alerts, _, _ = watchdog.evaluate_manifest(value, NOW)
            self.assertTrue(alerts)

    def test_futuro_no_alerta_pero_avisa(self):
        alerts, warnings, _ = watchdog.evaluate_manifest(manifest(-3), NOW)
        self.assertEqual(alerts, [])
        self.assertEqual(len(warnings), 1)

    def test_caducada_alerta_aunque_fresca(self):
        alerts, _, _ = watchdog.evaluate_manifest(
            manifest(1, expires="2026-12-18"), NOW)
        self.assertTrue(any("caducó" in a for a in alerts))


class WorkflowTest(unittest.TestCase):
    def test_activo_y_cron_reciente_ok(self):
        alerts, info = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [run(age_hours=2), run(age_hours=8)]}, NOW)
        self.assertEqual(alerts, [])
        self.assertEqual(info["workflow_state"], "active")

    def test_desactivado_por_inactividad(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "disabled_inactivity"},
            {"workflow_runs": [run(age_hours=2)]}, NOW)
        self.assertTrue(any("no está activo" in a for a in alerts))

    def test_ultima_programada_antigua(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [run(age_hours=13)]}, NOW)
        self.assertTrue(any("programada con éxito" in a for a in alerts))

    def test_dos_fallos_seguidos(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [
                run(conclusion="failure", age_hours=1),
                run(conclusion="failure", age_hours=7),
                run(age_hours=13)]}, NOW)
        self.assertTrue(any("dos últimas" in a for a in alerts))

    def test_fallo_y_exito_no_es_racha(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [
                run(conclusion="failure", age_hours=1),
                run(age_hours=7)]}, NOW)
        self.assertEqual(alerts, [])

    def test_sin_runs_alerta(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "active"}, {"workflow_runs": []}, NOW)
        self.assertTrue(any("sin ejecuciones" in a for a in alerts))

    def test_solo_manual_reciente_no_concluye(self):
        alerts, info = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [run(event="workflow_dispatch",
                                   age_hours=1)]}, NOW)
        self.assertEqual(alerts, [])
        self.assertIn("scheduled_success", info)

    def test_en_curso_no_cuenta_como_fallo(self):
        alerts, _ = watchdog.evaluate_workflow(
            {"state": "active"},
            {"workflow_runs": [
                run(conclusion=None, status="in_progress", age_hours=0),
                run(conclusion="failure", age_hours=6),
                run(age_hours=12)]}, NOW)
        self.assertFalse(any("dos últimas" in a for a in alerts))


class CliTest(unittest.TestCase):
    def write(self, tmp, name, payload):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            if isinstance(payload, str):
                f.write(payload)
            else:
                json.dump(payload, f)
        return path

    def test_cli_sano_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = watchdog.main([
                "--manifest", self.write(tmp, "m.json", manifest(3)),
                "--workflow", self.write(tmp, "w.json", {"state": "active"}),
                "--runs", self.write(tmp, "r.json",
                                     {"workflow_runs": [run(age_hours=3)]}),
                "--now", iso(NOW)])
        self.assertEqual(code, 0)

    def test_cli_alerta_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = watchdog.main([
                "--manifest", self.write(tmp, "m.json", manifest(30)),
                "--now", iso(NOW)])
        self.assertEqual(code, 1)

    def test_cli_ilegible_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = watchdog.main([
                "--manifest", self.write(tmp, "m.json", "{roto"),
                "--now", iso(NOW)])
            missing = watchdog.main([
                "--manifest", os.path.join(tmp, "no.json"),
                "--now", iso(NOW)])
        self.assertEqual(code, 2)
        self.assertEqual(missing, 2)

    def test_cli_sin_argumentos_exit_2(self):
        self.assertEqual(watchdog.main(["--now", iso(NOW)]), 2)


if __name__ == "__main__":
    unittest.main()
