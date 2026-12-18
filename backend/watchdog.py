#!/usr/bin/env python3
"""Watchdog de WizShield ThreatDb (Fase C, solo lectura).

Evalúa, sin red, tres cosas a partir de JSON ya descargados por el
workflow `.github/workflows/watchdog.yml`:

1. Antigüedad del `manifest.json` de la release `threatdb-latest`
   (alerta si `generated_at` supera el umbral, 24 h por defecto).
2. Estado del workflow de publicación `threatdb.yml` vía API
   (alerta si GitHub lo desactivó, p. ej. por inactividad).
3. Ejecuciones recientes de `threatdb.yml` vía API (alerta si la
   última programada con éxito es antigua o si hay dos fallos
   completados seguidos).

Alertas privadas: este programa solo imprime líneas en el log y sale
con código != 0; el job en rojo es la alerta (GitHub notifica al
propietario según su configuración de notificaciones). No crea
issues ni publica información operativa. No accede a ningún secret,
no firma y no publica nada.

Códigos de salida: 0 sano, 1 alerta, 2 entrada ilegible/ausente
(también es alerta: no se puede confirmar que el sistema vive).
"""
import argparse
import datetime
import json
import os
import sys

MAX_MANIFEST_AGE_HOURS = 24
ESCALATION_AGE_HOURS = 72
MAX_SCHEDULED_SUCCESS_AGE_HOURS = 12
CLOCK_SKEW_TOLERANCE_HOURS = 1


def parse_iso(value):
    """ISO-8601 con Z u offset -> datetime aware UTC; None si no vale."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _age_hours(moment, now):
    return (now - moment).total_seconds() / 3600.0


def evaluate_manifest(manifest, now,
                      max_age_hours=MAX_MANIFEST_AGE_HOURS):
    """Devuelve (alertas, avisos, info). manifest: dict o None."""
    alerts, warnings, info = [], [], {}
    if not isinstance(manifest, dict):
        return ["manifest ausente o no es un objeto JSON"], warnings, info
    info["version"] = manifest.get("version")
    generated = parse_iso(manifest.get("generated_at"))
    if generated is None:
        alerts.append("manifest sin generated_at válido: no se puede "
                      "confirmar la antigüedad de la base vigente")
        return alerts, warnings, info
    age = _age_hours(generated, now)
    info["manifest_age_hours"] = round(age, 2)
    if age < -CLOCK_SKEW_TOLERANCE_HOURS:
        warnings.append(
            "generated_at está %.1f h en el futuro (reloj desfasado); "
            "no se alerta por antigüedad" % -age)
    elif age > max_age_hours:
        level = ("ESCALADO (>%d h)" % ESCALATION_AGE_HOURS
                 if age > ESCALATION_AGE_HOURS else "alerta")
        alerts.append(
            "%s: el manifest lleva %.1f h sin actualizarse "
            "(umbral %d h, versión %s)"
            % (level, age, max_age_hours, info["version"]))
    expires = parse_iso(manifest.get("expires"))
    if expires is not None:
        info["expires"] = manifest.get("expires")
        if now.date() > expires.date():
            alerts.append(
                "la base vigente caducó el %s (versión %s)"
                % (manifest.get("expires"), info["version"]))
    return alerts, warnings, info


def evaluate_workflow(workflow, runs_payload, now,
                      max_scheduled_hours=MAX_SCHEDULED_SUCCESS_AGE_HOURS):
    """Estado + ejecuciones de threatdb.yml. Devuelve (alertas, info)."""
    alerts, info = [], {}
    if isinstance(workflow, dict):
        state = workflow.get("state")
        info["workflow_state"] = state
        if state != "active":
            alerts.append(
                "el workflow threatdb.yml no está activo "
                "(state=%r): cron desactivado o no reconocido" % state)
    else:
        alerts.append("no se pudo leer el estado de threatdb.yml vía API")

    runs = []
    if isinstance(runs_payload, dict):
        runs = runs_payload.get("workflow_runs") or []
    elif isinstance(runs_payload, list):
        runs = runs_payload
    runs = [r for r in runs if isinstance(r, dict)]
    info["runs_seen"] = len(runs)
    if not runs:
        alerts.append("sin ejecuciones de threatdb.yml en la API: "
                      "no se puede confirmar que el cron vive")
        return alerts, info

    def run_time(run):
        return (parse_iso(run.get("run_started_at"))
                or parse_iso(run.get("created_at")))

    scheduled_success = [
        t for t in (run_time(r) for r in runs
                    if r.get("event") == "schedule"
                    and r.get("conclusion") == "success")
        if t is not None]
    if scheduled_success:
        latest = max(scheduled_success)
        age = _age_hours(latest, now)
        info["last_scheduled_success_age_hours"] = round(age, 2)
        if age > max_scheduled_hours:
            alerts.append(
                "la última ejecución programada con éxito fue hace "
                "%.1f h (umbral %d h)" % (age, max_scheduled_hours))
    else:
        # Sin éxito programado en la ventana consultada: solo es
        # concluyente si la ventana cubre más que el umbral.
        times = [t for t in (run_time(r) for r in runs) if t is not None]
        if times and _age_hours(min(times), now) > max_scheduled_hours:
            alerts.append(
                "ninguna ejecución programada con éxito en las "
                "últimas %.1f h consultadas"
                % _age_hours(min(times), now))
        else:
            info["scheduled_success"] = "aún sin ventana suficiente"

    completed = [r for r in runs if r.get("status") == "completed"]
    completed.sort(key=lambda r: run_time(r) or now, reverse=True)
    if len(completed) >= 2 and all(
            r.get("conclusion") == "failure" for r in completed[:2]):
        alerts.append("las dos últimas ejecuciones completadas de "
                      "threatdb.yml fallaron")
    return alerts, info


def _load_json(path):
    if not path:
        return None, None
    if not os.path.isfile(path):
        return None, "no existe %s" % path
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except (OSError, ValueError) as exc:
        return None, "%s ilegible (%s)" % (path, exc.__class__.__name__)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", help="ruta al manifest.json descargado")
    parser.add_argument("--workflow", help="JSON de la API del workflow")
    parser.add_argument("--runs", help="JSON de la API de ejecuciones")
    parser.add_argument("--now", help="ahora ISO-8601 (pruebas)")
    parser.add_argument("--max-manifest-age-hours", type=float,
                        default=MAX_MANIFEST_AGE_HOURS)
    parser.add_argument("--max-scheduled-age-hours", type=float,
                        default=MAX_SCHEDULED_SUCCESS_AGE_HOURS)
    args = parser.parse_args(argv)

    now = parse_iso(args.now) if args.now else datetime.datetime.now(
        datetime.timezone.utc)
    if now is None:
        print("::error::--now no es ISO-8601 válido")
        return 2
    if not (args.manifest or args.workflow or args.runs):
        print("::error::nada que comprobar (pasa --manifest/--workflow/--runs)")
        return 2

    alerts, warnings, unreadable = [], [], False
    if args.manifest:
        manifest, error = _load_json(args.manifest)
        if error:
            unreadable = True
            alerts.append("manifest no descargado o ilegible: " + error)
        else:
            a, w, info = evaluate_manifest(
                manifest, now, args.max_manifest_age_hours)
            alerts += a
            warnings += w
            print("manifest:", json.dumps(info, ensure_ascii=False))
    if args.workflow or args.runs:
        workflow, w_error = _load_json(args.workflow)
        runs, r_error = _load_json(args.runs)
        if w_error or r_error:
            unreadable = True
            alerts.append("API de Actions ilegible: "
                          + "; ".join(e for e in (w_error, r_error) if e))
        else:
            a, info = evaluate_workflow(
                workflow, runs, now, args.max_scheduled_age_hours)
            alerts += a
            print("actions:", json.dumps(info, ensure_ascii=False))

    for warning in warnings:
        print("::warning::" + warning)
    for alert in alerts:
        print("::error::WATCHDOG: " + alert)
    if alerts:
        return 2 if unreadable else 1
    print("Watchdog OK: manifest fresco y cron de publicación vivo.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
