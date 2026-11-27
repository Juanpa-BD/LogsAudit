import json
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd

from detector import detectar_anomalias
from integrity import calcular_sha256, registrar_integridad
from sql_runner import ejecutar_consultas_sql


def ejecutar_auditoria(
    evidencia_path: Path,
    sql_path: Path,
    reports_dir: Path,
    umbral_monto: float = 500000.0,
) -> dict:
    """Ejecuta integridad SHA-256, detección de anomalías, consultas SQL y genera un resumen."""
    if not evidencia_path.is_file():
        raise FileNotFoundError(f"No se encontró el archivo de evidencia: {evidencia_path}")
    if not sql_path.is_file():
        raise FileNotFoundError(f"No se encontró el archivo SQL: {sql_path}")

    reports_dir.mkdir(parents=True, exist_ok=True)
    hash_json_path = reports_dir / f"integrity_{evidencia_path.stem}.json"
    anomalias_csv_path = reports_dir / "anomalies_report.csv"
    sql_json_path = reports_dir / "sql_queries_report.json"
    resumen_json_path = reports_dir / "audit_summary.json"

    # 1. Registrar integridad inicial antes de analizar
    registro_integridad = registrar_integridad(evidencia_path, hash_json_path)
    hash_inicial = registro_integridad["sha256"]

    # 2. Cargar datos y detectar anomalías con pandas
    df_eventos = pd.read_csv(evidencia_path)
    df_auditado = detectar_anomalias(df_eventos, umbral_monto=umbral_monto)
    anomalias = df_auditado[df_auditado["is_anomaly"]]
    anomalias.to_csv(anomalias_csv_path, index=False, encoding="utf-8")

    # 3. Ejecutar consultas SQL sobre los eventos
    resultado_sql = ejecutar_consultas_sql(evidencia_path, sql_path, sql_json_path)

    # 4. Verificar que el archivo original no haya cambiado durante la ejecución
    hash_post_analisis = calcular_sha256(evidencia_path)
    integridad_intacta = hash_inicial == hash_post_analisis

    resumen = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_file": evidencia_path.name,
        "sha256_initial": hash_inicial,
        "sha256_post_analysis": hash_post_analisis,
        "integrity_verified": integridad_intacta,
        "total_events_analyzed": int(len(df_auditado)),
        "total_anomalies_detected": int(len(anomalias)),
        "sql_queries_executed": resultado_sql["queries_executed"],
        "outputs": {
            "integrity_json": str(hash_json_path),
            "anomalies_csv": str(anomalias_csv_path),
            "sql_report_json": str(sql_json_path),
            "summary_json": str(resumen_json_path),
        },
    }

    with resumen_json_path.open("w", encoding="utf-8") as f:
        json.dump(resumen, f, indent=2, ensure_ascii=False)

    return resumen


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent.parent
    evidencia = base_dir / "data" / "sample_events.csv"
    archivo_sql = base_dir / "sql" / "anomaly_queries.sql"
    carpeta_reportes = base_dir / "reports"

    resumen_final = ejecutar_auditoria(evidencia, archivo_sql, carpeta_reportes)

    print("=== RESUMEN DE AUDITORÍA FORENSE Y ANOMALÍAS ===")
    print(f"Archivo             : {resumen_final['evidence_file']}")
    print(f"Integridad intacta  : {resumen_final['integrity_verified']}")
    print(f"SHA-256             : {resumen_final['sha256_initial']}")
    print(f"Eventos analizados  : {resumen_final['total_events_analyzed']}")
    print(f"Anomalías detectadas: {resumen_final['total_anomalies_detected']}")
    print(f"Consultas SQL       : {resumen_final['sql_queries_executed']}")
    print(f"Reporte CSV         : {resumen_final['outputs']['anomalies_csv']}")
    print(f"Reporte SQL JSON    : {resumen_final['outputs']['sql_report_json']}")
    print(f"Resumen JSON        : {resumen_final['outputs']['summary_json']}")