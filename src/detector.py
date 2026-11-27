from pathlib import Path
import pandas as pd


def detectar_anomalias(df: pd.DataFrame, umbral_monto: float = 500000.0) -> pd.DataFrame:
    """Marca registros con reglas básicas de anomalía y devuelve un DataFrame enriquecido."""
    resultado = df.copy()
    resultado["timestamp_dt"] = pd.to_datetime(resultado["timestamp_utc"], utc=True)
    resultado["amount"] = pd.to_numeric(resultado["amount"], errors="coerce").fillna(0.0)

    # Conteo de logins fallidos por usuario
    fallos_por_usuario = (
        resultado[(resultado["action"] == "login") & (resultado["status"] == "failed")]
        .groupby("user")["event_id"]
        .transform("count")
    )
    resultado["user_failed_logins"] = fallos_por_usuario.reindex(resultado.index).fillna(0).astype(int)

    # Países distintos vistos por usuario
    paises_por_usuario = resultado.groupby("user")["country"].transform("nunique")
    resultado["user_distinct_countries"] = paises_por_usuario

    motivos = []
    for _, fila in resultado.iterrows():
        razones = []
        if fila["user_failed_logins"] >= 3 and fila["action"] == "login" and fila["status"] == "failed":
            razones.append(f"BRUTE_FORCE_SUSPECT ({fila['user_failed_logins']} fallos)")
        if fila["user_distinct_countries"] > 1 and fila["country"] != "CL":
            razones.append(f"FOREIGN_OR_MULTI_COUNTRY ({fila['country']})")
        if fila["action"] == "transfer" and fila["amount"] >= umbral_monto:
            razones.append(f"HIGH_TRANSFER_AMOUNT ({fila['amount']:.0f})")
        motivos.append(" | ".join(razones))

    resultado["anomaly_reasons"] = motivos
    resultado["is_anomaly"] = resultado["anomaly_reasons"] != ""
    return resultado.drop(columns=["timestamp_dt"])


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent.parent
    archivo_eventos = base_dir / "data" / "sample_events.csv"
    salida_csv = base_dir / "reports" / "anomalies_report.csv"

    df_eventos = pd.read_csv(archivo_eventos)
    df_auditado = detectar_anomalias(df_eventos)
    anomalias = df_auditado[df_auditado["is_anomaly"]]

    salida_csv.parent.mkdir(parents=True, exist_ok=True)
    anomalias.to_csv(salida_csv, index=False, encoding="utf-8")

    print(f"Total eventos analizados : {len(df_auditado)}")
    print(f"Eventos anómalos detectados: {len(anomalias)}")
    print(f"Reporte guardado en        : {salida_csv}")
    if not anomalias.empty:
        print("\n--- DETALLE DE ANOMALÍAS ---")
        print(anomalias[["event_id", "user", "country", "action", "amount", "anomaly_reasons"]].to_string(index=False))