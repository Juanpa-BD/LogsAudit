# Forensic & Anomaly Log Auditor

Herramienta práctica en Python y SQL para verificar la integridad de archivos de evidencia mediante **SHA-256**, detectar eventos anómalos en registros (`logs`/transacciones) y ejecutar consultas analíticas sobre SQLite.

## Estructura del proyecto

```text
LogsAudit/
├── data/
│   └── sample_events.csv
├── reports/
├── sql/
│   └── anomaly_queries.sql
├── src/
│   ├── integrity.py
│   ├── detector.py
│   ├── sql_runner.py
│   └── audit_runner.py
├── .gitignore
├── README.md
└── requirements.txt
```

## Instalación y ejecución

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python src\audit_runner.py
```

## Salidas generadas en `reports/`

- `integrity_<archivo>.json`: comprobante SHA-256, tamaño en bytes y marca de tiempo UTC.
- `anomalies_report.csv`: eventos marcados según reglas de detección.
- `sql_queries_report.json`: resultados de las consultas definidas en `sql/anomaly_queries.sql`.
- `audit_summary.json`: consolidado de ejecución y verificación de integridad inicial/final.

## Comandos para inicializar Git

```powershell
git init
git status
```