import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def calcular_sha256(ruta_archivo: Path, tamano_bloque: int = 65536) -> str:
    """Calcula el hash SHA-256 de un archivo sin alterar su contenido."""
    sha256 = hashlib.sha256()
    with ruta_archivo.open("rb") as archivo:
        for bloque in iter(lambda: archivo.read(tamano_bloque), b""):
            sha256.update(bloque)
    return sha256.hexdigest()


def registrar_integridad(ruta_evidencia: Path, ruta_salida_json: Path) -> dict:
    """Genera un registro de integridad con timestamp UTC y tamaño en bytes."""
    if not ruta_evidencia.is_file():
        raise FileNotFoundError(f"No se encontró el archivo de evidencia: {ruta_evidencia}")

    hash_sha256 = calcular_sha256(ruta_evidencia)
    estadisticas = ruta_evidencia.stat()

    registro = {
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "file_name": ruta_evidencia.name,
        "file_path": str(ruta_evidencia.resolve()),
        "size_bytes": estadisticas.st_size,
        "sha256": hash_sha256,
    }

    ruta_salida_json.parent.mkdir(parents=True, exist_ok=True)
    with ruta_salida_json.open("w", encoding="utf-8") as salida:
        json.dump(registro, salida, indent=2, ensure_ascii=False)

    return registro


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent.parent
    evidencia = base_dir / "data" / "sample_events.csv"
    reporte_hash = base_dir / "reports" / "integrity_sample_events.json"

    resultado = registrar_integridad(evidencia, reporte_hash)
    print("=== VERIFICACIÓN DE INTEGRIDAD FORENSE ===")
    print(f"Archivo   : {resultado['file_name']}")
    print(f"Tamaño    : {resultado['size_bytes']} bytes")
    print(f"SHA-256   : {resultado['sha256']}")
    print(f"Hora UTC  : {resultado['audited_at_utc']}")
    print(f"Reporte   : {reporte_hash}")