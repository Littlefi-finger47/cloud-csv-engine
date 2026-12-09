import json
from pathlib import Path

# Cores padrão para o MITRE ATT&CK Navigator
COLOR_DETECTED = "#2ecc71"  # Verde
COLOR_BLINDSPOT = "#e74c3c"  # Vermelho


def export_mitre_layer(results: list[dict], output_path: str = "docs/mitre_layer.json") -> str:
    """
    Gera um arquivo JSON de camada (layer) compatível com o MITRE ATT&CK Navigator (Enterprise v15).
    """
    techniques_payload = []

    for item in results:
        is_detected = item["status"] == "DETECTADO"
        techniques_payload.append({
            "techniqueID": item["mitre_id"],
            "color": COLOR_DETECTED if is_detected else COLOR_BLINDSPOT,
            "comment": f"Status: {item['status']} | Fonte: {item['source']} | MTTD: {item['mttd']}s",
            "enabled": True,
            "score": 100 if is_detected else 0,
        })

    layer = {
        "name": "cloud-csv-engine AWS Validation",
        "versions": {
            "attack": "15",
            "navigator": "4.9.5",
            "layer": "4.5"
        },
        "domain": "enterprise-attack",
        "description": "Resultados de Continuous Security Validation (CSV) na AWS via Stratus Red Team.",
        "techniques": techniques_payload,
        "legendItems": [
            {"label": "DETECTADO (GuardDuty / EventBridge)", "color": COLOR_DETECTED},
            {"label": "BLINDSPOT (Sem alerta nativo)", "color": COLOR_BLINDSPOT}
        ]
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2, ensure_ascii=False)

    return output_path