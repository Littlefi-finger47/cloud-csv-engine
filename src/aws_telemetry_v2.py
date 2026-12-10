import time
from datetime import datetime, timezone
import boto3
from rich.console import Console

console = Console()


def get_guardduty_detector_id(region: str = "us-east-1") -> str | None:
    """Obtém o ID do primeiro detector ativo do GuardDuty na região."""
    client = boto3.client("guardduty", region_name=region)
    response = client.list_detectors()
    detectors = response.get("DetectorIds", [])
    return detectors[0] if detectors else None


def poll_detections(
    t0: datetime,
    region: str = "us-east-1",
    timeout_seconds: int = 180,
    poll_interval: int = 10,
    log_group: str = "/aws/events/csv-engine-detections",
) -> dict | None:
    """
    Faz polling simultâneo no GuardDuty e no CloudWatch Logs (EventBridge)
    aguardando um alerta gerado após T0.
    """
    detector_id = get_guardduty_detector_id(region)
    gd_client = boto3.client("guardduty", region_name=region) if detector_id else None
    logs_client = boto3.client("logs", region_name=region)

    t0_ms = int(t0.timestamp() * 1000)
    deadline = time.time() + timeout_seconds

    console.print(
        f"[cyan][*] Aguardando detecção (GuardDuty + EventBridge | timeout: {timeout_seconds}s)...[/cyan]"
    )

    while time.time() < deadline:
        # 1. Verifica GuardDuty
        if gd_client and detector_id:
            response = gd_client.list_findings(
                DetectorId=detector_id,
                FindingCriteria={"Criterion": {"updatedAt": {"Gte": t0_ms}}},
            )
            finding_ids = response.get("FindingIds", [])
            if finding_ids:
                details = gd_client.get_findings(DetectorId=detector_id, FindingIds=finding_ids)
                for finding in details["Findings"]:
                    detected_at = datetime.fromisoformat(finding["CreatedAt"].replace("Z", "+00:00"))
                    if detected_at >= t0:
                        mttd = (detected_at - t0).total_seconds()
                        return {
                            "source": "GuardDuty",
                            "title": finding["Title"],
                            "mttd_seconds": round(mttd, 2),
                        }

        # 2. Verifica CloudWatch Logs (EventBridge Detection-as-Code)
        try:
            log_resp = logs_client.filter_log_events(
                logGroupName=log_group,
                startTime=t0_ms,
                limit=5,
            )
            events = log_resp.get("events", [])
            if events:
                event = events[0]
                detected_at = datetime.fromtimestamp(event["timestamp"] / 1000, tz=timezone.utc)
                mttd = max(0.0, (detected_at - t0).total_seconds())
                return {
                    "source": "EventBridge (Custom)",
                    "title": "Regra Detection-as-Code acionada",
                    "mttd_seconds": round(mttd, 2),
                }
        except logs_client.exceptions.ResourceNotFoundException:
            pass

        time.sleep(poll_interval)

    return None