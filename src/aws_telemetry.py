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


def poll_guardduty_finding(
    t0: datetime,
    region: str = "us-east-1",
    timeout_seconds: int = 300,
    poll_interval: int = 15,
) -> dict | None:
    """
    Faz polling no GuardDuty aguardando um finding gerado após T0.
    Retorna um dicionário com os detalhes e o MTTD em segundos, ou None se der timeout.
    """
    detector_id = get_guardduty_detector_id(region)
    if not detector_id:
        console.print("[red][!] Nenhum detector GuardDuty encontrado.[/red]")
        return None

    client = boto3.client("guardduty", region_name=region)
    t0_ms = int(t0.timestamp() * 1000)
    deadline = time.time() + timeout_seconds

    console.print(f"[cyan][*] Aguardando finding no GuardDuty (timeout: {timeout_seconds}s)...[/cyan]")

    while time.time() < deadline:
        response = client.list_findings(
            DetectorId=detector_id,
            FindingCriteria={
                "Criterion": {
                    "updatedAt": {"Gte": t0_ms}
                }
            },
        )
        finding_ids = response.get("FindingIds", [])

        if finding_ids:
            details = client.get_findings(DetectorId=detector_id, FindingIds=finding_ids)
            for finding in details["Findings"]:
                detected_at = datetime.fromisoformat(finding["CreatedAt"].replace("Z", "+00:00"))
                if detected_at >= t0:
                    mttd = (detected_at - t0).total_seconds()
                    return {
                        "source": "GuardDuty",
                        "title": finding["Title"],
                        "type": finding["Type"],
                        "severity": finding["Severity"],
                        "mttd_seconds": round(mttd, 2),
                    }

        time.sleep(poll_interval)

    return None


def lookup_cloudtrail_event(
    event_name: str,
    t0: datetime,
    region: str = "us-east-1",
) -> dict | None:
    """Consulta o CloudTrail LookupEvents para verificar se a chamada de API foi registrada."""
    client = boto3.client("cloudtrail", region_name=region)
    response = client.lookup_events(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=t0,
        MaxResults=5,
    )
    events = response.get("Events", [])
    if events:
        event = events[0]
        event_time = event["EventTime"].astimezone(timezone.utc)
        mttd = max(0.0, (event_time - t0).total_seconds())
        return {
            "source": "CloudTrail",
            "event_name": event["EventName"],
            "mttd_seconds": round(mttd, 2),
        }
    return None