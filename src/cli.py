import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.stratus_runner import execute_attack_lifecycle, cleanup_attack
from src.aws_telemetry import poll_guardduty_finding
from src.mitre_exporter import export_mitre_layer

app = typer.Typer(
    name="cloud-csv-engine",
    help="Orquestrador de Continuous Security Validation (CSV) & Detection Engineering na AWS.",
    add_completion=False,
)
console = Console()


@app.command()
def version():
    """Exibe a versão atual do cloud-csv-engine."""
    console.print(
        Panel.fit(
            "[bold cyan]cloud-csv-engine[/bold cyan] [green]v0.1.0[/green]\n"
            "Continuous Security Validation & Detection Engineering",
            border_style="cyan",
        )
    )


@app.command()
def validate(
    technique: str = typer.Option(
        "aws.defense-evasion.cloudtrail-stop",
        "--technique",
        "-t",
        help="ID da técnica do Stratus Red Team para emular.",
    ),
    mitre_id: str = typer.Option(
        "T1562.008",
        "--mitre-id",
        "-m",
        help="ID correspondente no MITRE ATT&CK.",
    ),
    region: str = typer.Option(
        "us-east-1",
        "--region",
        "-r",
        help="Região da AWS onde o teste será executado.",
    ),
    timeout: int = typer.Option(
        180,
        "--timeout",
        help="Tempo máximo de espera (segundos) pelo alerta no GuardDuty.",
    ),
):
    """Executa uma emulação de ataque, mede o MTTD e classifica em DETECTADO ou BLINDSPOT."""
    console.print(f"\n[bold cyan]=== Iniciando Validação: {technique} ({mitre_id}) ===[/bold cyan]")

    t0 = execute_attack_lifecycle(technique, region)
    if not t0:
        console.print("[red][!] Falha na execução do ataque. Abortando validação.[/red]")
        raise typer.Exit(code=1)

    try:
        finding = poll_guardduty_finding(t0=t0, region=region, timeout_seconds=timeout)
    finally:
        cleanup_attack(technique)

    if finding:
        status = "DETECTADO"
        source = finding["source"]
        mttd = finding["mttd_seconds"]
        status_style = "[bold green]DETECTADO[/bold green]"
    else:
        status = "BLINDSPOT"
        source = "Nenhum (Timeout)"
        mttd = f">{timeout}"
        status_style = "[bold red]BLINDSPOT[/bold red]"

    table = Table(title="Resultado da Validação Contínua (CSV)")
    table.add_column("Técnica Stratus", style="cyan")
    table.add_column("MITRE ATT&CK", style="magenta")
    table.add_column("Status")
    table.add_column("Fonte", style="yellow")
    table.add_column("MTTD (s)", justify="right")

    table.add_row(technique, mitre_id, status_style, source, str(mttd))
    console.print("\n", table)

    result_entry = [{
        "technique": technique,
        "mitre_id": mitre_id,
        "status": status,
        "source": source,
        "mttd": mttd,
    }]
    layer_file = export_mitre_layer(result_entry)
    console.print(f"\n[green][+] Camada MITRE ATT&CK exportada para:[/green] [bold]{layer_file}[/bold]\n")


if __name__ == "__main__":
    app()