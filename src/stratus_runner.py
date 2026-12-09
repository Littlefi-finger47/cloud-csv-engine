import subprocess
from datetime import datetime, timezone
from rich.console import Console

console = Console()


def run_stratus_command(args: list[str]) -> tuple[int, str, str]:
    """Executa um comando do Stratus Red Team e retorna (codigo_saida, stdout, stderr)."""
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def execute_attack_lifecycle(technique: str, region: str = "us-east-1") -> datetime | None:
    """
    Executa o ciclo completo de uma técnica no Stratus Red Team:
    warmup -> detonate (capturando T0) -> cleanup.
    """
    env_prefix = f"AWS_REGION={region}"
    console.print(f"[cyan][*] Iniciando warmup para:[/cyan] {technique}")
    
    code, out, err = run_stratus_command(["stratus", "warmup", technique])
    if code != 0:
        console.print(f"[red][!] Erro no warmup:[/red] {err or out}")
        return None

    console.print(f"[bold yellow][*] Detonando ataque:[/bold yellow] {technique}")
    t0 = datetime.now(timezone.utc)
    
    code, out, err = run_stratus_command(["stratus", "detonate", technique])
    if code != 0:
        console.print(f"[red][!] Erro no detonate:[/red] {err or out}")
        run_stratus_command(["stratus", "cleanup", technique])
        return None

    console.print(f"[green][+] Ataque detonado em T0 = {t0.isoformat()}[/green]")
    return t0


def cleanup_attack(technique: str) -> None:
    """Remove os recursos criados pelo Stratus Red Team na AWS."""
    console.print(f"[cyan][*] Executando cleanup para:[/cyan] {technique}")
    code, out, err = run_stratus_command(["stratus", "cleanup", technique])
    if code == 0:
        console.print("[green][+] Cleanup concluído com sucesso.[/green]")
    else:
        console.print(f"[red][!] Aviso no cleanup:[/red] {err or out}")