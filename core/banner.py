from rich.console import Console

from core.constants import (
    APP_NAME,
    VERSION,
    AUTHOR,
    DESCRIPTION
)

console = Console()


def show_banner():

    console.print()

    console.print(
        f"[bold cyan]{APP_NAME}[/bold cyan] "
        f"[green]{VERSION}[/green]"
    )

    console.print(
        f"[yellow]{DESCRIPTION}[/yellow]"
    )

    console.print(
        f"[white]Author : {AUTHOR}[/white]"
    )

    console.rule("[bold blue]CyberRecon[/bold blue]")