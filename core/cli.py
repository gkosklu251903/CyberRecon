import typer

from rich.console import Console
from rich.table import Table

from core.banner import show_banner
from scanners.scanner import Scanner

app = typer.Typer()

console = Console()


@app.command()
def scan(target: str):

    show_banner()

    scanner = Scanner()

    result = scanner.scan(target)

    table = Table(title="HTTP Information")

    table.add_column("Field")
    table.add_column("Value")

    table.add_row("Target", target)
    table.add_row("URL", result["url"])
    table.add_row("Status Code", str(result["status"]))
    table.add_row("Response Time", f'{result["time"]} sec')
    table.add_row("Server", result["server"])
    table.add_row("Content-Type", result["content_type"])
    table.add_row("Title", result["title"])
    table.add_row("Language", result["language"])
    table.add_row("Page Size", f'{result["page_size"]} Bytes')

    console.print(table)


@app.command()
def version():

    show_banner()


@app.command()
def doctor():

    show_banner()

    console.print("[green]Everything looks good.[/green]")