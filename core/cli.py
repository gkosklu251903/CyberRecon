import typer

from core.banner import show_banner
from core.logger import info

app = typer.Typer(
    help="CyberRecon Framework"
)


@app.command()
def scan(target: str):

    show_banner()

    info(f"Target : {target}")

    info("Scanner Engine is loading...")

    info("This feature will be implemented in Lesson 3.")


@app.command()
def version():

    show_banner()


@app.command()
def doctor():

    show_banner()

    info("Everything looks good.")