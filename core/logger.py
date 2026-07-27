from rich.console import Console

from core.constants import LOG_LEVEL

console = Console()

_LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40}
_CURRENT_LEVEL = _LEVELS.get(LOG_LEVEL, _LEVELS["INFO"])


def info(message):

    if _LEVELS["INFO"] >= _CURRENT_LEVEL:
        console.print(
            f"[cyan][INFO][/cyan] {message}"
        )


def success(message):

    if _LEVELS["INFO"] >= _CURRENT_LEVEL:
        console.print(
            f"[green][SUCCESS][/green] {message}"
        )


def warning(message):

    if _LEVELS["WARNING"] >= _CURRENT_LEVEL:
        console.print(
            f"[yellow][WARNING][/yellow] {message}"
        )


def error(message):

    if _LEVELS["ERROR"] >= _CURRENT_LEVEL:
        console.print(
            f"[red][ERROR][/red] {message}"
        )