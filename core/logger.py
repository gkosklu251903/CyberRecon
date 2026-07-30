from rich.console import Console

from core.constants import DEFAULT_LOG_LEVEL

console = Console()

_LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40}
_current_level = _LEVELS[DEFAULT_LOG_LEVEL]


def set_level(level: str) -> None:
    global _current_level
    _current_level = _LEVELS.get(str(level).upper(), _LEVELS[DEFAULT_LOG_LEVEL])


def _enabled(level: str) -> bool:
    return _LEVELS[level] >= _current_level


def debug(message):

    if _enabled("DEBUG"):
        console.print(f"[dim][DEBUG][/dim] {message}")


def info(message):

    if _enabled("INFO"):
        console.print(f"[cyan][INFO][/cyan] {message}")


def success(message):

    if _enabled("INFO"):
        console.print(f"[green][SUCCESS][/green] {message}")


def warning(message):

    if _enabled("WARNING"):
        console.print(f"[yellow][WARNING][/yellow] {message}")


def error(message):

    if _enabled("ERROR"):
        console.print(f"[red][ERROR][/red] {message}")
