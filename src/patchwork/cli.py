from enum import IntEnum
from typing import Annotated

import typer

from patchwork import __version__
from patchwork.safety.authorization import AuthorizationError, require_authorization


class ExitCode(IntEnum):
    SUCCESS = 0
    FINDINGS = 1
    USAGE_ERROR = 2
    EXECUTION_ERROR = 3


LEGAL_WARNING = (
    "Ne scannez que des systèmes dont vous êtes propriétaire "
    "ou pour lesquels vous avez une autorisation écrite explicite. "
    "Un scan non autorisé peut être illégal."
)

app = typer.Typer(
    name="patchwork",
    help="Detect known vulnerabilities in an authorized web stack.",
    no_args_is_help=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)


def show_version(value: bool) -> None:
    if value:
        typer.echo(f"patchwork {__version__}")
        raise typer.Exit(code=ExitCode.SUCCESS)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=show_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    pass


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="URL of the authorized target.")],
    i_am_authorized: Annotated[
        bool,
        typer.Option(
            "--i-am-authorized",
            help="Confirm that you own the target or have explicit written authorization.",
        ),
    ] = False,
) -> None:
    try:
        require_authorization(i_am_authorized)
    except AuthorizationError as error:
        typer.secho(f"{error}\n\n{LEGAL_WARNING}", err=True, fg=typer.colors.YELLOW)
        raise typer.Exit(code=ExitCode.USAGE_ERROR) from None

    typer.echo(f"Autorisation confirmée pour {target}.", err=True)
    typer.echo(
        "La reconnaissance n'est pas encore implémentée ; aucune requête réseau n'a été envoyée.",
        err=True,
    )
    raise typer.Exit(code=ExitCode.EXECUTION_ERROR)
