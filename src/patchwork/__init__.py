"""Patchwork. La version vient des métadonnées du paquet installé (``pyproject.toml``) : elle n'est
écrite à aucun autre endroit du code.

La distribution s'appelle ``patchwork-scan`` (le nom ``patchwork`` est pris sur PyPI) ; la
commande et le paquet importable restent ``patchwork``."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("patchwork-scan")
except PackageNotFoundError:  # code exécuté sans installation (ni wheel, ni mode éditable)
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
