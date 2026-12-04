# Patchwork

> Détecter les vulnérabilités connues de la stack d'un site web, puis expliquer précisément comment les corriger.

Patchwork est un outil open source en ligne de commande qui inspecte un site web **dont vous êtes propriétaire ou
pour lequel vous avez une autorisation de test**. Il détecte les technologies et versions utilisées, les corrèle avec
les données publiques de vulnérabilités (CVE, CISA KEV, EPSS) et produit un rapport priorisé où chaque faille est
accompagnée d'une **remédiation concrète et validée**.

La plupart des scanners s'arrêtent à « voici une liste de CVE ». L'objectif de Patchwork est l'étape suivante :
*que dois-je changer, et où ?*

> **Statut : pré-alpha, jalon M1 en cours.** Le squelette CLI et la passerelle réseau sécurisée sont disponibles ; la
> reconnaissance et le crawler ne sont pas encore implémentés. La conception est dans [`docs/`](docs/).

## Ce que l'outil fait (cible du MVP)

- Reconnaissance passive : en-têtes HTTP, configuration TLS, cookies, détection des technologies et de leurs versions.
- Corrélation CVE : technologie + version -> CPE -> NVD, enrichie avec CISA KEV et EPSS pour la priorisation.
- Contrôles de mauvaise configuration : en-têtes de sécurité manquants, fichiers exposés, flags de cookies faibles, etc.
- Remédiation : une base de connaissances versionnée et validée (YAML) associe chaque faille à un correctif
  (version cible, extrait de configuration).
- Rapport : Markdown / HTML / JSON avec sévérité, priorité, preuve, niveau de confiance et correctif.
- Couche IA optionnelle (désactivée par défaut, locale en priorité) pour adapter un correctif validé au contexte de
  l'utilisateur. Voir [`docs/ai.md`](docs/ai.md).

## Ce que l'outil ne fait volontairement pas

- Pas d'exploitation, pas de brute force, pas de déni de service, pas de scan sans autorisation.
- Pas de découverte de failles dans le code applicatif sur mesure (XSS, SQLi, IDOR) dans le MVP.

Détails dans [`docs/scope.md`](docs/scope.md).

## Avertissement légal

Ne scannez que des systèmes dont vous êtes propriétaire ou pour lesquels vous avez une **autorisation écrite
explicite**. Un scan non autorisé peut être illégal. Les auteurs déclinent toute responsabilité en cas de mauvais
usage. Lisez [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md).

## Documentation

| Document | Contenu |
|---|---|
| [`docs/scope.md`](docs/scope.md) | Ce qui est dans le périmètre ou non, limites, feuille de route |
| [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md) | Modèle d'autorisation et garde-fous de sécurité |
| [`docs/architecture.md`](docs/architecture.md) | Pipeline, arborescence, modèles de données, stack |
| [`docs/testing.md`](docs/testing.md) | Stratégie de test et cibles de test légales |
| [`docs/ai.md`](docs/ai.md) | Couche IA optionnelle et politique de confidentialité |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Workflow, conventions de commit et de PR |
| [`SECURITY.md`](SECURITY.md) | Signaler une vulnérabilité de Patchwork lui-même |

## Développement

Prérequis : Python 3.12+ et [`uv`](https://docs.astral.sh/uv/).

```
uv sync
uv run pre-commit install
uv run pytest
uv run ruff check .
uv run mypy --strict src/
```

La commande `patchwork scan` exige déjà `--i-am-authorized`. Tant que la reconnaissance n'est pas implémentée, une
commande autorisée s'arrête avec le code `3` et indique explicitement qu'aucune requête réseau n'a été envoyée.

## Licence

[MIT](LICENSE)