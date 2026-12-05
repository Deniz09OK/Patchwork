# Versions et releases

Patchwork suit le [versionnage sémantique](https://semver.org/lang/fr/) `MAJEUR.MINEUR.CORRECTIF`.

| Niveau | Quand | Exemple |
|---|---|---|
| **major** | changement incompatible : option ou code de sortie du CLI, format de sortie, comportement de sécurité | `0.4.2` -> `1.0.0` |
| **minor** | fonctionnalité rétrocompatible | `0.4.2` -> `0.5.0` |
| **patch** | correctif sans changement de comportement attendu | `0.4.2` -> `0.4.3` |

Seules les versions `X.Y.Z` sont acceptées : pas de préfixe `v`, de pré-version (`-rc1`), de métadonnées (`+build`) ni de
zéro non significatif. Le format JSON du rapport a son propre numéro, `schema_version` : il n'est pas la version de
l'outil (voir `docs/architecture.md`).

**Avant 1.0.0** (version majeure 0), l'interface n'est pas figée : une version mineure peut contenir une
incompatibilité, qui doit alors figurer dans le journal des modifications. Le passage à `1.0.0` est une décision
manuelle : il se fait en choisissant `major` dans le workflow de release, jamais automatiquement.

## Une seule source

La version est écrite **uniquement** dans `pyproject.toml` (`[project] version`). Le reste la lit :

- `patchwork.__version__` vient des métadonnées du paquet installé (`importlib.metadata`) ;
- `patchwork --version`, le champ `tool.version` des rapports et le `User-Agent` utilisent `patchwork.__version__` ;
- `uv.lock` contient la version du projet et est régénéré par `uv lock` ;
- sans installation (ni wheel, ni mode éditable), la version vaut `0.0.0+unknown` plutôt qu'une valeur inventée.

Des tests vérifient la cohérence entre `pyproject.toml`, `uv.lock`, les métadonnées, `--version`, les rapports, le
`User-Agent` et la wheel installée. Après un changement de `pyproject.toml`, relancer `uv sync` pour rafraîchir les
métadonnées locales.

## Journal des modifications

`CHANGELOG.md` suit Keep a Changelog. Chaque PR ajoute ses entrées sous `## [Non publié]`. Le workflow déplace cette
section sous `## [X.Y.Z] - AAAA-MM-JJ` et en rouvre une vide ; il refuse de publier si « Non publié » est vide.

## Procédure de release

1. Vérifier que `develop` est à jour, que sa CI est verte et que `CHANGELOG.md` décrit les changements.
2. GitHub, onglet **Actions**, workflow **Release PR**, **Run workflow** : choisir la branche **develop**, le niveau
   (`major`, `minor` ou `patch`) et laisser **dry_run** coché. La simulation calcule la version, vérifie qu'elle n'existe
   pas et affiche le résultat dans le résumé ; elle ne crée rien.
3. Relancer le workflow en décochant **dry_run**. Il crée la branche `release/vX.Y.Z` depuis `develop`, met à jour
   `pyproject.toml`, `uv.lock` et `CHANGELOG.md` (rien d'autre), commite avec le message
   `chore(release): prépare la version X.Y.Z`, pousse cette branche et ouvre une PR vers `develop`.
4. Les vérifications automatiques ne se déclenchent pas sur une PR ouverte avec le jeton du workflow (limite de
   GitHub) : **fermer puis rouvrir la PR** pour lancer la CI, la relire, puis la fusionner en **squash** dans `develop`.
5. `main` reçoit la version lors de la prochaine promotion `develop` -> `main` (merge commit). Ne jamais l'y fusionner
   autrement.
6. Supprimer la branche `release/vX.Y.Z`. Mettre à jour son dépôt local avec `uv sync`.

Aucun **tag** et aucune **release GitHub** ne sont créés : si elles sont décidées plus tard, ce sera une action
volontaire et séparée.

### Prérequis du dépôt

Réglage **Settings > Actions > General > Workflow permissions** : « Allow GitHub Actions to create and approve pull
requests » doit être activé, sinon l'ouverture de la PR échoue avec un message de GitHub (la branche est alors déjà
poussée : ouvrir la PR à la main ou supprimer la branche avant de relancer).

## Garde-fous du workflow

- Déclenchement **manuel uniquement** (`workflow_dispatch`) : aucun événement `pull_request`, `pull_request_target`,
  `push` ni planifié, donc aucune exécution depuis un fork ou une branche de travail.
- Chaque job commence par refuser tout événement autre que le déclenchement manuel, tout dépôt autre que
  `Deniz09OK/Patchwork` et toute référence autre que `refs/heads/develop` (« Ce workflow ne s'exécute que depuis
  develop ») ; les extractions se font sur `develop`.
- Permissions minimales : `contents: read` partout, sauf le job qui ouvre la PR (`contents: write` pour pousser la
  branche `release/*`, `pull-requests: write`). Aucun secret : seul le jeton éphémère du dépôt est utilisé.
- Une seule exécution à la fois (`concurrency`), sans annulation.
- Les entrées du formulaire passent par des variables d'environnement, jamais dans le texte des scripts.
- Échec clair avec un message : niveau ou version invalide, branche `release/vX.Y.Z` ou tag `vX.Y.Z` déjà présent,
  version déjà dans le journal, journal sans entrée, `uv.lock` non régénéré, fichiers modifiés inattendus.
- Aucun commit sur `develop` ou `main`, aucun force-push, aucun tag, aucune release publique.

## Tester sans publier

Le calcul est dans `tools/release.py` (bibliothèque standard seule, sans réseau). Tout se vérifie en local :

```
uv run python tools/release.py next --bump minor          # affiche la version suivante
uv run pytest tests/unit/test_release.py tests/unit/test_release_workflow.py tests/unit/test_version_consistency.py
```

Les tests couvrent les trois niveaux, les versions et niveaux invalides, les doublons, l'édition de `pyproject.toml` et
du journal, la cohérence des versions et l'analyse statique du workflow (déclencheurs, garde `develop`, permissions,
absence de secret, de tag et de push vers `develop` ou `main`). Le workflow lui-même n'a pas été exécuté pour de vrai
au moment de son introduction : la première exécution doit être une simulation (`dry_run`).
