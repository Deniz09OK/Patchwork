# Contribuer à Patchwork

[English](CONTRIBUTING.md) | Français

Merci de votre aide. Patchwork est un outil de sécurité : les règles sur la sécurité, la justesse et la clarté sont
strictes, volontairement. Lisez [`docs/fr/scope.md`](docs/fr/scope.md) et
[`docs/fr/ethics-and-legal.md`](docs/fr/ethics-and-legal.md) avant de proposer des changements sur ce que fait l'outil.

## Langues

| Où | Langue |
|---|---|
| Code, identifiants, noms de fichiers | Anglais |
| Docstrings et commentaires | Anglais pour les nouveaux ; beaucoup d'anciens sont encore en français |
| Documentation (`README`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) | Anglais et français (`*.md` en anglais, `*.fr.md` en français) |
| Guide d'utilisation et documentation de conception (`docs/`) | Anglais et français (`docs/*.md` en anglais, `docs/fr/*.md` en français) |
| Journal des modifications (`CHANGELOG.md`) | Anglais |
| **Messages de commit** | **Anglais** |
| **Titres et descriptions de PR** | **Anglais** |
| Messages du CLI et rapports | Anglais |
| Issues | Anglais ou français |

## Workflow

Deux branches sont permanentes :

- **`develop`** : branche d'intégration et branche par défaut du dépôt. Toutes les PR de travail la ciblent.
- **`main`** : branche stable et protégée. Elle reçoit uniquement les changements validés de `develop` via une PR. Les
  pushes directs, force-pushes et suppressions sont interdits.

1. Ne jamais commiter directement sur `develop` ou `main`. Créer une branche de travail depuis un `develop` à jour.
2. Une branche = un sujet. Un commit = un changement logique.
3. Ouvrir une pull request vers `develop`, remplir le template, attendre une CI verte.
4. Fusion de la branche de travail en **squash** sur `develop` : le titre de la PR devient le commit, il doit donc
   suivre le format de commit ci-dessous.
5. Pour publier sur `main`, ouvrir une PR de `develop` vers `main` et la fusionner avec un **merge commit** afin de
   conserver un historique commun entre les deux branches permanentes. Le faire dès qu'un jalon est terminé dans
   `develop`.
6. Supprimer la branche de travail après sa fusion.
7. Ajouter une ligne au `CHANGELOG.md` sous « Unreleased » pour tout changement visible par un utilisateur. Les
   versions ne se modifient jamais à la main : elles passent par le workflow de release
   ([`docs/fr/versioning.md`](docs/fr/versioning.md)).

### Noms de branches

`<type>/<description-courte>` : minuscules, tirets, sans accents, moins de 50 caractères. Le type correspond à celui
des commits.

```
docs/scoping
feat/safety-rate-limiter
fix/cpe-version-range
test/ssrf-redirect-cases
```

### Messages de commit

Conventional Commits, en anglais :

```
<type>(<scope>): <description>

<corps optionnel : le pourquoi, pas le comment>
```

- **Types** : `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- **Scopes** (un nom, en minuscules) : `safety`, `recon`, `fingerprint`, `checks`, `cve`, `remediation`, `ai`,
  `report`, `cli`, `kb`, `deps`, `docs`, `ci`. Omettre le scope si le changement est vraiment transverse.
- **Description** : 72 caractères maximum, minuscule initiale, verbe à l'impératif (`add`, `fix`, `remove`), pas de
  point final.
- **Corps** : seulement s'il apporte la raison du changement ; retour à la ligne à 100 caractères.
- **Changement cassant** : `!` après le type/scope et un pied `BREAKING CHANGE:`.
- **Issues** : dans le pied, jamais dans le titre : `Closes #12` ou `Refs #12`.
- **Aucun** trailer `Co-Authored-By` et aucune mention d'outil d'IA dans les messages de commit ou les descriptions
  de PR.

Exemples (les exemples de commits restent en anglais, comme les commits eux-mêmes) :

```
docs(architecture): add the pipeline diagram
feat(safety): block private addresses after DNS resolution
fix(cve): fix the comparison of exclusive version bounds
test(safety): cover redirects to an internal IP
feat(kb): add the remediation for the missing CSP header
```

Certains commits du 4 au 17 décembre 2026 sont en français : c'est normal, l'historique n'est pas réécrit.

### Pull requests

- Cible : `develop` pour une branche de travail ; `main` uniquement pour une PR de promotion depuis `develop`.
- Titre : même format qu'un commit, en anglais (il devient le commit de squash sur `develop`).
- Description en anglais, selon `.github/pull_request_template.md` : Context, Changes, Tests, Notes.
- Garder les PR petites et relisables. Si une PR mélange `feat`, `refactor` et `docs`, la découper.
- Lier l'issue avec `Closes #n` quand il y en a une.

## Dépendances et actions GitHub

- Les actions des workflows sont épinglées par le SHA complet (40 caractères) du commit, avec la version exacte en commentaire : `uses: actions/checkout@<sha40> # v7.0.1`. Un tag est mutable, pas un SHA. Un test (`tests/unit/test_supply_chain_config.py`) échoue si une action n'est pas épinglée ainsi.
- Dependabot (`.github/dependabot.yml`) propose chaque semaine, vers `develop`, les mises à jour des actions et des dépendances `uv`. Les mineures et correctifs sont regroupés en une PR par écosystème ; les titres sont de la forme `build(deps): ...`.
- Les PR de Dependabot sont relues par le chef de projet, puis fusionnées en squash en conservant `dependabot[bot]` comme auteur du commit. Aucune fusion automatique.

## Environnement de développement

Prérequis : Python 3.12+, [`uv`](https://docs.astral.sh/uv/) et Git. Docker sert seulement aux laboratoires locaux :
aucun test ne l'utilise.

```
uv sync
uv run pre-commit install
uv run pytest
uv run coverage report --include="src/patchwork/safety/*" --fail-under=100
```

Après `uv sync`, la commande est `uv run patchwork`.

Les crochets pre-commit lancent `ruff` et `mypy`, pas les tests : la suite entière prend environ 20 minutes sur un
ordinateur portable. Lancez les tests de ce que vous changez, par exemple `uv run pytest tests/unit/test_cli.py`. La CI
joue toute la suite sur chaque pull request, en général en 6 à 13 minutes.

### Cibles de test

- Exécuter toute cible volontairement vulnérable ou obsolète dans un conteneur Docker isolé, publié uniquement sur
  `127.0.0.1` et arrêté après le test. Docker sert à ces cibles, pas à empaqueter la CLI, qui s'exécute nativement avec
  `uv`.
- Ne jamais utiliser une image de labo comme cible de production, ni committer les résultats réels d'un scan. Seule
  exception : la démonstration publiée du laboratoire local, dans [`docs/demo/`](docs/demo/README.fr.md).

## Niveau de qualité

Une PR est fusionnable quand :

- `ruff check`, `ruff format --check`, `mypy --strict src/` et `pytest` passent.
- Tout nouveau comportement a des tests ; tout correctif de bug a un test de non-régression.
- Les changements dans `safety/` gardent 100 % de couverture de lignes et incluent un test pour le nouveau garde-fou
  ou la faiblesse corrigée.
- Les changements de la base de connaissances (`knowledge/`) incluent des références et une date `last_reviewed` et
  passent la validation du schéma.
- Les règles de détection des technologies sont du code, pas des données : `src/patchwork/fingerprint/engine.py` pour
  les 8 technologies du noyau, `src/patchwork/fingerprint/extended.py` pour les autres. Toute règle ajoutée ou modifiée
  vient avec une fixture positive et une fixture négative (une chaîne ressemblante qui ne doit pas correspondre) dans
  `tests/fixtures/http/` (`<technologie>-positive.json` et `-negative.json` pour le noyau, une entrée de
  `extended-signatures.json` pour les autres), rejouées par `tests/unit/test_fingerprint.py`.
- La documentation est mise à jour, dans les deux langues quand elle existe dans les deux, si le comportement, le
  périmètre ou les limites changent. Elle décrit ce que fait le code aujourd'hui : une fonction qui n'existe pas porte
  le mot « prévu », ou n'est pas citée.
- Un changement de périmètre commence par une PR dédiée sur [`docs/fr/scope.md`](docs/fr/scope.md).

## Ajouter une remédiation ou une signature de détection

Ce sont les contributions les plus simples et les plus utiles, mais elles ne se font pas au même endroit.

- **Remédiation** : copiez un fichier YAML existant de `knowledge/`, remplissez chaque champ, citez des références
  faisant autorité (avis des éditeurs, NVD, MDN, OWASP) et ajoutez des fixtures. Ne collez jamais un texte que vous ne
  pouvez pas vérifier ; une remédiation inconnue vaut mieux qu'une remédiation fausse.
- **Signature de détection** : ce n'est pas un fichier YAML mais du code dans `src/patchwork/fingerprint/`. Les
  fixtures positive et négative à fournir sont décrites dans [« Niveau de qualité »](#niveau-de-qualité).

## Signaler un bug ou proposer une idée

Ouvrez une [issue](https://github.com/Deniz09OK/Patchwork/issues/new/choose) avec l'un des deux formulaires (« Report a
bug » ou « Propose a feature ») ; les issues vides sont désactivées. Les formulaires sont en anglais, mais vous pouvez
écrire en anglais ou en français. Une issue est publique : retirez de ce que vous collez toute cible, URL, adresse IP,
clé d'API et donnée personnelle.

## Sécurité

N'ouvrez pas d'issue publique pour des vulnérabilités de Patchwork lui-même. Voir [`SECURITY.fr.md`](SECURITY.fr.md).
N'incluez jamais de secrets, de vrais résultats de scan de systèmes tiers ou de données clients dans les issues, PR
ou fixtures.

## Code de conduite

Toute personne qui participe au projet suit [`CODE_OF_CONDUCT.fr.md`](CODE_OF_CONDUCT.fr.md). Il dit aussi comment
signaler un problème.