# Versions et releases

[English](../versioning.md) | Français

Patchwork suit le [versionnage sémantique](https://semver.org/lang/fr/) `MAJEUR.MINEUR.CORRECTIF`.

| Niveau | Quand | Exemple |
|---|---|---|
| **major** | changement incompatible : option ou code de sortie du CLI, format de sortie, comportement de sécurité | `0.4.2` -> `1.0.0` |
| **minor** | fonctionnalité rétrocompatible | `0.4.2` -> `0.5.0` |
| **patch** | correctif sans changement de comportement attendu | `0.4.2` -> `0.4.3` |

Seules les versions `X.Y.Z` sont acceptées : pas de préfixe `v`, de pré-version (`-rc1`), de métadonnées (`+build`) ni de
zéro non significatif. Le format JSON du rapport a son propre numéro, `schema_version` : il n'est pas la version de
l'outil (voir `docs/fr/architecture.md`).

**Avant 1.0.0** (version majeure 0), l'interface n'est pas figée : une version mineure peut contenir une
incompatibilité, qui doit alors figurer dans le journal des modifications. Le passage à `1.0.0` est une décision
manuelle : il se fait en choisissant `major` dans le workflow de release, jamais automatiquement.

## Une seule source

La version est écrite **uniquement** dans `pyproject.toml` (`[project] version`). Le reste la lit :

- `patchwork.__version__` vient des métadonnées du paquet installé, la distribution `patchwork-scan`
  (`importlib.metadata` ; le nom est celui de `pyproject.toml`, voir « Publication sur PyPI ») ;
- `patchwork --version`, le champ `tool.version` des rapports et le `User-Agent` utilisent `patchwork.__version__` ;
- `uv.lock` contient la version du projet et est régénéré par `uv lock` ;
- sans installation (ni wheel, ni mode éditable), la version vaut `0.0.0+unknown` plutôt qu'une valeur inventée.

Des tests vérifient la cohérence entre `pyproject.toml`, `uv.lock`, les métadonnées, `--version`, les rapports, le
`User-Agent` et la wheel installée. Après un changement de `pyproject.toml`, relancer `uv sync` pour rafraîchir les
métadonnées locales.

## Journal des modifications

`CHANGELOG.md` suit Keep a Changelog. Les entrées vont sous `## [Unreleased]`, dans les sous-sections `### Added`,
`### Changed` et `### Fixed` (dans cet ordre). Deux voies, qui se combinent :

- **à la main**, dans la PR : une PR qui modifie déjà « Unreleased » écrit ses entrées elle-même (texte détaillé,
  plusieurs lignes possibles) ;
- **automatiquement**, après la fusion dans `develop` : une PR qui n'a pas touché « Unreleased » reçoit UNE entrée
  tirée de son titre (voir « Journal automatique sur develop »).

Le workflow de release déplace la section « Unreleased » sous `## [X.Y.Z] - AAAA-MM-JJ` et en rouvre une vide ; il
refuse de publier si « Unreleased » est vide.

## Journal automatique sur develop

Le workflow **Changelog develop** (`.github/workflows/changelog.yml`) tourne à chaque push sur `develop` (donc à chaque
PR fusionnée en squash) et peut être lancé à la main avec `dry_run` (coché par défaut : calcule, contrôle et affiche
l'entrée dans le résumé, sans commit). Il ne s'exécute que sur `develop` et que dans le dépôt `Deniz09OK/Patchwork`.
La logique est dans `tools/changelog.py` (bibliothèque standard seule, testée hors ligne) ; le YAML reste mince.

Il analyse le **titre du commit de tête** (Conventional Commits) :

| Titre | Résultat |
|---|---|
| `feat(scope): texte (#12)` | entrée dans **Added** |
| `fix(scope): texte (#12)` | entrée dans **Fixed** (sous-section créée si absente) |
| `refactor` ou `perf` | entrée dans **Changed** |
| `type!:` ou pied de message `BREAKING CHANGE:` | entrée dans **Changed**, préfixée `**Breaking**: ` |
| `docs`, `test`, `ci`, `chore`, `style`, `build` | rien |
| `docs(changelog): ...`, `chore(release): ...`, commit de fusion | rien (jamais de boucle, jamais de release dans le journal) |
| titre non conforme | rien, avertissement `::warning::`, le workflow réussit |

Le texte de l'entrée est la description du titre sans le type ni le scope, avec la première lettre en majuscule et le
numéro de PR conservé : `feat(ai): resume a campaign (#51)` donne `- Resume a campaign (#51)`. Seule la
première ligne du titre compte ; les caractères de contrôle sont retirés, l'entrée tient sur une seule ligne.

**Mode mixte** : si la PR a déjà modifié « Unreleased » (le commit de tête change cette section par rapport à son
parent), rien n'est ajouté. Écrire ses propres entrées reste donc la voie à privilégier pour un changement qui
mérite plus qu'une ligne.

**Garde-fous**, tous bloquants, contrôlés avant le commit puis de nouveau après un éventuel rebase :

1. seul `CHANGELOG.md` est modifié (`git diff --name-only`) ;
2. tout ce qui est hors de `## [Unreleased]` est identique à l'octet ;
3. aucune ligne n'est supprimée ni modifiée ;
4. une seule entrée est ajoutée, plus éventuellement l'en-tête de sous-section.

Le commit s'intitule `docs(changelog): record <sha court>`, avec l'identité de l'auteur du commit de tête, sans
trailer. Il est poussé sans force sur `develop` ; si le push est refusé (develop a avancé), le workflow fait
`git fetch` puis `git rebase` de son seul commit et retente, 3 tentatives au plus, puis échoue clairement (un conflit
de rebase est abandonné, rien n'est poussé). Aucun tag, aucune release, aucune écriture sur `main`.

Droits : `contents: read` pour le workflow et pour le job d'analyse, `contents: write` pour le seul job qui pousse.
Aucun secret : seul le jeton éphémère du dépôt est utilisé. Le message du commit n'est jamais interpolé dans un script :
il est lu depuis Git dans un fichier. Une exécution à la fois (`concurrency`), sans annulation de celle en cours.

Limites à connaître :

- **Un commit poussé avec le jeton du dépôt ne relance pas la CI** (limite de GitHub). Le commit du journal n'est donc
  pas testé seul ; le commit suivant relance la CI. Il ne modifie que `CHANGELOG.md`, contrôlé avant le push.
- GitHub ne garde qu'**une exécution en attente** par groupe de concurrence : si trois PR sont fusionnées en quelques
  secondes, celle du milieu peut ne pas recevoir d'entrée. Relancer le workflow à la main sur `develop` ne rattrape
  que le commit de tête ; écrire l'entrée à la main dans la PR reste sûr dans tous les cas.
- Seul le titre sert : un titre trop vague donne une entrée vague.

## Procédure de release

1. Vérifier que `develop` est à jour, que sa CI est verte et que `CHANGELOG.md` décrit les changements. Comparer
   ensuite les règles de nginx, d'Apache, de PHP et de WordPress avec les pages officielles qu'elles suivent :
   - nginx : <https://nginx.org/en/security_advisories.html> ;
   - Apache : <https://httpd.apache.org/security/vulnerabilities_24.html> ;
   - PHP : ses trois journaux, comme <https://www.php.net/ChangeLog-8.php>, ses
     [avis](https://github.com/php/php-src/security/advisories), et l'état de ses branches dans
     <https://www.php.net/releases/states.php> ;
   - WordPress : l'[état de ses versions](https://api.wordpress.org/core/stable-check/1.0/), ses
     [avis](https://github.com/WordPress/wordpress-develop/security/advisories), et le NVD, dont la réponse peut prendre
     20 secondes.

   ```bash
   uv run python tools/check_advisories.py
   ```

   La commande affiche une ligne par règle et ne change aucun fichier. Son code de sortie dit quoi faire :
   - `0` : toutes les règles sont à jour ;
   - `1` : au moins une règle est à changer. La corriger d'abord, dans une PR distincte vers `develop` (voir
     [`knowledge/README.md`](../../knowledge/README.md), en anglais) ;
   - `2` : une page ou une règle n'a pas pu être lue ou comprise, et le message donne la cause. Réessayer, puis relire la
     page soi-même : ce code ne veut jamais dire que les règles sont à jour.

   Si un journal de PHP nomme une CVE dans une phrase inconnue, lire cette phrase, puis écrire dans l'outil si cette
   version corrige la CVE (`PHP_READ_AS_FIXED`) ou si elle la cite seulement (`PHP_READ_AS_CITED`).

   WordPress envoie parfois les corrections de ses anciennes branches quelques jours après sa version principale : après
   un changement de `wordpress-core`, relancer l'outil quelques jours plus tard. Si le NVD dit qu'une CVE est corrigée
   après `fixed_in`, l'outil la nomme seulement : elle n'est pas dans la règle, et le code de sortie ne change pas.
2. GitHub, onglet **Actions**, workflow **Release PR**, **Run workflow** : choisir la branche **develop**, le niveau
   (`auto`, `patch`, `minor` ou `major` : voir « Niveau « auto » ») et laisser **dry_run** coché. La simulation calcule la version, vérifie qu'elle n'existe
   pas et affiche le résultat dans le résumé ; elle ne crée rien.
3. Relancer le workflow en décochant **dry_run**. Il contrôle le réglage de création de PR (voir plus bas), crée la
   branche `release/vX.Y.Z` depuis `develop`, met à jour `pyproject.toml`, `uv.lock` et `CHANGELOG.md` (rien d'autre),
   commite avec le message `chore(release): prepare version X.Y.Z`, vérifie que le résultat est conforme et pousse cette
   branche, puis tente d'ouvrir une PR vers `develop`. Sur ce dépôt, le réglage est désactivé (voir « Prérequis du
   dépôt ») : GitHub refuse cette dernière étape et l'exécution se termine en échec, ce qui est attendu (la branche est
   poussée). Ouvrir alors la PR à la main depuis la branche `release/vX.Y.Z`. En cas d'interruption, voir « En cas
   d'échec et reprise ».
4. Une PR ouverte à la main déclenche la CI normalement. Si la PR a été ouverte par le workflow (réglage activé), les
   vérifications automatiques ne se déclenchent pas (limite de GitHub) : **fermer puis rouvrir la PR** pour lancer la
   CI. Relire la PR, puis la fusionner en **squash** dans `develop`.
5. **Version mineure seulement** (`X.Y.0`) : mettre à jour la ligne des versions prises en charge de `SECURITY.md` et de
   `SECURITY.fr.md` (aujourd'hui « 0.7.x ») avec la nouvelle série mineure, dans une PR de documentation distincte vers
   `develop` (la PR de release ne peut modifier que `CHANGELOG.md`, `pyproject.toml` et `uv.lock`), pour qu'elle arrive
   sur `main` avec la même promotion.
6. `main` reçoit la version lors de la prochaine promotion `develop` -> `main` (merge commit). Ne jamais l'y fusionner
   autrement. Le tag `vX.Y.Z`, puis le brouillon de la release GitHub, sont créés **automatiquement** par le workflow
   `Tag release` dès que la promotion arrive sur `main` (voir « Tags des versions publiées ») : plus rien à lancer à la
   main.
7. Publier la version sur PyPI (voir « Publication sur PyPI ») : sur GitHub, relire le brouillon de la release `vX.Y.Z`,
   puis le publier. Cela lance le workflow **Publish** : approuver son job `publish` dans l'environnement `pypi`, puis
   vérifier la version sur pypi.org et avec `pipx install patchwork-scan`.
8. Supprimer la branche `release/vX.Y.Z`. Mettre à jour son dépôt local avec `uv sync`.

Le workflow de release ne crée ni **tag** ni **release GitHub**. Le tag d'une version publiée et le brouillon de sa
release GitHub sont créés par le workflow `Tag release` à la promotion sur `main` (voir « Tags des versions publiées »).
Aucune release GitHub n'est publiée automatiquement : elle se publie à la main (étape 7), ce qui lance la publication
sur PyPI.

### Niveau « auto »

Le niveau de **Release PR** a quatre choix : `auto` (premier), `patch`, `minor` et `major`. Les trois derniers
sont inchangés. Avec `auto`, le workflow calcule le niveau depuis les commits de `develop` **postérieurs au tag de la
version actuelle** (`v` + version de `pyproject.toml`, par exemple `v0.4.0` ; `git log vX.Y.Z..develop`). Si ce tag
n'existe pas, `auto` refuse et demande de choisir le niveau à la main.

Seule la **première ligne** de chaque commit compte (le titre d'une PR fusionnée en squash), plus un pied
`BREAKING CHANGE:` ou `BREAKING-CHANGE:` **en début de ligne** dans le corps. Un `feat` ou un `BREAKING CHANGE` au
milieu d'une phrase du corps ne compte pas.

| Commit | Classement |
|---|---|
| `type!:` ou `type(scope)!:`, ou pied `BREAKING CHANGE:` | `breaking change` (rupture) : `minor` tant que la version majeure est 0 ; à partir de 1.x, `auto` **refuse** (jamais de `major` automatique : choisir `major` explicitement) |
| `feat` | `minor` |
| `fix`, `perf`, `refactor` | `patch` |
| `docs`, `test`, `ci`, `chore`, `style`, `build`, `revert` | `ignored` (ignoré) |
| `docs(changelog): ...` (workflow Changelog develop), `chore(release): ...`, commit de fusion | `ignored` |
| titre non conforme à Conventional Commits | `ignored` (listé comme tel) |

Le niveau final est le plus haut trouvé. Sans aucun commit qui donne un niveau, `auto` refuse (« Nothing to
publish », rien à publier). Une rupture compte quel que soit son type (`chore!:` aussi) : mieux vaut un niveau trop haut
avant 1.0 qu'une incompatibilité non annoncée.

Le résumé de l'exécution, y compris en simulation, affiche le tag de départ, le niveau calculé, la nouvelle version et
un tableau de tous les commits avec leur classement, même quand `auto` refuse :

```
## "auto" level

- Starting tag: `v0.4.0`
- Computed level: minor
- New version: 0.5.0

| Commit | Title | Classification |
|---|---|---|
| 1a2b3c4 | feat\(ai\)\: add an option \(\#61\) | minor |
| 5d6e7f8 | fix\: fix an edge case \(\#60\) | patch |
| 9a0b1c2 | ci\(changelog\)\: add the automatic changelog \(\#59\) | ignored |
```

Les titres de commit sont des données non fiables : l'outil (`tools/release.py resolve-level`) les lit dans Git, ils ne
passent jamais dans un script du workflow, et le résumé les tronque (100 caractères), en retire les caractères de
contrôle et neutralise toute la ponctuation (aucune injection de ligne de tableau, de lien, de balise ni de commande
`::`).

Le niveau est calculé une première fois par le plan, puis **recalculé dans le job qui crée la branche** : si le niveau
ou la version diffère de ceux du plan (un commit est arrivé entre-temps, une version a été publiée), le job s'arrête
avant toute branche ou PR et demande de relancer la simulation.

### Prérequis du dépôt

Réglage **Settings > Actions > General > Workflow permissions** : « Allow GitHub Actions to create and approve pull
requests ». Sans ce réglage, GitHub refuse la création d'une PR par un workflow (`GitHub Actions is not permitted to create or approve pull requests`). Sur ce dépôt, le réglage est volontairement désactivé : le workflow de release pousse la branche `release/vX.Y.Z`, l'étape qui ouvre la PR est refusée par GitHub, et la PR est ouverte à la main depuis cette branche conforme (voir « En cas d'échec et reprise »).

### Contrôle du réglage : ce que l'API permet et ne permet pas

L'API GitHub expose ce réglage : `GET /repos/{dépôt}/actions/permissions/workflow` renvoie
`can_approve_pull_request_reviews` (c'est l'option « Allow GitHub Actions to create and approve pull requests »).
Mais cette lecture exige le droit d'**administration** du dépôt, que le jeton éphémère d'un workflow n'a pas. Le
workflow tente donc la lecture (`tools/release.py check-pr-capability`) et distingue trois cas :

| Verdict | Signification | Effet |
|---|---|---|
| `denied` | le réglage est lisible et désactivé | le workflow s'arrête **avant toute branche ou PR**, avec le nom exact du réglage |
| `allowed` | le réglage est lisible et activé | le workflow continue ; **ce n'est pas une garantie** : une règle d'organisation ou de branche peut encore refuser la PR |
| `unknown` | la lecture est impossible (cas probable avec le jeton du workflow) | le workflow continue ; **le contrôle ne protège alors de rien** et seule la reprise (ci-dessous) évite un blocage |

La capacité de créer une PR ne peut donc pas être garantie à l'avance : le contrôle est un garde-fou partiel, présenté
comme tel. Le verdict est écrit dans le résumé de l'exécution, y compris en simulation (`dry_run`).

## Tags des versions publiées

Le tag annoté `vX.Y.Z` marque le commit de `main` qui publie la version `X.Y.Z`. Il est créé par le workflow
**Tag release** (`.github/workflows/tag.yml`), séparé du workflow de release, **uniquement depuis `main`**, jamais
depuis `develop` ni une branche de travail. Deux déclenchements :

- **automatique, à chaque push sur `main`** (donc à chaque promotion) : la version est **lue dans `pyproject.toml` du
  commit poussé**, jamais fournie de l'extérieur.
  - si le tag `vX.Y.Z` existe déjà, il n'y a rien à faire (cas normal d'un push sans nouvelle version) : le workflow
    réussit et le dit dans son résumé ;
  - sinon, mêmes garde-fous que ci-dessous, plus : le commit poussé doit être un **merge commit à deux parents dont
    le second est contenu dans `develop`** (une vraie promotion), et rester contenu dans `main`. Sans cela, erreur
    claire et aucun tag ;
  - le tag est posé **sur le commit poussé**, pas sur la tête de `main` au moment de la création : si `main` a avancé
    entre-temps, le tag reste sur la promotion. Il n'y a pas de simulation sur un push : la création est réelle dès que
    les garde-fous passent ;
- **manuel, en secours** (`workflow_dispatch`, inchangé) : version obligatoire, simulation (`dry_run`) par défaut,
  tag posé sur la tête de `main` validée par la simulation. À utiliser si l'automatique a échoué ou pour un tag
  manquant.

La logique de décision (`skip`, `create` ou erreur) est dans `tools/release.py auto-tag` ; les scripts des jobs qui
créent le tag et le brouillon sont exécutés pour de bon par les tests, dans des dépôts Git temporaires.

Garde-fous (tous vérifiés par `tools/release.py check-tag` et par des tests) :

- déclenchement par un push sur `main` ou manuel (`workflow_dispatch`, **simulation (`dry_run`) par défaut**), refus de
  tout autre événement, de toute référence autre que `refs/heads/main` et de tout autre dépôt ;
- la version demandée doit être valide (`X.Y.Z`) et **identique, caractère pour caractère**, à celle de `pyproject.toml`
  sur `main` ; `CHANGELOG.md` doit contenir la section `## [X.Y.Z]` ;
- un tag existant est **refusé** : un tag n'est jamais déplacé, écrasé ni supprimé (aucun `--force`, aucune suppression
  dans le workflow) ;
- le tag est **annoté** (`git tag -a`), posé sur le commit de `main` validé par la simulation ; si `main` a bougé entre la
  simulation et la création, le workflow s'arrête ;
- permissions minimales : `contents: read` partout, `contents: write` seulement pour les deux jobs qui créent le tag et
  le brouillon, durée limitée à quelques minutes ; aucun secret.

### Brouillon de la release GitHub

Une fois le tag créé, le job `draft-release` prépare la release GitHub `vX.Y.Z` en **brouillon**. Ses notes sont la
section `## [X.Y.Z]` du `CHANGELOG.md` du commit tagué (`tools/release.py release-notes`), avec les lignes de chaque
entrée recollées, car une page de release affiche chaque retour à la ligne.

Un brouillon n'est visible que des personnes qui peuvent écrire dans le dépôt, et il ne lance aucun workflow : sa
publication reste une action manuelle (voir « Publier une version »). Une release qui existe déjà pour ce tag, en
brouillon ou publiée, n'est jamais modifiée. Si ce job échoue, le tag reste : relancer le job en échec, ou créer la
release à la main depuis le tag.

### Secours : créer un tag manquant à la main

Lorsqu'une version est publiée sur `main` (`pyproject.toml` et `CHANGELOG.md` l'indiquent) sans son tag, le tag peut être
créé à la main. Le tag se pose sur le `main` **au moment de l'exécution**, qui contient donc aussi les changements
fusionnés depuis, pas seulement le commit de la release. Procédure, **uniquement après un feu vert explicite** :

1. GitHub, onglet **Actions**, workflow **Tag release**, **Run workflow** : branche **main**, version du tag manquant
   (`X.Y.Z`), **dry_run coché**. Vérifier dans le résumé : tag `vX.Y.Z` autorisé, commit de `main` visé attendu.
2. Relancer avec **dry_run décoché** pour créer le tag annoté `vX.Y.Z` sur ce commit, puis le brouillon de sa release
   GitHub.
3. Vérifier en local : `git fetch --tags`, `git cat-file -t vX.Y.Z` (affiche `tag`) et `git show vX.Y.Z`.

Si le tag est posé sur un mauvais commit, le workflow ne le corrigera jamais, ni son brouillon : ne pas publier ce
brouillon. La décision (et toute suppression ou remplacement) revient à une action manuelle, volontaire et documentée.

## Publication sur PyPI

Le paquet est publié sur PyPI sous le nom **`patchwork-scan`** : le nom `patchwork` appartient à un autre projet. Seul le
nom de la distribution change ; la commande (`patchwork`), le paquet importable (`patchwork`), le nom de l'outil dans
les rapports et le nom du dépôt restent les mêmes. `pipx install patchwork-scan` ou `uv tool install patchwork-scan`
installe la commande `patchwork`. La même commande porte aussi le nom du paquet, `patchwork-scan`, parce que
`uvx patchwork-scan` la cherche sous ce nom.

Le workflow **Publish** (`.github/workflows/publish.yml`) a deux jobs :

- **`build`**, à chaque pull request, à chaque push sur `develop` ou `main` et à chaque release : construit le sdist et la
  wheel (`uv build`), puis les contrôle avec `twine check --strict` et `tools/check_dist.py` (nom et version des
  métadonnées égaux à ceux de `pyproject.toml`, base de remédiation embarquée dans la wheel à l'identique de
  `knowledge/`, seul le paquet `patchwork` dans la wheel, ni lien ni image relatifs restants dans le README de PyPI).
  Les fichiers sont déposés comme artefact `dist`. Un paquet cassé est donc détecté dans la PR, pas à la release. Sur une
  release, le job refuse aussi une pré-release, un commit qui n'est pas sur `main` et un tag qui n'est pas `v` suivi de
  la version de `pyproject.toml` ;
- **`publish`**, uniquement quand une **release GitHub est publiée**, après `build` : envoie l'artefact `dist` sur PyPI.

Il n'y a aucun déclenchement sur un tag ni sur un brouillon : ce que crée `GITHUB_TOKEN` (le workflow `Tag release`) ne
lance aucun autre workflow, la publication part donc de la release GitHub publiée à la main.

La publication utilise le **Trusted Publishing** (OpenID Connect) : aucun jeton, mot de passe ni secret PyPI nulle part.
Le job `publish` s'exécute dans l'environnement `pypi` (relecteur requis) avec pour seule permission `id-token: write`,
et ne récupère pas le dépôt. PyPI n'accepte l'envoi que depuis ce dépôt, ce fichier de workflow et cet environnement.
Les tests hors ligne sont `test_pypi_packaging.py` (métadonnées, liens du README), `test_check_dist.py` et
`test_publish_workflow.py` ; la vraie construction est contrôlée par le job `build`.

Le README affiché sur PyPI est `README.md`, dont les liens relatifs sont réécrits en liens absolus **épinglés sur le tag
de la version** (`…/blob/vX.Y.Z/…`), et non sur `main` : la page PyPI d'une version est figée, ses liens montrent donc la
documentation de cette version. Sur une PR, le tag n'existe pas encore et ces liens ne mènent nulle part avant la
release, ce qui est normal (`tools/check_dist.py` ne contrôle que le nom de la référence). Les liens `Documentation` et
`Changelog` du projet restent sur `main` : ce sont des liens vivants.

Les images du README gardent elles aussi un chemin relatif dans le dépôt. Une règle à part, appliquée avant celles des
liens, les fait pointer vers le fichier brut au même tag (`https://raw.githubusercontent.com/…/vX.Y.Z/…`) : une adresse
`/blob/` renvoie une page HTML, l'image serait donc cassée sur PyPI. `tools/check_dist.py` refuse une image relative, une
image en `/blob/` et une image épinglée sur une autre référence.

### Prérequis du dépôt (une seule fois)

- un compte PyPI avec authentification à deux facteurs ;
- sur PyPI, un **pending publisher** (Account settings > Publishing) : projet `patchwork-scan`, propriétaire `Deniz09OK`,
  dépôt `Patchwork`, workflow `publish.yml`, environnement `pypi`. La première publication crée le projet ;
- sur GitHub, l'environnement `pypi` (Settings > Environments) avec un **relecteur requis** (le propriétaire).

### Publier une version

1. La version est sur `main`, et son tag `vX.Y.Z` existe avec un brouillon de sa release (étapes 1 à 6 de la procédure
   de release).
2. Sur GitHub, **Releases** : ouvrir le brouillon `vX.Y.Z`, relire ses notes et ajouter une introduction si elle est
   utile. **Ne pas** cocher « pre-release ». **Publish release**. Sans brouillon (job en échec), passer par **Draft a
   new release** : tag existant `vX.Y.Z`, titre `vX.Y.Z`, notes = la section `## [X.Y.Z]` de `CHANGELOG.md`.
3. Le workflow **Publish** démarre. Vérifier que `build` est vert, puis **approuver** le job `publish` quand GitHub
   demande la relecture de l'environnement `pypi`.
4. Vérifier <https://pypi.org/project/patchwork-scan/> (version, README, liens), puis `pipx install patchwork-scan` (ou
   `pipx upgrade patchwork-scan`) et `patchwork --version`.

Une version publiée sur PyPI **ne peut jamais être republiée**, même après suppression : rien n'est écrasé. En cas
d'erreur, ne pas chercher à réutiliser le numéro : corriger sur `develop` et publier une nouvelle version **patch** (une
version défectueuse peut être marquée *yanked* sur PyPI, ce qui la cache seulement aux installateurs). Le workflow ne
saute jamais un fichier existant (`--skip-existing`).

## En cas d'échec et reprise

Si l'exécution est interrompue après la création de `release/vX.Y.Z` (réglage refusé, erreur réseau, etc.), la branche
reste : le workflow ne supprime ni n'écrase jamais une branche. **Relancer le workflow avec le même niveau** reprend :

| État rencontré | Action |
|---|---|
| branche absente, aucune PR | crée la branche et la PR |
| branche **conforme**, aucune PR | ouvre seulement la PR (aucun push) |
| branche conforme, PR ouverte | rien à faire |
| branche **différente** de celle attendue | refus, rien n'est modifié |
| PR fermée ou fusionnée, ou PR sans branche | refus, à examiner à la main |
| tag `vX.Y.Z` ou section du journal déjà présents | refus : version déjà publiée |

Une branche est **conforme** si elle a exactement un commit de plus que `develop`, ne modifie que `pyproject.toml`,
`uv.lock` et `CHANGELOG.md`, et si ces trois fichiers sont identiques, octet pour octet, à ceux que produit le calcul de
version à partir du commit parent (la date du journal est celle du commit). Le contrôle est refait avant d'agir : l'état
a pu changer depuis la simulation. Si la reprise est refusée, corriger ou supprimer la branche à la main, puis relancer.
Si le réglage reste désactivé, ouvrir la PR à la main depuis la branche conforme.

## Garde-fous du workflow

- Déclenchement **manuel uniquement** (`workflow_dispatch`) : aucun événement `pull_request`, `pull_request_target`,
  `push` ni planifié, donc aucune exécution depuis un fork ou une branche de travail.
- Chaque job commence par refuser tout événement autre que le déclenchement manuel, tout dépôt autre que
  `Deniz09OK/Patchwork` et toute référence autre que `refs/heads/develop` (« This workflow only runs from
  develop ») ; les extractions se font sur `develop`.
- Permissions minimales : `contents: read` partout, sauf le job qui ouvre la PR (`contents: write` pour pousser la
  branche `release/*`, `pull-requests: write`). Aucun secret : seul le jeton éphémère du dépôt est utilisé.
- Une seule exécution à la fois (`concurrency`), sans annulation.
- Les entrées du formulaire passent par des variables d'environnement, jamais dans le texte des scripts.
- Échec clair avec un message : niveau ou version invalide, tag `vX.Y.Z` déjà présent, version déjà dans le journal,
  branche existante non conforme, PR fermée, journal sans entrée, `uv.lock` non régénéré, fichiers modifiés inattendus,
  réglage de création de PR refusé (quand il est lisible).
- Le workflow ne pousse qu'une branche **nouvelle**, sans force-push, après avoir vérifié que son contenu est celui
  attendu ; il ne supprime ni n'écrase jamais une branche existante.
- Aucun commit sur `develop` ou `main`, aucun force-push, aucun tag, aucune release publique.

## Tester sans publier

Le calcul est dans `tools/release.py` (bibliothèque standard seule, sans réseau). Tout se vérifie en local. La première
commande affiche la version suivante, la seconde lance les tests :

```
uv run python tools/release.py next --bump minor
uv run pytest tests/unit/test_release.py tests/unit/test_release_workflow.py tests/unit/test_version_consistency.py
```

Les tests couvrent les trois niveaux, les versions et niveaux invalides, les doublons, l'édition de `pyproject.toml` et
du journal, la cohérence des versions, la reprise (branche absente, conforme sans PR, PR existante, branche divergente,
réglage refusé ou illisible, sur des dépôts Git temporaires locaux) et l'analyse statique du workflow (déclencheurs, garde `develop`, permissions,
absence de secret, de tag et de push vers `develop` ou `main`). Le workflow a déjà servi pour de vrai
pour les versions publiées jusqu'ici ; une simulation (`dry_run`) d'abord reste la pratique recommandée avant toute
exécution réelle.
