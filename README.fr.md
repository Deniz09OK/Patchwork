# Patchwork

[English](README.md) | Français

[![État de la CI](https://github.com/Deniz09OK/Patchwork/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Deniz09OK/Patchwork/actions/workflows/ci.yml)
[![Version sur PyPI](https://img.shields.io/pypi/v/patchwork-scan)](https://pypi.org/project/patchwork-scan/)
[![Versions de Python acceptées](https://img.shields.io/pypi/pyversions/patchwork-scan)](https://pypi.org/project/patchwork-scan/)
[![Licence du projet](https://img.shields.io/pypi/l/patchwork-scan)](LICENSE)

> Détecter les vulnérabilités connues de la stack d'un site web, puis expliquer précisément comment les corriger.

Patchwork est un outil open source en ligne de commande qui inspecte un site web **dont vous êtes propriétaire ou
pour lequel vous avez une autorisation de test**. Il détecte les technologies et versions utilisées, les compare aux
données publiques de vulnérabilités et produit un rapport priorisé. Ces données sont CVE (la liste publique des failles
connues), CISA KEV (les failles que des attaquants utilisent déjà) et EPSS (la probabilité qu'une faille soit bientôt
utilisée). Pour les failles couvertes par sa base de connaissances, le rapport donne une **remédiation concrète et
validée**. Cette base est encore petite : quand elle n'a pas de fiche pour une faille, le rapport le dit et n'invente
jamais de correctif.

La plupart des scanners s'arrêtent à « voici une liste de CVE ». L'objectif de Patchwork est l'étape suivante :
*que dois-je changer, et où ?*

> **Statut : pré-alpha.** Patchwork est un projet jeune : il est utilisable et testé, mais ses options et ses rapports
> peuvent encore changer. Le terminal et les rapports sont en anglais.

Les versions suivent le versionnage sémantique ; voir [`CHANGELOG.md`](CHANGELOG.md) et
[`docs/fr/versioning.md`](docs/fr/versioning.md).

## Démo

![Enregistrement d'un terminal : Patchwork scanne le laboratoire local, liste les expositions, composants et CVE trouvés, puis écrit ses rapports](docs/demo/demo.gif)

Un vrai scan d'un laboratoire local volontairement vulnérable, enregistré avec Patchwork 0.7.1. Le cache de NVD (la
base de données américaine qui décrit les CVE) a été rempli hors caméra : un premier scan est donc plus lent.

- Rapport d'exemple : en [Markdown](docs/demo/report/patchwork-report.md), lisible sur GitHub, ou en
  [HTML](docs/demo/report/patchwork-report.html), à télécharger et à ouvrir dans un navigateur.
- Tous les fichiers de l'enregistrement sont dans [`docs/demo/`](docs/demo/README.fr.md). Pour lancer le laboratoire
  vous-même, voir [`demo/README.fr.md`](demo/README.fr.md).

Une CVE trouvée par version est à vérifier : ce n'est pas une preuve.

## Ce que l'outil fait aujourd'hui

- Reconnaissance passive : en-têtes HTTP, cookies, détection des technologies et de leurs versions.
- Corrélation CVE : technologie + version -> CPE (les noms que NVD donne aux produits) -> NVD, enrichie avec CISA KEV et
  EPSS pour la priorisation.
- Contrôles de mauvaise configuration. Disponible : expositions de `/.git/HEAD`, de `/server-status` et du listage de
  répertoire (mode `active-safe`). Prévu, pas encore implémenté : en-têtes de sécurité manquants, flags de cookies
  faibles, contrôles TLS.
- Remédiation : une base de connaissances versionnée et validée (YAML) associe les failles qu'elle couvre à un
  correctif (version cible, extrait de configuration).
- Rapport : Markdown / HTML / JSON avec sévérité, priorité, preuve, niveau de confiance et, quand la base en
  contient un, le correctif.
- IA facultative, éteinte par défaut, sur votre PC ou en ligne : elle explique chaque problème avec des mots simples, et
  n'écrit jamais les étapes de la correction. Voir [`docs/fr/ai-setup.md`](docs/fr/ai-setup.md).

## Ce que l'outil ne fait volontairement pas

- Pas d'exploitation, pas de brute force, pas de déni de service, pas de scan sans autorisation.
- Pas de recherche de failles dans le code de votre propre application (XSS, injection SQL, IDOR).

Détails dans [`docs/fr/scope.md`](docs/fr/scope.md).

## Avertissement légal

Ne scannez que des systèmes dont vous êtes propriétaire ou pour lesquels vous avez une **autorisation écrite
explicite**. Un scan non autorisé peut être illégal. Les auteurs déclinent toute responsabilité en cas de mauvais
usage. Lisez [`docs/fr/ethics-and-legal.md`](docs/fr/ethics-and-legal.md).

## Installation

Patchwork est testé sous Windows et Linux, pas sous macOS.

**Sans Python**, le plus simple est [`uv`](https://docs.astral.sh/uv/), qui télécharge Python lui-même. Sous Windows :

```
winget install --id=astral-sh.uv -e
```

Sous macOS et Linux :

```
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Puis, dans un nouveau terminal :

```
uv tool install patchwork-scan
```

**Avec Python 3.12 ou plus récent et [pipx](https://pipx.pypa.io/)**, qui installe une commande Python à part de vos
autres programmes :

```
pipx install patchwork-scan
```

Vérifiez ensuite l'installation :

```
patchwork --version
```

Si le terminal ne trouve pas `patchwork`, lancez `uv tool update-shell` (`pipx ensurepath` avec pipx), puis ouvrez un
nouveau terminal. Le paquet s'appelle `patchwork-scan` parce que le nom `patchwork` appartient à un autre projet de
PyPI. La commande et le paquet Python gardent leur nom, `patchwork`.

- **Mise à jour** : `pipx upgrade patchwork-scan`, ou `uv tool upgrade patchwork-scan`.
- **Désinstallation** : `pipx uninstall patchwork-scan`, ou `uv tool uninstall patchwork-scan`. Le dossier
  `~/.patchwork` reste, avec le cache, les défis de propriété et le fichier de réglages, qui peut contenir vos clés :
  supprimez-le à la main.
- **Sans l'installer** : avec `uv`, écrivez `uvx patchwork-scan` au lieu de `patchwork` dans n'importe quelle commande.

## Premier scan

Cet exemple scanne une ancienne version de nginx sur votre propre ordinateur. Il demande
[Docker](https://docs.docker.com/get-started/get-docker/) :

```
docker run --rm -d --name patchwork-nginx -p 127.0.0.1:8080:80 nginx:1.18.0
patchwork scan http://127.0.0.1:8080 --i-am-authorized --allow-private --check-cve --format html
docker stop patchwork-nginx
```

La première commande démarre le serveur, que seul votre ordinateur peut joindre. La deuxième le scanne : le terminal
affiche `nginx - 1.18.0`, puis les CVE de cette version, la plus urgente d'abord. La troisième arrête le serveur et le
supprime.

**Ouvrez ensuite `patchwork-report.html` dans votre navigateur : c'est là que se trouvent les corrections.** Le fichier
est dans le dossier où vous avez lancé la commande.

Aucune clé n'est nécessaire. Ce premier scan prend environ 15 secondes : NVD est interrogé deux fois, avec 6 secondes
entre les deux requêtes. Les réponses sont gardées 24 heures, donc le scan suivant prend 5 à 10 secondes. Pour refaire
un scan, ajoutez `--force`, qui remplace le rapport : sans cette option, Patchwork n'écrase pas le fichier et s'arrête
avec le code de sortie `2`.

## Scanner son propre site

```
patchwork scan https://votre-site.example --i-am-authorized --check-cve --format html
```

Remplacez `https://votre-site.example` par l'adresse de votre site. `--i-am-authorized` veut dire « ce site est à moi,
ou j'ai une autorisation écrite ». Le scan lit au plus 25 pages, lentement (2 requêtes par seconde au plus), et ne
change rien sur le site.

## Comprendre le rapport

| Dans le rapport | Ce que cela veut dire |
|---|---|
| « What to do first » | Le haut du rapport, dès qu'il y a une CVE ou une exposition confirmée : commencez par là. Il donne les expositions, puis les composants qui ont des CVE, le plus urgent en premier, et la version corrigée si Patchwork la connaît. |
| CVE | Le numéro d'une faille publique. |
| CVSS | Sa gravité, de 0 à 10. |
| KEV | « yes » veut dire que des attaquants utilisent déjà la faille : à corriger en premier. |
| EPSS | La probabilité, de 0 à 1, que la faille soit utilisée dans les 30 prochains jours. |
| Priority | Un nombre qui sert seulement à trier les failles : 10 000 si la faille est dans KEV, plus EPSS × 1 000, plus CVSS × 10. |
| Confidence « probable » | La faille a été trouvée grâce au numéro de version : elle est à vérifier. |
| Badge vert, « Remediation that covers this CVE » | La correction couvre cette CVE. |
| Badge orange, « Indirect remediation » | C'est la mise à jour du composant, mais la règle ne cite pas cette CVE : à vérifier. |
| Badge rouge, « No validated remediation yet » | La base n'a pas encore de correction : voir les avis de l'éditeur. |
| Badge gris, « No CVE found for this version », « Not compared with the CVEs » ou « CVEs not checked » | Aucune CVE n'a été trouvée pour cette version, le composant n'a pas été comparé, ou les CVE n'ont pas été vérifiées. |

Une seule mise à jour corrige souvent beaucoup de CVE : les CVE d'un composant qui ont la même correction sont dans une
seule fiche, et son badge dit alors « these CVEs » (ces CVE).

NVD met parfois des semaines ou des mois à relier une CVE récente à un produit : les plus récentes peuvent manquer.

## Expliquer les problèmes avec une IA (facultatif)

Une IA peut expliquer chaque problème en une ou deux phrases simples. Elle n'écrit jamais les étapes de la correction.
Le plus simple est [Ollama](https://ollama.com) : c'est gratuit, et rien ne sort de votre ordinateur.

```
ollama pull llama3.2:3b
patchwork scan https://votre-site.example --i-am-authorized --check-cve --ai local --format html
```

Le [guide pas à pas](docs/fr/ai-setup.md) explique tout, avec les autres programmes et les services en ligne.

## Ce que Patchwork sait corriger aujourd'hui

Patchwork détecte 100 technologies, mais seulement 8 technologies sont comparées aux CVE : nginx, Apache, PHP, Python,
Express, WordPress, Drupal et jQuery. Voici ce que couvre la base de connaissances :

| Détecté | Correction dans la base |
|---|---|
| nginx | avant 1.30.9, et de 1.31.0 à 1.31.10 |
| Apache HTTP Server | de 2.4.0 à 2.4.71 |
| jQuery | de 1.0.3 à 3.4.1 |
| Express | avant 4.20.0 |
| Drupal | seulement pour CVE-2018-7600 |
| PHP | seulement pour CVE-2024-4577 |
| WordPress et Python | aucune pour l'instant : Patchwork cherche seulement leurs CVE |
| Les 92 autres technologies | aucune : elles sont détectées, mais pas comparées aux CVE |
| Expositions du mode `active-safe` | une pour chacune des trois : `/.git/HEAD`, `/server-status` et le listage de répertoire |

## Utilisation

Les commandes les plus courantes :

```
patchwork scan https://votre-site.example --i-am-authorized --check-cve
patchwork scan https://votre-site.example --i-am-authorized --check-cve --format html --output rapports/ --force
patchwork scan https://votre-site.example --i-am-authorized --check-cve --fail-on high
patchwork scan --help
```

La première écrit seulement dans le terminal. La deuxième remplace le rapport du dossier `rapports/`. La troisième donne
le code de sortie `1` si une CVE a un score élevé ou critique, par exemple pour arrêter une CI. La dernière liste toutes
les options.

Le code de sortie est `0` pour un scan complet, `1` si un seuil comme `--fail-on` est atteint, `2` si la commande est
refusée avant le scan, `3` après une erreur ou si le résultat est partiel, et `130` après `Ctrl+C`.

Le reste est dans [`docs/fr/usage.md`](docs/fr/usage.md) : chaque code de sortie en détail, les limites de la recherche
des CVE, la preuve de propriété et le mode `active-safe`, les fichiers des rapports, le scan sans réseau et l'IA.

## Documentation

| Document | Contenu |
|---|---|
| [`docs/fr/usage.md`](docs/fr/usage.md) | Commandes, options et codes de sortie en détail |
| [`docs/fr/ai-setup.md`](docs/fr/ai-setup.md) | Choisir et installer une IA, pas à pas |
| [`docs/fr/scope.md`](docs/fr/scope.md) | Ce qui est dans le périmètre ou non, limites, feuille de route |
| [`docs/fr/ethics-and-legal.md`](docs/fr/ethics-and-legal.md) | Modèle d'autorisation et garde-fous de sécurité |
| [`docs/fr/architecture.md`](docs/fr/architecture.md) | Pipeline, arborescence, modèles de données, stack |
| [`docs/fr/testing.md`](docs/fr/testing.md) | Stratégie de test et cibles de test légales |
| [`docs/fr/ai.md`](docs/fr/ai.md) | Comment marche la partie IA, pour les développeurs |
| [`CONTRIBUTING.fr.md`](CONTRIBUTING.fr.md) | Workflow, conventions de commit et de PR |
| [`SECURITY.fr.md`](SECURITY.fr.md) | Signaler une vulnérabilité de Patchwork lui-même |

Un bug ou une idée ? Ouvrez une [issue](https://github.com/Deniz09OK/Patchwork/issues/new/choose) avec le formulaire
adapté, sans cible réelle, adresse IP ni clé d'API. Une vulnérabilité de Patchwork lui-même ne se signale jamais en
issue publique : voir [`SECURITY.fr.md`](SECURITY.fr.md).

## Développement

Pour travailler sur Patchwork lui-même, depuis les sources. Prérequis : Python 3.12+ et
[`uv`](https://docs.astral.sh/uv/).

```
uv sync
uv run pre-commit install
uv run pytest
uv run ruff check .
uv run mypy --strict src/
uv run python -m patchwork.remediation.validate knowledge
```

`uv run pytest` lance toute la suite, qui prend environ 20 minutes sur un ordinateur portable. Pour un petit changement,
lancez seulement les tests qu'il concerne, par exemple `uv run pytest tests/unit/test_cli.py`.

Après `uv sync`, la commande est `uv run patchwork`, par exemple `uv run patchwork --help`. Le workflow et les
conventions du projet sont dans [`CONTRIBUTING.fr.md`](CONTRIBUTING.fr.md).

## Licence

[MIT](LICENSE)
