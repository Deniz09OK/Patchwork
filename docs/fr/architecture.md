# Architecture

[English](../architecture.md) | Français

## 1. Vue d'ensemble

Patchwork est un pipeline de petites étapes indépendantes. Chaque étape reçoit des données typées et en produit en
sortie, ce qui rend les étapes testables isolément et remplaçables.

```
            +---------+    +-------------+    +-------------+    +--------------+    +----------+
   URL  --> | safety  | -> |    recon    | -> | fingerprint | -> |  correlate   | -> | remediate| --> rapport
  cible     | (garde) |    | HTTP/TLS/   |    | techs +     |    | CPE -> CVE   |    | base de  |    md/html/json
            +---------+    | cookies/crawl|   | versions    |    | KEV, EPSS    |    | connaiss.|
                 |         +-------------+    +-------------+    +--------------+    | (+ IA ?) |
                 |                                                                   +----------+
                 +--> exposure (sondes active-safe, signatures structurelles) -----------^
```

- **safety** contrôle tout le trafic destiné à la cible : flags d'autorisation, validation des IP, limitation de débit.
  Aucun autre module ne contacte directement la cible (voir [`ethics-and-legal.md`](ethics-and-legal.md)).
- **recon** collecte les observations brutes (réponses, en-têtes, certificats, crawl borné). `ReconCollector` utilise
  exclusivement `TargetClient` et la connexion GET existante pour produire les observations HTTP et TLS, sans requête
  supplémentaire. Les cookies sont limités à leurs noms et attributs de sécurité, sans conserver leurs valeurs.
  `BoundedCrawler` applique `robots.txt`, la même origine, la profondeur et le nombre maximal de pages configurés. Il
  ne lit chaque page qu'une fois : les liens et les technologies viennent de la même lecture. Cette lecture et la
  détection des technologies comptent dans la durée maximale du scan. Une erreur propre à une page (redirection vers une
  autre origine ou vers une adresse non publique, réponse trop volumineuse, trop lente ou avec une compression non lue,
  erreur de transport, boucle de redirections) n'arrête que cette branche : la destination est refusée et jamais suivie,
  la page est signalée et les observations déjà collectées sont conservées. Une erreur qui concerne le scan (cible
  injoignable ou qui limite le débit après trois essais, ou qui demande une attente de plus de 10 secondes, connexion
  TLS refusée dès le premier, durée maximale dépassée) arrête le crawl en conservant ses observations : le résultat est
  partiel. Il l'est aussi, sans arrêter le crawl, quand la page de départ répond par une erreur (HTTP 400 ou plus, sauf
  429 et 503 : elle est analysée comme les autres), quand la compression d'une page n'est pas lue, quand ses données
  compressées s'arrêtent avant la fin (ce qui a été lu est analysé), et quand des liens ou des versions ont été ignorés.
  Une page de départ illisible fait échouer le scan, faute d'observation à conserver, sauf une redirection refusée :
  elle est signalée, sans aucune page explorée. Le message d'une erreur est une phrase fixe selon son type
  (`describe_error`), ou selon la cause d'une connexion TLS refusée (`tls_refusal`) : le texte de la bibliothèque HTTP
  n'est jamais affiché, car il cite la réponse. Quand la page d'accueil ou `robots.txt` redirige vers une autre origine,
  le message ajoute seulement l'origine à scanner ; pour une page liée, il ne nomme pas cette origine.
- **safety/ownership** crée les défis de propriété locaux du mode active-safe (jeton aléatoire, hachage seul sur disque,
  une origine = un défi de 24 h) et définit `OwnershipProof`, la capacité que seule la vérification peut produire ; il
  ne fait aucune requête réseau.
- **safety/verification** (`verify_ownership`) vérifie la publication du jeton (fichier `.well-known` puis balise meta,
  deux requêtes au plus via `TargetClient`, sans redirection ni nouvelle tentative), épingle les adresses validées et
  délivre l'`OwnershipProof`. Il lit le `<head>` comme un navigateur, et refuse la balise au moindre doute. Il est
  appelé par `cli.py` pour `patchwork verify` et pour `scan --mode active-safe`.
- **safety/probes** (`ActiveProbeClient`) est le client des sondes actives : il ne se construit qu'à partir d'une
  `OwnershipProof` valide et ne s'utilise que par `ProbeId` (catalogue fermé de trois sondes). Il envoie les sondes et
  renvoie des `ProbeResponse` brutes, sans les interpréter : c'est le rôle d'**exposure/interpret** (voir ci-dessous).
  Seul `active.py`, l'exécuteur du mode active-safe, l'importe : le crawler passif ne peut pas l'atteindre. Le
  catalogue et la forme des réponses vivent dans `safety/catalog`, sans aucun code réseau.
- **exposure/interpret** interprète localement des `ProbeResponse` déjà obtenues (`exposed`, `not_exposed`,
  `inconclusive`, `error`). Il n'importe aucun client ni module réseau ni `logging` (vérifié par analyse statique) et ne
  produit que des `ProbeResult` sans extrait du corps.
- **fingerprint** transforme les observations en `Component(name, version, evidence, confidence)`. Le moteur couvre
  100 technologies : serveurs/proxys, langages, frameworks back-end et JS, CMS, plugins WordPress, outils exposés et
  composants d'infrastructure. Les preuves viennent d'en-têtes, de balises meta generator, d'URL de scripts, de
  feuilles de style et d'images, d'attributs de la balise html et de noms de cookies : jamais du texte visible de la
  page. Le moteur ignore une adresse illisible ou de plus de 8 000 caractères, un script qu'un navigateur n'exécute pas
  (`type="text/plain"`) et le contenu de `<template>` ou de `<textarea>`. Le chemin d'un fichier ne révèle WordPress,
  une de ses extensions, Drupal, Magento, OpenCart, Bitrix ou Odoo que si ce fichier est sur le site : l'hôte de la
  page, avec ou sans `www.`, ou un de ses sous-domaines. Une bibliothèque JavaScript compte d'où qu'elle vienne. Chaque
  version trouvée donne son propre composant (voir « Lecture des versions » dans la section 6). Par version et par page,
  au plus 10 preuves différentes sont gardées, et 10 sans version. Chaque technologie possède une fixture positive et
  négative. Seules les technologies avec une table CPE relue participent à la corrélation CVE ; une signature seule ne
  suffit pas à inventer une correspondance NVD. Ces 8 technologies en ont une : nginx, Apache, PHP, Python, Express,
  WordPress, Drupal et jQuery.
- **exposure** produit les seuls résultats de configuration d'aujourd'hui, et seulement en mode `active-safe` :
  l'exposition de `/.git/HEAD`, de `/server-status` et du listage de répertoire (les trois sondes de `safety/catalog`).
  Une exposition n'est déclarée que sur une signature structurelle observée, jamais sur un simple code 200, et aucun
  extrait du corps n'est conservé. Les contrôles d'en-têtes de sécurité, de flags de cookies et de TLS ne sont pas
  encore implémentés : `recon` n'en conserve que les observations. Voir
  [`scope.md`](scope.md#3-dans-le-périmètre-mvp) pour le périmètre prévu.
- **correlate** associe les composants aux CVE et les enrichit (CVSS, KEV, EPSS).
- **remediate** rattache un correctif de la base de connaissances à chaque résultat ; la couche IA optionnelle peut
  expliquer le problème avec des mots simples, jamais les étapes.
- **report** produit les résultats en Markdown, HTML et JSON.

## 2. Stack technique

| Besoin | Choix | Pourquoi |
|---|---|---|
| Langage | Python 3.12+ | Itération rapide ; écosystème riche ; accessible aux contributeurs |
| Paquets / environnement | `uv` + `pyproject.toml` | Un seul outil rapide pour les dépendances, le venv et le lockfile |
| CLI | `typer` | CLI typée et auto-documentée |
| HTTP | `httpx` (async) | Timeouts, facile à simuler ; HTTP/1.1 seulement |
| Modèles / validation | dataclasses standard, `pydantic` v2 | Des dataclasses entre les étapes ; `pydantic` pour le rapport et la base de connaissances, dont le contenu est validé |
| Parsing HTML | `html.parser.HTMLParser` (bibliothèque standard, adapté dans `markup.py`) | Parsing sans dépendance supplémentaire pour la détection |
| Gestion des versions | `packaging` (+ logique de plages maison) | Comparaison de versions pour les plages de CVE |
| Templates | `jinja2` | Rapports HTML/Markdown |
| Cache | SQLite (`sqlite3` de la bibliothèque standard) | Cache local sans dépendance pour NVD/KEV/EPSS |
| Tests | `pytest`, `pytest-asyncio`, `trustme` | Transports `httpx` factices, résolveur DNS factice et serveurs HTTP locaux ; certificats TLS éphémères pour les tests locaux |
| Lint / format | `ruff` | Un seul outil |
| Types | `mypy --strict` sur `src/` | Attraper tôt les erreurs d'interface |
| Hooks | `pre-commit` | Lint, format et types avant chaque commit ; les tests sont laissés à la CI |
| CI | GitHub Actions | Lint, types, tests sous Linux + Windows avec Python 3.12 ; tests sous Linux avec Python 3.13, 3.14 et 3.15 |

Tout ce qui précède est gratuit, et open source sauf GitHub Actions. Les versions exactes sont figées dans `uv.lock`.

## 3. Arborescence du dépôt

```
Patchwork/
├── README.md
├── README.fr.md
├── LICENSE
├── CONTRIBUTING.md
├── CONTRIBUTING.fr.md
├── CODE_OF_CONDUCT.md
├── CODE_OF_CONDUCT.fr.md
├── SECURITY.md
├── SECURITY.fr.md
├── CHANGELOG.md               # journal des modifications, tenu par le workflow Changelog develop
├── pyproject.toml
├── uv.lock
├── .python-version
├── .gitignore
├── .pre-commit-config.yaml
├── .github/
│   ├── workflows/             # workflows GitHub Actions
│   │   ├── ci.yml             # lint, types, tests sur chaque PR et chaque push vers develop ou main
│   │   ├── changelog.yml      # entrée du journal ajoutée après chaque fusion dans develop
│   │   ├── publish.yml        # construction et contrôles du paquet PyPI ; publication à une release GitHub
│   │   ├── release.yml        # préparation d'une version : branche et PR de release (déclenchement manuel)
│   │   └── tag.yml            # tag annoté vX.Y.Z et brouillon de release, créés à la promotion sur main
│   ├── dependabot.yml         # mises à jour hebdomadaires des actions et des dépendances uv, vers develop
│   ├── CODEOWNERS             # propriétaire du code du dépôt
│   ├── ISSUE_TEMPLATE/        # formulaires d'issue (bug, fonctionnalité) et désactivation des issues vides
│   └── pull_request_template.md  # modèle de description de PR
├── demo/                      # laboratoire local volontairement vulnérable, et enregistrement de la démo
├── docs/                      # guide d'utilisation et documents de conception, en anglais
│   ├── demo/                  # démo enregistrée et son rapport d'exemple
│   └── fr/                    # versions françaises de ces documents (ce dossier)
├── tools/                     # scripts d'outillage, hors du paquet installé
│   ├── changelog.py           # entrée automatique du journal
│   ├── check_advisories.py    # comparaison des règles de nginx, d'Apache, de PHP et de WordPress avec les avis officiels
│   ├── check_dist.py          # contrôles de la wheel et du sdist construits, avant PyPI
│   ├── release.py             # calcul et application d'une version (SemVer)
│   └── ai_eval.py             # évaluation hors ligne de la couche IA
├── src/patchwork/
│   ├── __init__.py
│   ├── __main__.py            # point d'entrée de la commande : terminal, Ctrl+C, erreurs inattendues (code 3)
│   ├── active.py              # exécution des sondes du mode active-safe
│   ├── addresses.py           # limites des adresses de la cible, pour recon/, fingerprint/ et report/
│   ├── adapt.py               # explications par IA des remédiations, avant la construction du rapport
│   ├── check_ai.py            # un essai de l'IA choisie sur un exemple fixe : patchwork ai test
│   ├── cli.py                 # application typer : commandes, options, codes de sortie
│   ├── config.py              # réglages, valeurs par défaut, plafonds stricts
│   ├── distributions.py       # versions venues du paquet d'une distribution Linux, et leur avertissement
│   ├── local_files.py         # fichiers temporaires, fichiers et dossier privés, pour settings.py, safety/, cve/ et report/
│   ├── markup.py              # classe d'analyse HTML commune à recon/, exposure/ et safety/
│   ├── models.py              # types communs aux étapes : Component, Evidence, CVEFinding... (dataclasses)
│   ├── response_body.py       # corps d'une réponse, décompressé dans une limite, pour safety/ et cve/
│   ├── retry_after.py         # en-tête Retry-After, lu de la même façon par safety/ et cve/
│   ├── settings.py            # réglages de l'utilisateur : environnement, puis le fichier privé ~/.patchwork/.env
│   ├── safety/                # autorisation, validation IP, limiteur de débit, passerelle HTTP
│   ├── recon/                 # collecte HTTP/TLS, crawler
│   ├── fingerprint/           # règles de détection des technologies + moteur
│   ├── exposure/              # interprétation locale des réponses de sondes (exposé, non exposé, non concluant)
│   ├── cve/                   # clients NVD / KEV / EPSS, cache, correspondance CPE
│   ├── remediation/           # chargeur de la base, schéma, matcher, validation
│   ├── ai/                    # abstraction des fournisseurs (désactivé, programmes de cet ordinateur, services en ligne)
│   └── report/                # modèle du rapport (pydantic), moteurs de rendu + templates
├── knowledge/                 # base de remédiation (YAML), relue via des PR
│   ├── cves/
│   ├── config/
│   └── components/
└── tests/
    ├── unit/
    ├── integration/
    └── fixtures/              # réponses NVD enregistrées, exemples de réponses HTTP
```

Règles de base : une responsabilité par module ; les étapes échangent des données typées (voir la section 4) ; tout le
trafic destiné à la cible passe par `safety/`.

Les clients de `cve/` contactent uniquement les origines HTTPS fixes et déclarées de NVD, CISA KEV et FIRST EPSS. Les
fournisseurs de `ai/` sont désactivés par défaut et limités au fournisseur choisi ; les programmes locaux sont limités à loopback. Une
URL découverte dans une réponse de la cible ne peut jamais devenir l'origine d'une requête externe.

## 4. Modèles de données principaux

Le code est la référence pour les champs. Les données que les étapes échangent sont à trois endroits :

- [`models.py`](../../src/patchwork/models.py) contient les types communs, tous des dataclasses figées : les
  observations de la reconnaissance (`ReconObservation`), une technologie détectée (`Component`, avec ses `Evidence` et
  sa `Confidence`), une CVE qui la concerne (`CVEFinding`, avec sa `Severity`) et un correctif (`Remediation`).
- Quatre résultats sont définis par l'étape qui les donne : `CrawlResult`
  ([`recon/crawler.py`](../../src/patchwork/recon/crawler.py)), `CVEAssessment`
  ([`cve/service.py`](../../src/patchwork/cve/service.py)), `ProbeResult`
  ([`exposure/interpret.py`](../../src/patchwork/exposure/interpret.py)) et `AdaptationOutcome`
  ([`ai/service.py`](../../src/patchwork/ai/service.py)).
- [`report/model.py`](../../src/patchwork/report/model.py) contient `Report`, le contenu des trois formats de rapport,
  en modèles `pydantic` : voir la section 6 bis.

## 5. Base de connaissances de remédiation

La base est le cœur du projet. C'est de la **donnée, pas du code** : des fichiers YAML validés par un schéma pydantic
en CI. Les identifiants, les clés et le texte destiné à l'utilisateur sont en anglais.

```yaml
# knowledge/config/exp-git-head.yaml (extrait : certaines étapes, certains extraits et certaines références sont omis)
kind: config
id: EXP-GIT-HEAD
title: "Exposed Git repository: the .git/HEAD file is readable from the web"
severity: info
summary: >-
  The probe obtained /.git/HEAD, a file of the Git repository folder. The Git documentation describes HEAD as the
  reference to the active branch (or, in "detached HEAD", to a commit); the same folder also contains the references
  and the object database of the repository. This observation shows that the .git folder can be served by the site;
  it does not prove that the source code or secrets were read, nor that an exploitation took place: Patchwork never
  reads another .git file. The severity is not established by the source: the "info" level is not a CVSS score. The
  snippets cover nginx, Apache httpd and IIS, the only servers for which the official documentation provides the
  directives used; for another server, no remediation is validated in this knowledge base.
steps:
  - "Fix: remove the .git folder (and any repository copy or backup) from the directory served by the web server; publish only the necessary files, for example produced by a build step."
  # ... (cinq autres étapes)
snippets:
  - platform: nginx
    code: |
      # In the server block concerned. "location ~" syntax (regular expression) and "deny all"
      # from the nginx documentation. A "^~" prefix location covering this path would take precedence.
      location ~ /\.git(/|$) {
          deny all;
      }
  # ... (les extraits Apache et IIS)
references:
  - https://git-scm.com/docs/gitrepository-layout
  # ... (quatre autres références)
last_reviewed: 2026-12-05
cwe:
  - CWE-527
```

Une entrée peut aussi porter un champ facultatif `owasp` (par exemple `A05:2021`) ; aucune entrée de la base actuelle ne l'utilise.

Chaque fichier déclare son type avec `kind` (`cve`, `component` ou `config`) et se trouve dans le dossier
correspondant (`knowledge/cves/`, `knowledge/components/`, `knowledge/config/`), sous le nom `<identifiant en
minuscules>.yaml`. Une règle de composant ajoute `component`, `affected` (bornes `version_start_*` / `version_end_*`),
`fixed_in`, `cves` (les CVE que cette version corrige : une liste triée, sans doublon) et `backport_risk` (choix
explicite : le numéro de version annoncé par un logiciel packagé par une distribution ne prouve pas l'état des
correctifs). Son champ facultatif `also_fixed_in` donne, pour chaque ancienne branche encore corrigée, sa première
version sans faille connue : cette version et les suivantes de la branche ne sont pas touchées, et le rapport montre
seulement `fixed_in`. Le chargeur est volontairement strict : `yaml.safe_load` renforcé (clés dupliquées, ancres et alias
refusés, 64 Kio par fichier, UTF-8), champs inconnus refusés, références `https://` uniquement, caractères de contrôle
interdits, noms de composants limités à ceux qui disposent d'une table CPE. La commande
`python -m patchwork.remediation.validate [dossier]` valide toute la base (code de sortie 1 si une entrée est
invalide) ; elle est exécutée par la CI sous Linux et Windows. Une entrée non relue depuis plus de 365 jours produit un
avertissement non bloquant. Le dossier `knowledge/` est embarqué dans le paquet installé (`patchwork/knowledge`).

Ordre de recherche pour un résultat : identifiant exact (`CVE-...`) -> règle de composant (nom + plage de versions ->
« passer à X ») -> conseil générique au niveau CWE (non implémenté) -> « No validated remediation yet » (explicite,
jamais inventée). Des identifiants en `HDR-...` sont prévus, avec les contrôles des en-têtes de sécurité.

Le moteur (`remediation/engine.py`, `RemediationEngine`) applique cet ordre **sans le repli CWE**, qui n'est pas
implémenté (le champ `cwe` d'une entrée n'est qu'une métadonnée), et **sans l'IA** : l'explication optionnelle par IA
existe, mais hors du moteur, dans `adapt.py` (voir la section 6 quater). Le moteur cherche l'entrée de CVE exacte d'abord,
puis la règle du composant qui touche la version détectée (`affected`, sans `also_fixed_in`), sinon « No validated remediation yet »
(aucun composant ni CVE n'est complété par déduction). Une version incomplète, comme `3` pour jQuery, n'entre dans
aucune plage. Il charge la base
embarquée avec `importlib.resources` (ou celle du dépôt en développement) et la valide au chargement.
`remediate_config(probe_id)` résout une exposition observée par une sonde active : le `ProbeId` est associé par une
table fixe à une entrée `config` (`EXP-GIT-HEAD`, `EXP-SERVER-STATUS`, `EXP-DIR-LISTING`), sans correspondance
approximative ; sans entrée validée, le résultat est « No validated remediation yet ».
Comportements garantis :

- **Chevauchements** : si deux règles d'un même composant ont des plages qui se chevauchent, le moteur refuse la
  base avec `AmbiguousRulesError` (identifiants des règles et composant), sans jamais dépendre de l'ordre des
  fichiers ; les plages disjointes sont acceptées (par exemple deux branches d'un même logiciel).
- **Confiance** : celle du résultat est propagée telle quelle, jamais augmentée ; un résultat « possible » est
  présenté comme « to be verified manually ».
- **Mises en garde** (`Remediation.caveats`) : date de relecture et entrée non relue depuis plus de 365 jours ;
  « Patchwork does not check the installed fixes » dès qu'une version corrigée est proposée ; rétroportage possible
  quand `backport_risk` est vrai ; pour une règle de composant, la version corrige les avis cités et ne garantit pas
  l'absence d'autres vulnérabilités. Si les `cves` de la règle n'ont pas la CVE du résultat, une mise en garde le dit,
  avec les CVE de la règle, ou seulement leur nombre s'il y en a plus de 5.
- Les entrées `config` ne servent pas à la recherche d'une CVE ou d'un composant : le moteur les charge (un identifiant
  en double est refusé) et seule `remediate_config(probe_id)` les résout, pour les expositions observées par les sondes
  actives. La base en contient trois (`EXP-GIT-HEAD`, `EXP-SERVER-STATUS`, `EXP-DIR-LISTING`). Les recommandations de
  maintenance (fin de support) et les conditions de configuration ne sont pas représentées par le schéma actuel.

Chaque entrée exige `references` et `last_reviewed`. Un job de CI signale les entrées plus anciennes qu'un seuil.

## 6. Corrélation CVE

1. Normaliser le nom du composant en paires vendeur/produit CPE (table de correspondance `_CPE_NAMES` dans
   `src/patchwork/cve/correlate.py`). NVD range les CVE de nginx sous deux produits, `f5:nginx` et
   `f5:nginx_open_source` : les deux sont demandés, et une CVE présente dans les deux réponses ne compte qu'une fois.
   S'il manque une des réponses, nginx n'est pas évalué.
2. Interroger le cache local ; rafraîchir depuis NVD s'il est périmé (respecter les limites de débit, utiliser la clé
   API si fournie).
3. Évaluer les configurations NVD par rapport à la version détectée (voir « Règles d'évaluation » ci-dessous).
4. Attribuer la confiance : celle du composant détecté, plafonnée à `probable`, ou `possible` si la CVE est à vérifier
   manuellement (voir les mêmes règles). Elle n'est jamais augmentée par la corrélation.
5. Enrichir avec KEV et EPSS et calculer une **priorité** : KEV d'abord, puis EPSS, puis CVSS.

`severity` représente la gravité technique et `priority` l'ordre de traitement recommandé. La priorité vaut
`10000` si la CVE est dans KEV, plus `EPSS × 1000` arrondi, plus `CVSS × 10` arrondi. Les résultats sont triés par
priorité décroissante puis par identifiant, mais les résultats `possible` passent après tous les autres, quelle que soit
leur priorité, et ne comptent jamais dans `--fail-on`. Une version inconnue, non standard ou hors de la table CPE ne
produit pas de correspondance spéculative. Les réponses publiques sont conservées 24 h dans un cache SQLite ; la clé NVD
facultative n'entre jamais dans la clé de cache.

**Score.** Le score de base est celui de CVSS v3.1, sinon v3.0, v4.0 ou v2. Si NVD donne plusieurs scores pour cette
version de CVSS, celui qu'il marque comme principal (`Primary`) est gardé, sinon le plus haut.

**Lecture des versions.**

- Une version a un à quatre nombres et se lit en entier. Ce qui les suit (`-4ubuntu2`, `RC1`) ne la raccourcit jamais, et
  la preuve le garde, avec les commentaires entre parenthèses : `Apache/2.4.38-3+deb10u3 (Debian)`. Avec plus de quatre
  nombres ou plus de 64 caractères, la version est inconnue : une version coupée en serait une autre, avec d'autres CVE.
  Les lettres d'OpenSSL et le numéro de mise à jour de Java font partie de la version (`1.1.1c`, `1.8.0_221`).
- Une version est complète avec trois nombres pour Apache, nginx, PHP, Python, Express et Drupal 8 ou plus, et avec deux
  pour WordPress, jQuery et les branches plus anciennes de Drupal. Une version plus courte, comme `Apache/2.4`, peut
  être n'importe quelle version de cette branche. Elle est affichée comme « partial version », mais elle n'est pas
  envoyée à NVD (`cve_check` vaut `not_applicable`) et ne choisit aucune remédiation. Cette règle ne concerne que les
  technologies de la table CPE.
- Plusieurs versions d'une même technologie donnent plusieurs composants, chacun avec ses propres preuves, et tous sont
  comparés aux CVE. Une preuve sans version rejoint la première version trouvée. Un scan garde au plus 10 versions d'une
  même technologie : s'il y en a d'autres, il est partiel (code 3).
- La version de jQuery vient du nom de son fichier (`jquery-1.7.js`), sinon du dossier ou du paquet d'un CDN s'il a trois
  nombres (`/jquery/3.4.1/`, `jquery@3.4.1`), sinon du paramètre `ver` du jQuery fourni par WordPress
  (`/wp-includes/js/jquery/jquery.min.js?ver=3.7.1`). Pour `/jquery/1.7/` ou `jquery@3`, un CDN sert la dernière version
  de la branche : la version est alors inconnue.

**Composants non comparés.** Le terminal et les rapports citent chacun d'eux, avec sa raison :

- une technologie hors de la table CPE, une version inconnue ou une version incomplète. Ces trois raisons ne changent pas
  le code de sortie : sinon, tout site avec Bootstrap donnerait le code 3 ;
- des données NVD absentes ou incomplètes : le scan est partiel (code 3).

« No applicable CVE was found for the assessed components » ne s'affiche que si au moins un composant a été comparé.
Sinon, la phrase dit pourquoi rien ne l'a été.

**Règles d'évaluation des configurations.** L'arbre des configurations NVD est conservé (opérateurs `AND`/`OR`). Une CVE
est sûre (`probable`) si une de ses configurations correspond entièrement. Sinon, elle est à vérifier (`possible`) dans
deux cas :

- la version correspond, mais NVD demande aussi un système d'exploitation, et rien d'autre. Patchwork ne détecte pas le
  système d'exploitation, et ne le déduit pas de `(Debian)` ou de `(Win64)` ;
- NVD ne dit pas quelles versions du produit sont touchées.

Le terminal et la première mise en garde de la remédiation (`remediation.caveats`) donnent la raison. Sont inconnus,
donc jamais retenus : un autre produit ou un module (« running on »), une négation, un opérateur non géré, un champ CPE
d'édition, de langue ou de plateforme, sauf deux valeurs : l'édition logicielle `open_source`, utilisée par NVD pour
nginx, et la plateforme `node.js`, utilisée pour Express. La version CPE `-` signifie « sans objet » et jamais « toutes
les versions ». Une version détectée stable ne correspond pas à une pré-version ou une mise à jour (`8.1.0:rc1`, `beta`,
`sp1`).

**Robustesse des sources publiques (NVD, KEV, EPSS).**

- Réessais bornés : 4 tentatives au plus, backoff exponentiel avec jitter plafonné à 30 s, `Retry-After` respecté (une
  valeur supérieure au plafond abandonne la source), aucun réessai pour les erreurs client hors 429. Une source qui a
  épuisé ses tentatives n'est plus sollicitée pendant le scan.
- Débit : NVD est espacé de 6 s sans clé API et de 0,6 s avec clé (5 et 50 requêtes par 30 s) ; EPSS d'1 s entre deux
  lots de 100 CVE. À cause de ses deux produits, chaque version de nginx prend environ 6 s de plus sans clé.
- Taille des réponses : chaque réponse est lue en flux et refusée dès qu'elle dépasse le plafond de sa source
  (`max_response_bytes`, en octets décodés : une réponse compressée ne le contourne pas). Plafonds : NVD 16 Mio, KEV
  8 Mio, EPSS 1 Mio, soit 4 à 100 fois les tailles mesurées le 2026-12-17 (réponse NVD la plus lourde 2,06 Mo pour
  225 CVE, flux KEV 1,98 Mo pour 1850 entrées, lot EPSS de 100 CVE 9,3 Ko). Un `Content-Length` déjà au-dessus du
  plafond est refusé sans lire le corps. Le refus se comporte comme une panne de la source : donnée périmée possible
  avec `--allow-stale-cache`, jamais mis en cache, jamais réessayé, sans bloquer les autres requêtes.
- Pagination NVD : toutes les pages d'un CPE sont demandées (`startIndex`), au plus `MAX_PAGES` (10, soit 20 000 CVE),
  chacune espacée comme les autres requêtes et mise en cache sous sa propre clé. L'enveloppe de chaque page
  (`totalResults`, `startIndex`, `resultsPerPage`) doit être présente et cohérente avec la page demandée, son contenu et
  les pages précédentes. Sinon (plafond de pages atteint, page vide alors qu'il en manque, `totalResults` négatif ou qui
  change, champ absent), le composant n'est pas évalué (code 3) et le CLI affiche l'avertissement
  `NVD: incomplete result for: <composants>`, suivi de `These components were not assessed, no partial CVE is shown` ;
  la page incohérente n'est pas mise en cache.
- Valeurs EPSS : seule une probabilité finie comprise entre 0 et 1 inclus est retenue ; toute autre valeur (`nan`,
  `inf`, négative, supérieure à 1, illisible) est ignorée pour cette CVE seulement.
- Ordre de lecture : donnée fraîche du cache, sinon réseau. Le repli sur une donnée périmée n'a lieu qu'avec
  `--allow-stale-cache` et lorsque la source est indisponible ; la donnée est alors toujours signalée comme périmée
  (date de récupération, marqueur sur chaque résultat).
- Dégradation : une panne de KEV ou d'EPSS conserve les corrélations NVD avec l'enrichissement marqué « UNAVAILABLE » ;
  une panne NVD (ou un résultat NVD incomplet) sur un composant le laisse « not assessed » sans empêcher les autres.
  Sans aucune donnée NVD, le code est 3, et ni le terminal ni les rapports n'annoncent l'absence de CVE.
- Isolation : les clients publics ont une origine HTTPS fixe, ne suivent aucune redirection et n'importent ni `safety`
  ni `recon`. Seuls le produit et la version détectés quittent la machine, jamais l'URL de la cible.

**Limites connues.** Les rapports les indiquent au lieu de les cacher.

- *Délai de NVD.* NVD met parfois des semaines ou des mois à relier une CVE récente à un produit. La partie des rapports
  sur les CVE commence par cette phrase, qu'il y ait des CVE ou non.
- *Paquets d'une distribution.* Une distribution corrige souvent une CVE sans changer le numéro de version : la
  correspondance par version donne alors des faux positifs. `patchwork/distributions.py` reconnaît une liste fermée dans
  les en-têtes : Debian, Ubuntu, Red Hat, CentOS, Rocky Linux, AlmaLinux, Oracle Linux, Amazon Linux et SUSE.
  L'avertissement donne le composant et le nom de cette liste, jamais le texte de l'en-tête. Il est dans
  `remediation.caveats` du composant et, si une CVE concerne ce composant, dans le terminal et avant la première CVE des
  rapports. Seule la preuve du composant compte : `Apache/2.4.38 (Debian)` ne dit rien du PHP qui tourne à côté, souvent
  compilé à part. Ces CVE restent `probable` et comptent dans `--fail-on`.

## 6 bis. Modèle de rapport et export JSON

Le rapport est un modèle Pydantic (`report/model.py`, `schema_version: 5`) construit par `report/build.py`, seule
frontière entre les dataclasses du pipeline et le rapport. `report/export.py` produit le JSON (clés triées,
indentation de 2 espaces, UTF-8 sans BOM, une seule fin de ligne LF) et les schémas JSON publiés
`src/patchwork/report/schemas/report-v1.schema.json`, `report-v2.schema.json`, `report-v3.schema.json` et `report-v4.schema.json` (gelés),
et `report-v5.schema.json` (embarqués dans le paquet ; le v5 se régénère avec `uv run python -m patchwork.report.export`). Le mode actif est
intégré au CLI (`scan --mode active-safe`) : voir la section 6 ter.

**Version 2** (gelée, modèle `report/model_v2.py`). Les rapports passifs en faisaient déjà partie. Elle ajoute :

- `scan.mode` : `passive` ou `active-safe` ;
- `ownership` : `status` (`not_requested`, `verified` ou `loopback_exempt`), `method` (`well-known`, `meta` ou
  `loopback`), `origin` normalisée, `verified_at`, `expires_at` et `challenge_fingerprint` (12 caractères, `null` pour
  le loopback). Jamais le jeton, son hachage complet ni le contenu publié ;
- `probes` : `status` (`not_requested`, `completed`, `partial`), `max_requests` (budget global) et `results`, les trois
  sondes du catalogue dans l'ordre du catalogue. Chaque résultat porte `id`, `path` fixe, `status_code`, `outcome`
  (`exposed`, `not_exposed`, `inconclusive`, `error`), `confidence`, `signature`, `reason`, `truncated`,
  `editorial_severity` et `remediation`. Aucun corps de réponse, nom de branche, hôte ou nom de fichier listé ;
- `data_quality` : `crawl_complete`, `cve_complete` et, pour les sondes, `requested`, `complete`, `budget_exhausted`,
  `halted`, `not_run`, `errors` et `inconclusive` ;
- remédiations de type `config` (`match: config`, `relation: direct`).

En mode passif, `ownership` et `probes` valent `not_requested` (`results` vide, `budget` et champs null) : l'absence
d'une sonde n'est jamais un `not_exposed`. Une sonde non lancée ou arrêtée est un `error` avec la raison `not_run`,
`probes_halted`, `budget_exhausted` ou `probe_failed` et un statut `null`.

La **sévérité éditoriale** (`editorial_severity`) est un champ distinct du CVSS : `{level, basis: knowledge-base,
entry_id}`, repris de l'entrée de la base de remédiation, non nul seulement pour une exposition dont l'entrée existe.
Les sondes n'ont ni `cvss`, ni `priority`, ni `epss`, ni `kev`. Règles de cohérence (vérifiées par le modèle et, hors
calculs dérivés, par le schéma) : `exposed` si et seulement si une signature de cette sonde est présente, avec la
confiance `confirmed` et la raison `signature_observed` ; `remediation` non nulle si et seulement si `exposed` ;
`confidence` nulle pour `inconclusive` et `error` ; `status_code` nul si et seulement si aucune réponse n'a été obtenue.

**Version 3.** Elle ajoute à la v2, sans modifier aucun
champ existant, un bloc `ai` et, dans chaque remédiation, un bloc `adaptation` et une `source` `kb` ou `kb+ai`. Les
statuts et champs sont décrits dans [`docs/fr/ai.md`](ai.md), section 11. Sans IA, `ai.status` vaut `not_requested` et toute
remédiation a `adaptation.status: not_requested` : le CLI ne demande l'IA qu'avec `scan --ai local` ou `--ai online` (voir la section 6 quater), et elle
est désactivée par défaut. Les rendus Markdown et HTML
lisent ces blocs (section « AI explanations » et bloc juste avant les étapes de la remédiation) ; sans
IA, leur sortie ne change pas.

**Version 4** (gelée, modèle `report/model_v4.py`), écrite par les versions 0.6.0 à 0.7.1. La version 4 a la structure et les règles
de la version 3 : les mêmes blocs, les mêmes champs, les mêmes types et les mêmes contraintes. Son numéro change, et les
textes que Patchwork écrit lui-même sont en anglais. Les deux schémas publiés diffèrent donc par la constante de
`schema_version`, le titre, les descriptions et les cinq avertissements de repli de la couche IA, qui sont des valeurs
fixes du schéma (`AI adaptation skipped: <cause>; the knowledge-base text is kept.`) ; les messages de validation du
modèle sont en anglais aussi. Chaque version refuse les avertissements de l'autre : un rapport v3 dont le numéro est
changé en 4 n'est un rapport v4 valide que s'il ne contient aucun avertissement de repli. Un consommateur qui exige
`schema_version` 3 doit accepter 4.

**Version 5** (courante). Tous les rapports produits aujourd'hui sont en v5. L'IA explique seulement le problème, donc trois
choses changent :

- `adaptation.text` n'a que `summary`, l'explication (600 caractères au plus) ; `steps` et `notes` n'existent plus ;
- `ai.model` accepte les noms de modèles qui contiennent `@` ou `~`, même au début ;
- les cinq avertissements de repli disent `AI explanation skipped: <cause>; the knowledge-base text is kept.`

Les autres champs gardent leur nom. Sans IA, seul le numéro change. Un consommateur qui exige `schema_version` 4 doit accepter
5, et ne doit plus lire les étapes et les notes de l'IA.

**Choisir le schéma.** Un lecteur lit d'abord `schema_version` : `1` -> `report-v1.schema.json`, `2` ->
`report-v2.schema.json`, `3` -> `report-v3.schema.json`, `4` -> `report-v4.schema.json`, `5` -> `report-v5.schema.json`. Toute autre valeur (absente,
`0`, `6`, chaîne, booléen, flottant) est refusée ; `report.export.load_report` le fait et lève `UnsupportedSchemaVersionError`. Un rapport d'une
version n'est pas valide contre le schéma d'une autre. Les schémas v1 à v4 et leurs modèles (`report/model_v1.py` à
`report/model_v4.py`) sont **gelés** : des tests vérifient l'empreinte SHA-256 des schémas publiés,
la relecture octet pour octet des rapports de référence (`tests/fixtures/report/v1/` à `v4/`), qu'un rapport v3
est un rapport v2 plus les seuls champs nouveaux et qu'un rapport v4 est un rapport v3 dont seuls le
numéro et les textes fixes listés changent. Un test liste, champ par champ, les différences entre les schémas v4 et v5.

**Rendus du mode actif.** Les rendus Markdown et HTML affichent le mode (`passive` ou `active-safe`) et, dans le résumé,
l'état de la preuve de propriété et des sondes. En mode actif, deux sections s'ajoutent après le résumé :

- *Proof of ownership* : statut, méthode, origine, dates et identifiant court du défi (12 caractères, absent pour le
  loopback) ; jamais le jeton ni son empreinte complète ;
- *Active probes* : état, budget, qualité des données, puis une fiche par sonde (résultat, requête, réponse, confiance,
  signature, raison, troncature, sévérité éditoriale et remédiation directe ou absence explicite).

Chaque état a un libellé distinct : `EXPOSED`, `not exposed`, `inconclusive`, `SERVER ERROR`, `PROBE INTERRUPTED`,
`PROBE NOT RUN` (avec la cause : sondes arrêtées ou budget épuisé). Une sonde non exécutée n'est jamais présentée
comme « not exposed », et les avertissements en tête du rapport signalent les sondes partielles, le budget épuisé et les
sondes arrêtées. La sévérité éditoriale est toujours accompagnée de « it is not a CVSS score ». Tout texte venant de
la base ou de la cible reste échappé comme avant (le catalogue de sondes ne transmet aucun contenu de réponse).

Contenu : outil et version, scan (cible, mode, limites, pages explorées, pages non explorées, exploration interrompue),
composants avec preuves, confiance et remédiation (un par version : un nom peut apparaître plusieurs fois), corrélation
CVE (demandée ou non, complète ou non, composants non comparés, état de chaque source : `fresh`, `stale` avec sa date,
`unavailable` ou `not_queried`), findings CVE et `generated_at` (horloge injectable, UTC, `AAAA-MM-JJThh:mm:ssZ` ; les
dates de relecture sont `AAAA-MM-JJ`).

Sens des champs qui disent ce qui manque :

- `cve_correlation.unassessed_components` cite chaque composant qui n'a pas été comparé aux CVE, quelle que soit la
  raison. `components[].cve_check` donne le genre de raison : `not_applicable` (technologie hors de la table CPE, version
  inconnue ou incomplète) ou `unassessed` (données NVD absentes ou incomplètes).
- `cve_correlation.complete` ne parle que des réponses de NVD : il reste à `true` quand tous les composants de cette
  liste sont `not_applicable`.
- `scan.crawl_interrupted` signifie que les résultats de l'exploration sont partiels, même si elle est allée jusqu'au
  bout. `scan.pages_not_explored` cite aussi une page de départ en erreur et les pages lues seulement en partie.

**Rendus Markdown et HTML.** `report/view.py` calcule une seule fois, en anglais, la vue commune (avertissements en
tête, états des sources, priorités incomplètes, libellés de remédiation directe, indirecte, de composant ou absente,
rétroportage et limites des versions corrigées, pages non explorées) ; `report/markdown.py` et `report/html.py` ne
font que la mettre en forme avec des gabarits Jinja2 embarqués dans le paquet (`report/templates/`). Un composant sans
remédiation et sans aucune CVE porte un badge neutre : aucune CVE trouvée pour cette version, pas comparé aux CVE, ou
CVE non vérifiées. Il ne dit jamais que le composant est sûr, et le JSON garde `none`.

Quand il y a une CVE ou une exposition confirmée, les deux rendus ont un résumé juste après les avertissements, « What
to do first » : les expositions confirmées, puis une ligne par composant qui a une CVE, dans l'ordre de sa CVE la plus
urgente. Il ne fait que reprendre les données du rapport : le JSON ne l'a pas. La version corrigée est celle de la règle
du composant, seule : « or later » (ou plus récente) engloberait les versions vulnérables d'une autre branche. Si KEV
est indisponible, le résumé l'écrit au lieu de 0.

Règles de sécurité : toute donnée issue de la cible, des CVE ou de la base est une donnée externe et est échappée.

- HTML : échappement automatique activé explicitement, jamais de `safe` ni de `Markup`, page autonome (CSS intégré,
  sans script ni ressource externe), CSP `default-src 'none'` avec la seule feuille de style autorisée par son
  empreinte SHA-256, `referrer` désactivé ; seuls sont cliquables les liens HTTPS validés (références de la base, sans
  parenthèse, guillemet, espace ni identifiants) et les liens NVD construits depuis un identifiant `CVE-AAAA-NNNN`
  valide, avec `rel="noopener noreferrer"`. Les URL issues de la cible ne sont jamais des liens.
- Markdown : tout texte est échappé par défaut (`finalize` de Jinja) ; il est ramené à une ligne (aucun titre, liste,
  tableau ou séparateur injecté), les URL et adresses sont affichées en code (pas de lien automatique), une barre
  verticale ne termine jamais la cellule d'un tableau, et les clôtures de code sont plus longues que toute suite
  d'accents graves du contenu. Un texte qui commence par un marqueur de liste (`-`, `+`, `1.`, `1)`) ou de séparateur
  (`---`) est échappé : il ne crée ni liste imbriquée ni trait horizontal.
- Les CVE qui ont la même correction, pour le même composant, la même version et la même confiance, partagent une seule
  fiche en HTML et en Markdown : la correction est écrite une fois, puis chaque CVE a ses scores, sa description et ses
  propres mises en garde.
- Les trois formats partagent un seul nettoyage, appliqué à chaque texte au moment du rendu
  (`report.sanitize.remove_controls`) : un caractère de contrôle, de direction ou invisible devient une espace. Les
  fins de ligne et les tabulations restent dans le JSON, dans le HTML et dans les blocs de code du Markdown.
- Explication par IA : affichée juste avant les étapes de la base (inchangées), sous le titre « In simple words (written by
  an AI, to be verified) », et suivie d'une ligne qui dit que les étapes ne viennent pas de l'IA ; mise sur une seule ligne
  et sans caractère invisible ou de direction avant l'échappement. Sans explication, un libellé fermé dit pourquoi, au même
  endroit.

Garanties :

- `kev` et `epss` valent `null` quand l'information est inconnue ou la source indisponible, jamais `false` ou `0`
  par défaut ; `priority.complete` est faux, avec `missing_inputs`, quand KEV ou EPSS manquait.
- `cvss` (score de base et niveau qualitatif) est `null` sans score : aucune sévérité n'est affichée comme si elle en
  venait d'un. La sévérité éditoriale de la base de remédiation n'apparaît que pour les sondes, sous `editorial_severity`, jamais mélangée à un CVSS.
- Les URL des preuves, du scan et des erreurs perdent identifiants, paramètres de requête et fragment, et gardent leur
  chemin : sans lui, on ne retrouverait pas la page. Un seul paramètre est gardé, car il est la preuve elle-même : la
  version du jQuery fourni par WordPress (`?ver=1.12.4-wp`). Les valeurs de cookies ne sont jamais collectées. Hors des
  URL, une suite de 32 caractères ou plus (lettres, chiffres, `_`, `-`, `+` et `=`) est masquée (`[masked]`). Le détail
  d'une preuve est ensuite coupé à 200 caractères. Seuls ses 8 000 premiers caractères sont lus : une suite que cette
  limite coupe en deux est masquée aussi.
- `remediation.relation` : `direct` (entrée de la CVE, ou règle qui l'a dans ses `cves`), `indirect` (règle de composant
  qui ne l'a pas : à vérifier, jamais présentée comme une remédiation qui couvre cette CVE), `component` ou `none`
  (« No validated remediation yet »). `manual_verification_required` est vrai pour une confiance « possible » ou une
  remédiation indirecte. Les mises en garde (raison pour laquelle une CVE est à vérifier, rétroportage, portée des avis,
  entrée ancienne) sont reprises dans `caveats`.
- **Version du schéma** : toute modification de la structure (ajout, retrait, renommage, changement de type ou de
  sémantique) incrémente `schema_version` et publie un nouveau fichier `report-vN.schema.json` ; les anciens schémas
  restent publiés et un rapport de version N reste valide contre le schéma N. Un lecteur refuse une version inconnue.

## 6 ter. Scan actif (`scan --mode active-safe`)

`cli.scan` enchaîne : (1) validation des options, de l'origine de la cible et de la destination des rapports, **avant
toute requête** ; (2) vérification de propriété (`safety/verification`, au plus deux requêtes, aucune pour le loopback) ;
(3) reconnaissance passive, avec un résolveur qui ne renvoie que les adresses épinglées par la preuve ; (4) sondes
(`active.run_probes` -> `safety/probes.ActiveProbeClient`) ; (5) corrélation CVE éventuelle ; (6) rapports (v4, avec les blocs `ownership`, `probes` et `data_quality` du mode actif
renseignés).

- `active.py` est le seul module hors de `safety/` qui connaisse le client de sondes ; `cli.py` ne l'importe pas, et
  aucun chemin du catalogue n'est atteignable depuis le scan passif (analyse statique et test avec un client piégé).
- `active.run_probes` traduit chaque incident en résultat : limitation de débit, erreurs répétées, durée dépassée ->
  `probe_failed` puis `probes_halted` pour les sondes suivantes ; budget -> `budget_exhausted` ; preuve expirée ou
  adresse refusée -> `not_run` / `probes_halted`. Aucun texte d'erreur de la cible n'est conservé.
- Une sonde sans conclusion (`inconclusive`, `error`) rend le scan partiel : code `3`, rapport tout de même écrit.
- Si `/` redirige vers un autre chemin de la même origine, la sonde du listing donne `not_exposed`, avec la raison
  `signature_absent` et la confiance `possible` : le site répond autre chose qu'un listing à cette adresse. La
  redirection n'est pas suivie. Toute autre redirection donne `inconclusive` : pour `/.git/HEAD` ou `/server-status`,
  vers une autre origine, de `/` vers lui-même, ou vers une adresse illisible.

## 6 quater. Explications par IA dans le CLI

`scan --ai local` ou `scan --ai online` (avec `--format`) ajoute une étape entre la corrélation CVE et l'écriture des rapports : `adapt.py`
(avec `check_ai.py` et `report/build.py`, les seuls modules qui importent `patchwork.ai` ; `cli.py` ne l'importe pas)
demande l'explication de chaque remédiation de CVE et de composant, l'une après l'autre, puis fournit les résultats à `build_report`
(`AIReportContext`). Les réglages (modèle, `--no-ai-cache`) sont validés **avant le scan** (code `2` si le nom du modèle
est invalide). Détails, dégradation et limites : [`docs/fr/ai.md`](ai.md), section 13.

L'IA reçoit le texte de la base, étapes comprises, et répond avec une seule clé, `summary` : l'explication du problème. Les
étapes du rapport viennent toujours de la base. `ai/validate.py` refuse une réponse avec une autre clé, et tout texte qui
ajoute un élément technique aux données. `ai/claims.py` contient deux contrôles de plus, qui refusent une phrase même si la
base a les mêmes mots : une phrase qui rassure (non touché, aucune mise à jour nécessaire, déjà corrigé) et le conseil
d'installer une version plus ancienne. Le numéro de la version installée est connu : le texte ne dit jamais que cette version
est corrigée, récente ou à installer. Ces contrôles lisent l'anglais, la seule langue qu'un scan demande. Dans le doute, ils
refusent : le rapport a alors le texte de la base. Aucune liste ne peut connaître toutes les phrases : chaque explication se
termine donc par une ligne fixe du rapport, qui dit que les étapes viennent de la base et qu'il faut les suivre si le texte dit
autre chose.

Dans un scan, un même texte n'est demandé qu'une fois, quelle que soit la réponse et même avec `--no-ai-cache` : un texte
accepté, refusé ou en échec sert à tous les endroits qui ont les mêmes données.

Les réglages disent quelle IA utiliser, et l'option doit aller avec eux (sinon code `2`) :

- `--ai local` : un programme de cet ordinateur. `ai/loopback.py` n'ouvre de connexions que vers une adresse de loopback,
  en HTTP, et n'envoie aucune clé.
- `--ai online` : un service sur Internet, avec la clé de l'utilisateur. `ai/online.py` est le seul module de `ai/` qui peut
  sortir de cet ordinateur : `https` seulement, certificat et nom toujours vérifiés, adresse fixe pour chaque service connu.
  Tous les services ont le format d'OpenAI, sauf Claude : `ai/anthropic_format.py` écrit sa requête et lit sa réponse, sans
  ouvrir de connexion. Un texte que Claude refuse d'expliquer garde le texte de la base, et le scan continue avec les autres.
- `ai/exchange.py` contient ce que les deux partagent : dernier contrôle de chaque requête, aucune redirection, aucun
  proxy, limites de taille et de temps, lecture des réponses. Il n'ouvre lui-même aucune connexion.

Rien ne part en ligne sans `PATCHWORK_AI_ONLINE=yes`, une clé et un modèle, contrôlés avant toute connexion, DNS compris.
Le service reçoit le nom et la version d'un composant et le texte de sa correction, jamais l'adresse du site, ses pages ou
le rapport. Seule la clé du service choisi est gardée en mémoire ; elle ne va qu'à ce service, dans l'en-tête
`Authorization`, et n'est jamais affichée ni écrite. Le texte d'une erreur d'un service n'est jamais lu. Une clé refusée, un
compte sans crédit ou une limite atteinte arrête les appels pour le reste du scan ; une attente courte demandée par le
service (`Retry-After`) est respectée, 60 secondes au plus pour un texte et 5 minutes en tout.

Une IA de cet ordinateur a 180 secondes pour chaque texte, une IA en ligne 60, dans un scan comme dans `patchwork ai test`
(`time_limit` dans `ai/provider.py`). Une IA de cet ordinateur qui dépasse une fois sa limite n'est plus appelée pendant le
scan ; sinon, les appels s'arrêtent après deux erreurs consécutives. Avant chaque appel réel, `stderr` dit quel texte est
demandé. Si l'IA échoue, le scan affiche la cause et nomme `patchwork ai test` ; son code de sortie ne change pas.
`patchwork ai test` accepte `--ai-model`, avec les mêmes règles qu'un scan, et le scan le nomme alors avec cette option.

Le modèle par défaut d'Ollama est écrit à un seul endroit, `DEFAULT_MODEL` dans `ai/ollama.py`. L'aide de `--ai-model` le lit.

## 7. Gestion des erreurs et journalisation

- Les erreurs réseau sont des résultats sur le scan, pas des plantages : le rapport liste ce qui n'a pas pu être
  vérifié.
- Prévu, pas encore en place : journalisation structurée (`logging`), sans secrets ni corps de réponse, avec une option
  `--verbose` qui augmente le détail mais ne fuit jamais les clés. Aujourd'hui, le CLI n'a pas d'option `--verbose` et ne
  configure pas `logging` ; le seul usage du module est dans `ai/redact.py`, où un filtre masque les secrets dans les
  enregistrements du logger `patchwork.ai` (aucun code n'y émet encore d'enregistrement).
- Codes de sortie, utilisables dans des pipelines CI. Par ordre de priorité :
  `2` erreur d'usage ou d'autorisation, détectée **avant toute requête** (options incompatibles, adresse mal tapée,
  adresse privée sans `--allow-private`, destination des rapports refusée ou protégée, fichier existant sans `--force`,
  `--fail-on` sans `--check-cve`) ;
  `3` erreur d'exécution ou résultat incomplet (reconnaissance impossible, page de départ en erreur, aucune page
  explorée, exploration interrompue ou partielle, corrélation CVE incomplète ou sans donnée NVD, cache illisible, base de
  remédiation invalide, écriture d'un rapport impossible, erreur inattendue) ;
  `1` seuil `--fail-on` atteint ou, avec `--fail-on-exposure`, exposition confirmée par une sonde, uniquement si le scan
  est complet ; `0` sinon. Un scan partiel (code `3`) l'emporte donc
  toujours sur le seuil, car un résultat incomplet ne prouve pas l'absence de vulnérabilité plus grave.
  `Ctrl+C` donne `130` et une ligne.
- Terminal : les lignes écrites par Patchwork sont en ASCII, car une console Windows n'est souvent pas en UTF-8. Un
  caractère que l'encodage n'a pas, par exemple dans une adresse, est remplacé au lieu d'arrêter la commande. Sous
  72 colonnes, l'aide n'a pas de tableaux, car ils couperaient les noms des options.
- Rapports (`--format`, `--output`, `--force`) : sans `--format`, aucun fichier n'est écrit. Les fichiers portent des noms
  fixes (`patchwork-report.json`, `.md`, `.html`), indépendants de la cible. Chaque fichier est écrit dans un fichier
  temporaire du même dossier puis remplacé de façon atomique ; si une écriture échoue, les fichiers créés par l'appel
  sont retirés et aucun fichier temporaire ne subsiste. Rien n'est écrasé sans `--force`, même avec plusieurs formats
  (la vérification se fait avant le scan). Dans un dossier qui existe, un fichier temporaire est aussi créé puis retiré
  avant le scan : c'est la seule façon sûre de savoir qu'il accepte les rapports. Les rapports sont écrits aussi pour
  un scan partiel ou un seuil atteint, puisqu'ils documentent l'état dégradé ; ils ne le sont pas si la reconnaissance
  a échoué ou si l'étape CVE a planté (cache illisible, erreur réseau non traitée), faute de résultat fiable. Les
  dossiers du code et de la base de remédiation sont refusés comme destination.

## 8. Extensibilité (post-MVP)

Prévu, pas encore implémenté : les contrôles seraient de petites classes enregistrées via un point d'entrée, pour en
ajouter sans toucher au cœur. Les plugins passeraient toujours par `safety/`, sans ouvrir leurs propres connexions.

## 9. Journal des décisions

| Date | Décision | Raison |
|---|---|---|
| 2026-12-04 | Python 3.12+, licence MIT | MVP rapide, large base de contributeurs, licence simple |
| 2026-12-04 | Pas d'entraînement de modèle ; base déterministe, IA optionnelle | La justesse des correctifs prime sur la fluidité ; budget de 0 euro |
| 2026-12-04 | Passif par défaut, flag d'autorisation obligatoire | Sécurité légale et éthique |
| 2026-12-04 | Documentation et commits en français, code en anglais | Choix de l'auteur |
| 2026-12-04 | Ollama avec `qwen3.5:4b-q4_K_M` comme modèle local initial | Apache 2.0, aucun coût d'API, multilingue ; validation sur machine prévue en M6 |
| 2026-12-17 | Documentation en anglais et en français ; commits, PR, messages du CLI et rapports en anglais (CLI et rapports : migration prévue) | Public français et international ; remplace la ligne de langue du 2026-12-04 |
| 2026-12-19 | Journal des modifications en anglais (entrées jusqu'à la 0.5.0 en français) | Il est écrit à partir des titres de PR, qui sont en anglais ; remplace la ligne de langue du 2026-12-04 |
| 2026-12-19 | Paquet publié sur PyPI sous le nom `patchwork-scan` ; la commande, l'import et le nom de l'outil restent `patchwork` | Le nom `patchwork` est pris sur PyPI par un autre projet ; publication par Trusted Publishing depuis une release GitHub, sans secret |
| 2026-12-21 | Outil, rapports et base de remédiation en anglais uniquement ; rapport `schema_version: 4` | Réalise la migration prévue le 2026-12-17 ; les versions gelées 1 à 3 gardent leurs textes français, et un test garde en anglais les fichiers livrés (`docs/fr/testing.md`, section 7) |
| 2026-12-21 | Journal des modifications entièrement en anglais, entrées jusqu'à la 0.5.0 comprises | Une seule langue dans le fichier ; remplace la ligne du 2026-12-19 sur le journal |
| 2026-12-31 | L'IA explique seulement le problème, les étapes viennent toujours de la base ; rapport `schema_version: 5` ; `llama3.2:3b` comme modèle local par défaut | Un texte court est plus facile à contrôler et à lire, et une étape fausse ne peut plus venir de l'IA ; le modèle est plus petit (2 Go) ; remplace la ligne du 2026-12-04 sur le modèle |
