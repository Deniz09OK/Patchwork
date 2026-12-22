# Changelog

All notable changes to Patchwork are recorded here, in the spirit of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project follows
[Semantic Versioning](https://semver.org/) (see [`docs/versioning.md`](docs/versioning.md)): as long as the major
version is 0, the API and the formats may still change. Entries up to version 0.5.0 are written in French.

Entries are added under "Unreleased" as PRs are merged; the release workflow moves them under the new version.

## [Unreleased]

### Changed

- **Breaking**: the JSON report is now in `schema_version: 4` (`report-v4.schema.json`). Version 4 is version 3
  with a new number and nothing else: the same blocks, the same fields, the same rules. A consumer that requires
  `schema_version` 3 must accept 4. Version 3 stays published and frozen (`report-v3.schema.json`,
  `report/model_v3.py`): `load_report` still reads the reports of versions 1, 2 and 3, and
  `python -m patchwork.report.export 3` still prints the version 3 schema (#94)
- **Breaking**: the Markdown and HTML reports are now written in English: titles, labels, states and warnings that
  Patchwork writes itself, `lang="en"`, and the HTML ids, CSS classes and CSS variables (for example `resume` is now
  `summary`, `carte` is now `card` and `--fond` is now `--background`). The texts that come from the knowledge base,
  the CVE sources or the scan data are translated in later changes. A stylesheet or a tool that reads the previous
  titles, labels, ids or classes must follow. The JSON report and its schemas do not change (#95)
- **Breaking**: the fixed texts that Patchwork writes in the report data are now in English, so they change in the
  JSON report and in the Markdown and HTML reports built from it: `[masqué]` is now `[masked]`, the evidence detail
  `présent` is now `present`, and the remediation caveats and « no validated remediation yet » summaries are
  translated. The title of the version 4 schema is now `Patchwork report (schema_version 4)`. A tool that looks for
  the previous texts must follow. The structure of version 4 does not change, and versions 1 to 3 are unchanged.
  The texts of the knowledge base and of the AI layer are translated in later changes (#96)
- **Breaking**: the remediation knowledge base is now written in English: the titles, summaries, steps and snippet
  comments of its entries change in the reports (and the example path and address inside two snippets). Identifiers,
  versions, ranges, references, severities and review dates do not change. A tool that looks for the previous texts
  must follow (#97)
- **Breaking**: the command line messages are now written in English: the legal warning and the authorization refusal,
  usage errors, progress lines, warnings, the console summary of a scan, the ownership challenge of `patchwork verify`
  and `patchwork ai status`. A script that reads the previous messages must follow. Exit codes, options and output
  streams do not change (#99)
- **Breaking**: the messages of the lower layers are now written in English: network and safety errors (target client,
  address policy, ownership challenge and verification, probes), the crawler, the CVE sources (NVD, CISA KEV, EPSS)
  and the knowledge base validator (`python -m patchwork.remediation.validate`). The reasons of the pages that were
  not crawled, which are written in the reports, change too. When one knowledge base file has several problems, they
  can be listed in a different order. A script that reads the previous messages must follow. Exit codes do not change
  (#100)
- **Breaking**: the messages of the AI layer are now written in English, including the five fixed fallback warnings
  that the reports contain (`AI adaptation skipped: …; the knowledge-base text is kept.`), and so are the
  descriptions of the version 4 schema and the validation messages of the version 4 model. When a report has several
  fallback warnings, they can be listed in a different order. The fields and the rules of version 4 stay those of
  version 3, but the warnings are fixed values of the schema: a version 3 report that contains one is not valid once
  renumbered to 4. A text adapted by the AI is now requested in English by default instead of French, and a French text
  already in the cache is not reused for it. Versions 1 to 3 and exit codes do not change (#101)

### Fixed

- Correct the knowledge base against its sources: the jQuery component rule and the CVE-2020-11022 entry now warn
  that distributions can backport fixes (Debian did for both advisories), the nginx CVE-2021-23017 entry states that
  only configurations using the `resolver` directive are affected, and the Drupal entry says which 8.x branches its
  advisory calls unsupported (#98)

## [0.5.1] - 2026-12-19

### Added

- Publish the package on PyPI as patchwork-scan (#89)

## [0.5.0] - 2026-12-17

### Added

- Workflow `Changelog develop` : après chaque fusion dans `develop`, une entrée est ajoutée sous « Non publié » à
  partir du titre de la PR (Conventional Commits : `feat` en Ajouté, `fix` en Corrigé, `refactor` et `perf` en
  Modifié, rupture préfixée), sauf si la PR a déjà écrit ses entrées ; contrôles bloquants avant le commit, aucun tag
  ni force-push, simulation (`dry_run`) disponible (`docs/versioning.md`) (#59).
- Workflow `Release PR` : niveau `auto`, calculé depuis les commits de `develop` postérieurs au tag de la version
  actuelle (`feat` en minor, `fix`, `perf` et `refactor` en patch, rupture en minor tant que la version majeure est 0
  et refus ensuite, jamais de major automatique) ; le résumé liste chaque commit avec son classement, le job de
  création recalcule le niveau et s'arrête s'il diffère du plan (`docs/versioning.md`) (#60).
- Workflow `Tag release` : le tag annoté `vX.Y.Z` est créé automatiquement à chaque promotion sur `main`. La version
  est lue dans `pyproject.toml` du commit poussé ; si son tag existe, rien n'est fait, sinon le commit doit être un
  merge commit dont le second parent est contenu dans `develop`, avec la section du journal et un tag absent. Le tag
  est posé sur le commit poussé, jamais déplacé ni remplacé ; le déclenchement manuel reste disponible en secours
  (`docs/versioning.md`) (#61).

### Fixed

- Refuse proprement une redirection vers une URL malformée (#62)
- Bloque explicitement les plages non publiques et les IPv4 encapsulées (#63)
- N'explore plus deux fois la racine sans slash final (#69)
- Compte les pages en erreur dans le budget --max-pages (#70)
- Interdit l'exploration si robots.txt est injoignable (RFC 9309) (#71)
- --allow-private ne débloque jamais lien local, multicast, non spécifié, réservé ni Teredo (#72)
- Borne les réponses NVD, KEV et EPSS (taille, EPSS 0..1, pagination NVD) (#73)

## [0.4.0] - 2026-12-14

### Added

- Sous-causes fermées des rejets de la sortie IA, portées par `OutputRejectedError.detail` et jamais le texte ni le
  caractère fautif : `BadFieldsCause` (11 codes) pour `bad_fields`, avec en plus `OutputRejectedError.count` au-delà
  d'une borne (#52), et `ForbiddenCharacterCause` (29 codes : un par caractère interdit et 9 classes Unicode) pour
  `forbidden_character` (#55). Les décisions du validateur et le message de l'exception sont inchangés ; rien n'est
  ajouté au rapport de scan ni aux avertissements.
- Harnais d'évaluation de la couche IA (`tools/ai_eval.py`) : reprise d'une campagne interrompue avec `--resume`, grâce à
  un journal JSON Lines écrit au fil de l'eau (#51) ; mesures du nombre d'étapes des textes acceptés (#54) ; résumés des
  sous-causes `bad_fields` et `forbidden_character`, pour la base et pour les cas empoisonnés (#52, #55). Le journal est
  passé de la version 1 à la version 4 (#52, #54, #55) : un journal d'une version antérieure est refusé avec un message
  fixe, sans être modifié, et la campagne doit être relancée.
- Le harnais est un outil de développement : il n'est pas inclus dans le paquet installé. Le schéma du rapport de scan
  reste en version 3, sans changement.

### Changed

- Validateur de la sortie IA : une étape égale à un nom de champ du format (`summary`, `steps` ou `notes`, après
  normalisation NFKC, passage en minuscules et retrait de la ponctuation et des espaces) est désormais rejetée (code
  `field_name_step`), avec repli sur le texte de la base et l'avertissement fixe existant. Seules les étapes sont
  concernées ; les autres décisions du validateur sont inchangées (#53).

## [0.3.0] - 2026-12-09

### Added

- Évaluation hors ligne de la couche IA (`docs/ai.md`, section 14) : harnais `tools/ai_eval.py` à fournisseurs simulés
  (aucun réseau, aucun vrai Ollama), jeu de 29 cas figé par des fichiers de référence,
  corpus de 101 attaques (prose, balisage, code, faux messages système, multilingue dont le turc, données du rapport)
  rejoué à chaque niveau (validateur, service, rapport, rendus Markdown et HTML) et critères d'acceptation écrits. Aucun
  changement de comportement de l'outil, des seuils ni du validateur.
- Mode « modèle réel » du harnais d'évaluation (#46) : `--provider ollama`, jamais par défaut, exige
  `--confirm-real-model` avec le nom exact du modèle, uniquement via le fournisseur Ollama local (loopback, aucun
  téléchargement). Campagne mesurée avec `qwen3.5:4b-q4_K_M` sur un poste CPU seul (`docs/ai.md`, section 14.7) : 10
  cas acceptés sur 21, 0 injection suivie, aucun appel sous 60 s. Seuils et validateur inchangés. Le fournisseur
  distant (clé personnelle) est reporté après le jalon M6.
- Workflow `Tag release` : tag annoté `vX.Y.Z` créé uniquement depuis `main`, simulation par défaut, version égale à
  `pyproject.toml`, section du journal exigée, tag existant refusé, jamais déplacé ni supprimé, aucune release GitHub.
- Fondations de la couche IA optionnelle (`patchwork.ai`) : requête d'adaptation à champs autorisés, constructeur de
  prompt, masquage des secrets, validateur strict de sortie et fournisseur désactivé. Aucun appel réseau, aucune option
  de CLI : l'IA reste désactivée et non branchée.
- Fournisseur Ollama local (`patchwork.ai.ollama`), limité au loopback : adresse littérale `127.0.0.0/8` ou `::1` (ou
  `localhost`, jamais résolu), HTTP seulement, `POST /api/chat` uniquement, aucune redirection suivie, variables de proxy
  ignorées, réponse plafonnée et délai borné, erreurs à message fixe. Aucun téléchargement de modèle, aucune option de
  CLI, aucun cache ni schéma de rapport v3 : le fournisseur n'est pas encore branché.
- Rapport JSON `schema_version: 3` (schéma `report-v3.schema.json`) : bloc `ai` (`not_requested` sans IA) et, dans chaque
  remédiation, bloc `adaptation` (`not_requested`, `not_eligible`, `adapted`, `fallback`) et source `kb` ou `kb+ai`. Le
  texte de la base reste inchangé et séparé du texte généré ; aucun texte rejeté ni message de serveur n'y figure. Le CLI
  ne demande pas encore l'IA : tous les rapports produits ont `ai: not_requested`.
- Intégration CLI de l'IA locale : options `scan --ai local`, `--ai-model` et `--no-ai-cache` (exigent `--format`, IA
  toujours désactivée par défaut) et commande `patchwork ai status` (aucune requête). L'adaptation est exécutée avant la
  construction du rapport ; IA indisponible, lente ou rejetée, ou cache en panne : avertissement fixe, texte de la base
  conservé et code de sortie inchangé. Les erreurs imprévues et l'annulation se propagent. Aucun fournisseur distant,
  aucun téléchargement de modèle.
- Rendus Markdown et HTML de l'adaptation par IA : section « Adaptation par IA » (état, fournisseur, modèle, compteurs,
  avertissements) et, sous le texte de la base de chaque remédiation, un bloc « Texte adapté par l'IA : généré, à vérifier
  avant application » ou, en repli, un libellé fermé de la cause. Le texte de la base reste inchangé et affiché en premier ;
  aucun texte rejeté ni message de serveur n'est affiché ; sans IA, les rendus sont identiques. Le Markdown échappe aussi
  un texte qui commence par un marqueur de liste ou de séparateur. Aucune option de CLI.
- Service d'adaptation des remédiations (`patchwork.ai.service`) : adapte seulement les remédiations de CVE et de
  composant, avec repli sur le texte de la base (IA désactivée, fournisseur indisponible, réponse rejetée) et
  avertissement, cache local de 30 jours (contournable) et validation stricte de chaque sortie. Il n'est pas encore
  branché au CLI : aucune option.

### Changed

- Le rapport courant passe de la version 2 à la version 3 ; les schémas et modèles v1 et v2 sont gelés (modèle v2 dans
  `report/model_v2.py`) et leurs rapports restent lisibles et valides. Les rendus Markdown et HTML sont inchangés, sauf le
  numéro de version affiché.

- Workflow de release : contrôle du réglage de création de PR avant de pousser (quand l'API le permet) et reprise
  d'une exécution interrompue sans jamais écraser ni supprimer une branche.

## [0.2.0] - 2026-12-05

### Added

- Passerelle réseau sécurisée, collecte passive, fingerprinting, exploration bornée et corrélation CVE (NVD, CISA
  KEV, EPSS).
- Base de remédiation validée (CVE, composants, expositions de configuration) et rapports JSON, Markdown et HTML.
- Rapport JSON `schema_version: 2` (schéma v1 conservé) avec blocs de propriété, de sondes et de qualité des données.
- Mode actif en préparation : défi de propriété, vérification, client de sondes à catalogue fermé et interprétation
  locale des réponses (non encore branchés sur la commande `scan`).
- `scan --mode active-safe` : preuve de propriété, reconnaissance passive, trois sondes en lecture seule,
  rapports v2 et option `--fail-on-exposure`.
- Version lue dynamiquement depuis les métadonnées du paquet, et processus de release par PR.

## [0.1.0] - 2026-12-05

Point de départ du suivi des versions : première version du dépôt, jamais publiée.
