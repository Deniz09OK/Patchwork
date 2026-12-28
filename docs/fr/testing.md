# Stratégie de test

[English](../testing.md) | Français

Patchwork est un outil de sécurité : un résultat faux est pire que l'absence de résultat, et un outil qui se comporte
mal sur un site réel est pire encore. Les tests font donc partie de la sécurité du projet, pas d'un après-coup.

## 1. Objectifs

1. **Justesse** : les versions détectées, les correspondances CVE et les remédiations sont correctes.
2. **Sécurité** : les garde-fous empêchent réellement le trafic interdit.
3. **Stabilité** : les rapports sont reproductibles ; les refactorisations ne changent pas les résultats en silence.
4. **Aucune dépendance externe en CI** : la suite de tests par défaut ne nécessite ni accès internet ni cible réelle.

## 2. Niveaux de test

| Niveau | Portée | Réseau |
|---|---|---|
| Unitaire | Une fonction/classe (comparaison de versions, parsing CPE, parsing d'en-têtes, chargeur de base) | aucun |
| Composant | Une étape avec des fixtures (moteur de détection sur des réponses sauvegardées ; corrélation sur du JSON NVD sauvegardé) | simulé (transports `httpx` factices) |
| Sécurité | Le module `safety` face à des entrées hostiles | simulé / local |
| Rapport de référence (golden) | Pipeline complet sur fixtures -> comparaison du rapport à un fichier attendu | simulé |
| Intégration | Scan réel d'une cible locale servie par le test lui-même (serveur HTTP/TLS sur `127.0.0.1`) | localhost uniquement |
| Validation de la base | Chaque YAML de `knowledge/` est valide et respecte son schéma | aucun |
| Règles de détection | Les règles de `src/patchwork/fingerprint/` sont du code : chaque technologie a une fixture positive et une négative, rejouées par `tests/unit/test_fingerprint.py` (100 technologies) | aucun |

La CI les lance tous à chaque push et pull request vers `develop` et `main` (voir la section 7).

## 3. Cibles de test légales

Seules celles-ci sont utilisées comme cibles de test :

- **OWASP Juice Shop**, **DVWA**, **WebGoat** : applications volontairement vulnérables, lancées en local dans Docker.
- **Images volontairement obsolètes** de composants courants (vieux nginx, Apache, PHP, Python, WordPress, jQuery),
  lancées en local dans Docker et liées à `127.0.0.1` uniquement (voir le premier scan du `README.fr.md`).
- Machines HTB / CTF seulement si les règles de la plateforme l'autorisent, et jamais dans des tests automatisés.

Ces cibles Docker servent aux vérifications manuelles (voir la section 8). Les tests d'intégration automatisés
(`tests/integration/`, marqueur `integration`) n'utilisent pas Docker : ils lancent leurs propres serveurs HTTP locaux sur
`127.0.0.1` (port libre, certificats `trustme` quand TLS est nécessaire), et tournent avec le reste de la suite dans la CI.

Prévu, pas encore en place : un `docker-compose.test.yml` qui démarre les images obsolètes pour des tests d'intégration
automatisés, exécuté dans la CI avec des conteneurs de service GitHub Actions et une exécution nocturne.

Ne jamais tester sur des sites de production tiers, y compris les sites « connus ». Les tests d'intégration
nécessitent `--allow-private` et tournent contre `127.0.0.1`.

## 4. Fixtures

- `tests/fixtures/http/` : réponses HTTP sauvegardées (en-têtes + corps) pour chaque règle de détection, y compris des
  échantillons négatifs (chaînes ressemblantes qui ne doivent **pas** correspondre). Les 100 technologies couvertes ont
  chacune un cas positif et négatif ; `extended-signatures.json` regroupe les signatures ajoutées après le noyau initial.
- `tests/fixtures/nvd/` : réponses réelles de l'API NVD réduites pour quelques CVE, plus des cas limites écrits à la
  main (plages de versions, données CPE manquantes).
- `tests/fixtures/kev.json`, `epss.json` : petits échantillons.
- Pannes des sources publiques : les tests simulent 429, 5xx, `Retry-After`, erreurs réseau, cache frais, périmé et
  corrompu avec des transports factices (`tests/unit/test_cve_http.py`, `test_cve_service.py`) ; aucun test automatisé
  n'appelle NVD, KEV ou EPSS, et `test_cve_isolation.py` vérifie qu'aucun client CVE ne contacte la cible.
- `tests/fixtures/knowledge/valid/` : mini-base **synthétique** (entrées fictives, références `example.com`) pour
  tester le schéma, le chargeur et la commande de validation ; les cas invalides sont fabriqués dans les tests.
- Défi de propriété : `tests/unit/test_ownership.py` et `test_cli_verify.py`. Ils n'utilisent que des dossiers
  temporaires (une fixture automatique redirige le fichier d'état et le cache, jamais le vrai `~/.patchwork`), bloquent
  toute résolution DNS et toute connexion, n'affichent jamais le jeton (assertions booléennes) et testent les droits
  POSIX ou, sous Windows, l'absence de garantie.
- Vérification de propriété : `tests/unit/test_verification.py` (résolveur et transport factices : jeton valide par
  fichier et par meta, faux, absent, expiré, meta hors `<head>` ou dupliquée, `<head>` mal écrit, réponse qui n'est pas
  une page, redirections, corps trop gros ou tronqué, HTTPS, loopback, adresses épinglées, absence du jeton dans les
  sorties), `test_cli_verify_check.py` (codes de sortie, autorisation) et `tests/integration/test_verification_local.py`
  (vrais serveurs HTTP locaux, dont une redirection vers un second serveur qui ne doit jamais être contacté).
- Sondes actives : `tests/unit/test_probes.py` (catalogue, preuve expirée ou fausse, adresses épinglées sans DNS,
  redirections, plafond de 4 Kio, budget de 12, 429/503, erreurs répétées, rien sur disque),
  `test_probe_isolation.py` (analyse statique : aucun module n'importe les sondes, le crawler passif ne peut pas les
  atteindre) et `tests/integration/test_active_probes_local.py` (vrais serveurs locaux, scan passif sans sonde).
- Interprétation des sondes : `tests/unit/test_exposure_interpret.py` (réponses positives réalistes, soft-404, pages de
  documentation, texte sans structure, HTML hostile, troncature à chaque position avec des suites hostiles, charsets,
  absence de contenu dans les résultats et les journaux, tous les états) ; l'analyse statique vérifie que le module ne
  peut atteindre aucun code réseau. Les pages de `tests/fixtures/listings/` viennent d'un vrai Apache (image
  `httpd:2.4`, 2.4.72) : tel qu'il s'installe, puis avec d'autres valeurs de `IndexOptions`.
- Remédiations de configuration : `tests/unit/test_remediate_config.py` (validation des trois entrées réelles,
  association exacte de chaque `ProbeId`, aucune correspondance approximative, sources officielles, extraits,
  avertissements) et `tests/integration/test_remediation_wheel.py` (les trois entrées sont présentes dans la wheel).
- Intégration CLI : `tests/unit/test_cli_reports.py` (options, codes de sortie, écrasement, échecs d'écriture) et
  `tests/integration/test_cli_reports_local.py` (scan d'une cible locale avec de fausses API NVD, KEV et EPSS : nominal,
  pannes, cache périmé, scan partiel, seuils ; la résolution DNS publique est bloquée pendant ces tests) ;
  `tests/integration/test_cli_wheel.py` exécute le CLI installé depuis la wheel, hors du dépôt, avec les trois formats.
- Résultats honnêtes : `tests/integration/test_honest_results_local.py` (terminal, trois rapports et code de sortie pour
  une page de départ en erreur, des composants non comparés, une panne de NVD, le paquet d'une distribution et une page
  d'accueil qui redirige en mode active-safe), `test_bounded_reading_local.py` (compressions non lues, données
  compressées coupées avant la fin) et `tests/unit/test_distributions.py` (liste fermée, le texte de l'en-tête n'est
  jamais affiché).
- Adresse tapée, fichiers et terminal : `tests/unit/test_cli_address.py` (adresses mal tapées, privées et toujours
  interdites, sans aucune requête), `test_local_files.py` (fichiers temporaires, droits POSIX, un vrai dossier qui
  refuse l'écriture), `test_terminal.py` (lignes en ASCII, encodages, largeur de l'aide, complétion PowerShell,
  Ctrl+C), `test_report_controls.py` (un seul nettoyage pour les trois formats) et
  `tests/integration/test_interrupt_local.py` (un vrai `Ctrl+C`, sous Linux).
- `tests/fixtures/report/` : fichiers de référence (golden) du rapport JSON v2 passif (minimal, complet, dégradé) et
  actif (`active_verified`, `active_loopback`, `active_partial`, `active_degraded`), construits avec une horloge fixe et
  une base de remédiation synthétique ; ils sont aussi validés contre le schéma publié. `tests/fixtures/report/v1/`
  conserve les anciens rapports v1, validés contre `report-v1.schema.json` d'origine (dont l'empreinte est vérifiée) ;
  `tests/fixtures/report/v2/` conserve les rapports v2 d'origine (schéma v2 : empreinte vérifiée, relecture et
  réécriture octet pour octet) ; `tests/fixtures/report/v3/` conserve les rapports v3 publiés par la 0.5.1 (schéma v3 :
  empreinte vérifiée, mêmes contrôles) ; `ai_adapted`, `ai_mixed`, `ai_fallback` et `ai_no_eligible` sont les rapports
  avec IA. Les rendus actifs ont leurs propres fichiers `active_*.md` et `active_*.html` ;
  `tests/unit/test_report_render_active.py` vérifie les états de sondes, l'absence de jeton, la cohérence avec le JSON
  et un scénario hostile (remédiations de sondes piégées, origine piégée). `tests/unit/test_report_v2.py` vérifie les
  blocs v2, l'absence de jeton, de hachage complet et de contenu de réponse dans tous les artefacts, et que le modèle et
  le schéma refusent les mêmes mutations incohérentes. `tests/unit/test_report_v3.py` (v3 : v1 et v2 gelés, v3 égal à v2
  plus les seuls nouveaux champs, rapports sans IA, avec IA validée, avec repli, mixtes et sans remédiation éligible,
  aucune fuite de texte rejeté ou de message de serveur, résultats falsifiés refusés, mutations du modèle et du schéma,
  isolation du CLI et des rendus). `tests/unit/test_report_v4.py` vérifie que la v3 est gelée (empreinte du schéma,
  rapports relus octet pour octet, rapports incohérents toujours refusés) et que la v4 a la même structure et les mêmes
  règles : blocs comparés champ par champ, même code dans les validateurs, mêmes rapports incohérents refusés. Il
  vérifie aussi les seules différences : le numéro, les textes fixes listés dans `tests/unit/report_translations.py`, le
  titre et les descriptions du schéma et la formulation des messages de validation. Chaque version refuse les
  avertissements de repli de l'autre : un rapport v3 qui en contient un est refusé une fois renuméroté en 4. Aucun
  réseau ni Ollama ; les garde-fous ont aussi été vérifiés par mutation (voir la PR). Les rendus Markdown et HTML y
  figurent aussi (`*.md`, `*.html`) ; les tests analysent le HTML (éléments et attributs autorisés, CSP, liens) et le
  Markdown (analyse CommonMark : ni HTML, ni image, ni lien non validé, titres attendus) avec un scénario hostile.
  `tests/unit/test_report_render_ai.py` couvre les rendus avec IA (fichiers de référence `ai_*.md` et `ai_*.html`, dont
  `ai_hostile` : sans IA rien n'est ajouté, texte de la base inchangé et affiché avant le texte adapté, étiquette
  `AI-adapted text: generated, to be verified before use`, repli, rapport mixte, remédiations non adaptables, aucun
  texte rejeté ni message de serveur, texte adapté hostile échappé dans les deux formats, cohérence avec le JSON, mêmes
  garde-fous HTML) ; les garde-fous ont été vérifiés par mutation. La section 7 dit comment régénérer les fichiers de
  référence. Le schéma courant (v4) se régénère avec
  `uv run python -m patchwork.report.export > src/patchwork/report/schemas/report-v4.schema.json` (les v1, v2 et v3 ne
  se régénèrent jamais).
- IA locale dans le CLI (M6, étape 6) : `tests/unit/test_cli_ai.py` (options et validation avant scan, sans option IA rien
  ne change, IA réussie, repli pour indisponible, délai, connexion refusée, erreur de serveur, réponse rejetée ou hostile,
  arrêt après deux erreurs, cache utilisé, contourné ou en panne à l'ouverture, à la lecture et à l'écriture, erreurs
  imprévues et annulation qui se propagent, codes de sortie 0, 1, 2 et 3 identiques avec et sans IA, `ai status`) et
  `tests/unit/test_adapt.py` (cache protégé, comptes, réglages). Le fournisseur est remplacé par un double ou par le vrai
  `OllamaProvider` sur transport factice : aucun vrai Ollama, aucun réseau ; les garde-fous ont été vérifiés par mutation.
- Scan actif : `tests/integration/test_scan_active_local.py` (laboratoire local réel : défaut passif sans sonde, actif
  sans autorisation ni preuve, jeton faux, défi expiré, preuves well-known et meta, loopback exempté, privé non loopback
  refusé, trois expositions, redirection vers une seconde cible jamais contactée, 429/503, erreur 500, priorité des
  codes 0/1/2/3, absence de jeton et de contenu dans les artefacts ; aucun DNS : `getaddrinfo` échoue pour tout nom
  d'hôte), `test_cli_active.py` et `test_active.py` (refus de preuve, arrêt propre, budget, expiration) et
  `test_cli_wheel.py` (mode actif depuis la wheel installée).
- Tags : `tests/unit/test_tag.py` (version égale à `pyproject.toml`, section du journal, tag existant ou pelé refusé),
  `test_tag_workflow.py` (analyse statique : `main` seulement, simulation par défaut, permissions, jamais de
  déplacement ni de suppression, une release seulement en brouillon) et `test_tag_workflow_run.py` (les scripts qui
  créent le tag et le brouillon s'exécutent pour de bon, dans des dépôts Git temporaires, avec un faux `gh` : aucun
  réseau, ni tag ni release réels).
- Couche IA (fondations) : `tests/unit/test_ai_validate.py` (contrat JSON, limites, éléments techniques ajoutés, Unicode,
  encodages, sorties partiellement valides, fuzz et propriétés), `test_ai_prompt.py` (fichiers de référence
  `tests/fixtures/ai/`, injections dans chaque champ, délimiteurs imités, secrets), `test_ai_redact_provider.py`
  (masquage, journaux, erreurs, fournisseur désactivé sans réseau, isolation, toutes les entrées de la base). Aucun
  fournisseur réel.
- Fournisseur Ollama (M6, étape 2) : `tests/unit/test_ai_ollama.py` (URL de base refusées hors loopback, noms de modèle,
  requête envoyée, pannes réseau, délais, statuts, redirections, enveloppes invalides, réponses trop volumineuses,
  verrou du transport, isolation statique). Transport factice, plus quelques essais avec un faux serveur HTTP lancé sur
  `127.0.0.1` par le test (proxy ignoré, aucune résolution DNS, redirection vers un second serveur jamais suivie, port
  fermé). Aucun vrai Ollama n'est contacté et aucun modèle n'est téléchargé ; `ai/` reste à 100 % des lignes et
  branches.
- Service d'adaptation (M6, étape 3) : `tests/unit/test_ai_service.py` (adaptation nominale, remédiations non
  éligibles, IA désactivée, fournisseur en erreur, sorties hostiles ou invalides rejetées, vrai `OllamaProvider` sur
  transport factice, erreurs imprévues qui se propagent, cache : écriture, lecture, clé, contournement, entrées
  corrompues ou falsifiées, expiration à 30 jours avec le vrai `SQLiteCache` et une horloge contrôlée, arrêt après des
  échecs consécutifs, isolation statique du module). Aucun réseau ni Ollama ; les garde-fous ont aussi été vérifiés par
  mutation (voir la PR). `ai/` reste à 100 % des lignes et branches.
- Versions et release : `tests/unit/test_release.py` (calcul major, minor et patch, versions invalides, doublons,
  édition de `pyproject.toml` et du journal, notes d'une release GitHub), `test_release_workflow.py` (analyse statique
  du workflow) et `test_version_consistency.py` (une seule source de version) ; la wheel installée affiche la bonne
  version. Le workflow de release n'est jamais exécuté par les tests ; `test_release_resume.py` couvre la reprise et le
  contrôle du réglage de création de PR avec des dépôts Git temporaires (aucun réseau, aucune branche ni PR réelle).
- Paquet PyPI : `test_pypi_packaging.py` (métadonnées, classifiers limités à ce que la CI teste, liens relatifs du
  README réécrits pour pypi.org), `test_check_dist.py` (les contrôles de la wheel et du sdist construits, sur de fausses
  distributions) et `test_publish_workflow.py` (analyse statique de `publish.yml` : déclencheurs, `id-token: write`
  seulement sur le job de publication, aucun secret, actions épinglées). La vraie construction et
  `twine check --strict` s'exécutent dans le job `build` de ce workflow, qui ne publie jamais hors d'une release
  GitHub.
- Les fixtures ne contiennent **aucun** contenu réel de site tiers ni secret ; utiliser des cibles de labo ou des
  données synthétiques.

## 5. Tests de sécurité (doivent toujours passer)

- Les requêtes vers `127.0.0.1`, `10.x`, `192.168.x`, `169.254.169.254`, le loopback IPv6 sont refusées sans
  `--allow-private`.
- Un nom d'hôte qui se résout vers une IP privée est refusé, y compris pour une IPv4 encapsulée dans IPv6. Si l'hôte a
  plusieurs adresses, une seule interdite suffit, avant toute connexion.
- Un DNS qui change de réponse entre la validation et la connexion ne peut pas contourner le contrôle : la connexion
  reste liée à l'adresse validée et le certificat TLS est vérifié pour le nom d'hôte initial.
- Une redirection d'un hôte public vers une IP privée ou un autre hôte est refusée.
- Le limiteur de débit ne dépasse jamais le nombre de requêtes/seconde configuré (mesuré avec une horloge simulée).
- Les plafonds stricts ne peuvent pas être relevés par la configuration ou la CLI.
- Les méthodes autres que `GET` et `HEAD` lèvent une erreur.
- Aucun scan ne démarre sans `--i-am-authorized` ; le mode actif échoue sans vérification valide.
- Les rapports retirent les identifiants, les paramètres et le fragment des adresses, et masquent les longues suites de
  caractères ailleurs. Le chemin d'une adresse reste.
- Un corpus d'attaques sur la sortie du modèle et les données du rapport est rejoué à chaque niveau, avec un
  fournisseur simulé et sans réseau (`tests/unit/test_ai_injection.py`, `test_ai_eval.py`, `tools/ai_eval.py`) ; voir
  `docs/fr/ai.md`, section 14.

## 6. Justesse de la détection et des CVE

- Chaque règle de détection est livrée avec au moins une fixture positive et une négative.
- La logique de plages de versions est testée avec une table de cas (bornes inclusives/exclusives, pré-versions,
  formats de version inhabituels).
- Le **jeu de référence** (`tests/fixtures/reference/`) a 28 versions des 8 technologies comparées, avec la liste exacte
  des CVE attendues pour chacune (`benchmark.yaml`), et les 468 fiches NVD d'où elles viennent (`nvd.json`, réduites à
  ce que lit Patchwork). `test_cve_reference.py` donne toutes les fiches au matcher pour chaque version : les CVE sûres
  et les CVE à vérifier doivent être exactement celles des listes. Les fiches sont des données publiques du 2026-12-25,
  et les listes ont été calculées sans le code de Patchwork. Le jeu vérifie que Patchwork suit NVD, pas que NVD a
  raison. Il se met à jour à la main, et une modification demande une relecture.
- Revue des faux positifs : quand un rapport de bug montre une mauvaise correspondance, une fixture de non-régression
  est ajoutée avant le correctif.

## 7. Outils et seuils

- `pytest` (+ `pytest-asyncio`, `trustme`), `coverage`. HTTP est simulé par des transports `httpx` factices (par exemple
  `RecordingTransport` dans `tests/fakes.py`) et un résolveur DNS factice (`FakeResolver`) ; les tests d'intégration
  lancent de vrais serveurs HTTP locaux.
- Objectif de couverture : **85 %** global, **100 %** des lignes de `safety/`. La CI vérifie les deux. La limite de
  85 % est dans la commande de la CI (`--cov-fail-under=85`) et pas dans `pyproject.toml` : lancer quelques tests en
  local n'échoue donc pas à cause d'elle.
- `ruff check` et `ruff format --check`, `mypy --strict src/`.
- `pre-commit` lance en local `ruff check` (avec `--fix`), `ruff format` et `mypy --strict src/`, mais pas les tests :
  la suite entière prend environ 20 minutes sur un ordinateur portable. Lancez les tests de ce que vous changez.
- La CI lance l'ensemble à chaque push et PR vers `develop` et `main`, tests d'intégration compris, en général en 6 à 13
  minutes : sous Ubuntu et Windows avec Python 3.12, et sous Ubuntu avec Python 3.13, 3.14 et 3.15 (pas d'exécution
  nocturne ni de conteneur de service pour l'instant, voir la section 3).
- Une PR n'est fusionnée qu'avec une CI verte. La protection de `main` exige les deux checks
  `Quality (ubuntu-latest)` et `Quality (windows-latest)` ; sur `develop`, qui n'a aucun check requis, c'est une règle de
  contribution (voir `CONTRIBUTING.fr.md`).

Ci-dessous : la suite entière, les tests d'intégration seulement (serveurs HTTP/TLS locaux), puis les contrôles
statiques.

```
uv run pytest
uv run pytest -m integration
uv run ruff check .
uv run ruff format --check .
uv run mypy --strict src/
```

### Régénérer les fichiers de référence

Les tests « golden » comparent les rapports et les prompts de l'IA aux fichiers de `tests/fixtures/`. Après un
changement voulu, la variable `PATCHWORK_UPDATE_GOLDEN` fait réécrire leurs fichiers par ces tests. Avec Bash :

```
PATCHWORK_UPDATE_GOLDEN=1 uv run pytest tests/unit -k golden
```

Avec PowerShell, la dernière commande retire la variable. Sinon, les lancements suivants réécriraient les fichiers au
lieu de les vérifier.

```powershell
$env:PATCHWORK_UPDATE_GOLDEN = "1"
uv run pytest tests/unit -k golden
Remove-Item Env:PATCHWORK_UPDATE_GOLDEN
```

Relisez ensuite le diff.

### La règle « English only »

`tests/unit/test_english_only.py` refuse tout texte français dans les fichiers livrés : chaînes de `src/patchwork/` et
de `tools/`, gabarits et schémas des rapports, base de remédiation, laboratoire de démonstration, workflows, formulaires
d'issue et documents anglais (liste dans `french_text.ZONES`). Les tests, les documents français (`*.fr.md`,
`docs/fr/`), les docstrings et les commentaires du code Python et des workflows ne sont pas couverts, et les modèles et
schémas gelés des versions 1 à 3 sont exemptés.

- `PENDING` listait les fichiers qui restaient à traduire. La migration est terminée : la liste est vide, et elle le
  reste.
- `MAX_PENDING` est la taille maximale autorisée pour `PENDING`. Elle vaut 0 ; ne l'augmentez jamais.
- `ALLOWED_TEXT` liste, par fichier, les textes français exacts qui restent volontairement, par exemple une citation.
- `ALLOWED_DATA` liste, par fichier Python, les noms exacts des constantes dont la valeur reste en français parce que ce
  sont des données, par exemple les textes que `tools/ai_eval.py` soumet au validateur. Le reste du fichier est toujours
  contrôlé. Le test échoue si un nom est absent, défini deux fois, défini ailleurs qu'au niveau du module ou s'il ne
  contient plus de français. Une telle constante ne contient que des données, jamais un texte affiché.

Quand le test échoue, il nomme le fichier, la ligne et le texte. Traduisez le texte. N'ajoutez un texte exact à
`ALLOWED_TEXT` que s'il doit rester en français, ou un nom à `ALLOWED_DATA` que si sa valeur est une donnée, et
justifiez-le dans la PR. N'ajoutez jamais de fichier à `PENDING`. Le détecteur est un filet de sécurité : il peut
manquer un texte très court sans accent, une relecture reste donc nécessaire.

## 8. Vérifications manuelles avant une version

- Scanner chaque cible de labo et lire le rapport comme le ferait un utilisateur : les correctifs sont-ils
  applicables ?
- Vérifier le rapport contre la page web NVD pour trois CVE au hasard.
- Confirmer que `--help`, l'avertissement légal et les messages d'erreur sont clairs.
- Passer en revue la liste des dépendances et la sortie d'un audit de vulnérabilités comme `pip-audit` (Patchwork ne doit
  pas embarquer de dépendances vulnérables connues). Cette vérification est manuelle : aucun outil d'audit n'est
  configuré dans le projet et aucun ne tourne dans la CI. Les alertes de sécurité et les mises à jour de sécurité
  Dependabot sont activées sur le dépôt, et `.github/dependabot.yml` ouvre chaque semaine des PR de mise à jour des
  GitHub Actions et des dépendances `uv`.
