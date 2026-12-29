# Utilisation

[English](../usage.md) | Français

Les commandes, les options et les codes de sortie de Patchwork en détail. Pour l'installer et lancer un premier scan,
commencez par le [README](../../README.fr.md). `patchwork scan --help` liste toutes les options dans le terminal. Le
terminal et les rapports sont en anglais.

## Scanner un site

La commande `patchwork scan` exige `--i-am-authorized`, explore la cible dans les limites configurées et affiche les
composants détectés avec leur version et niveau de confiance. Les cibles locales nécessitent `--allow-private` :

```
patchwork scan http://127.0.0.1:8080 --i-am-authorized --allow-private --max-pages 25 --max-depth 2
```

L'adresse doit être complète, avec `http://` ou `https://`. Une adresse mal tapée donne le code de sortie `2`, avant
toute requête, avec la raison et un exemple. Une adresse privée, ou un nom qui y mène comme `localhost`, donne aussi le
code `2` sans `--allow-private` : le message cite l'option.

Une page qui échoue (redirection vers une autre origine, réponse trop volumineuse ou trop lente, erreur réseau)
n'arrête que sa branche du crawl : elle est signalée par un avertissement et les pages déjà explorées sont conservées.
Si l'exploration est interrompue par une erreur de scan (cible injoignable ou qui limite le débit, certificat refusé,
durée maximale dépassée), les résultats partiels sont affichés et le code de sortie est `3`. Le code est aussi `3` quand
une page ne peut pas être lue en entier (compressée plus d'une fois, ou en br, zstd ou compress, ou coupée avant la fin
de ses données compressées), quand elle contient tant de liens que certains ont été ignorés, et quand le site utilise
plus de 10 versions d'une même technologie.

Si la page de départ répond par une erreur (HTTP 400 ou plus), le scan est partiel : le code de sortie est `3`. La page
est quand même analysée, l'exploration continue et les rapports sont écrits. Le message donne le numéro HTTP et dit quoi
faire, par exemple scanner l'adresse d'une page qui existe. Un lien cassé vers une autre page ne change rien. Seuls 429
et 503 font exception, car le site demande de ralentir : Patchwork fait trois essais, ou un seul si le site demande plus
de 10 secondes d'attente, puis le scan échoue (code `3`, sans rapport). Relancez alors le scan plus tard.

Si la page de départ ne peut pas du tout être lue, le scan échoue aussi (code `3`, sans rapport). Si aucune page ne peut
être explorée à cause de `robots.txt` ou d'une redirection vers une autre origine, le code est aussi `3`, mais les
rapports sont quand même écrits : le message donne la raison et, pour une redirection, l'origine à scanner.

## Chercher les CVE (`--check-cve`)

L'option `--check-cve` ajoute la corrélation des versions reconnues avec NVD, CISA KEV et FIRST EPSS. Elle contacte
uniquement ces services publics (jamais la cible) et utilise le cache local `~/.patchwork/cache.sqlite3`, valable 24 h.
Une clé NVD facultative peut être fournie avec la variable d'environnement `NVD_API_KEY`. Une correspondance reste
**probable** : elle ne prouve pas l'exploitabilité et doit être confirmée sur une cible que vous êtes autorisé à tester.
NVD connaît nginx sous deux noms : sans clé, chaque version de nginx prend environ 6 secondes de plus.

Patchwork détecte 100 technologies, mais seulement 8 technologies sont comparées aux CVE : nginx, Apache, PHP, Python,
Express, WordPress, Drupal et jQuery. Le terminal et les rapports citent chaque composant non comparé, avec la raison :
une technologie que Patchwork ne compare pas, une version inconnue, une version incomplète comme `Apache/2.4`, qui ne
dit pas quelle version est installée, ou des données NVD absentes. Seule l'absence de données NVD change le code de
sortie, qui devient `3`.

Cette comparaison a deux limites, rappelées dans les rapports :

- NVD met parfois des semaines ou des mois à relier une CVE récente à un produit : les plus récentes peuvent manquer.
- Une distribution, comme Debian ou Ubuntu, corrige souvent une CVE sans changer le numéro de version. Quand un
  composant vient du paquet d'une distribution, un avertissement dit que certaines de ses CVE sont peut-être déjà
  corrigées. Ces CVE restent « probable » et comptent dans `--fail-on`.

Chaque résultat affiche sa confiance, plafonnée à « probable ». Une CVE est « possible (to be verified manually) » dans
deux cas : NVD la limite à un système d'exploitation, que Patchwork ne détecte pas, ou NVD ne dit pas quelles versions
elle touche. Ces CVE passent après toutes les autres, et le terminal et les rapports donnent la raison.

## Défi de propriété (préparation du mode active-safe)

`patchwork verify https://lab.example` crée un défi local de 24 h et affiche comment publier le jeton (fichier
`/.well-known/patchwork-verify.txt` ou balise `<meta name="patchwork-verify">`). La commande ne fait **aucune requête** :
elle prépare seulement le défi. Le jeton n'est affiché qu'une fois et seul son SHA-256 est conservé dans
`~/.patchwork/challenges.json` ; sous Windows, les droits restrictifs du fichier ne sont pas garantis.

Une fois le jeton publié, `patchwork verify https://lab.example --check --i-am-authorized` vérifie la publication
(**deux requêtes au plus** : le fichier, puis la balise meta dans le `<head>` de `/`). Le fichier est la méthode la plus
sûre : la balise est refusée si le `<head>` est mal écrit ou si `/` n'est pas une page HTML. Sans `--i-am-authorized`,
rien n'est envoyé. HTTPS est obligatoire pour un hôte public ; une cible privée exige `--allow-private`. Seul le
loopback (votre propre ordinateur, comme `127.0.0.1` ou `localhost`) est exempté : la commande affiche `loopback_exempt`
et n'envoie aucune requête. Les redirections ne sont jamais suivies. La commande confirme la preuve et les adresses
épinglées. `patchwork scan --mode active-safe` refait cette vérification à chaque scan.

## Mode actif (`--mode active-safe`)

`--mode passive` (défaut) n'envoie que des requêtes GET et HEAD ordinaires et ne contacte jamais le catalogue de sondes.
`--mode active-safe` ajoute **trois sondes en lecture seule** : `GET /.git/HEAD`, `GET /server-status` et `GET /` (listing
de répertoire), sans paramètre et sans redirection suivie. Il exige `--i-am-authorized` et une preuve de propriété.

Ci-dessous, la première commande crée le défi et affiche le jeton, à publier sur la cible. La deuxième est facultative :
elle vérifie la publication. La troisième lance le scan actif et écrit les rapports.

```
patchwork verify https://lab.example
patchwork verify https://lab.example --check --i-am-authorized
patchwork scan https://lab.example --i-am-authorized --mode active-safe --fail-on-exposure --format json --format markdown --format html --output rapports/
```

Déroulement du scan actif : vérification de propriété (au plus deux requêtes, **avant** toute reconnaissance),
reconnaissance passive, sondes actives, corrélation CVE si `--check-cve`, rapports. Sans preuve valide, la commande sort
en `2` : aucune reconnaissance, aucune sonde. La reconnaissance et les sondes ne se connectent qu'aux adresses épinglées
par la preuve (aucune nouvelle résolution DNS). Les cibles de loopback sont exemptées de preuve, mais gardent
`--allow-private` ; une adresse privée non loopback n'est jamais exemptée ; avec `--allow-private`, HTTP est accepté
pour une adresse privée, alors qu'un hôte public exige HTTPS. Les sondes sont limitées à 12 requêtes au total, corps lus
jusqu'à 4 Kio, et s'arrêtent à la première limitation de débit (429/503), série d'erreurs, expiration de la preuve ou
durée dépassée : les sondes restantes sont notées « PROBE NOT RUN » dans le rapport, jamais « not exposed ».

Le rapport contient la preuve (méthode, dates, identifiant court du défi ; jamais le jeton ni son empreinte complète),
les résultats des trois sondes (`exposed`, `not_exposed`, `inconclusive`, `error`), leur remédiation et la qualité des
données.
Une page d'accueil qui redirige vers une autre page du site n'est pas un listing : la sonde donne `not_exposed`, et la
redirection n'est pas suivie. `--fail-on-exposure` fait sortir en `1` si au moins une exposition est confirmée ; sans
lui, une exposition ne change jamais le code de sortie. Une exposition observée ne prouve pas qu'elle a été exploitée.

## Rapports et seuil d'échec

Sans `--format`, rien n'est écrit sur le disque : seule la sortie console existe. `--format` est répétable
(`markdown`, `html`, `json`) et `--output` choisit le dossier (créé si nécessaire, dossier courant par défaut) :

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format json --format markdown --format html --output rapports/
```

Les fichiers ont des noms fixes, sans lien avec la cible : `patchwork-report.json`, `patchwork-report.md` et
`patchwork-report.html`. Le JSON est au format `schema_version: 4` et suit le schéma publié
`src/patchwork/report/schemas/report-v4.schema.json` (les schémas v1, v2 et v3 restent publiés, inchangés, pour les
anciens rapports) ; le HTML est une page autonome sans script ni ressource externe. Aucun fichier n'est écrasé sans
`--force` (la vérification se fait avant le scan, pour l'ensemble des formats demandés). Chaque fichier est écrit de
façon atomique : un rapport n'est jamais à moitié écrit et aucun fichier temporaire ne subsiste après un échec.
`--output` refuse un dossier situé dans le code de Patchwork ou dans sa base de remédiation (`knowledge/`). Il accepte
`~` pour votre dossier personnel. Si le dossier existe, Patchwork vérifie avant le scan qu'il peut y écrire : sinon, le
code de sortie est `2` et rien n'est envoyé. Un dossier qui n'existe pas est créé avec les rapports : en cas d'échec, le
code de sortie est `3`.

`--fail-on low|medium|high|critical` (avec `--check-cve`) fait sortir avec le code `1` si un résultat a un score CVSS
de base dont le niveau atteint le seuil (ordre : `low` < `medium` < `high` < `critical`). Un résultat sans score CVSS
n'est jamais compté, et n'est jamais traité comme critique. Un résultat « possible », à vérifier manuellement, n'est
jamais compté non plus. Le score est celui de CVSS v3.1, sinon v3.0, v4.0 ou v2.

## Codes de sortie

| Code | Signification |
|---|---|
| `0` | scan complet, aucun seuil `--fail-on` atteint, aucune exposition avec `--fail-on-exposure` |
| `1` | scan complet, seuil `--fail-on` atteint ou exposition confirmée avec `--fail-on-exposure` |
| `2` | usage ou autorisation : options incompatibles, **adresse mal tapée, adresse privée sans `--allow-private`**, destination refusée ou protégée, fichier existant sans `--force`, `--fail-on` sans `--check-cve`, `--fail-on-exposure` sans `--mode active-safe`, **preuve de propriété absente, expirée ou refusée** (détecté avant toute reconnaissance et toute sonde) |
| `3` | erreur d'exécution, **prévue ou non**, **ou résultat partiel** : reconnaissance impossible, **page de départ en erreur (HTTP 400 ou plus)**, aucune page explorée, exploration interrompue ou partielle, données NVD absentes ou incomplètes, cache illisible, écriture d'un rapport impossible, **cible injoignable pendant la vérification, sonde interrompue, non lancée, en erreur ou non concluante** |
| `130` | arrêt par `Ctrl+C` : une ligne le dit |

Les codes se résolvent dans cet ordre : `2` avant le scan, puis `3` l'emporte sur `1`, puis `1`, puis `0`. Un scan partiel
sort donc en `3` même si un seuil est atteint. Les rapports sont tout de même écrits dans ce cas (ils documentent
l'état dégradé : sources indisponibles ou périmées, composants non évalués, pages non explorées), sauf si la
reconnaissance a échoué ou si l'étape CVE a planté. Les messages d'état sont affichés sur la sortie d'erreur ; la sortie
standard reste inchangée.

Une erreur inattendue sort en `3` dans toutes les commandes, et les rapports peuvent alors manquer. La sortie d'erreur
donne le type de l'erreur et l'endroit où elle s'est produite (fichier, ligne, fonction), mais pas son message, qui peut
citer une réponse de la cible. La variable d'environnement `PATCHWORK_DEBUG=1` affiche la trace complète, sans les
variables locales et avec les caractères de contrôle échappés : la relire avant de la partager. Toute autre valeur est
sans effet.

## Robustesse de `--check-cve`

- Une requête qui rencontre une erreur transitoire (HTTP 429, 5xx, erreur réseau) est essayée au plus 4 fois, avec un
  backoff exponentiel et un jitter plafonnés à 30 s ; `Retry-After` est respecté, et une valeur supérieure au plafond
  arrête les tentatives. Les autres erreurs client (4xx) ne sont jamais réessayées.
- Les requêtes sont espacées selon les limites publiées par NVD : 6 s sans clé API, 0,6 s avec clé.
- Si KEV ou EPSS est indisponible, les corrélations NVD sont conservées : l'enrichissement manquant est marqué
  « unavailable », la priorité est signalée « incomplete » et un avertissement est affiché. Le code de sortie ne change
  pas.
- Si NVD est indisponible pour un composant, les autres restent évalués ; les composants non évalués sont listés et le
  code de sortie est `3`. Sans aucune donnée NVD, le code est aussi `3`, et ni le terminal ni les rapports n'annoncent
  `No applicable CVE was found`.
- Hors ligne, un cache encore frais suffit. Un cache périmé n'est utilisé que si vous le demandez avec
  `--allow-stale-cache` ; il est alors signalé par un avertissement et par un marqueur sur chaque résultat.
- Un fichier de cache corrompu produit un message clair et le code de sortie `3` ; supprimez `~/.patchwork/cache.sqlite3`
  pour le recréer. Si un autre programme utilise le cache, le message dit de réessayer plus tard : ne le supprimez pas.
- Une réponse du cache datée du futur, par exemple parce que l'horloge de l'ordinateur était fausse, compte comme
  périmée.

## Adaptation par IA locale (optionnelle)

L'IA est **désactivée par défaut** : sans option, le comportement et les sorties ne changent pas (`ai: not_requested` dans
le JSON). Pour faire adapter le texte des remédiations de CVE et de composant par un modèle local (Ollama sur une adresse
de bouclage, jamais de fournisseur distant) :

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format markdown --format html --ai local
patchwork scan https://lab.example --i-am-authorized --format json --ai local --ai-model qwen3.5:2b-q4_K_M --no-ai-cache
patchwork ai status
```

- **Sans carte graphique, n'attendez aucun texte adapté** : chaque réponse est limitée à 60 secondes, et un processeur
  seul en demande en général plus. Le scan garde alors le texte de la base de connaissances.
- Patchwork ne télécharge ni n'installe jamais de modèle : installez-le vous-même (`ollama pull qwen3.5:4b-q4_K_M`,
  environ 3,3 Go).
- `--ai local` exige `--format` (le texte adapté n'apparaît que dans les rapports). `--ai-model` (défaut
  `qwen3.5:4b-q4_K_M`) et `--no-ai-cache` (ni lecture ni écriture du cache de 30 jours) n'ont de sens qu'avec `--ai`.
- Le texte de la base reste inchangé et affiché en premier ; le texte adapté est séparé, signalé comme **généré et à
  vérifier avant application**.
- **Dégradation sans effet sur le code de sortie** : IA indisponible, lente ou réponse rejetée -> le texte de la base est
  conservé, avec un avertissement fixe (jamais le prompt, la réponse ni un message du serveur) ; cache en panne (fichier
  verrouillé, disque) -> avertissement, le cache n'est plus utilisé et le scan continue. Les codes `0`, `1`, `2` et `3`
  gardent leur sens.
- `patchwork ai status` décrit la configuration (fournisseur, modèle par défaut, cache, limites) **sans envoyer de
  requête** : il ne vérifie ni qu'Ollama tourne ni que le modèle est installé.
