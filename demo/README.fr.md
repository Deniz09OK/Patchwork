# Laboratoire de démonstration de Patchwork

[English](README.md) | Français

> **AVERTISSEMENT : ces images sont obsolètes et vulnérables volontairement.** Elles n'existent que pour que
> Patchwork ait quelque chose à trouver. Lancez-les sur votre propre machine et nulle part ailleurs : les ports
> sont publiés sur `127.0.0.1` uniquement, ne changez jamais cela. Ne lancez jamais ce laboratoire sur un
> serveur, sur un réseau partagé ni sur une machine joignable de l'extérieur. Ne scannez jamais autre chose que
> les deux adresses locales ci-dessous avec les commandes de cette page.

Un laboratoire local pour essayer Patchwork et enregistrer sa démonstration : deux petits serveurs web,
obsolètes et mal configurés volontairement, qui donnent un rapport lisible.

## Contenu du laboratoire

| Service | Image de base (épinglée par le digest de son index multi-architecture) | Adresse | Ce que Patchwork trouve |
|---|---|---|---|
| `nginx-lab` | `nginx:1.18.0-alpine` (`sha256:93baf2ec…`) | <http://127.0.0.1:8082> | nginx 1.18.0 et jQuery 3.4.1 (sur `/site/`) avec leurs CVE ; un `/.git/HEAD` exposé et un listing de répertoire ; pas de `/server-status` (la sonde répond « not exposed »). Le rapport le plus court : celui de la démonstration |
| `apache-lab` | `httpd:2.4.49-alpine` (`sha256:5ab66b22…`) | <http://127.0.0.1:8081> | Apache 2.4.49 et jQuery 3.4.1 (sur `/site/`) avec des dizaines de CVE, dont plusieurs dans CISA KEV (CVE-2021-41773 et CVE-2021-42013 notamment) ; un `/server-status` exposé, un `/.git/HEAD` exposé et un listing de répertoire |

Les deux cibles servent la même page et le même fichier jQuery (`demo/targets/shared/site/`). `/.git/HEAD` est un
fichier synthétique d'une ligne (`ref: refs/heads/main`), pas un dépôt. jQuery 3.4.1 est le fichier d'origine du
projet jQuery, inchangé, avec son en-tête de licence.

## Mesures de sécurité

- Les deux ports sont publiés sur `127.0.0.1` uniquement. Un test (`tests/unit/test_demo_lab.py`) échoue si un
  port est publié ailleurs.
- Les conteneurs tournent avec un utilisateur sans privilège, un système de fichiers en lecture seule, toutes
  les capacités Linux retirées, `no-new-privileges`, et des limites de mémoire et de processus. Ni mode
  privilégié, ni réseau de l'hôte, ni volume.
- Apache garde le bloc `<Directory />` par défaut avec `Require all denied` et ne charge aucun module CGI : la
  traversée de chemin de CVE-2021-41773 ne peut pas aboutir. `demo/targets/apache/lab.conf` n'ajoute que
  `Listen 8081`, la page `/server-status` et le listing de la racine du site. Patchwork n'exploite rien : il
  compare des versions et envoie quelques requêtes fixes en lecture seule.
- L'enregistreur de la démonstration (voir plus bas) suit les mêmes règles et ne publie aucun port. Il a un seul
  volume, pour son propre cache NVD : rien de votre machine n'y est monté, ni `~/.patchwork` ni une clé d'API.
- Le laboratoire n'est jamais publié dans un paquet : `demo/` est exclu de la distribution source.

## Démarrer

Il faut Docker avec Compose v2. Le premier démarrage tire deux petites images de base (environ 26 Mo
compressés) et construit deux images en local (environ 115 Mo sur le disque).

```
docker compose -f demo/compose.yaml up -d --build --wait
```

## Scanner

Installez Patchwork avec `pipx install patchwork-scan`, ou lancez `uv sync` dans ce dépôt. Après `uv sync`, la
commande est `uv run patchwork` au lieu de `patchwork`. Ensuite :

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --check-cve
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve --format html --format markdown --format json --output demo-report
```

- `--allow-private` est nécessaire parce que `127.0.0.1` n'est pas une adresse publique.
- En mode `active-safe`, une cible de loopback n'exige aucune preuve de propriété (`loopback_exempt`) : aucune
  requête n'est envoyée pour cela avant les trois sondes fixes (`/.git/HEAD`, `/server-status`, listing de `/`).
- `--check-cve` contacte les services publics NVD, CISA KEV et FIRST EPSS. Utilisez `apache-lab`
  (`http://127.0.0.1:8081`) pour une liste de CVE beaucoup plus longue.

## Toujours vérifier : une correspondance se fait par version

Patchwork lit des versions (un en-tête `Server`, le nom d'un fichier de script) et les compare à des données
publiques. Une CVE dans le rapport est un candidat à vérifier, jamais la preuve que le serveur peut être
attaqué. Le laboratoire le montre deux fois :

- **CVE-2023-44487** (HTTP/2 Rapid Reset) remonte pour nginx 1.18.0, alors que ce laboratoire n'active pas
  HTTP/2 (`listen 8082;` n'a pas de `http2`) : l'attaque ne peut pas avoir lieu ici.
- **CVE-2021-41773** (traversée de chemin) remonte pour Apache 2.4.49, et elle figure bien dans CISA KEV, mais
  ce laboratoire ne peut pas être attaqué ainsi : la configuration refuse l'accès à `/` et aucun module CGI
  n'est chargé, donc la requête reçoit un 403.

Le rapport le dit. Chaque CVE porte un niveau de confiance : `confidence: probable` dans le terminal,
`Confidence: probable` dans les rapports Markdown et HTML. Pour une correspondance par version, `probable` est
le niveau maximal (jamais `confirmed`). `possible (to be verified manually)` signale une technologie détectée
par un indice faible, ou une CVE que NVD limite à un système d'exploitation ou donne sans version. La section
« Limits of this report » précise : « A match by version is "probable": it does not prove exploitability. », et
qu'une distribution peut avoir rétroporté le correctif sans changer le numéro de version, ce que Patchwork ne
voit pas. Vérifiez chaque résultat avant d'agir.

## Vérifier les invariants

La première commande contrôle les conteneurs, puis scanne les deux cibles. La seconde ne contrôle que les conteneurs.

```
demo/scripts/check.sh
demo/scripts/check.sh lab
```

Le script vérifie ce qui doit rester vrai quoi que disent les données publiques : les ports, l'absence de module
CGI, les composants et versions détectés, les sondes exposées, quelques CVE qui figurent dans le catalogue CISA
KEV ou qui ont une remédiation dans la base de connaissances. Il ne vérifie jamais une valeur qui change, comme
un score EPSS ou le nombre de CVE. Il faut Bash (Git Bash ou WSL sous Windows), la commande `patchwork` et
Python 3.

## Enregistrer la démonstration

La première commande fait l'enregistrement habituel. La seconde fait le même à partir d'un cache NVD vide.

```
demo/scripts/record.sh
demo/scripts/record.sh --cold
```

Le script enregistre un vrai scan de `nginx-lab` avec [VHS](https://github.com/charmbracelet/vhs), dans un
conteneur où Patchwork est installé depuis ce dépôt (dépendances verrouillées par `uv.lock`). Rien n'est simulé
ni retouché : `demo/recorder/demo.tape` tape la commande, et la sortie est celle de l'outil.

- **Il faut** Docker avec Compose v2 et Bash (Git Bash ou WSL sous Windows), rien d'autre : ni VHS ni Patchwork sur
  votre machine. La première construction prend environ 6 minutes et occupe 2,3 Go sur le disque.
- **Il écrit** `demo.gif`, `demo.png` (le dernier écran) et `report/` (HTML, Markdown et JSON) dans
  `demo-recording/<date>/`, un dossier ignoré par Git.
- **Le cache est rempli avant, hors caméra.** NVD sans clé d'API est lent : le script lance donc une fois le même
  scan avant l'enregistrement, et le scan visible dans le GIF lit les réponses de NVD dans le cache. Votre propre
  premier scan est plus lent que le GIF : voir [À savoir](#à-savoir).
- **Il vérifie** le code de sortie, les fichiers, la taille du GIF (2 Mo au plus), les deux versions détectées, les
  deux sondes exposées sur trois, et l'absence de chemin ou de nom personnel. Il ne vérifie jamais un nombre de CVE
  ni un score EPSS.
- **Il nettoie** les conteneurs, même après un échec. Un laboratoire déjà lancé reste lancé. L'image et le cache
  sont gardés pour la fois suivante ; la section suivante les retire.
- **Essayé sous** Windows, avec Git Bash et avec WSL 2, chaque fois avec Docker Desktop. Il n'a pas été essayé sur un
  Linux natif. Sous WSL, activez votre distribution dans Docker Desktop : Settings > Resources > WSL integration.

## Arrêter et nettoyer

```
docker compose -f demo/compose.yaml down
docker image rm patchwork-demo/apache-lab:2.4.49 patchwork-demo/nginx-lab:1.18.0
```

Si vous avez enregistré la démonstration, retirez aussi le cache et l'image de l'enregistreur :

```
docker volume rm patchwork-demo_recorder-cache
docker image rm patchwork-demo/recorder:local
```

Docker garde aussi un cache de construction. Cette commande supprime ce qu'aucune image n'utilise plus, pour tous vos
projets et pas seulement pour ce laboratoire :

```
docker builder prune
```

## À savoir

- **NVD sans clé d'API** est limité à 5 requêtes par 30 secondes : Patchwork attend au moins 6 secondes entre
  deux requêtes NVD. Un premier scan avec `--check-cve` prend donc environ 20 secondes. Les suivants prennent 5 à
  10 secondes, car les réponses sont mises en cache 24 heures dans `~/.patchwork/cache.sqlite3`. Le démarrage de
  l'outil seul prend quelques secondes sous Windows. Une clé d'API est facultative : Patchwork lit `NVD_API_KEY` dans
  l'environnement ou dans son fichier de réglages. Elle ne va jamais dans ce dossier.
- **Les résultats changent.** NVD, CISA KEV et FIRST EPSS évoluent chaque jour : de nouvelles CVE apparaissent
  et les scores bougent. Ne vous attendez pas aux mêmes chiffres qu'une capture d'écran.
- **Windows.** `demo/.gitattributes` force les fins de ligne LF pour les fichiers du laboratoire : un simple
  clone fonctionne avec les réglages par défaut de Git pour Windows (`core.autocrlf=true`), et `check.sh` se
  lance dans Git Bash ou dans WSL. Les fichiers de configuration sont aussi normalisés en LF à la construction
  des images.
