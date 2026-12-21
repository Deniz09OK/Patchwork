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
| `nginx-lab` | `nginx:1.18.0-alpine` (`sha256:93baf2ec…`) | <http://127.0.0.1:8082> | nginx 1.18.0 et jQuery 3.4.1 (sur `/site/`) avec leurs CVE ; un `/.git/HEAD` exposé et un listing de répertoire ; pas de `/server-status` (la sonde répond « non exposé »). Le rapport le plus court : celui de la démonstration |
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
- Le laboratoire n'est jamais publié dans un paquet : `demo/` est exclu de la distribution source.

## Démarrer

Il faut Docker avec Compose v2. Le premier démarrage tire deux petites images de base (environ 26 Mo
compressés) et construit deux images en local (environ 115 Mo sur le disque).

```
docker compose -f demo/compose.yaml up -d --build --wait
```

## Scanner

Installez Patchwork (`pipx install patchwork-scan`, ou `uv sync` dans ce dépôt), puis :

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --check-cve
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve \
  --format html --format markdown --format json --output demo-report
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

Le rapport le dit. Chaque CVE porte un niveau de confiance : `confiance : probable` dans le terminal,
`Confiance : probable` dans les rapports Markdown et HTML. Pour une correspondance par version, `probable` est
le niveau maximal (jamais `confirmée`) ; `possible (à vérifier manuellement)` signale une détection faible. La
section « Limites de ce rapport » précise : « Une correspondance par version est « probable » : elle ne prouve
pas l'exploitabilité. », et qu'une distribution peut avoir rétroporté le correctif sans changer le numéro de
version, ce que Patchwork ne voit pas. Vérifiez chaque résultat avant d'agir.

## Vérifier les invariants

```
demo/scripts/check.sh            # laboratoire, apache et nginx
demo/scripts/check.sh lab        # seulement les conteneurs
```

Le script vérifie ce qui doit rester vrai quoi que disent les données publiques : les ports, l'absence de module
CGI, les composants et versions détectés, les sondes exposées, quelques CVE qui figurent dans le catalogue CISA
KEV ou qui ont une remédiation dans la base de connaissances. Il ne vérifie jamais une valeur qui change, comme
un score EPSS ou le nombre de CVE. Il faut Bash (Git Bash ou WSL sous Windows), la commande `patchwork` et
Python 3.

## Arrêter et nettoyer

```
docker compose -f demo/compose.yaml down
docker image rm patchwork-demo/apache-lab:2.4.49 patchwork-demo/nginx-lab:1.18.0
```

## À savoir

- **NVD sans clé d'API** est limité à 5 requêtes par 30 secondes : Patchwork attend au moins 6 secondes entre
  deux requêtes NVD. Comptez 10 à 30 secondes pour un premier scan avec `--check-cve` et environ 10 à
  20 secondes ensuite, car les réponses sont mises en cache 24 heures dans `~/.patchwork/cache.sqlite3`. Le
  démarrage de l'outil seul prend quelques secondes sous Windows. Une clé d'API est facultative : Patchwork la
  lit dans la variable d'environnement `NVD_API_KEY`. Elle ne va jamais dans ce dossier.
- **Les résultats changent.** NVD, CISA KEV et FIRST EPSS évoluent chaque jour : de nouvelles CVE apparaissent
  et les scores bougent. Ne vous attendez pas aux mêmes chiffres qu'une capture d'écran.
- **Windows.** `demo/.gitattributes` force les fins de ligne LF pour les fichiers du laboratoire : un simple
  clone fonctionne avec les réglages par défaut de Git pour Windows (`core.autocrlf=true`), et `check.sh` se
  lance dans Git Bash ou dans WSL. Les fichiers de configuration sont aussi normalisés en LF à la construction
  des images.
