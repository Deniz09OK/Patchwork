# Périmètre et limites

[English](../scope.md) | Français

Ce document définit ce que Patchwork fait, ce qu'il refuse de faire et les limites strictes appliquées à chaque scan.
Tout ce qui n'est pas listé comme dans le périmètre en est exclu tant que ce document n'est pas modifié via une PR.

## 1. Objectif

À partir d'une URL cible que l'utilisateur est autorisé à tester, produire une liste priorisée de problèmes de
sécurité **connus** dans la stack du site, chacun accompagné d'une remédiation validée.

Critère de réussite du MVP : le scan d'une cible de test légale, volontairement obsolète (voir
[`testing.md`](testing.md)), produit un rapport où chaque CVE signalée est réelle, correctement associée à la
version détectée, et accompagnée d'un correctif qu'un développeur peut appliquer sans recherche supplémentaire. Ce
n'est pas encore le cas : voir la [feuille de route](#9-feuille-de-route).

## 2. Modes de scan

| Mode | Par défaut | Ce qui est envoyé | Autorisation requise |
|---|---|---|---|
| `passive` | oui | Un petit nombre de requêtes GET/HEAD ordinaires, comme un navigateur (page d'accueil, crawl borné, `robots.txt`, handshake TLS). | Flag de confirmation explicite |
| `active-safe` | non (opt-in) | Requêtes passives + sondes non destructives pour des mauvaises configurations connues (ex. `/.git/HEAD`, `/server-status`, listing de répertoire). Lecture seule, aucun payload. | Confirmation **et** vérification de propriété (voir [`ethics-and-legal.md`](ethics-and-legal.md)) |

Il n'existe pas de mode « agressif » et aucun n'est prévu.

## 3. Dans le périmètre (MVP)

1. **Détection (fingerprinting)** (disponible) du serveur web, du langage/runtime, du CMS, des frameworks et
   bibliothèques JS, à partir des en-têtes, cookies, HTML, chemins d'assets statiques et chaînes de version.
2. **Corrélation CVE** (disponible) des composants détectés (technologie + version -> CPE -> NVD), enrichie avec :
   - CISA KEV (exploitée activement),
   - EPSS (probabilité d'exploitation),
   - score CVSS de base.
3. **Contrôles de configuration** (partiellement disponibles) :
   - exposition de `/.git/HEAD`, de `/server-status` et du listage de répertoire, en mode `active-safe` (disponible) ;
   - en-têtes de sécurité (CSP, HSTS, X-Content-Type-Options, protections contre le framing, Referrer-Policy,
     Permissions-Policy) (prévu, pas encore implémenté) : les en-têtes de réponse sont collectés pendant la
     reconnaissance, mais aucun contrôle ne les évalue ;
   - flags de cookies (Secure, HttpOnly, SameSite) (prévu, pas encore implémenté) : les flags de chaque cookie sont
     collectés, mais aucun contrôle ne les évalue ;
   - TLS (versions de protocole, validité et expiration du certificat) (prévu, pas encore implémenté) : la version du
     protocole, la suite de chiffrement, le résultat de la vérification du certificat et ses dates de validité sont
     collectés, mais aucun contrôle ne les évalue ;
   - fuites d'information (`Server` / `X-Powered-By` verbeux, stack traces) (prévu, pas encore implémenté) : `Server` et
     `X-Powered-By` ne servent qu'à détecter des technologies et des versions ; rien ne les signale comme une fuite, et
     les stack traces ne sont pas recherchées ;
   - mauvaises configurations CORS (prévu, pas encore implémenté) : aucun contrôle n'existe.
4. **Remédiation** (disponible) depuis une base de connaissances validée (voir
   [`architecture.md`](architecture.md#5-base-de-connaissances-de-remédiation)).
5. **Rapports** (disponible) en Markdown, HTML et JSON.

## 4. Hors périmètre (MVP)

- Toute forme d'exploitation, y compris les preuves de concept (PoC).
- Brute force, credential stuffing, devinette de mots de passe, contournement d'authentification.
- Déni de service ou test de charge.
- Fuzzing et injection de payloads (XSS, SQLi, SSRF, XXE, injection de commandes...).
- Découverte de failles dans la logique **applicative sur mesure** (aucune CVE n'existe pour elles).
- Scan authentifié (flux de connexion, sessions).
- Scan de réseaux, plages d'IP ou plusieurs domaines en une exécution.
- Tout ce qui nécessite une position privilégiée (MITM, manipulation DNS).

Certains de ces points (ex. scan authentifié, détection basique de XSS réfléchie) pourront devenir des fonctions
post-MVP, mais seulement après un document de conception dédié et une mise à jour du modèle d'autorisation.

## 5. Limites strictes (appliquées dans le code, jamais configurables au-dessus du plafond)

| Limite | Par défaut | Plafond strict |
|---|---|---|
| Débit de requêtes | 2 requêtes/seconde | 10 requêtes/seconde |
| Connexions simultanées | 2 | 5 |
| Pages explorées | 25 | 100 |
| Profondeur du crawl | 2 | 3 |
| Liens différents gardés par page | 5 000 | 5 000 |
| Longueur d'une adresse suivie ou analysée | 8 000 caractères | 8 000 caractères |
| Versions différentes gardées par technologie | 10 | 10 |
| Temps sans recevoir de données, par requête | 10 s | 30 s |
| Durée totale d'une requête | 30 s | 30 s |
| Attente acceptée quand la cible en demande une | 10 s | 10 s |
| Durée du scan | 5 min | 15 min |
| Corps de réponse lu, une fois décompressé | 2 Mio par réponse | 5 Mio |

Seules deux de ces limites se règlent : les pages explorées avec `--max-pages`, et la profondeur du crawl avec
`--max-depth`. Les autres gardent toujours leur valeur par défaut : leur plafond est la plus grande valeur que le code
accepte.

Règles de comportement :

- **Durée globale du scan.** Toutes les requêtes, redirections et temporisations d'une même instance `TargetClient`
  partagent la même échéance, au lieu de recevoir chacune une nouvelle durée maximale. La lecture des pages et la
  détection des technologies y comptent aussi. Si le temps s'épuise pendant l'analyse d'une page, ce qui a déjà été
  trouvé est conservé : le rapport partiel dit que cette page n'a été analysée qu'en partie, et le code de sortie est 3.
  Les 100 premiers fichiers lus (scripts, feuilles de style, puis images) sont analysés dans tous les cas : ce qui a été
  lu d'une page ordinaire n'est pas perdu.
- **Durée d'une requête.** Une requête s'arrête après 10 secondes sans recevoir de données, et après 30 secondes au
  total. Après ces 30 secondes, la page est signalée comme non explorée et n'est pas redemandée.
- **Une seule compression.** Une réponse peut être compressée une fois, en gzip (ou `x-gzip`, son ancien nom :
  RFC 9110, §8.4.1.3) ou en deflate. La limite de taille s'applique pendant la décompression. Une réponse compressée
  plus d'une fois, ou en br, zstd ou compress, n'est pas lue : le message le dit, et le code de sortie est 3. Si les
  données compressées s'arrêtent avant la fin, ce qui a été lu est analysé, la page est signalée comme lue en partie et
  le code de sortie est 3. Un autre mot dans `Content-Encoding`, comme `utf-8`, est sans effet : des serveurs l'envoient
  avec une page qui n'est pas compressée.
- **Page de départ en erreur.** Si la page de départ répond HTTP 400 ou plus, après ses redirections, elle est analysée
  comme une autre page et l'exploration continue, mais le scan est partiel, car ce n'est pas la page demandée : le code
  de sortie est 3. Le message donne le numéro HTTP et dit quoi faire. Une page liée en erreur ne change rien : les liens
  cassés sont courants. Seuls 429 et 503 font exception, car le site demande de ralentir : après trois essais, ou un
  seul s'il demande plus de 10 secondes d'attente, le scan s'arrête avec le code de sortie 3 et sans rapport. Le message
  dit de relancer le scan plus tard.
- **Liens.** Le crawler garde les 5 000 premiers liens différents d'une page (`/a#1` et `/a#2` sont le même lien). S'il
  en ignore d'autres alors qu'il reste des pages à demander, le scan est partiel : le rapport en donne la raison, et le
  code de sortie est 3.
- **Adresses.** Une adresse de plus de 8 000 caractères est ignorée sans message, comme une adresse illisible : le lien
  n'est pas suivi, et le script, la feuille de style ou l'image n'est pas analysé. La RFC 9110 (§4.1) recommande
  d'accepter au moins cette longueur, et les serveurs refusent en général les adresses plus longues. Un nom d'hôte
  international de plus de 253 caractères, la limite du DNS, est ignoré de la même façon.
- **Versions.** Un site peut utiliser plusieurs versions d'une même technologie. Patchwork garde les 10 premières du
  scan, car NVD est interrogé pour chacune, toutes les 6 secondes sans clé. S'il en ignore d'autres, le scan est
  partiel : le rapport en donne la raison, et le code de sortie est 3.
- **Même origine uniquement.** Le crawler ne suit jamais de lien vers un autre hôte. Une redirection vers un autre
  hôte arrête le scan de cette branche et est signalée.
- **`robots.txt` est respecté** par le crawler (voir « Respect de `robots.txt` » ci-dessous). Les sondes active-safe
  ne sont pas du crawl, mais sont limitées à une liste fixe et documentée de chemins.
- **User-Agent identifiable** : `Patchwork/<version> (+https://github.com/Deniz09OK/Patchwork)`. Il n'est jamais
  falsifié pour ressembler à un navigateur ou à un autre outil.
- **Adresses non publiques bloquées par défaut.** Les plages interdites listées dans le code
  (`FORBIDDEN_IPV4_NETWORKS`, `FORBIDDEN_IPV6_NETWORKS` dans `safety/policy.py`) passent d'abord : une adresse qui en
  fait partie est refusée. Pour une IPv4 mappée (`::ffff:0:0/96`) ou une adresse NAT64 `64:ff9b::/96`, la décision porte
  sur l'IPv4 embarquée, avec les mêmes règles IPv4. Sinon, l'adresse n'est acceptée que si Python la juge globale
  (`is_global`) **et** qu'elle est hors des plages interdites ; la décision ne dépend donc pas de la version de Python
  pour les plages listées. Plages IPv4 : `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`,
  `169.254.0.0/16` (lien local, métadonnées cloud `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
  `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast) et
  `240.0.0.0/4` (dont `255.255.255.255`). Plages IPv6 : `::/128`, `::1/128`, `::/96` (IPv4-compatible, obsolète),
  `::ffff:0:0:0/96` (IPv4 traduite, obsolète), `64:ff9b:1::/48` (NAT64 à usage local), `100::/64`, `2001:db8::/32`,
  `fc00::/7`, `fe80::/10`, `fec0::/10` (site-local), `ff00::/8`, `2001:2::/48` (tests de performance), `2001:10::/28`
  (ORCHID), `3fff::/20` (documentation) et `5f00::/16` (SRv6). **6to4** (`2002::/16`, retiré par la RFC 7526) et
  **Teredo** (`2001::/32`) sont refusés en bloc, quelle que soit l'IPv4 embarquée : ce sont des tunnels obsolètes dont
  l'IPv4 désigne un relais ou un client, pas la cible (Teredo l'est même avec `--allow-private`, voir plus bas). Une
  adresse IPv6 avec identifiant de zone (`fe80::1%eth0`) est refusée. Une adresse NAT64 qui embarque une IPv4 publique
  reste acceptée (réseaux IPv6 seuls avec NAT64 légitime). Le scan est refusé si l'une des adresses retournées par le
  DNS n'est pas publique. La connexion utilise ensuite une adresse validée, sans nouvelle résolution DNS incontrôlée,
  tout en conservant le nom d'hôte initial pour l'en-tête `Host`, le SNI et la validation du certificat TLS. Si la
  connexion à la première adresse échoue, la première de l'autre famille est essayée : une IPv6 et une IPv4 au plus,
  dans l'ordre donné par le système. Celle qui répond est gardée pour la suite du scan. Un refus TLS est une réponse :
  aucune autre adresse n'est essayée. Les redirections ne sont pas suivies automatiquement : chaque redirection est
  revalidée et doit conserver la même origine. Scanner une cible de test locale (ex. Juice Shop dans Docker) nécessite
  le flag explicite `--allow-private`, qui lève les plages d'un labo local (bouclage, `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, etc.) mais jamais les plages ci-dessous.
- **Plages jamais débloquées par `--allow-private`.** La constante `ALWAYS_BLOCKED` (`safety/policy.py`) liste les
  plages sans usage légitime pour un scan web, cibles classiques de SSRF : lien local `169.254.0.0/16` (métadonnées
  cloud) et `fe80::/10`, non spécifié ou « ce réseau » `0.0.0.0/8` et `::`, multicast `224.0.0.0/4` et `ff00::/8`,
  réservé `240.0.0.0/4` (dont la diffusion limitée `255.255.255.255`), Teredo `2001::/32`, IPv4 traduite
  `::ffff:0:0:0/96` et NAT64 à usage local `64:ff9b:1::/48`. Elle liste aussi six adresses de métadonnées cloud hors
  du lien local : `fd00:ec2::254` (AWS), `fd20:ce::254` (Google Cloud), `100.100.100.200` (Alibaba Cloud), `192.0.0.192`
  et `fd00:c1::a9fe:a9fe` (Oracle Cloud), et `fd00:42::42` (Scaleway). Seules ces adresses sont bloquées, pas leurs
  plages, qui servent à des réseaux privés : `100.64.0.0/10` pour Tailscale, par exemple. Les plages IPv4 restent
  refusées quand elles sont encapsulées dans une IPv6 : IPv4 mappée (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4
  (`2002::/16`) et IPv4-compatible (`::/96`, hors `::1`). Teredo, l'IPv4 traduite et le NAT64 à usage local ne sont pas
  revalidés : ils sont refusés en bloc, quelle que soit l'IPv4 embarquée, avec ou sans `--allow-private`. Une seule
  règle les applique (`TargetPolicy.validate_addresses`) au scan, à `patchwork verify` et aux sondes active-safe, avec
  ou sans `--allow-private` ; aucune option, même cachée, ne la contourne. Le message d'erreur précise que
  `--allow-private` ne lève pas ce blocage.
- **Backoff** : sur HTTP 429 ou 503, ainsi que sur les erreurs de connexion, le scanner applique une temporisation
  exponentielle bornée à 10 secondes et respecte l'en-tête `Retry-After` lorsqu'il est valide. Si la cible demande une
  attente de plus de 10 secondes, le scanner ne réessaie pas : il s'arrête tout de suite, et le message donne cette
  attente. Après trois échecs consécutifs, il s'arrête au lieu de réessayer de façon agressive. Il ne réessaie pas après
  un refus TLS qu'un autre essai ne changerait pas (certificat refusé, aucune version commune, réponse qui n'est pas
  du TLS valide) : le scan et la vérification de propriété en donnent la cause. La vérification du certificat n'est
  jamais désactivée.
- **Pas de conservation du contenu de la cible** au-delà de ce que le rapport nécessite (voir [`ai.md`](ai.md) pour
  ce qui peut quitter la machine).

### Respect de `robots.txt`

Le crawler suit la RFC 9309. Le même comportement vaut en mode passif et en mode `active-safe`, mais seulement pour
le crawl : les trois sondes active-safe (`/.git/HEAD`, `/server-status`, listing de `/`) sont des requêtes fixes et ne
consultent pas `robots.txt`.

| Réponse pour `/robots.txt` | Comportement |
|---|---|
| 2xx | Les règles du fichier s'appliquent. Une règle illisible est ignorée, elle seule (RFC 9309, §2.3.1.1). Une règle de plus de 8 000 caractères une fois décodée l'est aussi : elle ne peut correspondre à aucun lien suivi par le crawler. |
| 401, 403 | Tout est interdit. Choix prudent, plus strict que la RFC (qui permet d'explorer). Le message dit que le site demande un mot de passe (401) ou refuse l'accès (403). |
| Autre 4xx (404, 410, etc.) | Fichier indisponible : tout est autorisé (RFC 9309, §2.3.1.3). |
| 5xx | Tout est interdit (RFC 9309, §2.3.1.4). |
| Injoignable : erreur de transport, fichier trop gros ou trop lent, avec une compression non lue ou coupé avant la fin de ses données compressées, redirection hors origine ou refusée, débit limité (429/503 répétés, ou attente de plus de 10 s) | Tout est interdit. |
| Cible injoignable, connexion TLS refusée, hôte non résolu ou adresse non publique, durée maximale dépassée | Erreur de scan, comme pour toute requête. |

Les lignes `Crawl-delay` et `Request-rate` ne sont pas dans la RFC et ne sont pas utilisées : le débit des requêtes a sa
propre limite, et ces lignes ne terminent jamais un groupe de règles (§2.2.4).

Les redirections de `robots.txt` sont suivies dans la limite du client (5 au plus, même origine) ; le fichier final est
évalué avec les mêmes règles. Quand `robots.txt` conduit à tout interdire, ou refuse la page racine, le scan l'indique
par un avertissement (« crawling forbidden: ... ») dans la sortie du CLI et parmi les pages non explorées du
rapport, au lieu de produire un rapport vide sans explication. Le code de sortie est 3, car rien n'a été analysé.

## 6. Résultats et niveau de confiance

La détection par version est par nature imparfaite (les distributions rétroportent les correctifs sans changer le
numéro de version ; beaucoup de sites masquent leurs versions). Chaque résultat porte un niveau de confiance :

| Niveau | Signification |
|---|---|
| `confirmed` | Observé directement (ex. un `/.git/HEAD` exposé). |
| `probable` | Version détectée via une source fiable et comprise dans la plage affectée par la CVE. |
| `possible` | Technologie détectée par un indice faible, ou CVE que NVD limite à un système d'exploitation ou donne sans version ; nécessite une vérification manuelle. |

Le rapport ne doit jamais présenter un résultat `possible` comme certain. Une CVE `possible` passe après toutes les
autres, avec la raison, et ne compte jamais dans `--fail-on`.

Une version qui ne nomme qu'une branche, comme `Apache/2.4` ou `Drupal 10`, ne dit pas quelle version est installée. Le
rapport l'affiche comme « partial version », sans CVE et sans remédiation. Ce qui rend une version complète est décrit
dans [`architecture.md`](architecture.md#6-corrélation-cve).

Le terminal et les rapports n'annoncent jamais plus que ce qui a été comparé : ils citent chaque composant non comparé
aux CVE, avec la raison. Ils indiquent aussi deux limites de la comparaison : NVD met parfois des semaines ou des mois à
relier une CVE récente à un produit, et le paquet d'une distribution peut déjà contenir le correctif d'une CVE.

## 7. Sources de données

| Source | Usage | Notes |
|---|---|---|
| API NVD 2.0 | Fiches CVE, CVSS, applicabilité CPE | Clé API gratuite recommandée ; respecter les limites de débit ; cache local ; toutes les pages (10 au plus) ou résultat déclaré incomplet ; réponse bornée à 16 Mio. |
| Catalogue CISA KEV | Indicateur « exploitée activement » | Flux JSON public ; mis en cache ; réponse bornée à 8 Mio. |
| FIRST EPSS | Probabilité d'exploitation | API publique / CSV quotidien ; mis en cache ; réponse bornée à 1 Mio ; seules les valeurs de 0 à 1 sont retenues. |
| Base de remédiation validée | Correctifs | Vit dans ce dépôt ; relue via des PR. |

Tout doit fonctionner avec des sources gratuites et **aucun service payant** (contrainte du projet : 0 euro).

## 8. Contraintes non fonctionnelles

- Python 3.12+, fonctionne sous Windows et Linux, où la CI joue les tests. macOS n'est pas testé.
- La corrélation et la remédiation fonctionnent hors ligne pendant 24 h après un scan avec `--check-cve`, avec les
  données de son cache. Ensuite, ces données ne servent qu'avec `--allow-stale-cache`, et un avertissement donne leur
  date.
- Aucune télémétrie. L'outil ne contacte rien d'autre que la cible et les sources de données ci-dessus (plus un
  fournisseur d'IA uniquement si l'utilisateur l'active explicitement).
- Aucun secret n'est jamais stocké dans le dépôt ; les clés API viennent de l'environnement ou du fichier de réglages
  privé de l'utilisateur.

## 9. Feuille de route

Les jalons M1 à M6 sont finis, mais le MVP n'est pas complet : les contrôles des en-têtes de sécurité, des flags de
cookies, de TLS, des fuites d'information et de CORS sont encore prévus (voir la section 3), et la base de connaissances
ne couvre qu'une petite partie des CVE. M4 a été la première version utilisable, avec reconnaissance passive,
corrélation CVE et remédiation. M5 a ajouté les contrôles active-safe et M6 l'IA optionnelle. L'interface web, les
plugins et les scans authentifiés restent post-MVP.

| Jalon | Contenu |
|---|---|
| **M0 - Documentation** | Ce jeu de documents de conception, relu et validé. |
| **M1 - Squelette** | Structure du package, CLI (`patchwork scan <url>`), garde-fous de sécurité, CI (lint, types, tests). |
| **M2 - Reconnaissance** | Collecte HTTP/TLS/cookies/en-têtes, détection des technologies, crawler borné. |
| **M3 - CVE** | Clients NVD/KEV/EPSS avec cache, correspondance CPE, niveaux de confiance. |
| **M4 - Remédiation et rapport** | Base de connaissances, rapports Markdown/HTML/JSON. |
| **M5 - Contrôles active-safe** | Vérification de propriété et sondes de mauvaise configuration (`scan --mode active-safe`). |
| **M6 - Couche IA optionnelle** | Explication de chaque problème par une IA, éteinte par défaut : un programme de cet ordinateur, Ollama d'abord. Les services en ligne, avec la clé et l'accord écrit de l'utilisateur, sont venus après M6. |
| **Post-MVP** | Interface web, système de plugins pour les contrôles, scans authentifiés, plus de couverture de la base. |