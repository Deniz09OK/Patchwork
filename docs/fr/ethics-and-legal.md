# Éthique, autorisation et garde-fous de sécurité

[English](../ethics-and-legal.md) | Français

Patchwork envoie du trafic réseau vers des systèmes qui appartiennent à quelqu'un. Ce document définit comment l'outil
s'assure que ce trafic est souhaité, et comment il limite les dégâts quand quelque chose tourne mal.

> Ceci est un document d'ingénierie, pas un avis juridique. Les lois sur l'accès non autorisé aux systèmes
> informatiques varient selon les pays (en France, par exemple, les articles 323-1 et suivants du Code pénal). En cas
> de doute, obtenez une autorisation écrite du propriétaire du système avant de scanner.

## 1. Principes

1. **L'autorisation d'abord.** Ne scanner que des systèmes dont on est propriétaire ou pour lesquels on a une
   autorisation écrite explicite.
2. **Impact minimal.** Privilégier l'observation passive. Chaque requête doit se justifier par un résultat qu'elle
   peut produire.
3. **Échec fermé.** Si l'outil ne peut pas établir qu'un scan est autorisé, il ne scanne pas.
4. **Être identifiable.** Le scanner s'annonce ; il ne masque ni ne falsifie jamais son identité.
5. **Protéger les résultats.** Les résultats décrivent de vraies faiblesses. Ils restent sur la machine de
   l'utilisateur par défaut.

## 2. Modèle d'autorisation

### 2.1 Mode passif (par défaut)

Avant toute requête, la CLI exige une déclaration explicite de l'utilisateur :

```
patchwork scan https://lab.example --i-am-authorized
```

Sans `--i-am-authorized`, la commande affiche l'avertissement légal et se termine avec une erreur. Le flag ne peut pas
être défini depuis un fichier de configuration ni une variable d'environnement : c'est donc toujours une action
consciente, à chaque exécution.

### 2.2 Mode active-safe (opt-in)

Le mode actif exige en plus une **preuve de contrôle** de la cible, par l'une de ces méthodes :

| Méthode | Comment |
|---|---|
| Fichier | Servir `https://<hôte>/.well-known/patchwork-verify.txt` contenant le jeton affiché par `patchwork verify https://<hôte>`. |
| Balise meta | Ajouter `<meta name="patchwork-verify" content="<jeton>">` à la page d'accueil. |
| DNS TXT | Non pris en charge (pourra être étudié plus tard). |

Le jeton est aléatoire, lié à l'hôte et valable un temps limité. L'outil refuse les sondes actives si la vérification
échoue ou a expiré.

**Défi local (`patchwork verify <url>`).** La commande crée un défi sans aucune requête réseau ni résolution DNS :

- l'argument est réduit à son **origine** (schéma, hôte, port) : chemin, requête, fragment et identifiants sont
  refusés ; l'hôte est normalisé de façon déterministe (minuscules, IDN en ASCII, IP canonique, port explicite) et les
  écritures d'adresses IP ambiguës (`127.1`, `0x7f000001`) sont refusées ;
- le jeton est `secrets.token_urlsafe(32)` ; il est **affiché une seule fois** et n'est **jamais écrit en clair** :
  `~/.patchwork/challenges.json` ne contient que son SHA-256, l'origine normalisée et les dates ;
- un seul défi valide par origine (une nouvelle exécution remplace l'ancien) ; il expire au bout de **24 heures** ;
- le fichier est écrit de façon atomique (fichier temporaire puis remplacement). Les droits restrictifs (`0600` pour le
  fichier, `0700` pour le dossier, quelle que soit la commande qui le crée) sont appliqués **sous POSIX uniquement** ;
  sous Windows ils ne sont pas garantis (la commande le signale), ce qui est acceptable puisque le fichier ne contient
  jamais le jeton ;
- un fichier absent est un état vide ; un fichier corrompu est mis de côté (`challenges.json.corrupt`) ; une entrée mal
  formée ou incohérente (expiration prolongée, création dans le futur, hachage ou origine invalides) est ignorée.

Le fichier d'état n'est pas une frontière de sécurité : il n'accorde rien à lui seul. Une preuve exige que le jeton
soit publié **sur la cible**, ce qu'un fichier local falsifié ne permet pas.

**Vérification distante (`patchwork verify <url> --check --i-am-authorized`).** Seule cette étape délivre une
`OwnershipProof` ; elle est refaite à chaque usage (aucun état « vérifié » n'est conservé).

- `--i-am-authorized` est exigé : sans lui, aucune requête n'est envoyée (code 2). `--allow-private` n'est jamais
  déduit : une cible privée sans lui est refusée ;
- **deux requêtes au plus**, sans nouvelle tentative : le fichier `/.well-known/patchwork-verify.txt` (1 Kio au plus,
  contenant uniquement le jeton, espaces et fins de ligne tolérés autour), puis, seulement si nécessaire, la page `/`
  (64 Kio au plus) ; le fichier est prioritaire ;
- la balise `<meta name="patchwork-verify" content="…">` n'est acceptée que dans le `<head>`, une seule fois, avec le
  contenu exact ; une balise dans un commentaire, un script, un `<noscript>`, un `<template>`, le corps de page ou
  dupliquée est refusée ;
- le `<head>` doit être écrit dans la page, avant tout contenu. Il se ferme comme dans un navigateur : à sa balise de
  fin, au premier élément qui n'y a pas sa place, ou au premier texte. La page doit aussi être une page qu'un navigateur
  affiche : une réponse d'un autre type que `text/html`, ou envoyée comme un fichier à télécharger
  (`Content-Disposition`), est refusée. Un `<head>` qui peut se lire de deux façons ne prouve rien. Certaines vraies
  pages en ont un : le message conseille alors de publier le fichier ;
- HTTPS est obligatoire pour un hôte public ; HTTP n'est toléré que pour le loopback et les cibles privées autorisées
  avec `--allow-private` ;
- l'hôte est résolu **une seule fois** ; les adresses validées sont épinglées pour les requêtes et conservées dans la
  preuve, pour que les futures sondes ne se connectent qu'à elles (pas de nouvelle résolution, donc pas de DNS
  rebinding) ;
- aucune redirection n'est suivie ; une redirection vers une autre origine est refusée et sa destination n'est jamais
  contactée ;
- seul le **loopback** est exempté de preuve : la preuve porte alors la méthode `loopback_exempt`, sans défi ni requête.
  Une adresse privée non loopback n'est jamais exemptée ;
- la comparaison se fait sur l'empreinte SHA-256 en temps constant ; le jeton n'est ni journalisé ni inclus dans un
  message d'erreur ;
- échec fermé : au moindre doute (réponse trop volumineuse, tronquée ou avec une compression non lue, redirection, défi
  absent, expiré ou expiré pendant la vérification), aucune preuve n'est délivrée. DNS TXT n'est pas pris en charge.

**Client de sondes (`ActiveProbeClient`).** Il n'existe que pour une preuve valide et ne fait que trois requêtes
possibles, choisies par identifiant (jamais par URL ou chemin) :

| Identifiant | Requête |
|---|---|
| `git-head` | `GET /.git/HEAD` |
| `server-status` | `GET /server-status` |
| `directory-listing` | `GET /` |

- GET seulement, sans query string, sans redirection suivie (la destination n'est jamais contactée) ;
- preuve refusée si elle n'a pas été délivrée par la vérification (sous-classe, objet imité, autorité remplacée) ou si
  elle a expiré, y compris entre deux sondes ; une preuve ne vaut que pour son origine ;
- seules les adresses épinglées par la preuve sont utilisées, sans nouvelle résolution DNS ; les adresses non publiques
  exigent toujours `--allow-private` : l'exemption loopback de la vérification ne s'étend pas aux sondes ; HTTPS est
  obligatoire pour un hôte public ;
- corps lu en mémoire et coupé à **4 Kio**, jamais écrit sur disque ;
- **12 requêtes au plus** pour l'ensemble des sondes, nouvelles tentatives comprises, avec le débit et la durée du
  scan ; après 429/503 répétés (trois réponses), erreurs de connexion répétées, budget ou durée épuisés, toute sonde
  suivante est refusée.

**Utilisation par `scan --mode active-safe`.** La preuve de propriété est vérifiée à chaque scan actif, avant la
reconnaissance et toute sonde ; sans elle, la commande sort en code 2 sans autre requête que celles de la vérification
(deux au plus, aucune pour le loopback). La reconnaissance et les sondes ne se connectent qu'aux adresses épinglées par
la preuve. Le scan passif (défaut) ne crée jamais le client de sondes. Les sondes s'arrêtent à la première limitation de
débit, série d'erreurs, expiration de la preuve ou durée dépassée.

**Interprétation des sondes (`exposure/interpret`).** Elle est locale : aucune requête, aucun élargissement du
catalogue. Une exposition n'est `exposed` (confiance `confirmed`) que si une signature **structurelle** est
directement observée ; un code 200, un mot dans le texte visible ou une page de documentation ne suffisent jamais.

| Sonde | Signature retenue |
|---|---|
| `git-head` | première ligne `ref: refs/<composants>` (composants valides, sans `..`), ou identifiant d'objet complet (40 ou 64 hexadécimaux) ; tout le fichier doit tenir sur cette ligne |
| `server-status` | `<title>` « Apache Status » **et** `<h1>` « Apache Server Status for <hôte> [(via <ip>)] » |
| `directory-listing` | nginx : title et h1 « Index of / » et lien `../` dans un `<pre>` ; Apache : title et h1 « Index of / », et l'un de ces signes : le lien de tri `?C=N;O=D` ; un `<ul>` où le texte de chaque lien est sa propre adresse (Apache tel qu'il s'installe) ; un `<pre>`, ou un `<table>` (`HTMLTable`), avec les titres « Name Last modified Size Description », des icônes et des liens (`SuppressColumnSorting`) ; Python : title et h1 « Directory listing for / » et un `<ul>` ; IIS : title identique au h1 « hôte - / », liens et lignes `<dir>` ou date/heure dans un `<pre>` |

- 401/403 et 404/410 : `not_exposed` ; redirection (non suivie), statut inattendu, corps tronqué avant une conclusion
  fiable, contenu binaire, indécodable ou jeu de caractères non pris en charge : `inconclusive` ; 5xx ou sonde non
  aboutie : `error` ;
- une seule redirection permet de conclure : si `/` redirige vers un autre chemin de la même origine,
  `directory-listing` donne `not_exposed`, avec la confiance `possible`, car le site répond autre chose qu'un listing à
  cette adresse. Cette redirection n'est pas suivie non plus ;
- une page coupée à 4 Kio (`server-status` et `directory-listing`) est `not_exposed`, avec la confiance `possible`,
  seulement si la partie lue exclut toutes les signatures de la sonde, quelle que soit la suite : son premier `<title>`
  est complet et n'est pas un titre exigé par une signature, ou `<body>` est ouvert sans titre complet avant lui. Dans
  tous les autres cas (titre absent ou coupé, titre de listing sans le reste de sa signature, commentaire, script, SVG
  ou guillemet d'attribut encore ouvert à la coupure), elle reste `inconclusive` ;
- les balises dans un commentaire, un script, un `<textarea>`, un `<template>`, un `<noscript>` ou un SVG, et un titre
  situé après le `<body>`, sont ignorées ;
- un résultat contient seulement le chemin fixe, le statut, le nom de la signature, un code de raison et l'indicateur de
  troncature : jamais un extrait du corps, un nom de branche, un hôte ou un nom de fichier listé ;
- limite connue : un listing d'un autre serveur n'est pas reconnu, ni un listing Apache sans liens de tri s'il lui
  manque les icônes ou une colonne (faux négatif accepté plutôt qu'un faux positif).

### 2.3 Cibles de test locales

Les adresses de loopback et privées sont bloquées par défaut. Scanner une cible de labo locale (conteneur Docker, VM)
nécessite `--allow-private`. La vérification de propriété est levée uniquement pour les cibles de loopback, puisque
l'utilisateur contrôle la machine.

## 3. Garde-fous techniques

Ils sont implémentés dans un unique module `safety`, par lequel tout appel réseau doit passer. Ils sont couverts par
des tests et ne peuvent pas être désactivés par la configuration.

- Plafonds stricts sur le débit, la concurrence, la profondeur, la durée et la taille des réponses (voir
  [`scope.md`](scope.md#5-limites-strictes-appliquées-dans-le-code-jamais-configurables-au-dessus-du-plafond)).
- Application de la même origine : les requêtes vers un hôte autre que la cible déclarée sont rejetées.
- Blocage par défaut des adresses non publiques, sauf si `--allow-private` est activé. Même alors, le lien local, le
  multicast, l'adresse non spécifiée, la plage réservée `240.0.0.0/4`, Teredo, l'IPv4 traduite, le NAT64 à usage local
  et les adresses de métadonnées des clouds restent toujours refusés. La connexion reste liée aux adresses IP validées,
  sans résolution DNS incontrôlée, tout en conservant le nom initial pour `Host`, le SNI et le certificat TLS. Chaque
  redirection est revalidée et ne peut pas changer d'origine (voir
  [`scope.md`](scope.md#5-limites-strictes-appliquées-dans-le-code-jamais-configurables-au-dessus-du-plafond)).
- Seules les méthodes `GET` et `HEAD` sont autorisées. Aucun corps de requête n'est envoyé à la cible dans le MVP.
- Liste fixe et documentée de chemins pour les sondes active-safe. Aucune wordlist.
- `User-Agent` identifiable.
- Backoff automatique et arrêt sur 429/503 ou erreurs de connexion répétées.

`Ctrl+C` arrête le scan : les requêtes en cours sont abandonnées et aucun rapport n'est écrit. Une ligne dit que
Patchwork a été interrompu, et le code de sortie est 130. Un test envoie un vrai `Ctrl+C` à la commande, sous Linux.

## 4. Traitement des résultats de scan

- Les rapports sont écrits localement dans un chemin choisi par l'utilisateur. Patchwork n'envoie jamais un rapport.
- L'outil n'a **aucune télémétrie** et ne contacte aucun serveur de l'auteur.
- Les clés (NVD et IA en ligne) sont lues dans l'environnement ou dans le fichier de réglages `~/.patchwork/.env`. Elles
  ne sont jamais écrites dans les rapports, les logs ou le cache, et une clé n'est envoyée qu'à son propre service.
- L'IA est éteinte par défaut. Une IA de cet ordinateur n'envoie rien à l'extérieur. Une IA en ligne demande l'option
  `--ai online` et un accord écrit dans les réglages : elle reçoit alors le nom et la version de chaque composant et le
  texte de sa correction, jamais l'adresse du site, ses pages ni le rapport (voir le
  [guide](ai-setup.md#ce-qui-sort-de-votre-ordinateur)).
- Les logs évitent les corps de réponse et les valeurs de cookies. Les observations de reconnaissance ne conservent
  jamais les valeurs de cookies, seulement leurs noms et attributs de sécurité. Les preuves dans les rapports montrent
  les noms d'en-têtes et des valeurs nettoyées : une adresse perd ses identifiants, ses paramètres et son fragment,
  mais **garde son chemin**, nécessaire pour retrouver la page. Hors des adresses, une suite de 32 caractères ou plus
  (lettres, chiffres, `_`, `-`, `+` et `=`) est masquée.
- **Relisez un rapport avant de le partager.** Patchwork ne cherche pas les secrets : il ne peut pas masquer un secret
  court, ni un secret écrit dans le chemin d'une adresse.
- Le cache des sources CVE (`~/.patchwork/cache.sqlite3`) n'est lisible que par l'utilisateur, sous Linux et macOS :
  ses droits sont remis à `0600` à chaque utilisation. Un dossier créé par une ancienne version garde ses droits.
- Pendant un scan, les cookies de la cible restent en mémoire et lui sont renvoyés, comme par un navigateur, sauf un
  cookie dont le nom ou la valeur n'est pas en ASCII ; leurs valeurs ne sont jamais écrites dans un rapport, un log ou
  le cache.
- Si la cible expose un secret, par exemple une clé API dans un fichier JavaScript public, Patchwork ne le dit pas. Un
  rapport ne cite que ce qui identifie une technologie, comme un en-tête, la balise `generator` ou l'adresse d'un
  script.

## 5. Usage prévu et usage interdit

**Prévu :** audit de ses propres sites, pentests autorisés et programmes de bug bounty dans le respect de leurs
règles, labos et CTF, enseignement.

**Interdit :** scanner des systèmes tiers sans autorisation, utiliser l'outil pour préparer des attaques, retirer ou
contourner les garde-fous de ce document pour scanner à grande échelle.

Les forks qui retirent les garde-fous ne sont pas Patchwork et ne doivent pas utiliser son nom.

## 6. Divulgation responsable lors de l'usage de Patchwork

Si un scan révèle une vulnérabilité sur un système qui ne vous appartient pas (par exemple pendant un bug bounty),
suivez les règles du programme, signalez-la en privé au propriétaire et ne publiez pas de détails avant qu'elle soit
corrigée. Pour signaler une vulnérabilité **dans Patchwork lui-même**, voir [`SECURITY.fr.md`](../../SECURITY.fr.md).

## 7. Questions ouvertes

- Faut-il embarquer une liste blanche de cibles volontairement vulnérables connues (Juice Shop, démos DVWA hébergées)
  qui sautent la vérification.