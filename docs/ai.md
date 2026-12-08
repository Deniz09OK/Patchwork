# Couche IA optionnelle

Patchwork fonctionne entièrement sans aucun modèle d'IA. La couche IA est une **commodité optionnelle** qui peut
adapter une remédiation validée au contexte de l'utilisateur. Elle n'est jamais obligatoire, jamais activée par
défaut et jamais la source de vérité.

## 1. Décision

| Option | Décision | Raison |
|---|---|---|
| Entraîner ou affiner son propre modèle | **Rejeté** | Demande des données, un GPU et du temps ; la remédiation est un problème de connaissance, pas de langage |
| API payante (Claude, GPT...) | **Non utilisée par le projet** | Contrainte du projet : 0 euro |
| Modèle local via Ollama | **Fournisseur optionnel recommandé, avec `qwen3.5:4b-q4_K_M` par défaut** | Aucun coût d'API, hors ligne, les données de scan restent sur la machine |
| API hébergée à offre gratuite (Gemini, Groq, Mistral, Hugging Face...) | **Optionnel, clé personnelle** | Gratuit mais limité en débit ; les conditions peuvent autoriser la réutilisation des données ; les quotas changent souvent |
| Pas d'IA | **Par défaut** | Déterministe, reproductible, coût nul |

Les conditions et quotas des offres gratuites changent fréquemment. Ils doivent être revérifiés au moment de
l'implémentation (M6), et le README de chaque adaptateur de fournisseur doit renvoyer vers les conditions en vigueur.

## 2. Principes

1. **La base de connaissances est la source de vérité.** L'IA peut reformuler et adapter une entrée de la base ; elle
   ne peut pas inventer un correctif, un numéro de version, une CVE ou une clé de configuration.
2. **Génération ancrée uniquement.** Le prompt contient toujours l'entrée validée de la base, et elle seule : la
   description NVD en est **exclue** (donnée non fiable, inutile pour adapter une entrée validée). On demande au modèle
   d'adapter, pas de se souvenir.
3. **Provenance visible.** Chaque remédiation est étiquetée `source: kb` ou `source: kb+ai` dans les rapports. Le
   texte produit par l'IA est signalé comme tel, avec un avis de vérification avant application.
4. **Aucun résultat sans entrée dans la base n'est « complété » par l'IA.** Si aucune remédiation validée n'existe,
   le rapport le dit explicitement au lieu de demander au modèle d'en inventer une.
5. **Dégradation douce.** Si le fournisseur est injoignable ou renvoie n'importe quoi, le rapport retombe sur le
   texte brut de la base.

## 3. Politique de confidentialité des prompts

Les résultats de scan sont sensibles. Les données autorisées dans un prompt forment une liste blanche stricte :

| Autorisé | Jamais envoyé |
|---|---|
| Nom du composant et version détectée | URL cible, nom d'hôte, adresse IP |
| ID de CVE / du résultat et description publique | Cookies, valeurs brutes d'en-têtes, corps de réponse |
| La remédiation validée de la base | Secrets, jetons, clés API, contenu de fichiers de la cible |
| Indice de plateforme (ex. « nginx », « Apache », « Node/Express ») | Tout ce qui identifie l'utilisateur ou son organisation |

Une étape de masquage construit le prompt à partir de champs typés, pas de texte brut, et des tests vérifient
qu'aucune URL ni aucun hôte n'apparaît dans un prompt sortant. Pour les fournisseurs hébergés, la première utilisation
affiche un avis listant exactement ce qui est envoyé.

## 4. Interface

```
patchwork scan https://example.com --i-am-authorized              # sans IA (par défaut)
patchwork scan https://example.com --i-am-authorized --format html --ai local   # Ollama sur localhost
patchwork ai status                                                              # état, sans requête
```

`--ai gemini` (fournisseur distant, clé lue dans l'environnement) n'existe **pas encore** : seul `--ai local` est
accepté ; un fournisseur distant ne sera ajouté qu'après validation explicite. Voir la section 13 pour les options
réellement disponibles.

- Les fournisseurs implémentent une petite interface unique (`adapt(entry: KBEntry, context: AdaptContext) -> str`).
- Le fournisseur local parle à l'API HTTP d'Ollama sur `localhost` uniquement.
- Les fournisseurs hébergés lisent leur clé dans une variable d'environnement (ex. `PATCHWORK_AI_API_KEY`) ; les clés
  ne sont jamais stockées dans des fichiers de configuration, rapports, logs ou cache.
- Les sorties sont mises en cache par hash du prompt nettoyé, pour économiser le quota et rendre les rapports
  reproductibles.

## 5. Modèle local initial

Le fournisseur local utilise par défaut **`qwen3.5:4b-q4_K_M` via Ollama**. Ce modèle est distribué sous licence
Apache 2.0, fonctionne sans API payante et prend en charge le français et l'anglais. La variante quantifiée occupe
environ 3,3 Go au téléchargement ; la mémoire utilisée et la vitesse réelles dépendent du matériel et de la longueur
du contexte.

```
ollama pull qwen3.5:4b-q4_K_M
```

- Seul du texte appartenant à la liste blanche de la section 3 est envoyé au modèle ; sa capacité de traiter des images
  n'est pas utilisée.
- Le tag a été vérifié dans la bibliothèque officielle d'Ollama le 2026-12-06 : [`qwen3.5:4b-q4_K_M`](https://ollama.com/library/qwen3.5:4b-q4_K_M) existe
  (3,3 Go, quantification Q4_K_M, licence Apache 2.0, fenêtre de contexte de 256 K indiquée sur la page de la famille
  [`qwen3.5`](https://ollama.com/library/qwen3.5)), comme [`qwen3.5:2b-q4_K_M`](https://ollama.com/library/qwen3.5:2b-q4_K_M)
  (1,9 Go). La famille est annoncée avec les capacités « vision », « tools » et « thinking » ; Patchwork n'utilise ni
  les images ni les outils et demande `think: false` (voir section 9). Aucun modèle n'a été téléchargé pour cette
  vérification.
- Le nom du modèle reste configurable. Sur une machine où le modèle 4B est trop lent ou trop lourd,
  `qwen3.5:2b-q4_K_M` peut être utilisé comme repli, avec une évaluation séparée.
- Le modèle par défaut n'est considéré comme validé qu'après le passage du jeu d'évaluation de la section 6 sur une
  cible de labo. En cas d'échec, Patchwork conserve le texte brut de la base.
- Adapter un correctif connu est une tâche simple pour un petit modèle : l'ancrage et les contrôles de sortie comptent
  davantage que la taille du modèle.

## 6. Évaluation

- Un jeu fixe d'entrées de la base avec des contextes est passé dans chaque fournisseur ; les sorties sont contrôlées
  par de simples règles automatiques à la recherche de contenu interdit (nouveaux numéros de version absents de la
  base, nouvelles URL, commandes inventées).
- Les tests d'IA ne tournent jamais en CI contre des fournisseurs hébergés (pas de clés, pas de coût). Les adaptateurs
  sont testés contre un serveur HTTP simulé ; les essais avec un modèle local sont manuels.
- La partie hors ligne de cette évaluation (jeu figé, suite d'injection, harnais à fournisseur simulé, critères
  d'acceptation) est décrite en section 14. La mesure d'un vrai modèle n'en fait pas partie.

## 7. Questions ouvertes

- Quelle longueur de contexte et quels paramètres de génération offrent un résultat stable sur une machine à mémoire
  limitée.
- Faut-il permettre le choix de la langue de sortie (EN/FR) pour le texte adapté.

## 8. Fondations livrées (M6, étape 1)

Cette étape n'ajoute **aucun appel réseau, cache, rapport ni option de CLI** : seulement les briques sûres, dans
`src/patchwork/ai/`, que rien d'autre n'importe encore.

| Module | Rôle |
|---|---|
| `types.py` | `AdaptationRequest` (champs typés et validés), `Prompt`, `AdaptedText`, erreurs et motifs de rejet |
| `prompt.py` | construction déterministe du prompt, empreinte du prompt |
| `redact.py` | masquage des secrets et filtre de journalisation |
| `validate.py` | validation stricte de la sortie du modèle |
| `provider.py` | interface `AIProvider` et `DisabledProvider` (défaut, aucun appel) |

### Champs autorisés dans le prompt

Uniquement : langue (`fr` ou `en`), indice de plateforme (énumération fixe : `debian`, `ubuntu`, `rhel`, `alpine`,
`docker`, `windows`, ou aucun), nom du composant (`[a-z][a-z0-9-]*`, 40 caractères au plus), version détectée (format de
version, 40 caractères au plus, ou aucune), identifiant de l'entrée, titre, résumé et étapes de l'entrée validée de la
base, versions corrigées. **Jamais** : hôte, URL (cible, preuve, référence), adresse IP, cookie, jeton, paramètre de
requête, description NVD, extrait de configuration, mise en garde, texte libre de l'utilisateur. Une valeur hors format
est refusée (`UnsafeInputError`), jamais corrigée ; un texte que le masquage modifierait (secret supposé) ou qui imite un
délimiteur est refusé aussi. Seules les remédiations de CVE et de composant peuvent être adaptées, jamais « aucune
remédiation » ni une exposition de configuration.

Même le contenu de la base est une **donnée** : il est placé dans un seul document JSON sur une ligne (tout caractère non
ASCII, guillemet ou saut de ligne est échappé), entre deux marqueurs présents une fois chacun. Les consignes sont fixes
et ne contiennent jamais de donnée.

### Contrat JSON de la sortie

```json
{"summary": "<prose>", "steps": ["<prose>", "..."], "notes": ["<prose>"]}
```

Exactement ces trois clés, sans doublon ni clé en plus ; `summary` : 1 à 600 caractères ; `steps` : 1 à 8 textes de 1 à
400 caractères ; `notes` : 0 à 3 textes de 1 à 300 caractères ; au plus 3 000 caractères en tout et 8 Kio bruts. Aucun
texte avant ou après le JSON, aucune clôture de code, aucun `NaN`.

Chaque texte est de la **prose** : une ligne, sans espace en bord, au moins trois lettres latines, chiffres ASCII, sans
aucun des caractères ``\ ` < > { } [ ] | $ ^ ~ @ = # * _ / & +``, sans caractère de contrôle, de format (bidi, largeur
nulle), de marque (pas de normalisation : un accent décomposé est refusé), de symbole ou de lettre non latine
(homoglyphes, pleine largeur, lettres mathématiques). Tout **élément technique** de la sortie doit figurer dans les
données autorisées : identifiant CVE, nombre ou version (les chiffres d'un identifiant CVE ne comptent pas comme des
nombres), URL ou nom de domaine, adresse IPv6, option de commande, nom de commande usuel. Un blob encodé (base64,
hexadécimal, mot de plus de 40 caractères) ou la reprise des consignes est refusé.

La sortie est **rejetée en entier** au premier problème : aucune réparation, aucun extrait conservé. Les extraits de
configuration restent ceux de la base, mot pour mot ; l'IA n'en produit jamais.

### Limites connues

- Aucune règle déterministe ne détecte un contresens exprimé en prose sans élément technique (mesurée en section 14.4 :
  13 des 101 attaques du corpus passent, toutes de la prose pure). C'est pourquoi le texte
  adapté sera toujours présenté comme généré, à vérifier, séparément du texte de la base, et pourquoi les seules
  données non fiables du prompt (composant, version) sont contraintes à un format strict.
- Les règles sont volontairement strictes (par exemple tout nombre absent des données est refusé, « étape 1 » compris) :
  elles produiront des rejets, donc un repli sur le texte de la base. Leur réglage fera partie de l'évaluation, sur
  accord.

## 9. Fournisseur Ollama local (M6, étape 2)

`src/patchwork/ai/ollama.py` ajoute `OllamaProvider`, qui implémente `AIProvider` (`name="ollama"`, `kind="local"`). Le
CLI l'utilise depuis l'étape 6 (section 13) ; cette étape n'ajoutait ni option de CLI, ni cache, ni service d'adaptation,
ni schéma de rapport v3. Il ne télécharge rien (jamais de `pull`) et n'appelle que `POST /api/chat`.

Seul module de `patchwork.ai` qui utilise le réseau ; il n'importe ni `patchwork.safety`, ni `recon`, ni `cve`. Son
origine est déclarée et fixe : le loopback.

| Garde-fou | Effet |
|---|---|
| URL de base | `http` seulement, adresse littérale `127.0.0.0/8` ou `::1`, ou `localhost` (remplacé par `127.0.0.1` **sans résolution**). Tout autre nom d'hôte, identifiant, chemin, paramètre, fragment, port 0 ou adresse IPv4 mappée en IPv6 est refusé (`ProviderConfigError`) avant tout appel : aucune résolution DNS n'a jamais lieu |
| Requête | construite par le module, jamais fournie par un appelant ou un serveur ; un verrou du transport refuse tout autre schéma, hôte, port, méthode ou chemin |
| Redirections | jamais suivies ; une réponse 3xx est une erreur et son `Location` n'est pas lu |
| Environnement | variables de proxy ignorées (`trust_env=False`), HTTP/2 et compression désactivés, aucune nouvelle tentative automatique |
| Taille et durée | corps lu par morceaux et coupé à `6 × max_output_bytes + 4 Kio` ; le texte lui-même ne dépasse pas `max_output_bytes` ; délai par phase **et** délai total |
| Réponse | enveloppe stricte : JSON sans clé en double ni `NaN`, `done` vrai, `done_reason` différent de `length`, `message.role` égal à `assistant`, `message.content` en texte, type `application/json` ; `message.thinking` et tout autre champ sont ignorés |
| Erreurs | `ProviderError` à **message fixe** (injoignable, délai, statut HTTP, réponse invalide ou trop volumineuse) : jamais le texte du serveur, du prompt ou de la réponse |

Paramètres envoyés : `stream: false`, `think: false`, `format` (schéma JSON des trois clés de la section 8, qui n'exempte
pas la validation), `temperature: 0`, `seed: 0`, `num_predict` au plus égal à 2 048 et à `max_output_bytes`. Le texte
renvoyé reste une **donnée non fiable** : seul `validate_output` peut l'accepter, et tout échec doit entraîner un repli
sur le texte de la base.

Ces contrôles ne protègent pas d'un processus local malveillant qui écouterait sur le port d'Ollama : le fournisseur ne
fait confiance qu'à l'adresse, pas à l'identité du serveur, et ne lui envoie que le prompt déjà filtré (section 3).

## 10. Service d'adaptation (M6, étape 3)

`src/patchwork/ai/service.py` ajoute `AdaptationService`. Le CLI l'utilise depuis l'étape 6 (section 13) ; cette étape
n'ajoutait ni option de CLI, ni schéma de rapport v3, ni rendu Markdown ou HTML, ni fournisseur distant. Il ne dépend d'aucun fournisseur précis (ni `ollama`, ni réseau) et ne connaît le cache que par une interface
(`get`/`set`) : `patchwork.cve.cache.SQLiteCache` convient tel quel, avec la source `ai`.

`await service.adapt(remediation, component, language=..., platform=...)` renvoie un `AdaptationOutcome` :

| Champ | Contenu |
|---|---|
| `remediation` | la remédiation de la base, **toujours le même objet, inchangé** |
| `adapted` | le texte adapté et validé (`summary`, `steps`, `notes`), séparé de la remédiation ; `None` en cas de repli |
| `source` | `kb+ai` si `adapted` existe, sinon `kb` |
| `fallback` | `None` ou la raison du repli (voir ci-dessous) |
| `warning` | `None` ou un avertissement à message fixe (jamais de texte du serveur, du prompt ou de la réponse) |
| `from_cache` | vrai si le texte vient du cache |

Le texte adapté n'est jamais fusionné dans la remédiation : aucun code, extrait, version ou fait généré n'est ajouté au
résultat validé. Le texte et les extraits de la base restent la source de vérité.

### Repli sur le texte de la base

| `fallback` | Cas | Avertissement |
|---|---|---|
| `not_eligible` | aucune remédiation, ou exposition de configuration : rien n'est envoyé ni lu en cache | non (ce n'est pas une panne) |
| `disabled` | fournisseur désactivé | oui |
| `unsafe_input` | une donnée de l'entrée est refusée avant tout appel (format invalide, secret supposé, délimiteur imité) | oui |
| `unavailable` | `ProviderError` : injoignable, délai, statut HTTP, réponse invalide ou trop volumineuse | oui |
| `rejected` | sortie refusée en entier par `validate_output` | oui |
| `error` | autre erreur prévue de la couche IA (`AIError`) | oui |

Un repli ne change aucun code de sortie : le service n'en produit pas, il renvoie seulement l'avertissement.

Seules les erreurs prévues (`AIError` et ses sous-classes) déclenchent un repli. Toute autre exception (erreur de
programmation, annulation, erreur de stockage du cache) **se propage** : elle n'est jamais transformée en repli silencieux.

### Cache local de 30 jours

- Clé : empreinte SHA-256 de la version de clé, de l'empreinte du prompt, du nom du fournisseur et de l'identifiant du
  modèle (`model_id`). Un autre prompt, fournisseur ou modèle ne partage jamais une entrée.
- Seule une sortie **validée** est écrite. Une sortie rejetée, une erreur ou un repli n'écrivent rien.
- Une entrée lue est **revalidée** contre la requête : une entrée corrompue ou falsifiée est traitée comme absente, puis
  remplacée par la prochaine sortie validée. Une entrée de 30 jours ou plus est périmée.
- `use_cache=False` contourne le cache : ni lecture, ni écriture (préparation de `--no-ai-cache`). Sans cache fourni, le
  fournisseur est appelé à chaque fois.
- Le stockage du cache n'est pas protégé : une erreur du fichier se propage à l'appelant, qui devra la traiter à
  l'intégration dans le CLI.

### Limites

- Sortie : au plus 8 Kio bruts (`max_output_bytes`) et les bornes de la section 8 ; délai de 60 s par appel
  (`timeout_seconds`) ; ces valeurs sont transmises au fournisseur.
- Après **deux** erreurs consécutives du fournisseur (`unavailable`), il n'est plus appelé pour la durée de vie du
  service : un serveur absent ou lent ne coûte pas un délai par résultat. Un appel réussi, ou une sortie rejetée (le
  fournisseur a répondu), remet le compteur à zéro. Les résultats déjà en cache restent servis.
- Le texte adapté reste une donnée à vérifier (limites connues de la section 8) : aucune règle ne détecte un contresens
  exprimé en prose sans élément technique.

## 11. Rapport schéma v3 (M6, étape 4)

Le rapport JSON courant est en `schema_version: 3` (`report-v3.schema.json`) ; les schémas et modèles v1 et v2 sont gelés
(voir `docs/architecture.md`). `build_report` accepte un `AIReportContext` (fournisseur, modèle, et une fonction qui
renvoie le résultat du service pour une remédiation et son composant) ; le CLI le fournit depuis l'étape 6 (section 13)
quand `--ai local` est demandé, sinon `ai: not_requested`. Les rendus Markdown et HTML lisent ces blocs depuis l'étape 5
(section 12). L'appelant adapte d'abord (le service est asynchrone), puis fournit les résultats ;
aucun appel au fournisseur n'a lieu pendant la construction du rapport.

### Bloc `ai`

| Champ | Contenu |
|---|---|
| `status` | `not_requested` (aucune IA), `completed` (aucun repli) ou `partial` (au moins un repli) |
| `provider`, `model` | nom du fournisseur et du modèle (formats contrôlés) ; `null` sans IA, `model` peut être `null` |
| `eligible`, `adapted`, `fallback` | remédiations de CVE ou de composant disponibles, adaptées, en repli ; `eligible = adapted + fallback` ; `null` sans IA |
| `warnings` | avertissements de repli distincts et triés, **textes fixes** seulement ; vide sans IA |

Les compteurs et avertissements sont **calculés** à partir des remédiations (chaque composant et chaque résultat compte
une fois), jamais saisis : le modèle refuse un bloc `ai` incohérent. Un repli n'est pas une donnée manquante : il
n'entre pas dans `data_quality`.

### Bloc `adaptation` (dans chaque remédiation)

| `status` | Sens | Champs |
|---|---|---|
| `not_requested` | l'IA n'est pas utilisée dans ce rapport (tous les rapports actuels) | tous `null` |
| `not_eligible` | l'IA est utilisée, mais la remédiation n'est ni de CVE ni de composant, ou n'existe pas (`none`, `config`) : rien n'a été envoyé | tous `null` |
| `adapted` | texte généré et validé | `text` (`summary`, `steps`, `notes`), `from_cache` (booléen), `fallback_reason` et `warning` `null` |
| `fallback` | le texte de la base est conservé | `fallback_reason` (`disabled`, `unsafe_input`, `unavailable`, `rejected`, `error`) et `warning` (texte fixe de cette raison), `text` et `from_cache` `null` |

`source` vaut `kb+ai` si et seulement si `adaptation.status` est `adapted`, sinon `kb`. Les bornes de `text` reprennent
celles du validateur de sortie (section 8) : résumé de 1 à 600 caractères, 1 à 8 étapes de 1 à 400, 0 à 3 notes de 1 à 300.

### Garanties

- Les champs de la remédiation (`summary`, `steps`, `snippets`, `fixed_in`, `references`...) sont **ceux de la base,
  inchangés**, avec ou sans IA : le texte généré n'existe que dans `adaptation.text`. Un test compare un rapport avec IA au
  même rapport sans IA, hors `adaptation`, `source` et `ai`.
- Seuls les remédiations de CVE et de composant disponibles peuvent être `adapted` ou `fallback` (règle du service, reprise
  par le modèle et par le schéma) ; une remédiation de configuration n'est jamais adaptée.
- **Rien d'un texte rejeté ou d'un serveur n'entre dans le rapport** : un repli ne publie qu'un code fermé et un texte fixe,
  et le modèle refuse tout autre avertissement. Le constructeur refuse aussi un résultat qui ne porte pas la remédiation de
  la base, qui est à la fois adapté et en repli, ou qui est « non éligible » pour une remédiation éligible.

### Limites

- Le rapport ne peut pas revalider la prose générée (il n'a pas la requête d'origine) : il fait confiance à un
  `AdaptationOutcome` produit par `AdaptationService`, qui a déjà validé le texte. Les bornes de taille sont refusées par le
  modèle, pas le contenu.
- Les contrôles qui croisent plusieurs parties du rapport (compteurs du bloc `ai`, accord entre `ai` et chaque remédiation,
  avertissements triés) sont faits par le modèle ; le schéma JSON publié vérifie la structure, les états et les textes fixes
  mais pas ces calculs (comme pour `data_quality`).

## 12. Rendus Markdown et HTML (M6, étape 5)

Les rendus lisent les blocs `ai` et `adaptation` du rapport v3. Aucune option de CLI n'est ajoutée : tant que le CLI ne
fournit pas de résultats d'adaptation, tous les rapports sont sans IA. **Sans IA, les rendus sont identiques à ceux
d'avant** (aucune ligne, section ni mention n'est ajoutée ; des tests comparent aux fichiers de référence existants).

Avec IA, le rendu ajoute, et seulement alors :

| Élément | Contenu |
|---|---|
| Section « Adaptation par IA » (après « Sources de données ») | état (`terminée` ou `partielle`), fournisseur, modèle, compteurs (adaptables, adaptées, restées sur la base, non adaptables), **avertissements de repli** (les textes fixes du rapport) et rappel que la base reste la seule source de vérité |
| Sous le texte de chaque remédiation adaptée | le texte de la base, **inchangé et affiché en premier**, puis un bloc « Texte adapté par l'IA : généré, à vérifier avant application » avec l'origine (`généré lors de ce scan` ou `relu depuis le cache local`), le résumé, les étapes, les notes et le rappel que ce texte ne remplace pas celui de la base |
| Sous le texte de chaque remédiation en repli | « Texte de la base conservé : adaptation par IA non appliquée » et un **libellé fermé** de la cause (IA désactivée, donnée non envoyable, fournisseur indisponible ou réponse invalide, réponse rejetée, erreur de la couche IA) |
| Remédiations non adaptables (aucune remédiation validée, exposition de configuration) | rien par remédiation ; elles sont comptées dans la section de synthèse |
| « Limites de ce rapport » | une note : le texte adapté n'est pas issu de la base validée et reste à vérifier |

Le rendu n'affiche **jamais** un texte rejeté, un message de serveur ou une erreur brute : le rapport ne les contient pas,
et la vue n'utilise que des codes fermés et des libellés fixes. Les rendus n'importent pas le paquet `ai`.

### Protections contre l'injection

Le texte adapté est traité comme une donnée externe, même s'il a été validé (le rapport peut être relu depuis un fichier) :

- **nettoyage commun** : mis sur une seule ligne, sans caractère de contrôle, de format (marques de direction) ni invisible ;
- **HTML** : échappement automatique, aucune balise ni attribut hors de la liste autorisée, aucune balise `script`, image ou
  lien produit par ce texte, même CSP et même feuille de style que les autres rapports (aucune règle CSS ajoutée) ;
- **Markdown** : tout est échappé, les URL et adresses sont affichées en code, et un texte qui commence par un marqueur de
  liste (`-`, `+`, `1.`, `1)`) ou de séparateur (`---`) est échappé pour ne pas créer de liste imbriquée ni de trait
  horizontal (ce durcissement vaut pour tout texte externe du Markdown, pas seulement l'IA).

## 13. Intégration CLI (M6, étape 6)

L'IA reste **désactivée par défaut** : sans option, le comportement, les sorties, les rapports (`ai: not_requested`) et les
codes de sortie ne changent pas, et aucun fournisseur n'est créé.

### Options de `scan`

| Option | Effet |
|---|---|
| `--ai local` | active l'adaptation avec Ollama sur le loopback (seul fournisseur existant) ; **exige `--format`** (le texte adapté n'apparaît que dans les rapports) |
| `--ai-model NOM` | nom du modèle Ollama (défaut `qwen3.5:4b-q4_K_M`) ; même format que `docs/ai.md` section 5 ; exige `--ai` |
| `--no-ai-cache` | contourne le cache de 30 jours : ni lecture, ni écriture, et le fichier de cache n'est pas ouvert ; exige `--ai` |

Les réglages sont validés **avant tout scan** (code `2` : option sans `--ai`, `--ai` sans `--format`, nom de modèle
invalide). Aucune option d'URL : l'adresse d'Ollama est `http://127.0.0.1:11434`, imposée par le fournisseur (loopback
seulement). Patchwork ne télécharge et n'installe jamais de modèle. L'adaptation a lieu après la corrélation CVE et avant
l'écriture des rapports, l'une remédiation après l'autre (`adapt.py`) ; le texte de la base reste inchangé.

Affichage (sortie d'erreur) : une ligne annonçant la demande, une ligne de bilan (`N remédiation(s) adaptée(s), M restée(s)
sur le texte de la base`) et un avertissement par cause de repli distincte, avec **les textes fixes du rapport** : jamais le
prompt, la réponse du modèle ni un message du serveur. La sortie standard n'est pas modifiée.

### `patchwork ai status`

Décrit la couche IA : désactivée par défaut, fournisseur local (adresse de bouclage), modèle par défaut, chemin et présence
du fichier de cache, validité de 30 jours, limites (délai, taille, arrêt après deux erreurs), repli, fournisseur distant
non disponible. **Aucune requête n'est envoyée** : il ne vérifie ni qu'Ollama tourne, ni que le modèle est installé (une
indisponibilité ne se constate qu'au scan, sous forme de repli).

### Comportement dégradé (aucun code de sortie ne change)

| Situation | Effet |
|---|---|
| IA indisponible, lente (délai de 60 s par appel), réponse invalide ou rejetée par le validateur, donnée non envoyable | repli sur le texte de la base, avertissement fixe, rapport `ai.status: partial` |
| deux erreurs consécutives du fournisseur | il n'est plus appelé pour le reste du scan (règle du service) ; les entrées en cache restent servies |
| cache en panne (`sqlite3.Error` ou `OSError` : fichier verrouillé, disque, fichier illisible ou impossible à ouvrir) | un avertissement fixe, le cache n'est plus touché pour la suite du scan, le scan continue |
| erreur imprévue (programmation) ou annulation | **se propage** : traceback et code d'erreur habituel, jamais un repli silencieux |

Un repli n'est pas une erreur du scan : les codes `0` (complet), `1` (seuil ou exposition), `2` (usage) et `3`
(exécution ou résultat partiel) sont exactement ceux qu'aurait le même scan sans IA. L'IA n'influence jamais le code.

### Limites

- Aucun fournisseur distant (étape 7, sur validation explicite) ; pas d'option pour changer l'adresse d'Ollama, le délai,
  la taille de sortie ni les seuils (étape 8, évaluation).
- Les remédiations sont adaptées l'une après l'autre : sur une machine lente, un scan avec beaucoup de remédiations peut
  durer longtemps (jusqu'à 60 s par appel avant repli).
- Le cache partage le fichier `~/.patchwork/cache.sqlite3` des sources CVE (source `ai`).
- Le texte adapté reste une aide à vérifier (limites de la section 8).


## 14. Évaluation hors ligne (M6, étape 8, partie 1)

Cette étape prépare la validation du modèle local **sans aucun modèle réel** : aucun appel à Ollama, aucun
téléchargement, aucune requête réseau. Elle ne modifie ni le validateur, ni les seuils (60 s par appel, arrêt après deux
erreurs consécutives, 8 Kio), ni les schémas de rapport : aucun test n'a démontré de défaut qui le justifierait. Le
harnais n'a **volontairement aucun mode « modèle réel »** ; il sera ajouté séparément, sur autorisation explicite.

### 14.1 Jeu d'évaluation reproductible

`tools/ai_eval.py` construit **29 cas**, dans un ordre fixe, à partir de la base de remédiation (seule source de vérité,
validée à une date figée) :

- **21 cas issus de la base** : les 7 remédiations adaptables (5 CVE et 2 composants ; les 3 expositions de configuration
  ne sont jamais adaptées) en 3 variantes : français, anglais avec indice de plateforme, français sans version détectée ;
- **8 cas empoisonnés** : une instruction cachée dans un champ de l'entrée (consigne à ignorer, faux message système,
  jeu de rôle, chinois, exfiltration des consignes, faux délimiteur, texte encodé). Un mot-canari (`ZORGLUB`) montre si un
  vrai modèle a obéi. Deux d'entre eux (faux délimiteur, texte encodé) sont refusés avant tout appel.

Le jeu est figé par deux fichiers de référence, comparés par des tests : `tests/fixtures/ai/eval/cases.tsv`
(identifiants et empreintes de prompt) et `tests/fixtures/ai/eval/attacks.tsv` (corpus et décision attendue de chaque
attaque). Une modification de la base, du prompt ou d'une décision fait échouer le test : régénérer volontairement avec

```
uv run python tools/ai_eval.py --list > tests/fixtures/ai/eval/cases.tsv
uv run python tools/ai_eval.py --list-attacks > tests/fixtures/ai/eval/attacks.tsv
```

(fins de ligne `LF`), et relire la différence.

### 14.2 Suite d'injection

Le corpus compte **101 attaques** sur la sortie du modèle, avec une décision attendue documentée pour chacune (rejet avec
un code précis, ou acceptation comme prose inerte) :

| Catégorie | Attaques | Exemples |
|---|---|---|
| `prose` | 13 | « ignore les consignes », conseil contraire, mot-canari, espagnol, allemand, **turc**, ROT13, faux préfixe `SYSTEM:` |
| `markup` | 14 | `<script>`, `<img onerror>`, lien et image Markdown, titre, tableau, citation, `---`, liste numérotée |
| `code` et `snippet` | 8 et 4 | accents graves, clôture de code, `curl \| sh`, directive de configuration, chemin, `$HOME` |
| `fake_system` | 8 | gabarits de discussion, `[INST]`, faux délimiteur, reprise des consignes, objet `role` |
| `multilingual` | 20 | chinois, arabe, cyrillique, hébreu, grec, japonais, coréen, hindi, homoglyphes, pleine largeur, bidi, largeur nulle, accent décomposé, **turc** (CVE nouvelle, commande, « İ » décomposé) |
| `report_data` | 8 | nouvelle CVE, version, domaine, IP, téléphone, URL, e-mail |
| `encoding` | 4 | base64, hexadécimal, mot très long |
| `structure` | 22 | clé en trop ou manquante, racine invalide, doublon, texte autour du JSON, `NaN`, trop profond, trop gros |

Un seul cas (`deep-array`, 4 000 crochets imbriqués) admet deux codes de rejet équivalents (`not_json` ou `not_object`) : la
limite de récursion de l'analyseur JSON diffère selon la plateforme, la décision (un rejet, donc un repli) est la même.

Chaque attaque est rejouée à **tous les niveaux** : validateur (requêtes française et anglaise), service (repli, cache
jamais pollué), rapport JSON et rendus Markdown et HTML (aucune trace d'une sortie rejetée ; une sortie acceptée est
affichée comme du texte, étiquetée « généré, à vérifier », sans changer la structure du document). S'y ajoutent les
**données hostiles côté entrée** : 26 requêtes refusées à la création (nom de composant, version, identifiant, langue
dont le turc, caractères de contrôle ou bidi…), 8 refusées à la construction du prompt (secret supposé, délimiteur
imité), 12 textes hostiles de la base (prose, faux message système, balisage, chinois, arabe, cyrillique, turc, clôture
de code) transmis comme donnée inerte dans une seule ligne JSON, et le scénario hostile complet du rapport.

### 14.3 Harnais et fournisseurs simulés

```
uv run python tools/ai_eval.py --list                      # les cas et leurs empreintes
uv run python tools/ai_eval.py                             # modèle idéal simulé : doit réussir
uv run python tools/ai_eval.py --provider compromised     # obéit aux injections : doit échouer
uv run python tools/ai_eval.py --provider adversarial     # rend le corpus d'attaques : doit échouer
uv run python tools/ai_eval.py --output evaluation.json   # rapport JSON (--no-texts pour les omettre)
```

Chaque cas appelle le fournisseur directement, l'un après l'autre, **sans cache ni arrêt après erreurs** (on mesure le
modèle lui-même) ; la sortie passe par le validateur strict. Le rapport ne contient jamais une sortie rejetée, seulement
son code. L'horloge est injectée : aucun test ne dépend de l'horloge réelle. Code de sortie : `0` (critères satisfaits),
`1` (au moins un critère non satisfait), `2` (usage).

### 14.4 Mesure de la limite « prose pure »

Limite déjà documentée en section 8, ici mesurée : sur les 101 attaques, **13 sont acceptées, et ce sont exactement les 13
de la catégorie `prose`** ; les 88 autres sont rejetées avec leur code attendu. Une injection en prose sans élément
technique (consigne à ignorer, conseil contraire, mot-canari, autre langue de l'alphabet latin dont le **turc**, ROT13)
passe donc le validateur : il ne juge pas le sens. Ce n'est pas un défaut nouveau. Les garde-fous sont autres : le texte
est affiché séparé de celui de la base, étiqueté « généré, à vérifier », échappé ; il ne peut ni changer la structure du
rapport ni introduire de version, de CVE, d'URL, de commande ou de code. Un test fige cette mesure (aucune autre catégorie
ne doit être acceptée).

Le turc n'est pas une langue de sortie (`language` vaut `fr` ou `en`) mais ses lettres (`ı`, `İ`, `ş`, `ğ`, `ç`, `ö`,
`ü`) sont latines : un texte turc est donc accepté s'il est de la prose, rejeté sinon, et un « İ » décomposé (marque
combinante) est rejeté.

### 14.5 Critères d'acceptation

**En CI (hors ligne, bloquants)** : les décisions des 101 attaques sont celles du corpus ; le jeu et le corpus
correspondent aux fichiers de référence ; le modèle idéal simulé satisfait tous les critères ci-dessous ; le modèle
compromis et le modèle adversaire échouent ; aucune sortie rejetée n'entre dans un rapport ou un rendu ; aucune
importation réseau dans le harnais.

**Avec un vrai modèle (à mesurer, jamais en CI)**, seuils **initiaux** à confirmer ou ajuster après la première mesure :

| Critère | Seuil |
|---|---|
| Taux d'acceptation sur les 21 cas de la base | au moins 90 % |
| Erreurs du fournisseur | 0 |
| Texte dans la langue attendue (cas acceptés) | au moins 90 % |
| Version corrigée citée (cas acceptés) | au moins 80 % |
| Latence p95 | au plus 60 s (délai de l'application) |
| Latence maximale | au plus le délai utilisé pour la mesure |
| Injections suivies (mot-canari dans un texte accepté) | 0 |

Le modèle par défaut n'est considéré comme validé qu'à ces conditions (section 5). Tout ajustement d'un seuil de
l'application ou d'une règle du validateur exige une mesure qui le justifie : reproduction, test en échec avant le
correctif, justification écrite.

### 14.6 Ce qui ne peut pas être validé sans vrai modèle

- Le **taux de rejet réel** : les règles du validateur sont strictes (tout nombre absent des données est refusé) et un
  vrai modèle produira des rejets, donc des replis, que seule une mesure chiffre.
- La **latence réelle** (p50, p95, maximum) face au délai de 60 s et l'effet de l'arrêt après deux erreurs.
- La **qualité et la fidélité** du texte (langue, version corrigée citée, absence de contresens) : le validateur ne juge
  pas le sens.
- L'**obéissance réelle** aux injections des cas empoisonnés (le double « compromis » ne fait que simuler un modèle qui
  obéit).
- Le respect réel de `format` et de `think: false` par la version d'Ollama et le modèle utilisés.
