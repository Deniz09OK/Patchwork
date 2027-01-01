# Expliquer les problèmes avec une IA

[English](../ai-setup.md) | Français

Ce guide est pour tout le monde. Vous n'avez besoin de rien connaître à l'IA. À la fin, vous avez un rapport qui
explique chaque problème avec des mots simples.

L'IA est **facultative**. Elle est éteinte par défaut, et Patchwork marche entièrement sans elle.

- [Ce que fait l'IA](#ce-que-fait-lia)
- [Ce qui sort de votre ordinateur](#ce-qui-sort-de-votre-ordinateur)
- [Laquelle choisir](#laquelle-choisir)
- [Sur mon PC, avec Ollama](#sur-mon-pc-avec-ollama) : le chemin le plus court
- [Sur mon PC, avec un autre programme](#sur-mon-pc-avec-un-autre-programme)
- [En ligne, pas à pas](#en-ligne-pas-à-pas)
- [Les services en ligne](#les-services-en-ligne)
- [Dans le rapport](#dans-le-rapport)
- [Temps et nombre de demandes](#temps-et-nombre-de-demandes)
- [Quand ça ne marche pas](#quand-ça-ne-marche-pas)
- [Protéger sa clé](#protéger-sa-clé)

## Ce que fait l'IA

Elle explique chaque problème en une ou deux phrases. Voici un vrai exemple, écrit par Llama 3.2 pour jQuery 3.4.1 :

> The installed version of jQuery (3.4.1) is not fixed for two XSS flaws, which are fixed in version 3.5.0 or later.
> Update to 3.5.0 or later to address the security vulnerabilities.

En français : « La version installée de jQuery (3.4.1) n'est pas corrigée pour deux failles XSS, qui sont corrigées dans
la version 3.5.0 ou une version plus récente. Installez la 3.5.0 ou une version plus récente pour corriger ces
failles. »

Elle **n'écrit jamais les étapes de la correction**. Les étapes viennent toujours de la base de connaissances de
Patchwork, que des personnes ont vérifiée.

L'IA explique seulement les problèmes qui ont une correction dans cette base. Elle écrit en anglais, comme le reste du
rapport.

## Ce qui sort de votre ordinateur

| | Avec une IA sur votre ordinateur | Avec une IA en ligne |
|---|---|---|
| Nom et version du composant, par exemple `nginx 1.18.0` | reste | **envoyé** |
| Texte de sa correction dans Patchwork | reste | **envoyé** |
| Adresse du site | reste | reste |
| Pages du site | restent | restent |
| Rapport | reste | reste |

Un service en ligne voit aussi votre compte et votre adresse IP.

## Laquelle choisir

| | Sur mon PC | En ligne |
|---|---|---|
| Prix | Gratuit | Gratuit avec des limites, ou payant : voir [le tableau](#les-services-en-ligne) |
| Ce qu'il faut | Environ 2 Go de disque pour le modèle, et un ordinateur récent. Une carte graphique aide, mais n'est pas nécessaire | Un compte et une clé |
| Vitesse | 24 à 76 secondes par texte sur un PC portable sans carte graphique | En général quelques secondes par texte |
| Vie privée | Rien ne sort de votre ordinateur | Le service reçoit les textes du tableau ci-dessus |

**Sans avis particulier ? Prenez Ollama, sur votre PC.** C'est gratuit, rien ne sort de votre ordinateur, et il n'y a
rien à régler.

## Sur mon PC, avec Ollama

Il vous faut d'abord Patchwork : voir [Installation](../../README.fr.md#installation).

### 1. Installer Ollama

- **Windows** : téléchargez le programme d'installation sur [ollama.com/download](https://ollama.com/download) et
  ouvrez-le. Ouvrez ensuite un nouveau terminal.
- **Linux** : lancez cette commande.

```
curl -fsSL https://ollama.com/install.sh | sh
```

Pour vérifier :

```
ollama --version
```

Vous devez voir un numéro de version.

### 2. Télécharger le modèle

```
ollama pull llama3.2:3b
```

La commande télécharge environ 2 Go, une seule fois. Vous devez voir `success` à la fin.

### 3. Vérifier que ça marche

```
patchwork ai test
```

Vous devez voir ceci. Le nombre de secondes change :

```
AI: Ollama
Address: http://127.0.0.1:11434
Model: llama3.2:3b
Waiting for its answer, 180 seconds at most.
It works: an explanation that passes the checks, in 41 second(s).
To use it, add this to a scan: --ai local --format html
```

La ligne qui compte est `It works`. Sur un ordinateur lent, une ligne de plus dit qu'un scan peut prendre plusieurs
minutes : c'est normal.

Vous ne voyez pas `It works` ? Allez à [Quand ça ne marche pas](#quand-ça-ne-marche-pas).

### 4. Scanner votre site

Remplacez `https://votre-site.example` par l'adresse de votre site :

```
patchwork scan https://votre-site.example --i-am-authorized --check-cve --ai local --format html
```

Vous devez voir ces lignes vers la fin. Les nombres dépendent de votre site :

```
Local AI explanations requested (Ollama on this computer, model llama3.2:3b).
AI explanation: text 1 of 2.
AI explanation: text 2 of 2.
AI explanations: 2 remediation(s) explained, 0 without an explanation.
Report written: patchwork-report.html
```

Si Patchwork dit que le rapport existe déjà, ajoutez `--force` pour le remplacer.

### 5. Ouvrir le rapport

Ouvrez `patchwork-report.html` dans votre navigateur. Les explications sont juste au-dessus des étapes : voir [Dans le
rapport](#dans-le-rapport).

Pas de site à scanner ? Prenez le petit serveur du [premier scan](../../README.fr.md#premier-scan), et ajoutez
`--ai local` à sa deuxième commande.

## Sur mon PC, avec un autre programme

Patchwork connaît aussi ces programmes. Ils demandent deux lignes dans le fichier de réglages : le programme et le
modèle.

| Programme | Valeur à écrire | Comment démarrer son serveur | Adresse utilisée par Patchwork |
|---|---|---|---|
| [LM Studio](https://lmstudio.ai) | `lmstudio` | Dans l'onglet Developer, cliquez sur « Start server », ou lancez `lms server start` | `http://127.0.0.1:1234/v1` |
| [Docker Model Runner](https://docs.docker.com/ai/model-runner/) | `docker` | Dans les réglages de Docker Desktop, onglet AI, activez « Enable Docker Model Runner » et « Enable host-side TCP support ». Avec Docker Engine sous Linux, il n'y a rien à activer | `http://127.0.0.1:12434/engines/v1` |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) | `llamacpp` | `llama-server -m model.gguf` | `http://127.0.0.1:9931/v1` |
| [vLLM](https://docs.vllm.ai) | `vllm` | `vllm serve <model>` | `http://127.0.0.1:8000/v1` |
| Un autre programme au même format qu'OpenAI | `other` | Voir sa documentation | Aucune : écrivez-la dans `PATCHWORK_AI_URL` |

1. Téléchargez un modèle dans le programme, et démarrez son serveur.
2. Créez le fichier de réglages avec cette commande. Elle montre où est le fichier, et comment l'ouvrir :

   ```
   patchwork ai setup
   ```

3. Ouvrez le fichier et écrivez la valeur du tableau. Par exemple, pour LM Studio :

   ```
   PATCHWORK_AI_PROVIDER=lmstudio
   ```

4. Enregistrez le fichier, puis lancez cette commande. Elle montre les noms de vos modèles :

   ```
   patchwork ai test
   ```

5. Écrivez l'un de ces noms après `PATCHWORK_AI_MODEL=`, enregistrez le fichier, et relancez `patchwork ai test`. Vous
   devez voir `It works`.
6. Scannez votre site avec `--ai local --format html`, comme avec Ollama.

Si votre programme utilise une autre adresse, écrivez-la après `PATCHWORK_AI_URL=`. Avec `--ai local`, Patchwork accepte
seulement une adresse de votre propre ordinateur, comme `http://127.0.0.1:8080/v1`.

**Un autre modèle d'Ollama ?** Téléchargez-le avec `ollama pull`, puis écrivez son nom après `PATCHWORK_AI_MODEL=`.
Attention aux modèles en ligne d'Ollama : ils tournent sur ses serveurs. Patchwork les refuse quand leur nom finit par
`cloud`, mais il ne peut pas reconnaître un modèle que vous avez copié sous un autre nom. Ollama explique [comment les
désactiver](https://docs.ollama.com/faq).

## En ligne, pas à pas

### 1. Créer votre compte et votre clé

Choisissez un service dans [le tableau](#les-services-en-ligne). Créez votre compte sur son site, puis une clé sur sa
page des clés. Une clé est un long mot de passe pour les programmes. Le site ne la montre souvent qu'une fois : gardez
la page ouverte jusqu'à l'étape 3.

### 2. Créer le fichier de réglages

```
patchwork ai setup
```

Vous devez voir où est le fichier, et la commande qui l'ouvre. Sous Windows :

```
Settings file created: C:\Users\vous\.patchwork\.env
Open it, fill in what you need, then save it:
  notepad "C:\Users\vous\.patchwork\.env"
To check it: patchwork ai status
```

Sous Linux, la commande commence par `nano`. Copiez cette commande, et lancez-la.

### 3. Remplir quatre lignes

Les lignes sont déjà dans le fichier : complétez-les, ne les ajoutez pas une deuxième fois. Voici l'exemple de Groq :

```
PATCHWORK_AI_PROVIDER=groq
PATCHWORK_AI_MODEL=openai/gpt-oss-120b
PATCHWORK_AI_ONLINE=yes
GROQ_API_KEY=collez-votre-cle-ici
```

- `PATCHWORK_AI_PROVIDER` : le service, avec la valeur du tableau.
- `PATCHWORK_AI_MODEL` : le modèle, avec le nom du tableau.
- `PATCHWORK_AI_ONLINE` : votre accord. `yes` veut dire que vous acceptez d'envoyer [ces
  textes](#ce-qui-sort-de-votre-ordinateur). Sans lui, rien n'est envoyé.
- La clé : chaque service a sa propre ligne. Patchwork n'envoie une clé qu'à son propre service.

Enregistrez le fichier : `Ctrl+S` dans le Bloc-notes ; `Ctrl+O`, `Entrée`, puis `Ctrl+X` dans nano.

### 4. Vérifier que ça marche

```
patchwork ai test
```

Vous devez voir ceci. Le nombre de secondes change :

```
AI: Groq
Address: api.groq.com
Model: openai/gpt-oss-120b
Waiting for its answer, 60 seconds at most.
It works: an explanation that passes the checks, in 2 second(s).
To use it, add this to a scan: --ai online --format html
```

Cette vérification envoie une demande, sur un exemple et jamais sur votre site.

### 5. Scanner votre site

```
patchwork scan https://votre-site.example --i-am-authorized --check-cve --ai online --format html
```

Avant la première demande, Patchwork redit ce qui est envoyé, et à qui. Ouvrez ensuite `patchwork-report.html` dans
votre navigateur.

Pour ne plus utiliser l'IA en ligne, scannez sans `--ai online` : rien ne lui est envoyé.

## Les services en ligne

Nous avons lu ces pages le **1er janvier 2027**. Les prix et les règles changent : ouvrez les liens avant de choisir.
L'ordre est celui du fichier de réglages. Pour Scaleway, nous avons lu la source de sa documentation, sur GitHub.

| Valeur à écrire | Prix | Lieu | Durée de conservation des textes | Entraînement | Modèle à écrire | Page des clés |
|---|---|---|---|---|---|---|
| `groq` | [Gratuit avec des limites](https://console.groq.com/docs/rate-limits) : 100 demandes par jour pour ce modèle | [États-Unis](https://console.groq.com/docs/your-data) | [Pas gardés par défaut](https://console.groq.com/docs/your-data) ; 30 jours au plus après une erreur ou un abus | [Non](https://console.groq.com/docs/legal/services-agreement) | `openai/gpt-oss-120b` | [Groq](https://console.groq.com/keys) |
| `mistral` | [Payant](https://docs.mistral.ai/admin/billing-usage/usage-limits) : le mode gratuit ne comprend pas l'utilisation par des programmes | [Union européenne par défaut](https://help.mistral.ai/en/articles/347629) | [30 jours](https://legal.mistral.ai/terms/privacy-policy) | [Possible, sauf si vous refusez](https://help.mistral.ai/en/articles/455207) dans votre compte | `mistral-small-latest` | [Mistral](https://console.mistral.ai/api-keys) |
| `openrouter` | [Quelques modèles gratuits](https://openrouter.ai/docs/api/reference/limits.md) : 50 demandes par jour | Dépend de l'hébergeur du modèle | [Dépend de l'hébergeur](https://openrouter.ai/docs/guides/privacy/provider-logging.md) ; [OpenRouter lui-même ne garde rien par défaut](https://openrouter.ai/docs/guides/privacy/data-collection.md), [sauf pour certains modèles, seulement contre les abus](https://openrouter.ai/docs/guides/features/zdr.md) | Dépend de l'hébergeur et d'[un réglage de votre compte](https://openrouter.ai/settings/privacy) | `openrouter/free` | [OpenRouter](https://openrouter.ai/settings/keys) |
| `scaleway` | [1 million de tokens gratuits, puis payant](https://www.scaleway.com/en/docs/generative-apis/faq/) | France | [Pas gardés](https://www.scaleway.com/en/docs/generative-apis/security/data-privacy/) ; deux semaines au plus après une erreur ou un abus | Non, même page | `mistral-small-3.2-24b-instruct-2506` | [Scaleway](https://console.scaleway.com/iam/api-keys) |
| `ovhcloud` | [Payant](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/catalog/) | Union européenne, même page que les clés | [Pas gardés](https://docs.ovhcloud.com/en/guides/public-cloud/ai-machine-learning/ai-endpoints-capabilities) | Non, même page que les clés | `Mistral-Small-3.2-24B-Instruct-2506` | [OVHcloud](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/) |
| `openai` | [Payant](https://developers.openai.com/api/docs/pricing) | Pas dit dans les pages que nous avons lues | [30 jours](https://developers.openai.com/api/docs/guides/your-data.md) | [Non, sauf si vous acceptez](https://developers.openai.com/api/docs/guides/your-data.md) | `gpt-6-luna` | [OpenAI](https://platform.openai.com/api-keys) |
| `anthropic` | [Payant](https://platform.claude.com/docs/en/about-claude/pricing) | [N'importe où par défaut](https://platform.claude.com/docs/en/manage-claude/data-residency) | [30 jours](https://privacy.claude.com/en/articles/7996866) | [Non, sauf si vous acceptez](https://privacy.claude.com/en/articles/7996868) | `claude-haiku-5-5` | [Anthropic](https://platform.claude.com/keys/api-keys) |

Avant de choisir :

- **Mistral** : son mode gratuit peut utiliser vos textes pour l'entraînement. Il ne marche pas avec Patchwork : il faut
  acheter des crédits, ou prendre un abonnement qui comprend l'API. Là aussi, vous pouvez [refuser
  l'entraînement](https://help.mistral.ai/en/articles/455207).
- **OpenRouter** transmet les textes à d'autres entreprises, les hébergeurs. Chacune a ses propres règles. Choisissez ce
  que vous acceptez dans [les réglages de confidentialité](https://openrouter.ai/settings/privacy) de votre compte. Avec
  `openrouter/free`, le modèle change d'une demande à l'autre.
- **OVHcloud** : la clé se crée dans la console d'OVHcloud : Public Cloud, votre projet, AI Endpoints, clés d'API. Le
  projet a besoin d'un moyen de paiement.
- **Anthropic** (Claude) : créez une clé **limitée à un seul espace de travail** (« workspace »). Une clé pour toute
  l'organisation ne marche pas ici. Le modèle peut aussi refuser de parler d'une faille de sécurité : le rapport garde
  alors notre texte pour ce problème.
- **OpenAI** et **Anthropic** peuvent garder un texte plus longtemps s'il semble enfreindre leurs règles (2 ans au plus
  chez Anthropic), ou si la loi le demande. Un texte sur une faille de sécurité peut être signalé à tort.

**Un autre service au même format qu'OpenAI ?** Écrivez `other-online` comme service, son adresse en `https://` après
`PATCHWORK_AI_URL=`, le nom de son modèle, et sa clé après `PATCHWORK_AI_KEY=`.

## Dans le rapport

L'explication est dans la fiche de chaque problème, juste au-dessus des étapes. Son titre est **« In simple words
(written by an AI, to be verified) »** : « en mots simples, écrit par une IA, à vérifier ». En dessous, le rapport dit
toujours :

> The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the
> steps.

En français : « Les étapes ci-dessous viennent de la base de connaissances validée, pas de l'IA. Si ce texte dit autre
chose, suivez les étapes. »

Pourquoi cette phrase ? Patchwork vérifie chaque texte. Il refuse, par exemple, un numéro de version absent de nos
données, une commande, un lien, ou une phrase qui dit qu'il n'y a pas de risque. Mais aucune règle ne voit tous les
contresens. **Si le texte et les étapes ne sont pas d'accord, ce sont les étapes qui ont raison.**

Quand un texte est refusé ou absent, le titre est « No explanation by the AI », avec la raison. Les étapes sont toujours
là, et le code de sortie du scan ne change pas.

Les explications sont seulement dans les rapports, jamais dans le terminal. C'est pour cela que `--ai` demande
`--format`.

## Temps et nombre de demandes

- **Temps** : avec Llama 3.2, sur un PC portable sans carte graphique, chaque texte prend 24 à 76 secondes.
- **Demandes** : un même texte n'est demandé qu'une fois. Les 33 CVE de notre démo demandent 4 demandes. Un site à 164
  CVE en a demandé 3, et son scan entier a pris 2 minutes 26 secondes, avec les données du NVD déjà sur l'ordinateur.
- **Scans suivants** : les réponses sont gardées 30 jours sur votre ordinateur. Un nouveau scan du même site ne
  redemande rien. Pour redemander quand même, ajoutez `--no-ai-cache`.

## Quand ça ne marche pas

Commencez par cette commande. Elle dit ce qui ne va pas et quoi faire :

```
patchwork ai test
```

### Sur votre ordinateur

| Message | Ce que ça veut dire | Quoi faire |
|---|---|---|
| `Ollama does not answer at http://127.0.0.1:11434.` | Ollama n'est pas démarré | Ouvrez l'application Ollama, ou lancez `ollama serve`, puis réessayez |
| `Ollama does not have this model.` | Le modèle n'est pas téléchargé, ou son nom a une faute | Lancez `ollama pull llama3.2:3b`, ou écrivez l'un des noms de la liste après `PATCHWORK_AI_MODEL=` |
| `No model is chosen.` | Ce programme a besoin du nom d'un modèle | Écrivez l'un des noms de la liste après `PATCHWORK_AI_MODEL=` |
| `No answer after 180 seconds` | L'ordinateur est trop lent pour ce modèle, ou trop occupé | Fermez d'autres programmes et réessayez, ou choisissez un modèle plus petit ou une IA en ligne |
| `runs on the servers of Ollama, not on this computer` | C'est un modèle en ligne | Choisissez un autre modèle |

### En ligne

| Message | Ce que ça veut dire | Quoi faire |
|---|---|---|
| `Nothing was sent: an online AI needs your agreement.` | La ligne de l'accord n'est pas à `yes` | Écrivez `PATCHWORK_AI_ONLINE=yes`, si vous êtes d'accord |
| `GROQ_API_KEY is not set: Groq needs your own key.` | La ligne de la clé est vide | Collez votre clé sur cette ligne, et enregistrez le fichier |
| `Groq refused the key (401).` | La clé est fausse, incomplète ou supprimée | Copiez-la de nouveau, ou créez-en une autre |
| `Groq says that your account has no credit left (402).` | Le service veut un paiement. Chez Mistral, c'est aussi la réponse du mode gratuit | Ajoutez du crédit sur le site du service, ou choisissez-en un autre |
| `Groq does not accept this account or this country (403).` | Le service refuse votre compte | Regardez votre compte sur son site, ou choisissez un autre service |
| `Groq does not know this model (404).` | Le nom du modèle a une faute, ou le modèle a été retiré | Écrivez l'un des noms de la liste après `PATCHWORK_AI_MODEL=` |
| `Groq says that a limit is reached, or that your account has no credit left (429).` | Trop de demandes aujourd'hui, ou plus de crédit | Attendez demain, ou regardez votre compte |
| `Groq asks to wait for 20 second(s) (429).` | Trop de demandes en peu de temps | Rien : un scan attend tout seul, si l'attente est de 60 secondes ou moins |
| `Groq is not available now (503).` | Le service a un problème | Réessayez plus tard |
| `Anthropic answered HTTP 400.` | Souvent, une clé pour toute l'organisation | Créez une clé limitée à un seul espace de travail |

### Dans les deux cas

| Message | Ce que ça veut dire | Quoi faire |
|---|---|---|
| `The model answered, but its explanation was refused.` | Le texte n'a pas passé nos contrôles | Réessayez. Si cela arrive souvent, choisissez un autre modèle |
| `--ai only makes sense with --format` | Les explications sont seulement dans les rapports | Ajoutez `--format html` |
| `PATCHWORK_AI_PROVIDER (settings file) is groq, an online AI: use --ai online.` | L'option et les réglages ne disent pas la même chose | Prenez l'option que le message donne |
| `unknown setting`, avec le numéro d'une ligne | Le nom d'un réglage a une faute | Corrigez cette ligne du fichier de réglages |

Pendant un scan, la ligne `AI explanations: 2 remediation(s) explained, 1 without an explanation.` est suivie de la
raison. **Le scan va toujours jusqu'au bout, avec ou sans l'IA.**

Pour voir vos réglages sans rien envoyer, lancez `patchwork ai status`. Cette commande n'affiche jamais une clé.

Un réglage peut aussi être une variable d'environnement du même nom. Elle passe alors avant le fichier : si un
changement dans le fichier ne fait rien, cherchez `(environment)` dans `patchwork ai status`.

## Protéger sa clé

Une personne qui a votre clé peut utiliser votre compte, et c'est vous qui payez. Donc :

- écrivez-la seulement dans le fichier de réglages. Jamais dans une commande : les terminaux gardent un historique ;
- ne l'ajoutez jamais à Git, et ne la montrez jamais dans une capture d'écran ni dans une issue ;
- n'envoyez jamais le fichier de réglages à personne ;
- donnez-lui une limite de dépense sur le site du service, s'il en propose une.

**Votre clé a fui ?** Supprimez-la tout de suite sur le site du service, puis créez-en une autre. L'enlever d'un message
ou de Git ne suffit pas.

Vous n'utilisez plus Patchwork ? Le désinstaller ne supprime pas le dossier `.patchwork` de votre dossier personnel, qui
contient le fichier de réglages. Supprimez ce dossier à la main.

Les développeurs peuvent lire comment cette partie marche dans [`ai.md`](ai.md).
