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
2. **Génération ancrée uniquement.** Le prompt contient toujours l'entrée validée de la base et la description NVD ;
   on demande au modèle d'adapter, pas de se souvenir.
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
patchwork scan https://example.com --i-am-authorized --ai local    # Ollama sur localhost
patchwork scan https://example.com --i-am-authorized --ai gemini   # clé lue dans l'environnement
```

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

## 7. Questions ouvertes

- Quelle longueur de contexte et quels paramètres de génération offrent un résultat stable sur une machine à mémoire
  limitée.
- Faut-il permettre le choix de la langue de sortie (EN/FR) pour le texte adapté.