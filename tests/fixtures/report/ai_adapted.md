# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v3.*

## Avertissements sur la qualité des données

- **Attention** : Données NVD périmées (récupérées le 2026-12-02T12:00:00Z) : elles ont été utilisées faute de source disponible et ne sont pas à jour.
- **Attention** : 2 résultat(s) à vérifier manuellement : confiance « possible » ou remédiation indirecte.
- **Attention** : 1 résultat(s) sans remédiation validée dans la base : aucune n'est déduite.
- **Attention** : 1 page(s) non explorée(s) : voir la section dédiée.

## Résumé du scan

- Cible : `https://lab.example/app`
- Mode : passif (requêtes GET et HEAD ordinaires)
- Pages explorées : 2
- Preuve de propriété : non demandée (mode passif)
- Sondes actives : non demandées (mode passif) : aucune conclusion n'est tirée de leur absence
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 10 page(s) au plus, profondeur 1
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses privées autorisées (laboratoire local)

## Sources de données

- NVD : données PÉRIMÉES, récupérées le 2026-12-02T12:00:00Z
- CISA KEV : données fraîches
- FIRST EPSS : données fraîches

## Adaptation par IA

- État : terminée : aucun repli
- Fournisseur : `ollama`
- Modèle : `qwen3.5:4b-q4_K_M`
- Remédiations : 5 remédiation(s) adaptable(s) : 5 adaptée(s) par l'IA, 0 restée(s) sur le texte de la base ; 4 non adaptable(s) (aucune remédiation validée ou exposition de configuration)
- Le texte adapté par IA est affiché sous le texte de la base de chaque remédiation concernée, signalé comme généré et à vérifier avant application. La base de remédiation reste la seule source de vérité.

## Composants détectés

### hugo 0.120.0

- Confiance de la détection : probable
- Corrélation CVE : pas de corrélation CVE possible (version ou technologie sans table CPE)
- Preuves :
  - header:x-generator sur `https://lab.example/` : `[masqué] [masqué]`

**Pas encore de remédiation validée**

- Pas encore de remédiation validée dans la base pour hugo 0.120.0. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.

### jquery 3.4.1

- Confiance de la détection : probable
- Corrélation CVE : CVE évaluées
- Preuves :
  - html:asset-url sur `https://lab.example/page` : `https://cdn.example/jquery-3.4.1.min.js`

**Remédiation de composant (sans CVE)**

- Remédiation : Vulnérabilité fictive
- Résumé : Règle fictive jQuery liée à CVE-2026-0002.
- Version(s) corrigée(s) selon la base : 3.5.0
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. Mettre à jour.
- Références :
  - [https://example.com/advisory](https://example.com/advisory)
- Mises en garde :
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : Résumé adapté fictif.
- Étapes :
  1. Première étape adaptée.
  2. Seconde étape adaptée.
- Notes :
  - Note à relire.
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

### nginx 1.18.0

- Confiance de la détection : probable
- Corrélation CVE : CVE évaluées
- Preuves :
  - header:server sur `https://lab.example/` : `nginx/1.18.0`

**Remédiation de composant (sans CVE)**

- Remédiation : Vulnérabilité fictive
- Résumé : Règle fictive nginx liée à CVE-2026-0001.
- Version(s) corrigée(s) selon la base : 1.20.1
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. Mettre à jour.
- Références :
  - [https://example.com/advisory](https://example.com/advisory)
- Mises en garde :
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.
  - Les distributions peuvent rétroporter des correctifs sans changer le numéro de version : vérifier l'état réel du paquet installé auprès de la distribution.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : Résumé adapté fictif.
- Étapes :
  1. Première étape adaptée.
  2. Seconde étape adaptée.
- Notes :
  - Note à relire.
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

### php (version inconnue)

- Confiance de la détection : possible (à vérifier manuellement)
- Corrélation CVE : pas de corrélation CVE possible (version ou technologie sans table CPE)
- Preuves :
  - cookie:name sur `https://lab.example/` : `PHPSESSID`

**Pas encore de remédiation validée** (à vérifier manuellement)

- Pas encore de remédiation validée dans la base pour php. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Mises en garde :
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

### wordpress 5.8

- Confiance de la détection : possible (à vérifier manuellement)
- Corrélation CVE : CVE évaluées
- Preuves :
  - html:asset-path sur `https://lab.example/` : `/wp-content/`

**Pas encore de remédiation validée** (à vérifier manuellement)

- Pas encore de remédiation validée dans la base pour wordpress 5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Mises en garde :
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

## Vulnérabilités connues (CVE)

### CVE-2026-0001 sur nginx 1.18.0

- Confiance : probable
- Score CVSS : 9.8 (niveau CVSS : critique)
- Priorité : 11098
- Exploitation active (KEV) : oui, activement exploitée (catalogue CISA KEV)
- Probabilité d'exploitation (EPSS) : 0.900
- Fiche : [CVE-2026-0001 sur la NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0001)
- Description : Description fictive de CVE-2026-0001.

**Remédiation propre à cette CVE**

- Remédiation : Vulnérabilité fictive
- Résumé : Entrée fictive de CVE.
- Version(s) corrigée(s) selon la base : 1.20.1
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. Mettre à jour.
- Références :
  - [https://example.com/advisory](https://example.com/advisory)
- Mises en garde :
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : Résumé adapté fictif.
- Étapes :
  1. Première étape adaptée.
  2. Seconde étape adaptée.
- Notes :
  - Note à relire.
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

### CVE-2026-0002 sur jquery 3.4.1

- Confiance : probable
- Score CVSS : 7.5 (niveau CVSS : élevée)
- Priorité : 575
- Exploitation active (KEV) : non listée
- Probabilité d'exploitation (EPSS) : 0.500
- Fiche : [CVE-2026-0002 sur la NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0002)
- Description : Description fictive de CVE-2026-0002.

**Remédiation propre à cette CVE**

- Remédiation : Vulnérabilité fictive
- Résumé : Règle fictive jQuery liée à CVE-2026-0002.
- Version(s) corrigée(s) selon la base : 3.5.0
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. Mettre à jour.
- Références :
  - [https://example.com/advisory](https://example.com/advisory)
- Mises en garde :
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : Résumé adapté fictif.
- Étapes :
  1. Première étape adaptée.
  2. Seconde étape adaptée.
- Notes :
  - Note à relire.
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

### CVE-2026-0003 sur wordpress 5.8

- Confiance : possible (à vérifier manuellement)
- Score CVSS : 4.0 (niveau CVSS : moyenne)
- Priorité : 40
- Exploitation active (KEV) : non listée
- Probabilité d'exploitation (EPSS) : 0.010
- Fiche : [CVE-2026-0003 sur la NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0003)
- Description : Description fictive de CVE-2026-0003.

**Pas encore de remédiation validée** (à vérifier manuellement)

- Pas encore de remédiation validée dans la base pour CVE-2026-0003 sur wordpress 5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Mises en garde :
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

### CVE-2099-0001 sur jquery 3.4.1

- Confiance : probable
- Score CVSS : pas de score CVSS
- Priorité : 0
- Exploitation active (KEV) : non listée
- Probabilité d'exploitation (EPSS) : aucun score publié
- Fiche : [CVE-2099-0001 sur la NVD](https://nvd.nist.gov/vuln/detail/CVE-2099-0001)
- Description : Description fictive de CVE-2099-0001.

**Remédiation indirecte : règle de composant qui ne cite pas cette CVE, à vérifier** (à vérifier manuellement)

- Remédiation : Vulnérabilité fictive
- Résumé : Règle fictive jQuery liée à CVE-2026-0002.
- Version(s) corrigée(s) selon la base : 3.5.0
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. Mettre à jour.
- Références :
  - [https://example.com/advisory](https://example.com/advisory)
- Mises en garde :
  - Cette règle de composant ne cite pas CVE-2099-0001 : la version indiquée corrige les avis cités (CVE-2026-0002) et ne garantit pas la correction de CVE-2099-0001.
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : Résumé adapté fictif.
- Étapes :
  1. Première étape adaptée.
  2. Seconde étape adaptée.
- Notes :
  - Note à relire.
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

## Pages non explorées

- `https://lab.example/redir` : La redirection vers une autre origine est interdite.

## Limites de ce rapport

- Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.
- Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne vérifie pas les correctifs installés.
- Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence d'autres vulnérabilités.
- La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.
- Les remédiations proviennent de la base validée du projet, relue par des humains ; aucune n'est déduite ni générée.
- Le texte adapté par IA n'est pas issu de la base validée : il est généré à partir d'une entrée de la base et contrôlé par des règles strictes, mais aucune règle ne détecte un contresens exprimé en prose. Il reste à vérifier avant application.
