# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v3.*

## Avertissements sur la qualité des données

- **Attention** : La corrélation CVE n'a pas été demandée : ce rapport n'évalue aucune vulnérabilité connue et l'absence de résultat ne signifie pas l'absence de vulnérabilité.

## Résumé du scan

- Cible : `https://lab.example/`
- Mode : passif (requêtes GET et HEAD ordinaires)
- Pages explorées : 1
- Preuve de propriété : non demandée (mode passif)
- Sondes actives : non demandées (mode passif) : aucune conclusion n'est tirée de leur absence
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses non publiques refusées

## Adaptation par IA

- État : terminée : aucun repli
- Fournisseur : `ollama`
- Modèle : `qwen3.5:4b-q4_K_M`
- Remédiations : 0 remédiation(s) adaptable(s) : 0 adaptée(s) par l'IA, 0 restée(s) sur le texte de la base ; 1 non adaptable(s) (aucune remédiation validée ou exposition de configuration)
- Le texte adapté par IA est affiché sous le texte de la base de chaque remédiation concernée, signalé comme généré et à vérifier avant application. La base de remédiation reste la seule source de vérité.

## Composants détectés

### wordpress 5.8

- Confiance de la détection : possible (à vérifier manuellement)
- Corrélation CVE : corrélation CVE non demandée
- Preuves :
  - html:asset-path sur `https://lab.example/` : `/wp-content/`

**Pas encore de remédiation validée** (à vérifier manuellement)

- Pas encore de remédiation validée dans la base pour wordpress 5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Mises en garde :
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

## Limites de ce rapport

- Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.
- Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne vérifie pas les correctifs installés.
- Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence d'autres vulnérabilités.
- La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.
- Les remédiations proviennent de la base validée du projet, relue par des humains ; aucune n'est déduite ni générée.
- Le texte adapté par IA n'est pas issu de la base validée : il est généré à partir d'une entrée de la base et contrôlé par des règles strictes, mais aucune règle ne détecte un contresens exprimé en prose. Il reste à vérifier avant application.
