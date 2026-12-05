# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v2.*

## Avertissements sur la qualité des données

- **Attention** : CISA KEV indisponible : l'exploitation active n'a pas pu être vérifiée.
- **Attention** : FIRST EPSS indisponible : les probabilités d'exploitation sont inconnues.
- **Attention** : Composants non évalués faute de données NVD : wordpress 5.8. L'absence de CVE affichée ne les concerne pas.
- **Attention** : 1 résultat(s) avec une priorité incomplète : KEV ou EPSS manquait, la valeur est un minorant.
- **Attention** : L'exploration s'est arrêtée avant la fin (erreur du scan) : les résultats sont partiels.
- **Attention** : 1 page(s) non explorée(s) : voir la section dédiée.

## Résumé du scan

- Cible : `http://127.0.0.1:8080`
- Mode : passif (requêtes GET et HEAD ordinaires)
- Pages explorées : 1
- Preuve de propriété : non demandée (mode passif)
- Sondes actives : non demandées (mode passif) : aucune conclusion n'est tirée de leur absence
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses privées autorisées (laboratoire local)

## Sources de données

- NVD : données fraîches
- CISA KEV : INDISPONIBLE
- FIRST EPSS : INDISPONIBLE

## Composants détectés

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

### wordpress 5.8

- Confiance de la détection : possible (à vérifier manuellement)
- Corrélation CVE : CVE non évaluées (NVD indisponible)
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
- Priorité : 98 (incomplète : FIRST EPSS et CISA KEV manquant)
- Exploitation active (KEV) : inconnu (source CISA KEV indisponible)
- Probabilité d'exploitation (EPSS) : inconnu (source FIRST EPSS indisponible)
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

## Composants non évalués

- wordpress 5.8

## Pages non explorées

L'exploration a été interrompue : les résultats sont partiels.

- `http://127.0.0.1:8080/b` : ReadError : `https://x.example/y` réinitialisée (a interrompu l'exploration)

## Limites de ce rapport

- Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.
- Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne vérifie pas les correctifs installés.
- Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence d'autres vulnérabilités.
- La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.
- Les remédiations proviennent de la base validée du projet, relue par des humains ; aucune n'est déduite ni générée.
