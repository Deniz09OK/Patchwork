# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v3.*

## Avertissements sur la qualité des données

- **Attention** : CISA KEV indisponible : l'exploitation active n'a pas pu être vérifiée.
- **Attention** : FIRST EPSS indisponible : les probabilités d'exploitation sont inconnues.
- **Attention** : Composants non évalués faute de données NVD : wordpress 5.8. L'absence de CVE affichée ne les concerne pas.
- **Attention** : 1 résultat(s) avec une priorité incomplète : KEV ou EPSS manquait, la valeur est un minorant.
- **Attention** : Sondes actives partielles : pas de conclusion pour Dépôt Git : /.git/HEAD, Page d'état Apache : /server-status, Listing de répertoire : /. L'exposition correspondante est inconnue, jamais « non exposée ».
- **Attention** : Budget de requêtes des sondes épuisé : certaines sondes n'ont pas été lancées.
- **Attention** : L'exploration s'est arrêtée avant la fin (erreur du scan) : les résultats sont partiels.
- **Attention** : 1 page(s) non explorée(s) : voir la section dédiée.

## Résumé du scan

- Cible : `http://127.0.0.1:8080`
- Mode : active-safe (exploration passive, puis trois sondes actives après preuve de propriété)
- Pages explorées : 1
- Preuve de propriété : vérifiée : le défi a été publié sur la cible
- Sondes actives : partielles : au moins une sonde n'a pas de conclusion
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses privées autorisées (laboratoire local)

## Sources de données

- NVD : données fraîches
- CISA KEV : INDISPONIBLE
- FIRST EPSS : INDISPONIBLE

## Preuve de propriété

- Statut : vérifiée : le défi a été publié sur la cible
- Méthode : fichier /.well-known/patchwork-verify.txt
- Origine : `http://127.0.0.1:8080`
- Vérifiée le : 2026-12-05T10:00:00Z
- Valable jusqu'au : 2026-12-06T10:00:00Z
- Identifiant du défi : `0123456789ab` (identifiant court du défi ; ni le jeton ni son empreinte complète ne figurent dans le rapport)

## Sondes actives

- État : partielles : au moins une sonde n'a pas de conclusion
- Budget : 12 requêtes au plus, nouvelles tentatives comprises
- Qualité des données : Une sonde non exécutée ou sans conclusion n'est jamais présentée comme « non exposée ».
- Qualité des données : Budget de requêtes épuisé : les sondes suivantes n'ont pas été lancées.
- Qualité des données : Sondes non lancées : Listing de répertoire : /.
- Qualité des données : Sondes en erreur ou interrompues : Page d'état Apache : /server-status, Listing de répertoire : /.
- Qualité des données : Sondes non concluantes : Dépôt Git : /.git/HEAD.

### Dépôt Git : /.git/HEAD

- Résultat : **non concluant**
- Requête : `GET /.git/HEAD`
- Réponse : HTTP 302
- Confiance : aucune conclusion
- Signature : aucune
- Raison : redirection non suivie : la réponse finale n'a pas été observée
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Page d'état Apache : /server-status

- Résultat : **ERREUR DU SERVEUR (aucune conclusion)**
- Requête : `GET /server-status`
- Réponse : HTTP 500
- Confiance : aucune conclusion
- Signature : aucune
- Raison : erreur du serveur (5xx)
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Listing de répertoire : /

- Résultat : **SONDE NON LANCÉE (budget de requêtes épuisé)**
- Requête : `GET /`
- Réponse : aucune réponse obtenue
- Confiance : aucune conclusion
- Signature : aucune
- Raison : budget de requêtes épuisé avant cette sonde
- Corps tronqué : non
- Sévérité éditoriale : sans objet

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
- Les sondes actives sont un catalogue fermé de trois requêtes GET sans paramètre, envoyées seulement après une preuve de propriété ; elles n'exploitent aucune vulnérabilité.
- Une exposition observée ne prouve pas qu'elle a été exploitée ; une sonde sans conclusion ne prouve pas l'absence d'exposition.
- La sévérité éditoriale d'une exposition vient de la base de remédiation validée ; ce n'est pas un score CVSS et elle n'a pas de priorité numérique.
