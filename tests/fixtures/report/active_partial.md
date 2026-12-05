# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v2.*

## Avertissements sur la qualité des données

- **Attention** : La corrélation CVE n'a pas été demandée : ce rapport n'évalue aucune vulnérabilité connue et l'absence de résultat ne signifie pas l'absence de vulnérabilité.
- **Attention** : Sondes actives partielles : pas de conclusion pour Dépôt Git : /.git/HEAD, Page d'état Apache : /server-status, Listing de répertoire : /. L'exposition correspondante est inconnue, jamais « non exposée ».
- **Attention** : Les sondes ont été arrêtées avant la fin (limitation de débit, erreurs répétées ou durée) : les sondes suivantes n'ont pas été lancées.

## Résumé du scan

- Cible : `https://lab.example/`
- Mode : active-safe (exploration passive, puis trois sondes actives après preuve de propriété)
- Pages explorées : 1
- Preuve de propriété : vérifiée : le défi a été publié sur la cible
- Sondes actives : partielles : au moins une sonde n'a pas de conclusion
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses non publiques refusées

## Preuve de propriété

- Statut : vérifiée : le défi a été publié sur la cible
- Méthode : balise meta patchwork-verify dans l'en-tête de la page d'accueil
- Origine : `https://lab.example`
- Vérifiée le : 2026-12-05T10:00:00Z
- Valable jusqu'au : 2026-12-06T10:00:00Z
- Identifiant du défi : `0123456789ab` (identifiant court du défi ; ni le jeton ni son empreinte complète ne figurent dans le rapport)

## Sondes actives

- État : partielles : au moins une sonde n'a pas de conclusion
- Budget : 12 requêtes au plus, nouvelles tentatives comprises
- Qualité des données : Une sonde non exécutée ou sans conclusion n'est jamais présentée comme « non exposée ».
- Qualité des données : Sondes arrêtées avant la fin (limitation de débit, erreurs répétées ou durée).
- Qualité des données : Sondes non lancées : Page d'état Apache : /server-status, Listing de répertoire : /.
- Qualité des données : Sondes en erreur ou interrompues : Dépôt Git : /.git/HEAD, Page d'état Apache : /server-status, Listing de répertoire : /.

### Dépôt Git : /.git/HEAD

- Résultat : **SONDE INTERROMPUE (aucune conclusion)**
- Requête : `GET /.git/HEAD`
- Réponse : aucune réponse obtenue
- Confiance : aucune conclusion
- Signature : aucune
- Raison : la sonde n'a pas pu être envoyée ou terminée
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Page d'état Apache : /server-status

- Résultat : **SONDE NON LANCÉE (sondes arrêtées)**
- Requête : `GET /server-status`
- Réponse : aucune réponse obtenue
- Confiance : aucune conclusion
- Signature : aucune
- Raison : sondes arrêtées avant cette sonde (limitation de débit, erreurs ou durée)
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Listing de répertoire : /

- Résultat : **SONDE NON LANCÉE**
- Requête : `GET /`
- Réponse : aucune réponse obtenue
- Confiance : aucune conclusion
- Signature : aucune
- Raison : aucun résultat enregistré pour cette sonde
- Corps tronqué : non
- Sévérité éditoriale : sans objet

## Composants détectés

### nginx 1.18.0

- Confiance de la détection : probable
- Corrélation CVE : corrélation CVE non demandée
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

## Limites de ce rapport

- Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.
- Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne vérifie pas les correctifs installés.
- Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence d'autres vulnérabilités.
- La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.
- Les remédiations proviennent de la base validée du projet, relue par des humains ; aucune n'est déduite ni générée.
- Les sondes actives sont un catalogue fermé de trois requêtes GET sans paramètre, envoyées seulement après une preuve de propriété ; elles n'exploitent aucune vulnérabilité.
- Une exposition observée ne prouve pas qu'elle a été exploitée ; une sonde sans conclusion ne prouve pas l'absence d'exposition.
- La sévérité éditoriale d'une exposition vient de la base de remédiation validée ; ce n'est pas un score CVSS et elle n'a pas de priorité numérique.
