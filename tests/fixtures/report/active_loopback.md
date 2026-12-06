# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v3.*

## Avertissements sur la qualité des données

- **Attention** : La corrélation CVE n'a pas été demandée : ce rapport n'évalue aucune vulnérabilité connue et l'absence de résultat ne signifie pas l'absence de vulnérabilité.

## Résumé du scan

- Cible : `http://127.0.0.1:8080/`
- Mode : active-safe (exploration passive, puis trois sondes actives après preuve de propriété)
- Pages explorées : 1
- Preuve de propriété : preuve levée : cible de loopback, aucune requête de vérification
- Sondes actives : terminées : les trois sondes ont une conclusion
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses privées autorisées (laboratoire local)

## Preuve de propriété

- Statut : preuve levée : cible de loopback, aucune requête de vérification
- Méthode : exemption loopback (aucun défi)
- Origine : `http://127.0.0.1:8080`
- Vérifiée le : 2026-12-05T10:00:00Z
- Valable jusqu'au : 2026-12-06T10:00:00Z

## Sondes actives

- État : terminées : les trois sondes ont une conclusion
- Budget : 12 requêtes au plus, nouvelles tentatives comprises
- Qualité des données : Une sonde non exécutée ou sans conclusion n'est jamais présentée comme « non exposée ».

### Dépôt Git : /.git/HEAD

- Résultat : **non exposé**
- Requête : `GET /.git/HEAD`
- Réponse : HTTP 403
- Confiance : probable
- Signature : aucune
- Raison : accès refusé par le serveur (401 ou 403)
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Page d'état Apache : /server-status

- Résultat : **non exposé**
- Requête : `GET /server-status`
- Réponse : HTTP 404
- Confiance : probable
- Signature : aucune
- Raison : ressource absente (404 ou 410)
- Corps tronqué : non
- Sévérité éditoriale : sans objet

### Listing de répertoire : /

- Résultat : **non exposé**
- Requête : `GET /`
- Réponse : HTTP 200
- Confiance : possible (à vérifier manuellement)
- Signature : aucune
- Raison : réponse complète sans la signature attendue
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
