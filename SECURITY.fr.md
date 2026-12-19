# Politique de sécurité

[English](SECURITY.md) | Français

## Signaler une vulnérabilité dans Patchwork

Merci de **ne pas** ouvrir d'issue publique pour des problèmes de sécurité de Patchwork lui-même.

Utilisez le signalement privé de GitHub : **Security -> Report a vulnerability** sur la page du dépôt
(<https://github.com/Deniz09OK/Patchwork/security/advisories/new>).

Merci d'inclure :

- la version ou le commit concerné,
- une description du problème et de son impact,
- les étapes pour le reproduire (minimales),
- une éventuelle proposition de correctif.

Vous pouvez compter sur un accusé de réception sous 7 jours et un point d'avancement sous 30 jours. C'est un projet
open source personnel ; les délais de réponse sont au mieux.

## Ce qui est considéré comme un problème de sécurité ici

- Un moyen de contourner les garde-fous (flags d'autorisation, blocage des IP privées, limites de débit, règle de
  même origine).
- Une fuite de secrets (clés API, jetons) dans les rapports, logs, caches ou prompts d'IA.
- Une exécution de code ou un accès aux fichiers déclenché par le scan d'un site malveillant (par exemple via le
  parsing HTML, le rendu des rapports ou une injection de template).
- L'envoi de données à quiconque autre que la cible, les sources de données déclarées et un fournisseur d'IA
  explicitement activé.

## Hors périmètre

- Les résultats que Patchwork signale sur des sites tiers (à signaler de façon responsable au propriétaire du site).
- Les vulnérabilités de dépendances déjà suivies en amont, sauf si l'usage qu'en fait Patchwork les rend
  exploitables.

## Versions prises en charge

Projet en version 0.x : seule la dernière version publiée (0.5.x aujourd'hui) reçoit des correctifs de sécurité.

## Protection du chercheur (safe harbor)

Une recherche de bonne foi sur votre propre installation de Patchwork, conforme à cette politique, ne fera pas
l'objet de poursuites de la part du mainteneur.