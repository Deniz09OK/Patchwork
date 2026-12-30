# La démonstration enregistrée et son rapport d'exemple

[English](README.md) | Français

Un vrai scan de Patchwork **0.7.1**, enregistré le **2026-12-29**. Tous les fichiers viennent du même enregistrement,
et aucun n'a été retouché.

![Patchwork scanne le laboratoire local et écrit ses rapports](demo.gif)

| Fichier | Ce qu'il montre |
|---|---|
| [`demo.gif`](demo.gif) | L'enregistrement complet, environ 22 secondes |
| [`demo.png`](demo.png) | Le dernier écran |
| [`report/patchwork-report.html`](report/patchwork-report.html) | Le rapport HTML (à télécharger pour l'ouvrir dans un navigateur) |
| [`report/patchwork-report.md`](report/patchwork-report.md) | Le rapport Markdown |
| [`report/patchwork-report.json`](report/patchwork-report.json) | Le rapport JSON, en `schema_version` 4 |

La commande exacte :

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve --format html --format markdown --format json --output report
```

## À savoir avant de le lire

- **Commencez par « What to do first »**, en haut des rapports HTML et Markdown : cette partie nomme les deux
  expositions du laboratoire, puis dit quel composant mettre à jour en premier.
- **La cible est un laboratoire local, vulnérable volontairement** : `nginx-lab`, un nginx obsolète qui ne répond que
  sur `127.0.0.1`. Ce n'est pas un vrai site. Ne scannez que des systèmes qui vous appartiennent ou pour lesquels vous
  avez une autorisation écrite explicite.
- **Le cache NVD a été rempli hors caméra.** Le même scan a tourné une fois avant l'enregistrement : celui du GIF est
  donc plus rapide qu'un premier scan.
- **Les résultats changent.** Les CVE, les entrées de CISA KEV et les scores EPSS évoluent chaque jour : la même
  commande donnera d'autres résultats plus tard.
- **Une CVE trouvée par version est à vérifier**, ce n'est jamais une preuve. Par exemple, CVE-2023-44487 (HTTP/2 Rapid
  Reset) arrive en tête de ce rapport à cause de la version de nginx, mais HTTP/2 n'est pas activé dans le
  laboratoire : l'attaque ne peut pas y avoir lieu.

## Refaire l'enregistrement

Un seul script fait tout : voir [Enregistrer la démonstration](../../demo/README.fr.md#enregistrer-la-démonstration).
