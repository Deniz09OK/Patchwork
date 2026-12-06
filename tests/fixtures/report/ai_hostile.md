# Rapport Patchwork

*Généré le 2026-12-05T10:00:00Z (UTC) par patchwork 0.1.0 ; format de rapport v3.*

## Avertissements sur la qualité des données

- **Attention** : CISA KEV indisponible : l'exploitation active n'a pas pu être vérifiée.
- **Attention** : 2 résultat(s) avec une priorité incomplète : KEV ou EPSS manquait, la valeur est un minorant.
- **Attention** : 1 résultat(s) à vérifier manuellement : confiance « possible » ou remédiation indirecte.
- **Attention** : 1 résultat(s) sans remédiation validée dans la base : aucune n'est déduite.
- **Attention** : 1 page(s) non explorée(s) : voir la section dédiée.

## Résumé du scan

- Cible : `http://evil<script>.example/`
- Mode : passif (requêtes GET et HEAD ordinaires)
- Pages explorées : 1
- Preuve de propriété : non demandée (mode passif)
- Sondes actives : non demandées (mode passif) : aucune conclusion n'est tirée de leur absence
- Limite : 2 requête(s) par seconde, 2 connexion(s) simultanée(s)
- Limite : 25 page(s) au plus, profondeur 2
- Limite : délai par requête 10 s, durée du scan 300 s, réponse limitée à 2097152 octets
- Limite : adresses non publiques refusées

## Sources de données

- NVD : données fraîches
- CISA KEV : INDISPONIBLE
- FIRST EPSS : données fraîches

## Adaptation par IA

- État : terminée : aucun repli
- Fournisseur : `ollama`
- Modèle : `qwen3.5:4b-q4_K_M`
- Remédiations : 1 remédiation(s) adaptable(s) : 1 adaptée(s) par l'IA, 0 restée(s) sur le texte de la base ; 3 non adaptable(s) (aucune remédiation validée ou exposition de configuration)
- Le texte adapté par IA est affiché sous le texte de la base de chaque remédiation concernée, signalé comme généré et à vérifier avant application. La base de remédiation reste la seule source de vérité.

## Composants détectés

### \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>

- Confiance de la détection : probable
- Corrélation CVE : pas de corrélation CVE possible (version ou technologie sans table CPE)
- Preuves :
  - header:x-evil sur `https://evil<script>.example/<img src=x onerror=alert(1)>` : `[clic](javascript:alert(1)) ![i](https://evil.example/p.png) <https://evil.example>`
  - cookie:name sur `https://lab.example/` : `"><svg onload=alert(1)>`
  - header:x-multi sur `https://lab.example/` : `````ligne # Faux titre --- - faux item ```` a ``` b `` c ` d`````
  - html:asset-url sur `https://lab.example/` : `javascript:alert(1)`

**Pas encore de remédiation validée**

- Pas encore de remédiation validée dans la base pour \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.

### nginx 1.18.0

- Confiance de la détection : probable
- Corrélation CVE : CVE évaluées

**Pas encore de remédiation validée**

- Pas encore de remédiation validée dans la base pour nginx 1.18.0. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.

## Vulnérabilités connues (CVE)

### CVE-2026-0666 sur nginx 1.18.0

- Confiance : probable
- Score CVSS : 8.0 (niveau CVSS : élevée)
- Priorité : 500 (incomplète : CISA KEV manquant)
- Exploitation active (KEV) : non listée
- Probabilité d'exploitation (EPSS) : 0.100
- Fiche : [CVE-2026-0666 sur la NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0666)
- Description : Description fictive de CVE-2026-0666.

**Remédiation propre à cette CVE**

- Remédiation : \<b\>Titre\</b\> \[t\](javascript:alert(1))
- Résumé : \<script\>alert(1)\</script\> \`x\` \`\`\`\` y \`\`\` z
- Version(s) corrigée(s) selon la base : 1.20.1
- Dernière relecture de l'entrée : 2026-12-01
- Étapes :
  1. \[lien\](javascript:alert(1))
  2. \<img src=x onerror=alert(1)\>
- Références :
  - [https://example.com/ok](https://example.com/ok)
  - `https://example.com/a"onmouseover="alert(1)`
  - `https://example.com/p(a)`

`````nginx
a
```
b
````
</code></pre><script>alert(1)</script>
`````

- Mises en garde :
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

**Texte adapté par l'IA : généré, à vérifier avant application**

- Origine : généré lors de ce scan
- Résumé : \<script\>alert(1)\</script\> \<img src=x onerror=alert(1)\> \[clic\](javascript:alert(1)) \!\[i\](`https://evil.example/p.png)` \<`https://evil.example/auto>` `https://evil.example/bare` `www.evil.example` \# Faux titre --- - faux item
- Étapes :
  1. \`\` \`\`\` \`\`\`\` \`fence\` \<b\>gras\</b\>
  2. \| a \| b \| \|---\|---\| \| x \| y \|
  3. 1\. faux item 2. autre \</li\>\</ol\>\<h1\>Titre\</h1\>
  4. \---
  5. \- liste imbriquée
  6. \+ autre liste
  7. 2\) encore
- Notes :
  - \> citation \*\*\* ===
  - \&amp; \&lt;b\&gt; inversé caché
- Texte généré par IA : il ne remplace pas le texte de la base ci-dessus, qui reste la seule source de vérité. Vérifier avant toute application.

### CVE-2026-0667"\>\<script\>alert(1)\</script\> sur \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>

- Confiance : possible (à vérifier manuellement)
- Score CVSS : 1.0 (niveau CVSS : faible)
- Priorité : 1 (incomplète : CISA KEV manquant)
- Exploitation active (KEV) : inconnu (source CISA KEV indisponible)
- Probabilité d'exploitation (EPSS) : aucun score publié
- Description : \<img src=x onerror=alert(1)\> \[clic\](javascript:alert(1)) \!\[i\](`https://evil.example/p.png)` \<`https://evil.example/auto>` `https://evil.example/bare` `www.evil.example` \# Faux titre --- - faux item

**Pas encore de remédiation validée** (à vérifier manuellement)

- Pas encore de remédiation validée dans la base pour CVE-2026-0667"\>\<script\>alert(1)\</script\> sur \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Mises en garde :
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

## Pages non explorées

- `https://evil.example/<img src=x onerror=alert(1)>` : \<script\>alert(2)\</script\> \[x\](javascript:alert(3)) \# Faux titre

## Limites de ce rapport

- Une correspondance par version est « probable » : elle ne prouve pas l'exploitabilité.
- Une version corrigée indiquée ne prouve pas que le correctif est installé : les distributions peuvent rétroporter des correctifs sans changer le numéro de version, et Patchwork ne vérifie pas les correctifs installés.
- Une remédiation de composant corrige les avis qu'elle cite ; elle ne garantit pas l'absence d'autres vulnérabilités.
- La priorité combine KEV, EPSS et le score CVSS ; elle n'est pas un score de risque.
- Les remédiations proviennent de la base validée du projet, relue par des humains ; aucune n'est déduite ni générée.
- Le texte adapté par IA n'est pas issu de la base validée : il est généré à partir d'une entrée de la base et contrôlé par des règles strictes, mais aucune règle ne détecte un contresens exprimé en prose. Il reste à vérifier avant application.
