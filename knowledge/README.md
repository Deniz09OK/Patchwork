# Base de remédiation

Cette base est de la **donnée, pas du code** : un fichier YAML par entrée, relu via une PR et validé par un schéma
Pydantic (`src/patchwork/remediation/schema.py`). Elle est embarquée dans le paquet installé.

| Dossier | `kind` | Contenu |
|---|---|---|
| `cves/` | `cve` | Remédiation d'une CVE précise (`CVE-AAAA-NNNN.yaml` en minuscules) |
| `components/` | `component` | Règle « composant + plage de versions affectées -> version corrigée » |
| `config/` | `config` | Mauvaise configuration (prévu pour un jalon ultérieur) |

Règles : le fichier s'appelle `<id en minuscules>.yaml`, chaque entrée porte au moins une référence `https://` et
une date `last_reviewed`, et ne contient que des informations vérifiables (avis éditeur, NVD). Une règle de composant
indique explicitement `backport_risk` : vrai si le logiciel est livré par des paquets de distribution qui rétroportent
les correctifs, auquel cas le numéro de version annoncé ne prouve pas l'état des correctifs.

## Provenance et relecture

- **Sources officielles uniquement** : avis éditeur, bulletin du projet ou documentation officielle. Aucun agrégateur
  n'est une source ; un test (`test_kb_content.py`) refuse les références hors liste blanche.
- **Aucune information non confirmée** : si une plage affectée ou une version corrigée ne peut pas être lue sur la source
  officielle, l'entrée n'est pas écrite.
- **Une version corrigée doit être citée par la source** : `fixed_in` n'est écrit que si un avis ou une annonce la
  désigne comme corrigeant la vulnérabilité. Une page de fin de vie, de branches supportées ou de « dernière version »
  ne suffit pas : ces règles de simple support ne sont pas représentables avec ce schéma et sont donc absentes (voir
  PR3). Une règle de composant est liée à des avis précis, qu'elle nomme, et ne garantit pas l'absence d'autres
  vulnérabilités.
- `last_reviewed` est la date réelle de vérification de la source. La sévérité est reprise de la source avec son
  libellé et son échelle (qui n'est pas toujours un CVSS) ; sans source, le niveau « info » est utilisé et le résumé
  précise que ce n'est pas un score CVSS.
- `backport_risk: true` signale qu'une distribution peut rétroporter des correctifs sans changer le numéro de version.
  Patchwork ne vérifie jamais les correctifs réellement installés.

Valider la base (aussi exécuté par la CI) :

```
uv run python -m patchwork.remediation.validate knowledge
```

Une entrée non relue depuis plus de 365 jours produit un avertissement, jamais un échec.
