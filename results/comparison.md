# TP6 — Comparaison des approches de détection d'intrusion

## 1. Tableau Precision / Recall

Calculé par `scripts/06_compute_precision_recall.py` sur `conn.log`
(8 998 connexions : 7 812 normales, 1 186 d'attaque), vérité terrain =
`sample-data/ground_truth.csv`. Évaluation **par connexion (uid)**.

| Détecteur                        |  TP  | FP | FN |  TN  | Précision | Rappel | F1    |
|----------------------------------|-----:|---:|---:|-----:|----------:|-------:|------:|
| Signature **non réglée**         | 1176 |  2 | 10 | 7810 |   0.998   | 0.992  | 0.995 |
| Signature **réglée** (Snort/Suri)| 1185 |  0 |  1 | 7812 | **1.000** | 0.999  | 1.000 |
| Comportemental (Zeek + Python)   | 1180 |  0 |  6 | 7812 | **1.000** | 0.995  | 0.997 |

### Bonus — Machine Learning (`scripts/05_ml_classifier.py`)

| Modèle                         | Type          | Précision | Rappel | F1    |
|--------------------------------|---------------|----------:|-------:|------:|
| Isolation Forest               | non supervisé |   0.575   | 0.575  | 0.575 |
| Random Forest                  | supervisé     |   0.994   | 0.997  | 0.996 |

## 2. Effet du réglage (étape 5)

La règle **non réglée** marquait *toute* connexion SSH comme brute-force :
elle générait **2 faux positifs** sur les 2 sessions SSH légitimes de la
baseline, et manquait 10 connexions de scan (états `SF` sur ports ouverts).

Après réglage (`detection_filter` : ≥ 5 SSH/10 s, ≥ 30 SYN/5 s), les faux
positifs tombent à **0** tout en conservant le rappel : la précision passe de
0.998 à **1.000**. Pour le détecteur comportemental, les seuils ont été
**calibrés sur la baseline** (max normal ≈ 110 conn/min/hôte, ≈ 4 ports,
≈ 0 SSH) : seuils placés à 300 conn/min, 15 SSH/min, 50 ports/min → aucun
faux positif sur le trafic normal.

## 3. Ce que la signature attrape et que le comportemental rate

Le détecteur comportemental **manque les 6 connexions de l'exploit Metasploit
SMB** (FN = 6). Raison : l'exploit n'est **que 6 connexions** — aucun pic de
volume par minute, donc aucune anomalie de débit. La signature, elle, inspecte
le **contenu** (`content:"IPC$"`) et déclenche dès la première connexion.

➡️ **Signatures = fortes sur les attaques connues à faible volume** (un seul
paquet d'exploit suffit) et sur l'identification précise (nom de la CVE, du
payload).

## 4. Ce que le comportemental attrape et que la signature rate

Dans ce jeu de données « propre », la signature réglée attrape presque tout.
Mais conceptuellement, Zeek + anomalie détecte ce qu'aucune signature ne
couvre :

- **Scan lent / « low and slow »** : un scan étalé pour passer sous les seuils
  de `detection_filter` reste visible comme dérive du nombre de ports/hôtes
  contactés dans le temps.
- **Attaque inconnue (0-day)** : pas de signature existante, mais un
  comportement sortant de la ligne de base (volume, ports, pairs inhabituels)
  est repéré.
- **Exfiltration / C2 chiffré** : le contenu est illisible pour une signature ;
  le ratio octets sortants/entrants et la régularité des connexions (beaconing)
  trahissent l'activité dans `conn.log`.

## 5. Où un détecteur « à la Darktrace » (apprentissage) ajoute de la valeur

| Critère                     | Signatures (Snort/Suricata) | Comportemental simple (Zeek+seuils) | Apprentissage (Darktrace / ML) |
|-----------------------------|-----------------------------|-------------------------------------|--------------------------------|
| Attaques connues            | Excellent                   | Moyen                               | Bon                            |
| Attaques inconnues / 0-day  | Nul (pas de règle)          | Partiel (si anomalie de débit)      | **Fort** (modèle du « normal ») |
| Faux positifs               | Faibles si bien réglé       | Dépend des seuils fixes             | **Adaptatifs** (ré-apprentissage) |
| Réglage manuel              | Lourd (écrire les règles)   | Moyen (choisir les seuils)          | **Faible** (auto-apprentissage) |
| Explicabilité               | **Excellente** (SID + msg)  | Bonne                               | Faible (boîte noire)           |

Notre **Isolation Forest** (non supervisé, P=R≈0.58) illustre la limite : sans
étiquettes, il sépare mal attaques et pics de trafic normal — un vrai moteur
Darktrace affine ce modèle en continu par hôte/par pair. Le **Random Forest**
(supervisé, F1≈0.996) montre au contraire la puissance d'un modèle entraîné,
au prix de données étiquetées. Les features les plus discriminantes :
`resp_bytes`, `orig_bytes`, `syn_only`, `resp_pkts` — cohérent avec des scans
(peu d'octets, SYN seuls) et du brute-force (connexions SSH courtes et
répétitives).

## 6. Conclusion

- **Signatures** et **comportemental** sont **complémentaires**, pas
  concurrents : l'un attrape le connu précis à faible volume, l'autre le
  déviant et l'inconnu.
- Le **réglage** est décisif : il fait passer la précision de 0.998 à 1.000 en
  éliminant les faux positifs de la baseline.
- Une couche **apprentissage** (Darktrace-style) réduit le réglage manuel et
  couvre l'inconnu, mais exige des données et sacrifie l'explicabilité.
- **Architecture recommandée** = Security Onion : Suricata (signatures) +
  Zeek (comportement) + couche ML/SIEM pour la corrélation.
