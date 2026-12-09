# TP6 — Intrusion analysis (détection d'intrusion : signatures vs comportement)

Détection d'attaques réelles capturées dans un labo isolé, par **détection à
signatures** (Snort 3 / Suricata) et **détection comportementale** (Zeek +
script d'anomalie Python), puis **réglage** des règles et **comparaison** des
deux approches. Bonus : classifieurs **Machine Learning** (Isolation Forest +
Random Forest) sur les logs Zeek.

> Darktrace (IA commerciale) est remplacé ici par **Zeek + un script d'anomalie**
> pour la partie comportementale.

## Arborescence

```
TP6-Intrusion-Analysis/
├── index.html                 # Page de présentation (ouvrir dans un navigateur)
├── style.css  /  script.js
├── README.md
├── docker/                    # 🐳 labo réel en conteneurs (voir docker/README.md)
│   ├── docker-compose.yml
│   ├── run_lab.sh  /  process_capture.sh
│   ├── victim/  attacker/  monitor/   # Dockerfiles
│   └── capture/               # pcap + sorties Zeek/Suricata générés
├── scripts/
│   ├── 00_generate_sample_logs.py   # génère un conn.log Zeek réaliste + vérité terrain
│   ├── 01_capture_baseline.sh       # étape 1 : capture 15-20 min trafic normal
│   ├── 02_generate_attacks.sh       # étape 2 : Nmap + Hydra + Metasploit
│   ├── 03_capture_attack.sh         # capture du trafic d'attaque
│   ├── 04_anomaly_detector.py       # étape 4 : détection comportementale (stand-in Darktrace)
│   ├── 05_ml_classifier.py          # BONUS : Isolation Forest + Random Forest
│   ├── 06_compute_precision_recall.py  # étape 5 : precision/recall + tuning
│   ├── 07_build_report_pdf.py       # génère le rapport PDF
│   └── 08_label_from_capture.py     # étiquette une capture Docker réelle
├── rules/
│   ├── local.rules                  # règles Snort 3
│   └── suricata.rules               # équivalent Suricata
├── sample-data/
│   ├── conn.log                     # log Zeek généré (format réel)
│   ├── notice.log  /  weird.log     # exemples d'événements Zeek
│   └── ground_truth.csv             # étiquettes normal/attack (évaluation)
└── results/
    ├── snort_alerts.txt             # extrait d'alertes Snort
    ├── behavioral_flagged.csv       # uid signalés par le détecteur comportemental
    ├── precision_recall.csv         # tableau de métriques
    ├── ml_results.csv               # métriques ML
    └── comparison.md                # rapport de comparaison (livrable principal)
```

## 🐳 Option A — Labo réel avec Docker (recommandé)

Trois conteneurs isolés (attaquant / victime / monitoring) exécutent de
**vraies attaques** capturées en direct, puis détectées par Zeek + Suricata.
Aucune machine virtuelle requise.

```bash
cd docker
bash run_lab.sh all      # build -> baseline -> attaques -> analyse
```

Détails, schéma et étapes : **`docker/README.md`**. Sorties (pcap, logs Zeek,
alertes Suricata, métriques) dans `docker/capture/out/`.

## Option B — Reproduire les résultats SANS Docker ni VM (démonstration)

```bash
python scripts/00_generate_sample_logs.py                 # crée conn.log + ground_truth
python scripts/04_anomaly_detector.py sample-data/conn.log --out results/behavioral_flagged.csv
python scripts/06_compute_precision_recall.py sample-data/conn.log sample-data/ground_truth.csv
pip install scikit-learn numpy
python scripts/05_ml_classifier.py sample-data/conn.log sample-data/ground_truth.csv
```

## Dérouler le vrai TP (avec VMs : attaquant / victime / monitoring)

1. **Baseline** : `IFACE=eth0 bash scripts/01_capture_baseline.sh` pendant que
   la VM cliente navigue, ping, SSH → `baseline.pcap` + logs Zeek.
2. **Attaques** : `bash scripts/03_capture_attack.sh` (monitoring) puis
   `VICTIM=192.168.56.20 bash scripts/02_generate_attacks.sh` (attaquant).
3. **Signatures** : `snort -c snort.lua -r attack/attack.pcap -A alert_fast -l results`
   ou `suricata -r attack/attack.pcap -S rules/suricata.rules -l results`.
4. **Comportement** : `zeek -r attack/attack.pcap` puis
   `python scripts/04_anomaly_detector.py attack/conn.log`.
5. **Réglage + métriques** : `python scripts/06_compute_precision_recall.py ...`
6. **Comparaison** : voir `results/comparison.md`.

## Résultats obtenus (jeu de données de démonstration)

| Détecteur                        | Précision | Rappel | F1    |
|----------------------------------|----------:|-------:|------:|
| Signature non réglée             |   0.998   | 0.992  | 0.995 |
| Signature réglée (Snort/Suricata)|   1.000   | 0.999  | 1.000 |
| Comportemental (Zeek + Python)   |   1.000   | 0.995  | 0.997 |
| Isolation Forest (ML, non sup.)  |   0.575   | 0.575  | 0.575 |
| Random Forest (ML, supervisé)    |   0.994   | 0.997  | 0.996 |

Détail et discussion : **`results/comparison.md`**.

## Livrables du TP
- Captures baseline/attaque (`.pcap`) + logs Zeek — *générés sur VM ; ici `sample-data/conn.log`*
- Jeu de règles utilisé → `rules/`
- Journaux d'alertes → `results/snort_alerts.txt`, `results/behavioral_flagged.csv`
- Tableau précision/rappel → `results/precision_recall.csv`
- Comparaison écrite → `results/comparison.md`

## ⚠️ Avertissement légal
Nmap, Hydra et Metasploit ne doivent être utilisés que contre **vos propres
machines** dans un **réseau isolé**. Toute utilisation contre des systèmes tiers
sans autorisation écrite est illégale.
