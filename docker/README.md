# TP6 — Mini-labo de détection d'intrusion avec Docker

Trois conteneurs sur un **réseau isolé** reproduisent le labo du TP (attaquant /
victime / monitoring) sans machines virtuelles.

```
                 réseau bridge ISOLÉ  tp6net  172.30.0.0/24  (internal: pas d'Internet)
   ┌────────────────┐        ┌────────────────┐        ┌───────────────────────────┐
   │   attacker     │        │     victim     │        │          monitor          │
   │ 172.30.0.10    │──────▶ │ 172.30.0.20    │◀══════ │ partage la pile réseau de │
   │ Nmap·Hydra·SMB │        │ SSH·HTTP·SMB   │        │ la victime (= port SPAN)  │
   └────────────────┘        └────────────────┘        │ tcpdump·Zeek·Suricata·py  │
                                                        └───────────────────────────┘
```

**Astuce clé :** le conteneur `monitor` utilise
`network_mode: "service:victim"`, il partage donc l'espace réseau de la victime
et **voit tout son trafic** — l'équivalent conteneur d'un port miroir / SPAN ou
du mode promiscuous demandé par le TP.

## Prérequis
- Docker + Docker Compose v2 (Docker Desktop sur Windows/Mac, ou Docker Engine sur Linux).

## Déroulé en une commande

```bash
cd docker
bash run_lab.sh all
```

Enchaîne : **build** des images → **baseline** (trafic normal capturé) →
**attaques** (Nmap + Hydra + SMB, capturées) → **analyse** (Zeek + Suricata +
détecteur comportemental + precision/recall).

### Ou étape par étape
```bash
bash run_lab.sh up        # construit et démarre les 3 conteneurs
bash run_lab.sh baseline  # capture 45 s de trafic normal   (BASE_T=900 pour 15 min)
bash run_lab.sh attack    # lance et capture les 3 attaques
bash run_lab.sh analyze   # Zeek + Suricata + détecteurs + métriques
bash run_lab.sh down      # arrête tout et supprime le réseau
```

### Metasploit (optionnel)
```bash
docker compose --profile full up -d msf    # démarre le conteneur Metasploit
# run_lab.sh attack l'utilisera automatiquement s'il est présent
```

## Sorties produites

```
docker/capture/
├── baseline.pcap              # capture Wireshark du trafic normal
├── attack.pcap                # capture du trafic d'attaque
└── out/
    ├── baseline/  attack/     # par capture :
    │   ├── zeek/conn.log, notice.log, weird.log, ssh.log ...
    │   ├── fast.log           # alertes Suricata (signatures)
    │   └── behavioral_flagged.csv
    ├── ground_truth.csv       # étiquettes auto (attaquant = attack)
    └── merged_conn.log        # base + attaque fusionnées pour les métriques
```

Les `.pcap` s'ouvrent dans **Wireshark** ; `conn.log` avec `zeek-cut`.

## Correspondance avec les étapes du TP

| Étape TP | Réalisé par |
|----------|-------------|
| 1. Baseline (Wireshark + Zeek) | `run_lab.sh baseline` → `baseline.pcap` + `out/baseline/zeek/` |
| 2. Attaques (Nmap/Hydra/MSF)   | `run_lab.sh attack` (conteneur attacker) |
| 3. Signatures (Snort/Suricata) | Suricata dans `process_capture.sh` (`rules/suricata.rules`) |
| 4. Comportement (Zeek + script)| Zeek + `scripts/04_anomaly_detector.py` |
| 5. Réglage + precision/recall  | `scripts/08_label_from_capture.py` + `06_compute_precision_recall.py` |
| 6. Comparaison                 | `results/comparison.md` |
| Bonus ML                       | `scripts/05_ml_classifier.py` (sur `merged_conn.log`) |

## Compte cible du brute-force
La victime crée volontairement `user:password` (présents dans `wordlists/`) pour
que **Hydra réussisse** — uniquement dans ce labo isolé.

## ⚠️ Avertissement
Labo **isolé** (`internal: true`, aucune sortie Internet). N'utilisez Nmap /
Hydra / Metasploit que contre **ces conteneurs**. Toute cible tierce sans
autorisation est illégale.
