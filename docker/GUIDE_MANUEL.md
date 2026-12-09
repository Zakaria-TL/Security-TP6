# TP6 — Guide d'exécution MANUELLE (vous pilotez, comme au TP5)

L'environnement Docker est **déjà construit et démarré** (3 conteneurs sur le
réseau isolé `172.30.0.0/24`). Vous exécutez chaque opération vous-même et
observez le résultat. Toutes les commandes se lancent **depuis le dossier
`docker/`**.

> Adresses : attaquant **172.30.0.10** · victime **172.30.0.20** · monitor
> (partage la pile réseau de la victime → voit tout son trafic).

---

## 🖥️ Mode INTERACTIF (voir les choses en direct, comme au TP5)

Pour « entrer » dans la machine attaquante et voir chaque outil s'exécuter
devant vous, ouvrez **deux terminaux** (deux onglets) :

**Terminal 1 — observer le trafic EN DIRECT (sur le monitor)**
```bash
docker compose exec monitor tcpdump -i eth0 -n --print -w /capture/attack.pcap
```
Les paquets défilent à l'écran ET sont enregistrés. `Ctrl+C` pour arrêter.

**Terminal 2 — travailler DANS la machine attaquante (shell interactif)**
```bash
docker compose exec attacker bash
```
Votre invite devient `root@attacker:/work#`. Vous êtes « dans » l'attaquant.
Lancez alors les commandes et voyez tout en direct :
```bash
nmap -sS -sV -T4 -p 1-1024 172.30.0.20
hydra -L wordlists/users.txt -P wordlists/passwords.txt -t 4 ssh://172.30.0.20
ssh user@172.30.0.20            # connexion SSH réelle (mot de passe : password)
smbclient -L //172.30.0.20 -N
exit                            # quitter le shell de l'attaquant
```

> C'est l'équivalent exact du TP5 : un shell d'attaquant d'où vous pilotez tout,
> pendant que le monitor capture. Les commandes `-d` (arrière-plan) servent
> seulement quand vous NE voulez PAS regarder.

---

## Étape 0 — Démarrer / vérifier l'environnement

```bash
docker compose up -d
docker ps --filter name=tp6
docker compose exec attacker ping -c 2 172.30.0.20
```
Vous devez voir 3 conteneurs `Up` et le ping qui répond.

---

## Étape 1 — Baseline : capturer 15-20 min de trafic NORMAL

**1a. Démarrer la capture** (en arrière-plan sur le monitor) :
```bash
docker compose exec -d monitor sh -c "tcpdump -i eth0 -U -w /capture/baseline.pcap"
```

**1b. Générer du trafic normal** depuis l'attaquant (web + ping + SSH légitime) :
```bash
docker compose exec attacker bash -lc "for i in 1 2 3 4 5 6 7 8 9 10; do curl -s http://172.30.0.20/ >/dev/null; done; ping -c 10 172.30.0.20; sshpass -p password ssh -o StrictHostKeyChecking=no user@172.30.0.20 'uptime; ls; exit'"
```

**1c. Arrêter la capture** :
```bash
docker compose exec monitor pkill -INT tcpdump
```

**1d. Observer un conn.log normal** :
```bash
docker compose exec monitor bash -lc "mkdir -p /capture/out/baseline/zeek && cd /capture/out/baseline/zeek && /usr/local/zeek/bin/zeek -C -r /capture/baseline.pcap && /usr/local/zeek/bin/zeek-cut id.orig_h id.resp_h id.resp_p service conn_state < conn.log | head"
```

---

## Étape 2 — Lancer les attaques (et les capturer)

**2a. Démarrer la capture d'attaque** :
```bash
docker compose exec -d monitor sh -c "tcpdump -i eth0 -U -w /capture/attack.pcap"
```

**2b.1 Scan de ports Nmap** :
```bash
docker compose exec attacker nmap -sS -T4 -p 1-1024 172.30.0.20
```

**2b.2 Brute-force SSH (Hydra)** — doit trouver `user:password` :
```bash
docker compose exec attacker hydra -L wordlists/users.txt -P wordlists/passwords.txt -t 4 -f ssh://172.30.0.20
```

**2b.3 Recon / exploit SMB (IPC$)** :
```bash
docker compose exec attacker smbclient -L //172.30.0.20 -N
```
```bash
docker compose exec attacker nmap -p445 --script smb-protocols,smb-enum-shares 172.30.0.20
```

**2b.4 (optionnel) Metasploit** :
```bash
docker compose --profile full up -d msf
docker compose exec msf msfconsole -q -x "use auxiliary/scanner/smb/smb_version; set RHOSTS 172.30.0.20; run; exit"
```

**2c. Arrêter la capture** :
```bash
docker compose exec monitor pkill -INT tcpdump
```

---

## Étape 3 — Détection par SIGNATURES (Suricata)

```bash
docker compose exec monitor mkdir -p /capture/out/attack
```
```bash
docker compose exec monitor suricata -r /capture/attack.pcap -S rules/suricata.rules -l /capture/out/attack --set vars.address-groups.HOME_NET="[172.30.0.20/32]" --set vars.address-groups.EXTERNAL_NET="any"
```
**Voir les alertes** :
```bash
docker compose exec monitor cat /capture/out/attack/fast.log
```

---

## Étape 4 — Détection COMPORTEMENTALE (Zeek + Python)

**4a. Générer les logs Zeek de l'attaque** :
```bash
docker compose exec monitor bash -lc "mkdir -p /capture/out/attack/zeek && cd /capture/out/attack/zeek && /usr/local/zeek/bin/zeek -C -r /capture/attack.pcap && ls"
```
**4b. Inspecter conn.log / notice.log / weird.log** :
```bash
docker compose exec monitor bash -lc "cd /capture/out/attack/zeek && /usr/local/zeek/bin/zeek-cut id.orig_h id.resp_h id.resp_p proto conn_state < conn.log | sort | uniq -c | sort -rn | head"
```
**4c. Lancer le détecteur d'anomalie** :
```bash
docker compose exec monitor python3 scripts/04_anomaly_detector.py /capture/out/attack/zeek/conn.log
```

---

## Étape 5 — Réglage + precision / recall

**5a. Étiqueter (attaquant = attaque) et fusionner baseline + attaque** :
```bash
docker compose exec monitor python3 scripts/08_label_from_capture.py /capture/out/baseline/zeek/conn.log /capture/out/attack/zeek/conn.log 172.30.0.10 /capture/out/ground_truth.csv /capture/out/merged_conn.log
```
**5b. Calculer les métriques des détecteurs** :
```bash
docker compose exec monitor python3 scripts/06_compute_precision_recall.py /capture/out/merged_conn.log /capture/out/ground_truth.csv
```

---

## Étape 6 — Bonus : Machine Learning

```bash
docker compose exec monitor python3 scripts/05_ml_classifier.py /capture/out/merged_conn.log /capture/out/ground_truth.csv
```

---

## Ouvrir les captures dans Wireshark (sur l'hôte)
Les fichiers sont sur votre disque :
`Desktop\TP6-Intrusion-Analysis\docker\capture\baseline.pcap` et `attack.pcap`.

## Raccourci : tout traiter d'un coup (au lieu des étapes 3-4)
```bash
docker compose exec monitor bash docker/process_capture.sh attack.pcap attack attack
docker compose exec monitor bash docker/process_capture.sh baseline.pcap baseline normal
```

## Arrêter / nettoyer
```bash
docker compose stop          # met en pause (garde tout)
docker compose --profile full down -v   # supprime conteneurs + réseau
```

## Astuce calibrage (étape 5)
Si le détecteur comportemental génère des faux positifs sur votre baseline,
ajustez les seuils :
```bash
docker compose exec monitor python3 scripts/04_anomaly_detector.py /capture/out/attack/zeek/conn.log --conn-th 300 --ssh-th 15 --port-th 50
```
