# TP6 — Toutes les commandes, dans l'ordre (du début à la fin)

> ⚠️ Toutes les commandes se lancent **depuis le dossier `docker/`**.
> Adresses : attaquant `172.30.0.10` · victime `172.30.0.20`.

## 0. Préparation
```powershell
# Ouvrir Docker Desktop, puis dans le terminal :
cd C:\Users\AMCS\Desktop\TP6-Intrusion-Analysis\docker
docker compose up -d victim attacker monitor
docker ps --filter name=tp6
```

## 1. Baseline — capturer le trafic NORMAL
```powershell
# 1a. démarrer la capture (en arrière-plan)
docker compose exec -d monitor sh -c "tcpdump -i eth0 -U -w /capture/baseline.pcap"
# 1b. générer du trafic normal (web + ping + SSH légitime)
docker compose exec attacker bash -lc "for i in 1 2 3 4 5 6 7 8 9 10; do curl -s http://172.30.0.20/ >/dev/null; done; ping -c 10 172.30.0.20; sshpass -p password ssh -o StrictHostKeyChecking=no user@172.30.0.20 'uptime; ls; exit'"
# 1c. arrêter la capture
docker compose exec monitor pkill -INT tcpdump
```

## 2. Attaques — capturer le trafic d'ATTAQUE
```powershell
# 2a. démarrer la capture
docker compose exec -d monitor sh -c "tcpdump -i eth0 -U -w /capture/attack.pcap"
# 2b.1 scan de ports Nmap
docker compose exec attacker nmap -sS -sV -T4 -p 1-1024 172.30.0.20
# 2b.2 brute-force SSH (Hydra) -> trouve user:password
docker compose exec attacker hydra -L wordlists/users.txt -P wordlists/passwords.txt -t 4 ssh://172.30.0.20
# 2b.3 recon / exploit SMB
docker compose exec attacker smbclient -L //172.30.0.20 -N
docker compose exec attacker nmap -p445 --script smb-protocols,smb-enum-shares 172.30.0.20
# 2c. arrêter la capture
docker compose exec monitor pkill -INT tcpdump
```

## 3. Analyse — Zeek + Suricata + détecteur comportemental
```powershell
docker compose exec monitor bash docker/process_capture.sh attack.pcap attack attack
docker compose exec monitor bash docker/process_capture.sh baseline.pcap baseline normal
```

## 4. Precision / Recall
```powershell
# 4a. étiqueter (attaquant = attaque) et fusionner
docker compose exec monitor python3 scripts/08_label_from_capture.py /capture/out/baseline/zeek/conn.log /capture/out/attack/zeek/conn.log 172.30.0.10 /capture/out/ground_truth.csv /capture/out/merged_conn.log
# 4b. métriques
docker compose exec monitor python3 scripts/06_compute_precision_recall.py /capture/out/merged_conn.log /capture/out/ground_truth.csv
```

## 5. Bonus — Machine Learning
```powershell
docker compose exec monitor python3 scripts/05_ml_classifier.py /capture/out/merged_conn.log /capture/out/ground_truth.csv
```

## 6. Voir les captures dans Wireshark (sur l'hôte)
```powershell
& "C:\Program Files\Wireshark\Wireshark.exe" "C:\Users\AMCS\Desktop\TP6-Intrusion-Analysis\docker\capture\attack.pcap"
```
Filtres utiles : `tcp.flags.syn==1 && tcp.flags.ack==0` (scan) ·
`tcp.flags.syn==1 && tcp.flags.ack==1` (ports ouverts) · `tcp.port==22` (SSH) ·
`tcp.port==445 or tcp.port==139` (SMB).

## 7. Voir les alertes Suricata (signatures)
```powershell
docker compose exec monitor cat /capture/out/attack/fast.log
```

## 8. Arrêter / nettoyer
```powershell
docker compose stop                       # met en pause
docker compose --profile full down -v     # supprime tout (conteneurs + réseau)
```
