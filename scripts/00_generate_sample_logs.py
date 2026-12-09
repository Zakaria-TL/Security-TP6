#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - Générateur de logs Zeek conn.log TRÈS RÉALISTES (baseline + attaques).

Dans le vrai TP, conn.log est produit par Zeek à partir du trafic capturé.
Ici on génère un conn.log synthétique mais fidèle au format Zeek (TSV),
étiqueté (colonne 'label' ajoutée en commentaire séparé) pour permettre de
calculer precision/recall de façon reproductible SANS VM.

Sortie : sample-data/conn.log  (format Zeek réel)
         sample-data/ground_truth.csv  (vérité terrain : uid -> normal/attack)

Scénario (réseau 192.168.56.0/24, identique à TP5) :
  - Attaquant : 192.168.56.10
  - Victime   : 192.168.56.20
  - Clients légitimes : 192.168.56.100..105
  - Serveurs internes : 192.168.56.20 (web+ssh+smb), 8.8.8.8 (DNS ext)
"""
import random
import csv

random.seed(42)  # reproductible

ATTACKER = "192.168.56.10"
VICTIM   = "192.168.56.20"
CLIENTS  = [f"192.168.56.{i}" for i in range(100, 106)]
EXT_WEB  = ["93.184.216.34", "142.250.185.78", "151.101.1.140"]  # sites web
DNS      = "8.8.8.8"

rows = []          # chaque row = dict de champs Zeek
truth = []         # (uid, label)
_uid = [0]
def uid():
    _uid[0] += 1
    return f"C{_uid[0]:07d}zeek"

def add(ts, orig, resp, rport, proto, service, dur, ob, rb, state,
        orig_pkts, resp_pkts, label):
    u = uid()
    rows.append({
        "ts": f"{ts:.6f}", "uid": u,
        "id.orig_h": orig, "id.orig_p": random.randint(32768, 60999),
        "id.resp_h": resp, "id.resp_p": rport,
        "proto": proto, "service": service,
        "duration": f"{dur:.6f}" if dur is not None else "-",
        "orig_bytes": ob if ob is not None else "-",
        "resp_bytes": rb if rb is not None else "-",
        "conn_state": state,
        "orig_pkts": orig_pkts, "resp_pkts": resp_pkts,
    })
    truth.append((u, label))

# =====================================================================
# PHASE 1 : BASELINE (15 min de trafic normal) ts = 0 .. 900
# =====================================================================
t = 0.0
# Navigation web normale : connexions HTTPS établies, volumes variés
# (15 min de navigation active de 6 clients -> trafic normal MAJORITAIRE,
#  comme dans la réalité : les attaques restent une minorité des connexions)
for _ in range(5200):
    c = random.choice(CLIENTS)
    dst = random.choice(EXT_WEB)
    t += random.uniform(0.02, 0.18)
    add(t, c, dst, 443, "tcp", "ssl",
        dur=random.uniform(0.3, 8.0),
        ob=random.randint(400, 3000), rb=random.randint(1500, 90000),
        state="SF", orig_pkts=random.randint(6, 40), resp_pkts=random.randint(8, 70),
        label="normal")
# Requêtes DNS normales
for _ in range(2600):
    c = random.choice(CLIENTS)
    t += random.uniform(0.02, 0.15)
    add(t, c, DNS, 53, "udp", "dns",
        dur=random.uniform(0.001, 0.05),
        ob=random.randint(30, 90), rb=random.randint(60, 300),
        state="SF", orig_pkts=1, resp_pkts=1, label="normal")
# Quelques pings (ICMP)
for _ in range(10):
    c = random.choice(CLIENTS)
    t += random.uniform(1, 5)
    add(t, c, VICTIM, 0, "icmp", "-",
        dur=random.uniform(0.0, 0.01), ob=64, rb=64,
        state="OTH", orig_pkts=1, resp_pkts=1, label="normal")
# Une session SSH légitime (longue, peu de connexions)
for _ in range(2):
    c = CLIENTS[0]
    t += random.uniform(5, 20)
    add(t, c, VICTIM, 22, "tcp", "ssh",
        dur=random.uniform(60, 300),
        ob=random.randint(2000, 9000), rb=random.randint(3000, 15000),
        state="SF", orig_pkts=random.randint(40, 200), resp_pkts=random.randint(40, 200),
        label="normal")

# =====================================================================
# PHASE 2 : ATTAQUES  ts = 900 .. ~1300
# =====================================================================

# --- 2.1 Nmap SYN scan : 1 source -> 1000 ports, connexions REJ/S0 courtes ---
t = 900.0
for port in range(1, 1001):
    t += random.uniform(0.001, 0.01)
    openp = port in (22, 80, 139, 443, 445)
    add(t, ATTACKER, VICTIM, port, "tcp", "-",
        dur=random.uniform(0.0, 0.003),
        ob=0, rb=0 if not openp else random.randint(0, 40),
        state="SF" if openp else random.choice(["S0", "REJ"]),
        orig_pkts=1, resp_pkts=0 if not openp else 1, label="attack")

# --- 2.2 Hydra SSH brute force : rafale de connexions port 22 ---------------
t = 1150.0
for _ in range(180):               # 180 tentatives
    t += random.uniform(0.02, 0.15)
    add(t, ATTACKER, VICTIM, 22, "tcp", "ssh",
        dur=random.uniform(0.1, 0.6),
        ob=random.randint(1200, 2600), rb=random.randint(1200, 2600),
        state="SF",                # TCP établi mais auth échoue (vu via ssh.log)
        orig_pkts=random.randint(10, 22), resp_pkts=random.randint(10, 22),
        label="attack")

# --- 2.3 Exploit Metasploit : connexions SMB/139/445 + shell -----------------
t = 1280.0
for p in [445, 445, 139, 445, 139, 445]:
    t += random.uniform(0.5, 2.0)
    add(t, ATTACKER, VICTIM, p, "tcp", "smb" if p == 445 else "-",
        dur=random.uniform(0.5, 4.0),
        ob=random.randint(500, 4000), rb=random.randint(500, 6000),
        state="SF", orig_pkts=random.randint(8, 30), resp_pkts=random.randint(8, 30),
        label="attack")

# =====================================================================
# Écriture conn.log au FORMAT ZEEK (TSV avec en-têtes #)
# =====================================================================
fields = ["ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p",
          "proto","service","duration","orig_bytes","resp_bytes",
          "conn_state","orig_pkts","resp_pkts"]
types  = ["time","string","addr","port","addr","port","enum","string",
          "interval","count","count","string","count","count"]

rows.sort(key=lambda r: float(r["ts"]))
with open("sample-data/conn.log", "w", newline="") as f:
    f.write("#separator \\x09\n")
    f.write("#set_separator\t,\n")
    f.write("#empty_field\t(empty)\n")
    f.write("#unset_field\t-\n")
    f.write("#path\tconn\n")
    f.write("#fields\t" + "\t".join(fields) + "\n")
    f.write("#types\t" + "\t".join(types) + "\n")
    for r in rows:
        f.write("\t".join(str(r[k]) for k in fields) + "\n")
    f.write("#close\t" + "generated by TP6\n")

with open("sample-data/ground_truth.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["uid", "label"])
    w.writerows(truth)

n_norm = sum(1 for _, l in truth if l == "normal")
n_atk  = sum(1 for _, l in truth if l == "attack")
print(f"[+] conn.log genere : {len(rows)} connexions "
      f"({n_norm} normal / {n_atk} attack)")
print("[+] ground_truth.csv genere")
