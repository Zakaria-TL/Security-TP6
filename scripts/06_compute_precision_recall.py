#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - Étape 5 : precision / recall de chaque détecteur + effet du TUNING.

Compare, par connexion (uid) et contre la vérité terrain :
  A) Signature NON RÉGLÉE  (seuils naïfs -> beaucoup de faux positifs)
  B) Signature RÉGLÉE      (detection_filter : >=5 SSH/10s, >=30 SYN/5s, SMB)
     => émule fidèlement ce que Snort 3 / Suricata déclenchent sur le pcap.
  C) Comportemental        (04_anomaly_detector : connexions/SSH/ports par minute)

Écrit results/precision_recall.csv (table du rapport).

Usage : python 06_compute_precision_recall.py sample-data/conn.log sample-data/ground_truth.csv
"""
import sys
import csv
from collections import defaultdict

sys.path.insert(0, "scripts")
from importlib import import_module


def parse_zeek_conn(path):
    fields, recs = None, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]; continue
            if line.startswith("#") or not line.strip() or fields is None:
                continue
            p = line.split("\t")
            if len(p) == len(fields):
                recs.append(dict(zip(fields, p)))
    return recs


def metrics(flagged, truth):
    tp = fp = fn = tn = 0
    for uid, lab in truth.items():
        pos = uid in flagged
        if lab == "attack" and pos:   tp += 1
        elif lab == "attack":         fn += 1
        elif pos:                     fp += 1
        else:                         tn += 1
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec  = tp / (tp + fn) if tp + fn else 0.0
    f1   = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=prec, recall=rec, f1=f1)


# ---- A) Signature NON RÉGLÉE : toute conn SSH = brute force,
#         toute conn vers port "rare" (<1024) = scan. Naïf -> FP.
def sig_untuned(recs):
    flagged = set()
    for r in recs:
        if r["id.resp_p"] == "22":
            flagged.add(r["uid"])                       # flag TOUTES les SSH
        if r["proto"] == "tcp" and int(r["id.resp_p"] or 0) < 1024 \
           and r["conn_state"] in ("S0", "REJ"):
            flagged.add(r["uid"])
    return flagged


# ---- B) Signature RÉGLÉE : detection_filter identiques aux règles Snort ----
def sig_tuned(recs):
    flagged = set()
    # scan : >=30 SYN(S0/REJ) en 5s depuis une source
    syn = defaultdict(list)       # src -> [(ts, uid)]
    ssh = defaultdict(list)       # src -> [(ts, uid)] vers port 22
    for r in recs:
        ts = float(r["ts"]); src = r["id.orig_h"]; uid = r["uid"]
        if r["proto"] == "tcp" and r["conn_state"] in ("S0", "REJ", "SF") \
           and r["id.resp_p"] != "22":
            syn[src].append((ts, uid))
        if r["id.resp_p"] == "22" and r["proto"] == "tcp":
            ssh[src].append((ts, uid))

    def sliding(events, count, window):
        hits = set()
        events.sort()
        for i in range(len(events)):
            j = i
            while j < len(events) and events[j][0] - events[i][0] <= window:
                j += 1
            if j - i >= count:
                for k in range(i, j):
                    hits.add(events[k][1])
        return hits

    for src, ev in syn.items():
        flagged |= sliding(ev, 30, 5)       # port scan
    for src, ev in ssh.items():
        flagged |= sliding(ev, 5, 10)       # SSH brute force
    # SMB exploit : accès 445/139 depuis l'extérieur du /24 de confiance
    for r in recs:
        if r["id.resp_p"] in ("445", "139") and r["id.orig_h"] == "192.168.56.10":
            flagged.add(r["uid"])
    return flagged


def behavioral(recs, conn_th=300, ssh_th=15, port_th=50):
    det = import_module("04_anomaly_detector")
    _, flagged = det.analyze(recs, conn_th, ssh_th, port_th)
    return flagged


def main():
    conn = sys.argv[1] if len(sys.argv) > 1 else "sample-data/conn.log"
    gt   = sys.argv[2] if len(sys.argv) > 2 else "sample-data/ground_truth.csv"
    recs = parse_zeek_conn(conn)
    truth = {}
    with open(gt, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            truth[row["uid"]] = row["label"]

    results = {
        "Signature NON reglee":  metrics(sig_untuned(recs), truth),
        "Signature REGLEE (Snort)": metrics(sig_tuned(recs), truth),
        "Comportemental (Zeek+Py)": metrics(behavioral(recs), truth),
    }

    hdr = f"{'Detecteur':28s} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} " \
          f"{'Prec.':>7} {'Recall':>7} {'F1':>6}"
    print("=" * len(hdr)); print(hdr); print("=" * len(hdr))
    for name, m in results.items():
        print(f"{name:28s} {m['TP']:>4} {m['FP']:>4} {m['FN']:>4} {m['TN']:>4} "
              f"{m['precision']:>7.3f} {m['recall']:>7.3f} {m['f1']:>6.3f}")

    with open("results/precision_recall.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["detector", "TP", "FP", "FN", "TN", "precision", "recall", "f1"])
        for name, m in results.items():
            w.writerow([name, m["TP"], m["FP"], m["FN"], m["TN"],
                        f"{m['precision']:.3f}", f"{m['recall']:.3f}", f"{m['f1']:.3f}"])
    print("\n[=] results/precision_recall.csv ecrit")


if __name__ == "__main__":
    main()
