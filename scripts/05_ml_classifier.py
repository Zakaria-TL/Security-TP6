#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - BONUS : Classifieur Machine Learning sur les logs de connexion Zeek.

Deux modèles comparés au détecteur à règles :
  1) Isolation Forest  -> NON supervisé (anomaly detection "à la Darktrace")
  2) Random Forest     -> supervisé (entraîné sur une partie étiquetée)

Features extraites par connexion (depuis conn.log) :
  duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, resp_port,
  is_syn_only (conn_state S0/REJ), bytes_ratio, is_ssh, is_smb

Dépendances : scikit-learn, numpy  (pip install scikit-learn numpy)
Si scikit-learn est absent, le script l'indique et s'arrête proprement.

Usage :
  python 05_ml_classifier.py sample-data/conn.log sample-data/ground_truth.csv
"""
import sys
import csv

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
except ImportError:
    print("[!] scikit-learn/numpy manquants. Installez :  pip install scikit-learn numpy")
    sys.exit(1)


def parse_zeek_conn(path):
    fields, recs = None, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]; continue
            if line.startswith("#") or not line.strip() or fields is None:
                continue
            parts = line.split("\t")
            if len(parts) == len(fields):
                recs.append(dict(zip(fields, parts)))
    return recs


def num(v, d=0.0):
    try:
        return float(v)
    except (ValueError, TypeError):
        return d


def featurize(r):
    dur = num(r.get("duration"))
    ob = num(r.get("orig_bytes"))
    rb = num(r.get("resp_bytes"))
    op = num(r.get("orig_pkts"))
    rp = num(r.get("resp_pkts"))
    port = num(r.get("id.resp_p"))
    state = r.get("conn_state", "")
    syn_only = 1.0 if state in ("S0", "REJ", "RSTR", "RSTO") else 0.0
    ratio = (ob + 1) / (rb + 1)
    is_ssh = 1.0 if r.get("id.resp_p") == "22" else 0.0
    is_smb = 1.0 if r.get("id.resp_p") in ("445", "139") else 0.0
    return [dur, ob, rb, op, rp, port, syn_only, ratio, is_ssh, is_smb]


FEATURE_NAMES = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
                 "resp_port", "syn_only", "bytes_ratio", "is_ssh", "is_smb"]


def main():
    if len(sys.argv) < 3:
        print("usage: 05_ml_classifier.py conn.log ground_truth.csv"); sys.exit(1)
    recs = parse_zeek_conn(sys.argv[1])
    truth = {}
    with open(sys.argv[2], encoding="utf-8") as f:
        for row in csv.DictReader(f):
            truth[row["uid"]] = 1 if row["label"] == "attack" else 0

    X, y = [], []
    for r in recs:
        if r["uid"] in truth:
            X.append(featurize(r)); y.append(truth[r["uid"]])
    X = np.array(X); y = np.array(y)
    print(f"[*] {len(X)} connexions, {int(y.sum())} attaques, {len(y)-int(y.sum())} normales\n")

    # ---------- 1) Isolation Forest (non supervisé) -------------------------
    # contamination ~ proportion d'anomalies attendue
    contamination = min(0.4, max(0.05, y.mean()))
    iso = IsolationForest(n_estimators=200, contamination=contamination,
                          random_state=42)
    iso.fit(X)
    pred_iso = np.where(iso.predict(X) == -1, 1, 0)   # -1 = anomalie -> attaque
    print("=== Isolation Forest (non supervisé) ===")
    print(f"  precision={precision_score(y, pred_iso):.3f}  "
          f"recall={recall_score(y, pred_iso):.3f}  "
          f"f1={f1_score(y, pred_iso):.3f}")
    print(f"  confusion [[TN FP][FN TP]] =\n{confusion_matrix(y, pred_iso)}\n")

    # ---------- 2) Random Forest (supervisé) --------------------------------
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3,
                                           random_state=42, stratify=y)
    rf = RandomForestClassifier(n_estimators=200, random_state=42)
    rf.fit(Xtr, ytr)
    pred_rf = rf.predict(Xte)
    print("=== Random Forest (supervisé, test 30%) ===")
    print(f"  precision={precision_score(yte, pred_rf):.3f}  "
          f"recall={recall_score(yte, pred_rf):.3f}  "
          f"f1={f1_score(yte, pred_rf):.3f}")
    print(f"  confusion [[TN FP][FN TP]] =\n{confusion_matrix(yte, pred_rf)}")
    imp = sorted(zip(FEATURE_NAMES, rf.feature_importances_),
                 key=lambda x: -x[1])
    print("  importance des features :")
    for name, val in imp[:6]:
        print(f"    {name:12s} {val:.3f}")

    # ---------- Résumé pour le tableau ------------------------------------
    with open("results/ml_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["detector", "precision", "recall", "f1"])
        w.writerow(["IsolationForest",
                    f"{precision_score(y, pred_iso):.3f}",
                    f"{recall_score(y, pred_iso):.3f}",
                    f"{f1_score(y, pred_iso):.3f}"])
        w.writerow(["RandomForest",
                    f"{precision_score(yte, pred_rf):.3f}",
                    f"{recall_score(yte, pred_rf):.3f}",
                    f"{f1_score(yte, pred_rf):.3f}"])
    print("\n[=] results/ml_results.csv ecrit")


if __name__ == "__main__":
    main()
