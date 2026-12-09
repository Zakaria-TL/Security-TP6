#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - Étape 4 : Détecteur comportemental (stand-in "Darktrace") en Python pur.

Lit un conn.log Zeek et signale les hôtes dont le COMPORTEMENT est anormal :
  - nombre de connexions par minute trop élevé   (-> scan de ports)
  - nombre de connexions SSH (port 22) par minute (-> brute force)
  - nombre de ports distincts contactés par minute (-> scan vertical)

Pas de dépendance externe : seuils calés sur la baseline (voir --calibrate).

Usage :
  python 04_anomaly_detector.py sample-data/conn.log
  python 04_anomaly_detector.py sample-data/conn.log --conn-th 50 --ssh-th 10 --port-th 40
"""
import sys
import argparse
from collections import defaultdict


def parse_zeek_conn(path):
    """Lit un conn.log Zeek (TSV avec en-tête #fields)."""
    fields = None
    recs = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                continue
            parts = line.split("\t")
            if len(parts) != len(fields):
                continue
            recs.append(dict(zip(fields, parts)))
    return recs


def minute_bucket(ts):
    return int(float(ts) // 60)


def analyze(recs, conn_th, ssh_th, port_th):
    """Agrège par (hôte source, minute) et applique les seuils."""
    conn_pm = defaultdict(int)                 # (host, min) -> nb connexions
    ssh_pm  = defaultdict(int)                 # (host, min) -> nb conn SSH
    ports_pm = defaultdict(set)                # (host, min) -> {ports}
    uids_pm = defaultdict(list)                # (host, min) -> [uid...]

    for r in recs:
        host = r["id.orig_h"]
        m = minute_bucket(r["ts"])
        key = (host, m)
        conn_pm[key] += 1
        ports_pm[key].add(r["id.resp_p"])
        uids_pm[key].append(r["uid"])
        if r["id.resp_p"] == "22" and r["proto"] == "tcp":
            ssh_pm[key] += 1

    flagged_uids = set()
    alerts = []
    for key in conn_pm:
        host, m = key
        c = conn_pm[key]
        s = ssh_pm.get(key, 0)
        p = len(ports_pm[key])
        reasons = []
        if c > conn_th:
            reasons.append(f"connexions/min={c} (>{conn_th})")
        if s > ssh_th:
            reasons.append(f"SSH/min={s} (>{ssh_th})  [brute-force probable]")
        if p > port_th:
            reasons.append(f"ports distincts/min={p} (>{port_th})  [scan probable]")
        if reasons:
            alerts.append((host, m, reasons))
            flagged_uids.update(uids_pm[key])   # toutes les conns de cette minute

    return alerts, flagged_uids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("conn_log")
    # Seuils CALIBRÉS sur la baseline (étape 5) : placés au-dessus du
    # maximum observé en trafic normal (~110 conn/min/hote, ~4 ports, ~0 SSH)
    # et en dessous des valeurs d'attaque (scan=1000, brute=180 SSH/min).
    ap.add_argument("--conn-th", type=int, default=300,
                    help="seuil connexions/min (defaut 300)")
    ap.add_argument("--ssh-th", type=int, default=15,
                    help="seuil connexions SSH/min (defaut 15)")
    ap.add_argument("--port-th", type=int, default=50,
                    help="seuil ports distincts/min (defaut 50)")
    ap.add_argument("--out", default=None, help="ecrire les uid signales dans un CSV")
    args = ap.parse_args()

    recs = parse_zeek_conn(args.conn_log)
    alerts, flagged = analyze(recs, args.conn_th, args.ssh_th, args.port_th)

    print("=" * 70)
    print(f"TP6 - Detection comportementale : {len(recs)} connexions analysees")
    print(f"Seuils : conn/min>{args.conn_th}  ssh/min>{args.ssh_th}  ports/min>{args.port_th}")
    print("=" * 70)
    if not alerts:
        print("Aucune anomalie detectee.")
    for host, m, reasons in sorted(alerts):
        print(f"[ANOMALIE] hote={host}  minute={m}")
        for r in reasons:
            print(f"           - {r}")
    print(f"\n[=] {len(flagged)} connexions marquees comme suspectes.")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write("uid\n")
            for u in sorted(flagged):
                f.write(u + "\n")
        print(f"[=] uid suspects ecrits -> {args.out}")


if __name__ == "__main__":
    main()
