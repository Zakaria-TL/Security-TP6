#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - Étiquetage automatique d'une capture RÉELLE (labo Docker).

Sur des captures réelles il n'y a pas de vérité terrain fournie : on l'établit
par construction du labo.
  - Tout le trafic de baseline.pcap  -> normal
  - Dans attack.pcap : une connexion est "attack" si l'IP ATTAQUANT est
    impliquée (origine ou destination), sinon "normal".

Fusionne les deux conn.log en un seul (uid rendus uniques) et écrit la
vérité terrain, prêts pour 06_compute_precision_recall.py.

Usage :
  python3 08_label_from_capture.py <baseline_conn.log> <attack_conn.log> \
          <ip_attaquant> <ground_truth.csv> <merged_conn.log>
"""
import sys


def read_lines(path):
    header, fields, data = [], None, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            if line.startswith("#"):
                header.append(line); continue
            if line.strip():
                data.append(line)
    return header, fields, data


def idx(fields, name):
    return fields.index(name) if name in fields else None


def main():
    if len(sys.argv) < 6:
        print("usage: 08_label_from_capture.py baseline.conn attack.conn "
              "attacker_ip ground_truth.csv merged_conn.log"); sys.exit(1)
    base_p, atk_p, attacker, gt_p, merged_p = sys.argv[1:6]

    header, fields, base_data = read_lines(base_p)
    _, fields2, atk_data = read_lines(atk_p)
    fields = fields or fields2
    if fields is None:
        print("[!] conn.log illisible"); sys.exit(1)

    i_uid = idx(fields, "uid")
    i_orig = idx(fields, "id.orig_h")
    i_resp = idx(fields, "id.resp_h")

    truth = []       # (uid, label)
    out = []         # lignes de données réécrites

    def push(lines, prefix, force_label):
        for ln in lines:
            parts = ln.split("\t")
            if i_uid is None or i_uid >= len(parts):
                continue
            new_uid = prefix + parts[i_uid]
            parts[i_uid] = new_uid
            if force_label == "normal":
                label = "normal"
            else:
                orig = parts[i_orig] if i_orig is not None and i_orig < len(parts) else ""
                resp = parts[i_resp] if i_resp is not None and i_resp < len(parts) else ""
                label = "attack" if attacker in (orig, resp) else "normal"
            truth.append((new_uid, label))
            out.append("\t".join(parts))

    push(base_data, "B_", "normal")
    push(atk_data,  "A_", "mixed")

    # merged conn.log (en-tête Zeek d'origine, uid uniques)
    with open(merged_p, "w", encoding="utf-8") as f:
        for h in header:
            f.write(h + "\n")
        for ln in out:
            f.write(ln + "\n")

    with open(gt_p, "w", encoding="utf-8") as f:
        f.write("uid,label\n")
        for u, l in truth:
            f.write(f"{u},{l}\n")

    n_atk = sum(1 for _, l in truth if l == "attack")
    print(f"[+] {len(truth)} connexions etiquetees "
          f"({len(truth)-n_atk} normal / {n_atk} attack)")
    print(f"[+] {gt_p}  +  {merged_p}")


if __name__ == "__main__":
    main()
