#!/usr/bin/env bash
# =============================================================================
# TP6 - Traite un pcap dans le conteneur monitor : Zeek + Suricata + comportement
# Appelé par run_lab.sh.   Args : <pcap> <nom> <attendu normal|attack>
# =============================================================================
set -uo pipefail
PCAP="$1"; NAME="$2"; EXPECT="${3:-}"
OUT="/capture/out/$NAME"
mkdir -p "$OUT/zeek"
export PATH="/usr/local/zeek/bin:/opt/zeek/bin:$PATH"

echo "----- [$NAME] Zeek -----"
( cd "$OUT/zeek" && zeek -C -r "/capture/$PCAP" ) && echo "conn.log généré"
echo "connexions :"; grep -vc '^#' "$OUT/zeek/conn.log" 2>/dev/null || echo 0

echo "----- [$NAME] Suricata (signatures) -----"
# HOME_NET = victime uniquement -> l'attaquant est vu comme EXTERNAL_NET
suricata -r "/capture/$PCAP" -S rules/suricata.rules -l "$OUT" \
    --set vars.address-groups.HOME_NET="[172.30.0.20/32]" \
    --set vars.address-groups.EXTERNAL_NET="any" >/dev/null 2>&1 || true
echo "alertes Suricata :"
grep -c '' "$OUT/fast.log" 2>/dev/null || echo 0
grep -oE '\[\*\*\].*\[\*\*\]' "$OUT/fast.log" 2>/dev/null | sort | uniq -c | head || true

echo "----- [$NAME] Détecteur comportemental (Zeek+Python) -----"
python3 scripts/04_anomaly_detector.py "$OUT/zeek/conn.log" \
        --out "$OUT/behavioral_flagged.csv" 2>/dev/null | tail -12 || true
