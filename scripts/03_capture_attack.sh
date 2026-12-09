#!/usr/bin/env bash
# =============================================================================
# TP6 - Capture du trafic d'ATTAQUE (à lancer sur la VM de monitoring)
# -----------------------------------------------------------------------------
# Démarrez CE script, puis lancez 02_generate_attacks.sh depuis l'attaquant.
# =============================================================================
set -euo pipefail
IFACE="${IFACE:-eth0}"
OUTDIR="${OUTDIR:-./attack}"
DURATION="${DURATION:-600}"   # 10 min suffisent pour les 3 attaques

mkdir -p "$OUTDIR/zeek"
echo "[*] Capture ATTAQUE : $IFACE ${DURATION}s -> $OUTDIR"

timeout "$DURATION" dumpcap -i "$IFACE" -w "$OUTDIR/attack.pcap" &
CAP=$!
( cd "$OUTDIR/zeek" && timeout "$DURATION" zeek -i "$IFACE" ) &
ZK=$!
wait $CAP $ZK 2>/dev/null || true
echo "[+] Capture attaque terminée -> $OUTDIR/attack.pcap + logs Zeek"

# --- Traitement hors-ligne d'un pcap déjà enregistré ------------------------
# Si vous préférez rejouer un pcap existant dans Zeek/Snort :
#   zeek -r attack/attack.pcap
#   snort -c /etc/snort/snort.lua -r attack/attack.pcap -A alert_fast -l ./results
#   suricata -r attack/attack.pcap -S rules/suricata.rules -l ./results
