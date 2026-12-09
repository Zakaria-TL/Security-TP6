#!/usr/bin/env bash
# =============================================================================
# TP6 - Étape 1 : Capture du trafic de référence (Baseline)
# -----------------------------------------------------------------------------
# À lancer sur la VM de monitoring (interface en mode promiscuous / port SPAN).
# Capture 15-20 min de trafic NORMAL : navigation web, quelques pings, 1 session SSH.
# Produit un .pcap (pour Wireshark/Snort) et les logs Zeek de référence.
# =============================================================================
set -euo pipefail

# --- Paramètres (à adapter à votre labo) ------------------------------------
IFACE="${IFACE:-eth0}"              # interface d'écoute (ex: eth0, ens33, br0)
OUTDIR="${OUTDIR:-./baseline}"      # dossier de sortie
DURATION="${DURATION:-900}"         # durée en secondes (900 = 15 min)
VICTIM="${VICTIM:-192.168.56.20}"   # IP de la VM victime (réutilisée de TP5)

mkdir -p "$OUTDIR/zeek"
echo "[*] Capture de référence : iface=$IFACE durée=${DURATION}s -> $OUTDIR"

# --- 1) Capture paquets avec tcpdump/Wireshark (dumpcap) --------------------
# dumpcap est le moteur de capture de Wireshark (plus léger que l'UI).
timeout "$DURATION" dumpcap -i "$IFACE" -w "$OUTDIR/baseline.pcap" &
CAP_PID=$!

# --- 2) Zeek en parallèle sur la même interface -----------------------------
( cd "$OUTDIR/zeek" && timeout "$DURATION" zeek -i "$IFACE" LogAscii::use_json=F ) &
ZEEK_PID=$!

echo "[*] Pendant la capture, générez du trafic NORMAL depuis la VM cliente :"
echo "    - navigation web (curl/firefox vers quelques sites internes)"
echo "    - ping -c 10 $VICTIM"
echo "    - une session SSH : ssh user@$VICTIM 'uptime; ls; exit'"

wait $CAP_PID $ZEEK_PID 2>/dev/null || true
echo "[+] Baseline terminé."
echo "    PCAP : $OUTDIR/baseline.pcap"
echo "    Logs Zeek : $OUTDIR/zeek/conn.log, ssh.log, ..."
echo
echo "[*] Inspection rapide d'un conn.log normal :"
echo "    zeek-cut id.orig_h id.resp_h id.resp_p proto service duration < $OUTDIR/zeek/conn.log | head"
