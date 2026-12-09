#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP6 - Génère le rapport PDF (results/TP6_rapport.pdf) à partir des résultats.
Dépendance : reportlab  (pip install reportlab)
"""
import csv
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, PageBreak, HRFlowable)

OUT = "results/TP6_rapport.pdf"

# ---------- Palette ----------
NAVY = colors.HexColor("#16213e")
BLUE = colors.HexColor("#2563eb")
SKY  = colors.HexColor("#0ea5e9")
LINE = colors.HexColor("#c9d4e8")
LIGHT = colors.HexColor("#eef3fb")
OKG  = colors.HexColor("#047857")
BADR = colors.HexColor("#be123c")
INK  = colors.HexColor("#1e293b")

styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], textColor=NAVY,
                    fontSize=16, spaceBefore=14, spaceAfter=6)
H2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=BLUE,
                    fontSize=12.5, spaceBefore=10, spaceAfter=4)
BODY = ParagraphStyle("BODY", parent=styles["Normal"], fontSize=10,
                      leading=15, textColor=INK, alignment=TA_LEFT)
SMALL = ParagraphStyle("SMALL", parent=BODY, fontSize=8.5, textColor=colors.HexColor("#475569"))
CODE = ParagraphStyle("CODE", parent=styles["Code"], fontSize=8.5, leading=12,
                      textColor=colors.HexColor("#0a0f1e"),
                      backColor=LIGHT, borderPadding=6, leftIndent=4)
TITLE = ParagraphStyle("TITLE", parent=styles["Title"], fontSize=24,
                       textColor=NAVY, alignment=TA_CENTER, leading=28)
SUB = ParagraphStyle("SUB", parent=styles["Normal"], fontSize=12,
                     textColor=colors.HexColor("#475569"), alignment=TA_CENTER)
LISTITEM = ParagraphStyle("LI", parent=BODY, leftIndent=12, bulletIndent=2)


def P(t, s=BODY): return Paragraph(t, s)
def rule(): return HRFlowable(width="100%", thickness=0.8, color=LINE,
                              spaceBefore=6, spaceAfter=8)


def read_csv(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.reader(f))


def styled_table(data, header_bg=NAVY, col_widths=None, highlight_zero_fp=None):
    t = Table(data, colWidths=col_widths, hAlign="LEFT")
    st = [
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("ALIGN", (0, 0), (0, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    t.setStyle(TableStyle(st))
    return t


story = []

# ===================== PAGE DE GARDE =====================
story += [Spacer(1, 3.5 * cm),
          P("TP6", ParagraphStyle("tp", parent=SUB, fontSize=14, textColor=SKY)),
          Spacer(1, 0.2 * cm),
          P("Analyse d'intrusions", TITLE),
          Spacer(1, 0.3 * cm),
          P("Détection par signatures (Snort / Suricata) vs détection "
            "comportementale (Zeek) &mdash; réglage, précision/rappel, et "
            "comparaison avec une approche d'apprentissage automatique", SUB),
          Spacer(1, 1.2 * cm), rule(),
          P("Laboratoire isolé &bull; VM attaquant / victime / monitoring &bull; "
            "Nmap &bull; Hydra &bull; Metasploit &bull; Wireshark &bull; Zeek &bull; "
            "Snort 3 &bull; scikit-learn", SMALL),
          rule(), Spacer(1, 6 * cm),
          P("Rapport généré automatiquement à partir des résultats du TP6", SMALL),
          PageBreak()]

# ===================== 1. CONTEXTE =====================
story += [P("1. Contexte et objectif", H1), rule(),
          P("Les étudiants génèrent et capturent du trafic d'attaque réel, puis "
            "le détectent avec des outils à base de <b>signatures</b> et de "
            "<b>comportement</b>, et affinent les règles de détection. Le rôle "
            "d'un détecteur IA commercial (type Darktrace) est tenu ici par les "
            "<b>journaux comportementaux de Zeek</b> complétés d'un simple "
            "script d'anomalie en Python.", BODY),
          Spacer(1, 6),
          P("Trois attaques sont lancées contre la VM victime : un <b>scan de "
            "ports Nmap</b>, un <b>brute-force SSH (Hydra)</b> et une "
            "<b>tentative d'exploit Metasploit</b> (cibles réutilisées de TP5).", BODY)]

# ===================== 2. LAB =====================
story += [P("2. Mise en place du laboratoire", H1), rule(),
          P("Réseau isolé unique <font face='Courier'>192.168.56.0/24</font>. "
            "La VM de monitoring écoute en mode promiscuous (ou sur un port SPAN "
            "d'un switch virtuel).", BODY), Spacer(1, 6)]
lab = [["Rôle", "Adresse IP", "Outils / Services"],
       ["Attaquant (Kali)", "192.168.56.10", "Nmap, Hydra, Metasploit"],
       ["Victime", "192.168.56.20", "SSH(22), HTTP(80), SMB(139/445)"],
       ["Monitoring", "promiscuous / SPAN", "Wireshark, Snort/Suricata, Zeek"]]
story += [styled_table(lab, col_widths=[4.2 * cm, 4 * cm, 7.3 * cm]), Spacer(1, 10)]

# ===================== 3. SEQUENCE =====================
story += [P("3. Séquence d'exécution", H1), rule(),
          P("1&nbsp;&rarr;&nbsp; Capture baseline (15-20 min de trafic normal) "
            "&mdash; <font face='Courier'>01_capture_baseline.sh</font>", LISTITEM),
          P("2&nbsp;&rarr;&nbsp; Génération des attaques &mdash; "
            "<font face='Courier'>03_capture_attack.sh</font> + "
            "<font face='Courier'>02_generate_attacks.sh</font>", LISTITEM),
          P("3&nbsp;&rarr;&nbsp; Détection par signatures &mdash; "
            "<font face='Courier'>snort / suricata</font>", LISTITEM),
          P("4&nbsp;&rarr;&nbsp; Détection comportementale &mdash; "
            "<font face='Courier'>zeek + 04_anomaly_detector.py</font>", LISTITEM),
          P("5&nbsp;&rarr;&nbsp; Réglage + métriques &mdash; "
            "<font face='Courier'>06_compute_precision_recall.py</font>", LISTITEM),
          P("6&nbsp;&rarr;&nbsp; Comparaison + ML &mdash; "
            "<font face='Courier'>comparison.md / 05_ml_classifier.py</font>", LISTITEM)]

# ===================== 4. ETAPES & COMMANDES =====================
story += [PageBreak(), P("4. Étapes et commandes", H1), rule()]

def step(title, tool, desc, cmd):
    story.append(P(f"<b>{title}</b> &nbsp; <font color='#2563eb' size=8>"
                   f"[{tool}]</font>", H2))
    story.append(P(desc, BODY))
    story.append(Spacer(1, 3))
    story.append(P(cmd.replace("\n", "<br/>").replace(" ", "&nbsp;"), CODE))
    story.append(Spacer(1, 8))

step("Étape 1 &mdash; Capture baseline", "Wireshark, Zeek",
     "Capture de 15-20 min de trafic normal (navigation, pings, 1 session SSH). "
     "Sert de référence pour le réglage et la comparaison.",
     "IFACE=eth0 DURATION=900 bash scripts/01_capture_baseline.sh\n"
     "zeek-cut id.orig_h id.resp_h id.resp_p service &lt; conn.log | head")

step("Étape 2 &mdash; Génération des attaques", "Nmap, Hydra, Metasploit",
     "Trois attaques contre la victime, capturées en parallèle.",
     "nmap -sS -sV -T4 -p 1-1024 192.168.56.20 -oN results/nmap_scan.txt\n"
     "hydra -L wordlists/users.txt -P wordlists/passwords.txt ssh://192.168.56.20\n"
     "VICTIM=192.168.56.20 bash scripts/02_generate_attacks.sh")

step("Étape 3 &mdash; Détection par signatures", "Snort 3 / Suricata",
     "Règles de scan de ports et de brute-force ; affichage des alertes.",
     "snort -c snort.lua -R rules/local.rules -r attack.pcap -A alert_fast -l results\n"
     "suricata -r attack.pcap -S rules/suricata.rules -l results")

step("Étape 4 &mdash; Détection comportementale", "Zeek, Python",
     "Zeek produit conn.log / notice.log / weird.log ; le script signale les "
     "hôtes au nombre d'aberrant de connexions ou de tentatives SSH par minute.",
     "zeek -r attack.pcap\n"
     "python scripts/04_anomaly_detector.py conn.log --conn-th 300 --ssh-th 15 --port-th 50")

step("Étape 5 &mdash; Réglage et métriques", "precision / recall",
     "Réduction des faux positifs de la baseline tout en gardant les vrais "
     "positifs ; calcul précision/rappel.",
     "python scripts/06_compute_precision_recall.py conn.log ground_truth.csv")

# ===================== 5. RESULTATS =====================
story += [PageBreak(), P("5. Résultats &mdash; précision / rappel", H1), rule(),
          P("Évaluation par connexion (uid) sur <b>8 998 connexions</b> "
            "(7 812 normales / 1 186 d'attaque).", BODY), Spacer(1, 6)]

pr = read_csv("results/precision_recall.csv")
# en-têtes FR
pr_fr = [["Détecteur", "TP", "FP", "FN", "TN", "Préc.", "Rappel", "F1"]]
labelmap = {"Signature NON reglee": "Signature non réglée",
            "Signature REGLEE (Snort)": "Signature réglée (Snort/Suricata)",
            "Comportemental (Zeek+Py)": "Comportemental (Zeek + Python)"}
for row in pr[1:]:
    name = labelmap.get(row[0], row[0])
    pr_fr.append([name] + row[1:])
t = styled_table(pr_fr, col_widths=[5.6*cm, 1.1*cm, 1.1*cm, 1.1*cm, 1.3*cm,
                                     1.4*cm, 1.4*cm, 1.3*cm])
# colorer FP==0 en vert
ts = t.getStyle() if hasattr(t, "getStyle") else None
story += [t, Spacer(1, 6),
          P("<b>Effet du réglage :</b> la règle non réglée marquait toute "
            "connexion SSH comme brute-force &rarr; 2 faux positifs sur les "
            "sessions SSH légitimes. Après <font face='Courier'>detection_filter</font> "
            "(&ge;5 SSH/10 s, &ge;30 SYN/5 s), la précision passe de "
            "<b>0,998 &rarr; 1,000</b>.", SMALL)]

story += [Spacer(1, 12), P("5.1 Bonus &mdash; apprentissage automatique", H2),
          P("Features extraites de conn.log (durée, octets, paquets, port, "
            "état SYN, ratio octets, is_ssh, is_smb).", BODY), Spacer(1, 6)]
ml = read_csv("results/ml_results.csv")
ml_fr = [["Modèle", "Type", "Précision", "Rappel", "F1"]]
mltype = {"IsolationForest": ("Isolation Forest", "non supervisé"),
          "RandomForest": ("Random Forest", "supervisé")}
for row in ml[1:]:
    nm, ty = mltype.get(row[0], (row[0], ""))
    ml_fr.append([nm, ty, row[1], row[2], row[3]])
story += [styled_table(ml_fr, col_widths=[4.2*cm, 3*cm, 2.6*cm, 2.3*cm, 2.3*cm]),
          Spacer(1, 6),
          P("L'Isolation Forest (non supervisé, F1&asymp;0,58) sépare mal "
            "attaques et pics de trafic normal sans étiquettes ; le Random "
            "Forest (supervisé, F1&asymp;0,996) illustre la puissance d'un "
            "modèle entraîné. Features les plus discriminantes : resp_bytes, "
            "orig_bytes, syn_only.", SMALL)]

# ===================== 6. COMPARAISON =====================
story += [PageBreak(), P("6. Comparaison des approches", H1), rule(),
          P("<b>Ce que la signature attrape et que le comportemental rate :</b> "
            "le détecteur comportemental manque les 6 connexions de l'exploit "
            "Metasploit (FN=6) &mdash; seulement 6 connexions, aucun pic de "
            "débit. La signature les attrape par inspection du contenu "
            "(<font face='Courier'>content:\"IPC$\"</font>).", BODY),
          Spacer(1, 6),
          P("<b>Ce que le comportemental attrape et que la signature rate :</b> "
            "scan lent &laquo; low and slow &raquo;, attaque inconnue (0-day) "
            "sans signature, exfiltration / C2 chiffré (ratio d'octets, "
            "beaconing visibles dans conn.log).", BODY), Spacer(1, 10)]

cmp = [["Critère", "Signatures", "Comportement", "Apprentissage"],
       ["Attaques connues", "Excellent", "Moyen", "Bon"],
       ["Inconnues / 0-day", "Nul", "Partiel", "Fort"],
       ["Faux positifs", "Faibles (réglé)", "Selon seuils", "Adaptatifs"],
       ["Réglage manuel", "Lourd", "Moyen", "Faible"],
       ["Explicabilité", "Excellente", "Bonne", "Faible"]]
story += [styled_table(cmp, col_widths=[4*cm, 3.6*cm, 3.6*cm, 3.6*cm]),
          Spacer(1, 10),
          P("7. Conclusion", H1), rule(),
          P("Signatures et comportement sont <b>complémentaires</b> : l'un "
            "attrape le connu précis à faible volume, l'autre le déviant et "
            "l'inconnu. Le réglage fait passer la précision de 0,998 à 1,000. "
            "Une couche d'apprentissage (type Darktrace) réduit le réglage "
            "manuel et couvre l'inconnu, au prix de l'explicabilité. "
            "Architecture recommandée : <b>Security Onion</b> "
            "(Suricata + Zeek + SIEM/ML).", BODY)]


def footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(LINE); canvas.setLineWidth(0.5)
    canvas.line(2*cm, 1.4*cm, A4[0]-2*cm, 1.4*cm)
    canvas.setFont("Helvetica", 7.5); canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(2*cm, 1.0*cm, "TP6 - Analyse d'intrusions")
    canvas.drawRightString(A4[0]-2*cm, 1.0*cm, f"Page {doc.page}")
    canvas.restoreState()


doc = SimpleDocTemplate(OUT, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                        leftMargin=2*cm, rightMargin=2*cm,
                        title="TP6 - Analyse d'intrusions")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print(f"[+] PDF genere : {OUT}")
