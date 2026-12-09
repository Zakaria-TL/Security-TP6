# =============================================================================
# TP6 - VM MONITORING (conteneur Docker)
# Partage l'espace réseau de la victime (network_mode: service:victim) :
# il voit TOUT le trafic vers/depuis la victime = équivalent port SPAN / mirror.
# Outils : tcpdump (capture), Zeek (comportement), Suricata (signatures), Python.
# =============================================================================
FROM zeek/zeek:latest

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump suricata python3 python3-pip procps \
    && rm -rf /var/lib/apt/lists/*

# numpy/scikit-learn pour le bonus ML (installés si le réseau de build le permet)
RUN pip3 install --no-cache-dir --break-system-packages scikit-learn numpy || true

WORKDIR /work
CMD ["sleep", "infinity"]
