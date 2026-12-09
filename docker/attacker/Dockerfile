# =============================================================================
# TP6 - VM ATTAQUANT (conteneur Docker)
# Outils : Nmap, Hydra, smbclient, ssh/curl (generateurs reutilises de TP5).
# Metasploit = conteneur optionnel (profil "full") ; ici on declenche aussi la
# signature SMB via smbclient / nmap NSE, plus leger qu'une image MSF de ~2 Go.
# =============================================================================
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap hydra smbclient \
        openssh-client sshpass curl iputils-ping netcat-openbsd procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
# Le dossier du projet (scripts/, wordlists/, rules/) est monté sur /work.
CMD ["sleep", "infinity"]
