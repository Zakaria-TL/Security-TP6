# =============================================================================
# TP6 - VM VICTIME (conteneur Docker)
# Services exposes : SSH(22), HTTP(80), SMB(139/445)
# Compte faible volontaire pour permettre le brute-force Hydra (LABO ISOLE).
# =============================================================================
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server samba apache2 \
        iproute2 net-tools iputils-ping procps \
    && rm -rf /var/lib/apt/lists/*

# --- Compte faible (cible du brute-force) : user:password ------------------
# user + password figurent dans wordlists/ -> Hydra doit reussir.
RUN useradd -m -s /bin/bash user && echo "user:password" | chpasswd \
    && useradd -m -s /bin/bash admin && echo "admin:toor" | chpasswd

# --- SSH : autoriser l'auth par mot de passe -------------------------------
RUN mkdir -p /run/sshd \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

# --- Samba : partage + IPC$ (cible recon/exploit SMB) ----------------------
RUN printf '[global]\n\
   workgroup = WORKGROUP\n\
   server string = TP6 Victim\n\
   security = user\n\
   map to guest = Bad User\n\
[public]\n\
   path = /srv/public\n\
   browsable = yes\n\
   read only = yes\n\
   guest ok = yes\n' > /etc/samba/smb.conf \
    && mkdir -p /srv/public && echo "TP6 shared file" > /srv/public/readme.txt

# --- Page web minimale -----------------------------------------------------
RUN echo "<h1>TP6 Victim</h1><p>Serveur de test (labo isole)</p>" > /var/www/html/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 80 139 445
ENTRYPOINT ["/entrypoint.sh"]
