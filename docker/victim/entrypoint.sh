#!/bin/bash
# Démarre les 3 services de la victime et garde le conteneur vivant.
set -e
service ssh start        || /usr/sbin/sshd
service apache2 start    || apache2ctl start
service smbd start       || smbd -D
echo "[victim] SSH(22) + HTTP(80) + SMB(445) demarres. IP :"
hostname -I || true
# garde le conteneur au premier plan
tail -f /var/log/auth.log 2>/dev/null || tail -f /dev/null
