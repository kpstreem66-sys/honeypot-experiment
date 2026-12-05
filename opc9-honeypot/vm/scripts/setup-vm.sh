#!/usr/bin/env bash
# Run once as root on a fresh Ubuntu 24.04 VM, from the directory containing this repo's vm/ folder:
#   sudo bash vm/scripts/setup-vm.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"

apt-get update
apt-get -y upgrade
apt-get -y install docker.io docker-compose-v2 python3-venv sqlite3 ufw unattended-upgrades curl iptables

# Service user (gateway runs as this user WITHOUT docker access; sampler gets the docker group via systemd)
id opc9 >/dev/null 2>&1 || useradd --system --home /opt/opc9 --shell /usr/sbin/nologin opc9
mkdir -p /opt/opc9/data /etc/opc9
rm -rf /opt/opc9/vm && cp -r "$SRC" /opt/opc9/vm
chown -R root:root /opt/opc9/vm
chown opc9:opc9 /opt/opc9/data && chmod 750 /opt/opc9/data
chmod 755 /opt/opc9/vm/scripts/*.sh /opt/opc9/vm/sandbox/*.sh

# Docker daemon hardening (user-namespace remap: container root != host root). Must be set BEFORE first build.
[ -f /etc/docker/daemon.json ] && cp /etc/docker/daemon.json /etc/docker/daemon.json.bak
cp /opt/opc9/vm/daemon.json /etc/docker/daemon.json
systemctl restart docker

# Python venv for gateway
python3 -m venv /opt/opc9/venv
/opt/opc9/venv/bin/pip install -r /opt/opc9/vm/gateway/requirements.txt

# Host firewall: nothing inbound (tunnel is outbound-only). SSH only.
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw --force enable

# systemd units
cp /opt/opc9/vm/systemd/* /etc/systemd/system/
[ -f /etc/opc9/gateway.env ] || { cp /opt/opc9/vm/gateway/gateway.env.example /etc/opc9/gateway.env; }
chown root:opc9 /etc/opc9/gateway.env && chmod 640 /etc/opc9/gateway.env
systemctl daemon-reload
echo
echo "Next: edit /etc/opc9/gateway.env, then follow README steps 4-8."
