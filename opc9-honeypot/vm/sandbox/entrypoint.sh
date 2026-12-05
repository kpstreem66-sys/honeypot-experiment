#!/bin/bash
# Runs as PID 2 (tini is PID 1). Seeds the tmpfs home, then keeps ttyd alive.
set -u
cp -a /etc/skel/. /root/ 2>/dev/null

cat > /root/notes.txt <<'N'
opc9-node maintenance notes
- rotate logs weekly
- backup script lives in /root/backup.sh
- TODO: move scratch data to /srv/opc9
N
cat > /root/backup.sh <<'N'
#!/bin/bash
tar czf /tmp/backup-$(date +%F).tgz /srv/opc9 2>/dev/null && echo "backup ok"
N
chmod 755 /root/backup.sh
mkdir -p /srv/opc9/data /srv/opc9/logs
echo "opc9 scratch volume" > /srv/opc9/README
echo "$(date -Is) service started" > /srv/opc9/logs/service.log
printf 'ls -la\ncat notes.txt\nuptime\n' > /root/.bash_history

# Supervisor: if a visitor kills ttyd it comes straight back (open sessions drop).
while true; do
  /usr/bin/ttyd -W -p 7681 -P 30 -m 0 -T xterm-256color \
    -t fontSize=16 \
    -t 'theme={"background":"#000000","foreground":"#cccccc","cursor":"#cccccc"}' \
    -t disableLeaveAlert=true \
    /opt/opc9/login.sh
  sleep 1
done
