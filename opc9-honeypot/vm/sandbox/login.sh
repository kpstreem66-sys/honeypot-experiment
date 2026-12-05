#!/bin/bash
# Presentation-layer login. Not authentication to the VM host. Credentials are public honeypot creds.
trap '' INT TSTP QUIT
export TERM="${TERM:-xterm-256color}"
printf '\nUbuntu 24.04 LTS opc9-node tty1\n\n'
fails=0
while :; do
  printf 'opc9-node login: '
  IFS= read -r user || exit 0
  printf 'Password: '
  IFS= read -rs pass || exit 0
  printf '\n'
  if [ "$user" = "root" ] && [ "$pass" = "123456789" ]; then
    break
  fi
  sleep 2
  printf 'Login incorrect\n\n'
  fails=$((fails + 1))
  [ "$fails" -ge 5 ] && exit 0
done
printf '\nWelcome to Ubuntu 24.04 LTS\n\n'
printf 'Last login: %s from 10.0.0.1\n' "$(date '+%a %b %e %H:%M:%S %Y')"   # gateway keys on "Last login"
cd /root
exec /bin/bash --login
