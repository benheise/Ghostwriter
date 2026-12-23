#!/usr/bin/env bash
# Install (or reinstall) the Ghostwriter Pi updater: the script into the stack
# folder, the systemd units, and updater.env if there is none yet. Re-running it
# updates the script and units and keeps updater.env, the state and backups.
#
# usage: sudo ./install.sh [--dir /opt/stacks/ghostwriter] [--no-timer]
#   --dir       the stack folder (default /opt/stacks/ghostwriter)
#   --no-timer  install everything but leave the daily timer off
set -euo pipefail
umask 077
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
DIR=/opt/stacks/ghostwriter
TIMER=1
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=${2:?--dir needs a folder}; shift 2 ;;
    --no-timer) TIMER=0; shift ;;
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
[[ "$DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "--dir must be an absolute path without spaces" >&2; exit 1; }
DIR=$(realpath -m "$DIR")
# The updater writes and deletes in this folder: never a system folder.
case "$DIR" in
  / | /bin* | /boot* | /dev* | /etc* | /home | /lib* | /opt | /proc* | /root | /run* | /sbin* | /srv | /sys* | /tmp* | /usr* | /var | /var/lib | /var/lib/docker*)
    echo "--dir $DIR is a system folder; use the stack's own folder, such as /opt/stacks/ghostwriter" >&2; exit 1 ;;
esac
[ "$(tr -cd / <<<"$DIR" | wc -c)" -ge 2 ] || { echo "--dir $DIR is too near the top of the filesystem" >&2; exit 1; }
# Moving the units to another folder is allowed only to a folder that holds a stack.
old_dir=$(sed -n 's/^Environment=GW_STACK_DIR=//p' /etc/systemd/system/ghostwriter-update.service 2>/dev/null || true)
if [ -n "$old_dir" ] && [ "$old_dir" != "$DIR" ] && [ ! -f "$DIR/compose.yaml" ]; then
  echo "the updater is installed for $old_dir, and $DIR has no compose.yaml; refusing to move it there (check --dir)" >&2
  exit 1
fi

missing=""
for c in docker jq git curl flock systemctl; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
if [ -n "$missing" ]; then
  echo "missing:$missing" >&2
  echo "on Raspberry Pi OS: sudo apt-get install -y jq git curl util-linux (and Docker itself)" >&2
  exit 1
fi
docker compose version >/dev/null 2>&1 || { echo "the docker compose plugin is missing" >&2; exit 1; }

# Only folders that don't exist yet are created (mode 700); existing ones keep their mode.
for d in "$DIR" "$DIR/.updater" "$DIR/backups"; do [ -d "$d" ] || install -d -m 0700 "$d"; done
install -m 0755 "$HERE/ghostwriter-update.sh" "$DIR/ghostwriter-update.sh"
if [ ! -f "$DIR/updater.env" ]; then
  install -m 0600 "$HERE/updater.env.example" "$DIR/updater.env"
  echo "wrote $DIR/updater.env (all settings at their defaults; edit it to add NOTIFY_URL)"
fi
for u in ghostwriter-update.service ghostwriter-update-resume.service ghostwriter-update-notify.service ghostwriter-update.timer ghostwriter-update-resume.timer; do
  sed "s|@DIR@|$DIR|g" "$HERE/$u" >"/etc/systemd/system/$u.tmp"
  chmod 0644 "/etc/systemd/system/$u.tmp"
  mv "/etc/systemd/system/$u.tmp" "/etc/systemd/system/$u"
done
systemctl daemon-reload
# After each boot: finish what a power loss cut short, and report a stack that didn't come back.
systemctl enable ghostwriter-update-resume.timer >/dev/null 2>&1
echo "installed $DIR/ghostwriter-update.sh and the systemd units"

if [ ! -f "$DIR/compose.yaml" ] || [ ! -f "$DIR/.env" ]; then
  echo
  echo "$DIR needs the stack's compose.yaml and .env before the updater can run."
  echo "See README.md, \"Move the stack out of Portainer\". The nightly timer is off until then;"
  echo "run this installer again afterwards."
  systemctl disable --now ghostwriter-update.timer >/dev/null 2>&1 || true
  exit 0
fi
# The timer runs as root without capabilities: root must own what it reads.
chown root:root "$DIR/compose.yaml" "$DIR/.env" "$DIR/updater.env"
chmod 0600 "$DIR/.env" "$DIR/updater.env"
chmod go-w "$DIR/compose.yaml"
echo
echo "checking the stack (changes nothing):"
rc=0
GW_STACK_DIR=$DIR "$DIR/ghostwriter-update.sh" --check || rc=$?
if [ "$rc" = 3 ]; then
  echo
  echo "an update is running right now, so nothing was checked; run this installer again when it has finished."
  exit 1
elif [ "$rc" != 0 ]; then
  systemctl disable --now ghostwriter-update.timer >/dev/null 2>&1 || true
  echo
  echo "the check reported a problem (above); the timer is off. Fix it and run this installer again."
  exit 1
fi
if [ "$TIMER" = 1 ]; then
  systemctl enable --now ghostwriter-update.timer
  echo
  systemctl list-timers ghostwriter-update.timer --no-pager | head -2
else
  systemctl disable --now ghostwriter-update.timer >/dev/null 2>&1 || true
  echo "timer off (--no-timer). Turn it on with: sudo systemctl enable --now ghostwriter-update.timer"
fi
