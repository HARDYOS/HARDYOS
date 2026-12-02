#!/bin/sh
set -e

# dpkg runs this with "upgrade" before installing a newer hardyos-core over
# this one: stop the services (the new postinstall restarts them) but keep
# them enabled, so an interrupted upgrade doesn't leave a server that comes
# up without HardyOS. Only a real removal disables everything it enabled.
if [ -d /run/systemd/system ]; then
  systemctl stop hardyd.service hardyd-mail-auth.socket hardyd-sftp-auth.socket hardyd-priv.service hardyos-issue.service hardyos-setup-code.service >/dev/null 2>&1 || true
fi
case "$1" in
  remove | deconfigure)
    systemctl disable hardyd.service hardyd-priv.service hardyos-issue.service hardyos-setup-code.service \
      hardyos-watchdog.service hardyos-cluster-firewall.service >/dev/null 2>&1 || true
    ;;
esac
