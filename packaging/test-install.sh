#!/usr/bin/env bash
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)
#
# Installs the package next to Fail2ban in a fresh systemd container, starts the agent with the created secret, bans and
# unbans an address through its API, updates and removes the package again. Needs root and Podman

set -euo pipefail

system="${1:-}"
packages="$(cd "${2:-dist}" && pwd)"
case "$system" in
    el9) image=docker.io/rockylinux/rockylinux:9-ubi-init ;;
    el10) image=docker.io/rockylinux/rockylinux:10-ubi-init ;;
    bookworm | trixie) base=docker.io/library/debian:$system ;;
    noble) base=docker.io/library/ubuntu:24.04 ;;
    *) echo "usage: $0 el9|el10|bookworm|trixie|noble [directory with the packages]" >&2; exit 1 ;;
esac
if [ -n "${base:-}" ]; then
    image="localhost/fail2ban-ui-test:$system"
    podman build -q -t "$image" - >/dev/null <<CONTAINERFILE
FROM $base
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv && rm -f /usr/sbin/policy-rc.d
CONTAINERFILE
fi

name="fail2ban-ui-agent-test-$system"
trap 'podman rm -f "$name" >/dev/null 2>&1' EXIT
podman rm -f "$name" >/dev/null 2>&1 || true
podman run -d --name "$name" --privileged --systemd=always -v "$packages:/packages:ro" "$image" /sbin/init >/dev/null
for _ in $(seq 60); do
    case "$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)" in running | degraded) break ;; esac
    sleep 1
done
podman exec "$name" systemctl stop dnf-makecache.timer dnf-makecache.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

podman exec -i -e DEBIAN_FRONTEND=noninteractive "$name" bash -euo pipefail <<'TEST' || {
trap 'echo "failed at line $LINENO" >&2' ERR
settings=/etc/default/fail2ban-ui-agent
api=http://127.0.0.1:9700
if command -v dnf >/dev/null; then
    package="$(ls /packages/fail2ban-ui-agent-*."$(uname -m)".rpm)"
    dnf -y -q install epel-release
    dnf -y -q install fail2ban-server jq
    dnf -y -q install "$package"
    [ -z "$(rpm -qa fail2ban-firewalld)" ]
else
    package="$(ls /packages/fail2ban-ui-agent_*_"$(dpkg --print-architecture)".deb)"
    apt-get update -qq
    apt-get install -y -qq fail2ban curl jq >/dev/null
    apt-get install -y -qq "$package" >/dev/null
fi
# One jail without a firewall action, so the test only depends on Fail2ban itself
touch /var/log/agent-test.log
printf '[DEFAULT]\nbackend = polling\n[sshd]\nenabled = false\n[agent-test]\nenabled = true\nfilter = sshd\nlogpath = /var/log/agent-test.log\naction =\n' > /etc/fail2ban/jail.d/zz-agent-test.local
systemctl restart fail2ban
[ "$(systemctl is-active fail2ban-ui-agent || true)" = inactive ]
[ "$(stat -c '%a %U' "$settings")" = '600 root' ]
secret="$(sed -n 's/^AGENT_SECRET=//p' "$settings")"
[ "${#secret}" -eq 64 ]
systemctl enable --now fail2ban-ui-agent
for _ in $(seq 30); do fail2ban-ui-agent health-check --ready >/dev/null 2>&1 && break; sleep 1; done
fail2ban-ui-agent health-check --ready >/dev/null
version="$(curl -fsS -H "X-F2B-Token: $secret" "$api/v1/health" | jq -r '.. | .version? // empty' | head -n 1)"
case "$(basename "$package")" in *[-_]"$version"-1[._]*) ;; *) echo "agent reports version $version" >&2; exit 1 ;; esac
echo "PASS installation, start and version $version"

[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/v1/jails")" = 401 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-F2B-Token: 0123456789abcdef0123456789abcdef' "$api/v1/jails")" = 401 ]
echo "PASS access only with the secret"

change() { curl -fsS -m 60 -o /dev/null -X POST -H "X-F2B-Token: $secret" -H 'Content-Type: application/json' -d '{"ip":"203.0.113.10"}' "$api/v1/jails/agent-test/$1"; }
change ban
fail2ban-client status agent-test | grep '203\.0\.113\.10' >/dev/null
curl -fsS -H "X-F2B-Token: $secret" "$api/v1/jails/agent-test" | grep '203\.0\.113\.10' >/dev/null
change unban
[ "$(fail2ban-client status agent-test | grep -c '203\.0\.113\.10' || true)" = 0 ]
echo "PASS ban and unban"

before="$(systemctl show -p MainPID --value fail2ban-ui-agent)"
if command -v dnf >/dev/null; then dnf -y -q reinstall "$package"; else apt-get install -y -qq --reinstall "$package" >/dev/null; fi
[ "$(sed -n 's/^AGENT_SECRET=//p' "$settings")" = "$secret" ]
systemctl is-active -q fail2ban-ui-agent
[ "$(systemctl show -p MainPID --value fail2ban-ui-agent)" != "$before" ]
echo "PASS update restarts the agent and keeps the secret"

if command -v dnf >/dev/null; then dnf -y -q remove fail2ban-ui-agent; else apt-get remove -y -qq fail2ban-ui-agent >/dev/null; fi
[ "$(systemctl is-active fail2ban-ui-agent || true)" != active ]
[ -s "$settings" ]
systemctl is-active -q fail2ban
echo "PASS removal keeps the secret and Fail2ban"
TEST
    podman exec "$name" journalctl --no-pager -n 60 -u fail2ban-ui-agent -u fail2ban >&2 || true
    exit 1
}
