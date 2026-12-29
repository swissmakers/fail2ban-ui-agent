#!/bin/sh
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)

set -e
# The agent does not start without a secret, so the first installation creates a random one
settings=/etc/default/fail2ban-ui-agent
if [ ! -e "$settings" ]; then
    mkdir -p /etc/default
    secret="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    (
        umask 077
        cat > "$settings" <<SETTINGS
# Settings of the fail2ban-ui-agent service. All variables are described in
# https://github.com/swissmakers/fail2ban-ui-agent#4-environment-variables
# Restart the service after a change: systemctl restart fail2ban-ui-agent

# Random secret of this host, enter the same one for this server in Fail2ban-UI
AGENT_SECRET=$secret

# Fail2ban-UI has to reach this address and port. Allow only its address in the firewall
AGENT_BIND_ADDRESS=0.0.0.0
AGENT_PORT=9700

# The secret is sent unencrypted without a certificate
#AGENT_TLS_CERT_FILE=
#AGENT_TLS_KEY_FILE=
SETTINGS
    )
fi

[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
# Only an update finds the service running, a new installation is started by the administrator
systemctl try-restart fail2ban-ui-agent.service || true
