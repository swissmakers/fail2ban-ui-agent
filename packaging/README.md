# Packages of fail2ban-ui-agent

RPM and DEB packages for hosts that run Fail2ban without a container. Supported are Enterprise Linux 9 and 10, Debian 12 and 13 and Ubuntu 24.04 on x86_64 and ARM.

## Installation

The packages are in the Swissmakers repository, together with Fail2ban-UI. <https://repo.swissmakers.ch/fail2ban-ui/> has the commands to add it. The same files are attached to the [GitHub releases](https://github.com/swissmakers/fail2ban-ui-agent/releases).

```bash
# Enterprise Linux, Fail2ban comes from EPEL
sudo dnf install epel-release
sudo dnf install fail2ban
sudo dnf install fail2ban-ui-agent

# Debian and Ubuntu
sudo apt install fail2ban fail2ban-ui-agent
```

Start the agent and show the secret that the installation created for this host:

```bash
sudo systemctl enable --now fail2ban fail2ban-ui-agent
sudo grep ^AGENT_SECRET= /etc/default/fail2ban-ui-agent
```

Add the server in Fail2ban-UI with the connection type **API agent**, the URL `http://<host>:9700` and this secret.

* The settings are in `/etc/default/fail2ban-ui-agent`, readable only by root. The main [README](../README.md#4-environment-variables) describes all variables.
* The agent listens on all addresses on port 9700. Allow only the address of Fail2ban-UI in the firewall.
* The secret is sent unencrypted until you set `AGENT_TLS_CERT_FILE` and `AGENT_TLS_KEY_FILE`.
* On Enterprise Linux the package only requires `fail2ban-server`. The package `fail2ban` also brings `fail2ban-firewalld`, which changes the default ban action.
* Install Fail2ban first, as shown above. If it only came as a dependency of the agent, `dnf remove fail2ban-ui-agent` removes it too.
* Updates and removal keep the settings and the secret. `apt purge` deletes them.

Check that the agent can manage Fail2ban, or read its log:

```bash
sudo fail2ban-ui-agent health-check --ready
sudo journalctl -u fail2ban-ui-agent -e --no-pager
```

## Installation without a package

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o fail2ban-ui-agent ./cmd/agent
sudo install -D -m 0755 fail2ban-ui-agent /usr/bin/fail2ban-ui-agent
sudo install -D -m 0644 packaging/systemd/fail2ban-ui-agent.service /etc/systemd/system/fail2ban-ui-agent.service
sudo install -D -m 0600 /dev/stdin /etc/default/fail2ban-ui-agent <<SETTINGS
AGENT_SECRET=$(openssl rand -hex 32)
SETTINGS
sudo systemctl daemon-reload
sudo systemctl enable --now fail2ban-ui-agent
```

## Building the packages

| File | Purpose |
|------|---------|
| `build.sh` | Builds the static binary and all packages into `dist/`. Needs only Go |
| `nfpm.yaml` | Content and dependencies of the packages |
| `postinstall.sh`, `preremove.sh`, `postremove.sh` | Create the secret, restart after an update, stop before the removal |
| `systemd/fail2ban-ui-agent.service` | Service, also used without a package |
| `test-install.sh` | Installs a package in a fresh container next to Fail2ban, bans and unbans an address, updates and removes it. Needs root and Podman |

```bash
packaging/build.sh
sudo packaging/test-install.sh trixie    # or el9, el10, bookworm, noble
```

GitHub runs both for every push and pull request, see `.github/workflows/packages.yml`. The version comes from `internal/version/version.go`. A tag with the same version, such as `v1.2.0`, attaches the packages to the GitHub release, and the repository imports them within about an hour.
