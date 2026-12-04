# Tailcoat

A self-hosted dashboard for a Linux server, served **only on your Tailscale
network**.

Tailcoat runs a small agent on the server. The agent serves a web page, with a
desktop layout and a phone layout, at the machine's own tailnet address:

```
https://your-server.your-tailnet.ts.net:7443
```

There is no app to install, no account to create and no cloud service.
Tailscale carries the connection, supplies the HTTPS certificate and tells
Tailcoat who is asking. The page is not reachable from the internet or from
your LAN.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img src="docs/screenshots/overview-light.png" alt="Tailcoat's overview page: CPU, memory, network and load with the last hour drawn under each, a status list, disks, and recent activity." width="100%">
</picture>

> **Status: 0.1.0, the first release.** Its security has been reviewed once,
> by its author ([SECURITY.md](SECURITY.md)), and not by anyone independent.
> Try it first on a machine you can afford to experiment on.

The screenshots on this page show example data, not a real server.

## Features

Everything beyond basic statistics and Tailcoat's own logs is off until you
enable it in the config.

| Section | What it shows |
|---|---|
| **Overview** | CPU, memory, load, network, disks, and anything that needs attention. |
| **History** | Charts for the last hour, day, week and month. |
| **Services** | The systemd units you choose to watch. |
| **Containers** | Docker containers with state, health, CPU and memory, grouped by Compose project. |
| **Logs** | Files, journal units and containers you list, with filtering, a live tail and a download. |
| **Actions** | Buttons you define in advance: act on one systemd unit or one container, run one command you wrote, reboot or shut down after a delay. |
| **Alerts** and **Timeline** | Rules for disks, memory, CPU, services, containers, jobs and more, and a record of what happened and when. |
| **Notifications** | Optional. A phone or browser on the tailnet can ask to be told when an alert fires or resolves, by ordinary browser notifications: no account, no other app, and the message is encrypted for that browser. Off until you turn on `[notifications]`. |
| **Jobs** and **Checks** | systemd timers, cron entries, scheduled jobs that report their result, and health checks of local URLs, ports and TLS certificates. |
| **Updates**, **Security**, **Hardware**, **Processes** | Pending package updates (apt), logins and listening ports, temperatures, disk health and the state of RAID arrays and ZFS or Btrfs pools, and the heaviest processes. |
| **Other servers** | Links to the other machines where you run Tailcoat, under the server's name. Each server still serves only itself. |
| **Settings** | Light or dark. If you allow it with `[page_edits]`: turn sections on and off and add alert rules, logs and (with a password) actions from the page. |

## Screenshots

The page follows the device's light or dark setting, unless you choose one
on its Settings page.

| | |
|---|---|
| ![Containers, grouped by Compose project, with state, health, CPU and memory.](docs/screenshots/containers.png) | ![History: charts of CPU, load, memory, network and disk use over the last day.](docs/screenshots/history.png) |
| **Containers**, grouped by Compose project. | **History** for the last hour, day, week or month. |

![Actions: the buttons defined in the config file, each saying what it does.](docs/screenshots/actions.png)

**Actions** are the buttons you defined in the config file. Each says what
it does and asks before it runs.

On a phone, the same page:

<p>
  <img src="docs/screenshots/phone-overview.png" alt="The overview page on a phone." width="300">
  &nbsp;
  <img src="docs/screenshots/phone-actions.png" alt="The actions page on a phone." width="300">
</p>

## How it works

```
  browser on a device                HTTPS (TLS 1.3), ts.net certificate,
  on your tailnet        ──────────▶ on the tailscale0 interface only
                                    ┌──────────────────────────┐
                                    │  tailcoatd               │  user: tailcoat (unprivileged)
                       who is this? │  page, API, stats, logs  │
            tailscaled ◀────────────┤                          │
                         certificate└────────────┬─────────────┘
                                                 │ allowlisted requests (Unix socket)
                                    ┌────────────┴─────────────┐
                                    │  tailcoat-helper         │  user: root, no network,
                                    │  runs configured actions │  no capabilities
                                    └──────────────────────────┘
```

| Program | Runs as | Purpose |
|---|---|---|
| `tailcoatd` | `tailcoat` (unprivileged, sandboxed) | Serves the page and its API, gathers statistics, reads the logs you listed. |
| `tailcoat-helper` | root, with no network access | Carries out the actions in your config and answers a fixed set of read-only questions that need root (Docker, crontabs, failed logins, SMART). Optional: only needed for those features. |
| `tailcoat` | you | Admin tool: checks the setup and wraps scheduled jobs. |

## Security

**The tailnet is the lock.** Any device Tailscale identifies as a member of
your tailnet can open the page, read everything you have enabled and press
every button you have configured. There are no Tailcoat accounts. If your
tailnet holds anything but your own devices, narrow that: name the Tailscale
accounts that may open the page, and those that may run actions, under
`[access]` in the config, or restrict TCP port 7443 on this machine with
your tailnet's
[access controls](https://tailscale.com/docs/features/access-control).

What Tailcoat enforces whoever is asking:

- **Tailnet only.** It listens on the machine's Tailscale addresses and
  nowhere else, over TLS 1.3. There is no setting to change that.
  Connections from the server itself are refused.
- **No arbitrary commands.** The page can only name an action that already
  exists in the root-owned config file. No request carries a command, a path
  or an argument, and there is no terminal.
- **Privilege separation.** The network-facing agent is unprivileged and
  sandboxed. Only the helper runs as root; it has no network access and does
  not trust the agent.
- **An audit log** of every action run or refused, with the Tailscale login
  and device it came from, which the agent cannot alter.
- **Optional, and off by default:** a password for command actions, lists of
  the accounts that may view and that may run actions, changing settings
  from the page, and notifications.

Read the full [security model](docs/security.md) before enabling actions,
and [SECURITY.md](SECURITY.md) to report a problem.

## Requirements

- Linux with systemd, kernel 5.7 or newer. Developed against Debian and
  Ubuntu.
- [Tailscale](https://tailscale.com/download/linux) installed and connected,
  running in its normal kernel mode with the `tailscale0` interface
  (userspace networking is not supported).
- In the Tailscale admin console, on the **DNS** page: **MagicDNS** enabled
  and **HTTPS Certificates** enabled
  ([Tailscale's guide](https://tailscale.com/docs/how-to/set-up-https-certificates)).
- Go 1.22 or newer and `make`, only if you build from source.
- Optional: Docker (containers), `smartmontools` (disk health).

## Installation

Automating the install with an AI coding agent? Point it at
[AGENTS.md](AGENTS.md).

These steps assume Debian or Ubuntu. Run them on the server.

**The short way: the Debian package.** It does steps 1 and 2 and puts the
unit files in place, and starts nothing. Download it, check it, install it:

```sh
arch=$(dpkg --print-architecture)        # amd64 or arm64
ver=0.2.0                                # the release you want
curl -fLO https://github.com/olivwebf/Tailcoat/releases/download/v$ver/tailcoat_${ver}_$arch.deb
curl -fLO https://github.com/olivwebf/Tailcoat/releases/download/v$ver/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS         # must say: OK
sudo apt install ./tailcoat_${ver}_$arch.deb
```

Then edit `/etc/tailcoat/tailcoat.toml` as in step 2, do
[step 3](#3-allow-the-agent-to-fetch-the-certificate), and in step 4 run
only the `systemctl enable --now` line. The package's programs are in
`/usr/bin`; the example config and the cron drop-in are in
`/usr/share/tailcoat`. The package is not in any apt repository: to upgrade,
install a newer one the same way, and services that are running are
restarted with it.

### 1. Get the programs

Either download a release, or build from source. Both leave you in a
directory that holds the programs and `packaging/`, which the later steps
use.

**A release.** Archives for `amd64` and `arm64` (use `uname -m`: `x86_64` is
amd64, `aarch64` is arm64) are on the
[releases page](https://github.com/olivwebf/Tailcoat/releases), with a list of
checksums.

```sh
arch=amd64        # or arm64
curl -fLO https://github.com/olivwebf/Tailcoat/releases/latest/download/tailcoat-linux-$arch.tar.gz
curl -fLO https://github.com/olivwebf/Tailcoat/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS         # must say: OK
tar -xzf tailcoat-linux-$arch.tar.gz
cd tailcoat-*-linux-$arch
sudo install -m 0755 tailcoatd tailcoat tailcoat-helper /usr/local/bin/
```

The released programs are built without cgo, so they look up users in
`/etc/passwd` only. If the users you name for jobs or command actions come
from LDAP or SSSD, build from source instead.

**From source.** Needs Go 1.22 or newer and `make`.

```sh
git clone https://github.com/olivwebf/Tailcoat.git
cd Tailcoat
make build        # produces bin/tailcoatd, bin/tailcoat, bin/tailcoat-helper
sudo make install # copies the programs to /usr/local/bin
```

### 2. Create the service user and the config

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tailcoat
sudo install -d -m 0755 /etc/tailcoat
sudo install -m 0640 -g tailcoat packaging/tailcoat.example.toml /etc/tailcoat/tailcoat.toml
```

Edit the config to match your server (see [Configuration](#configuration)),
then validate it:

```sh
sudoedit /etc/tailcoat/tailcoat.toml
sudo tailcoatd -check-config
```

The example file refers to units and log files that may not exist on your
machine. Replace or remove them.

### 3. Allow the agent to fetch the certificate

`tailscaled` hands the machine's certificate only to root unless told
otherwise. Name the `tailcoat` user in tailscaled's environment file:

```sh
echo 'TS_PERMIT_CERT_UID=tailcoat' | sudo tee -a /etc/default/tailscaled
sudo systemctl restart tailscaled
```

Only one user can be named. If the file already sets `TS_PERMIT_CERT_UID` for
another program (Caddy, for example), the two cannot both fetch the
certificate; decide which one should before changing it.

### 4. Install and start the services

```sh
sudo install -m 0644 packaging/tailcoatd.service packaging/tailcoat-helper.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tailcoat-helper tailcoatd
```

The helper is only needed for actions, containers, cron entries, failed
logins and disk health. Leave it out if you use none of those.

On a distribution without an `adm` group, remove `adm` from
`SupplementaryGroups=` in `tailcoatd.service` first, or the unit will not
start.

### 5. Verify

```sh
sudo -u tailcoat tailcoat check
```

This checks each prerequisite, says what to fix if one is missing, and prints
the page's address. The first run can take a minute or two while the
certificate is issued. Then open the address from another device on your
tailnet (not from the server itself).

## Configuration

The config file is `/etc/tailcoat/tailcoat.toml`. It is the allowlist for
everything the page can see or do. It must be owned by root and not writable
by anyone else, and unknown or misspelled settings are errors.

[`packaging/tailcoat.example.toml`](packaging/tailcoat.example.toml) documents
every setting. A small example:

```toml
[web]
port = 7443

[services]
watch = ["nginx.service", "postgresql.service"]

[[logs]]
id = "nginx-access"
label = "nginx access"
path = "/var/log/nginx/access.log"

[[logs]]
id = "myapp"
label = "My app"
journal_unit = "myapp.service"

[[actions]]
id = "restart-myapp"
label = "Restart My app"
kind = "systemd.restart"
unit = "myapp.service"

[[alerts]]
id = "disk"
label = "A disk is nearly full"
kind = "disk.used_percent"
above = 90
```

After editing:

```sh
sudo tailcoatd -check-config
sudo systemctl reload tailcoatd       # the helper re-reads the config on every request
```

`reload` takes up the new config if it is valid and keeps the old one if it
is not.

## Commands

| Command | Purpose |
|---|---|
| `tailcoat check` | Verify the setup and print the page's address. Run it as the `tailcoat` user to also test certificate access. |
| `tailcoat job run ID -- COMMAND` | Run a scheduled job and report its result. `ID` is a `[[jobs]]` entry. |
| `sudo tailcoat password set` | Set the password the page must supply before a command action runs. Also `clear` and `status`. |
| `tailcoatd -check-config` | Validate the config file, and warn about root commands that would be refused. |
| `tailcoat version` | Print the version. The page shows it at the foot of its menu. |

Logs: `journalctl -u tailcoatd`, `journalctl -u tailcoat-helper`, and the
audit log at `/var/log/tailcoat/audit.log`.

## Troubleshooting

Start with `sudo -u tailcoat tailcoat check` and `journalctl -u tailcoatd`.
If the agent cannot serve the page, it logs the reason and keeps retrying.

| Symptom | Likely cause and fix |
|---|---|
| `waiting for tailscaled` / `waiting for Tailscale to connect` | Tailscale is not running or not logged in: `sudo tailscale up`. |
| `this machine has no name on the tailnet` | Enable MagicDNS on the DNS page of the Tailscale admin console. |
| `HTTPS certificates are not enabled` | Enable HTTPS Certificates on the same page. |
| `tailscaled refused to give this user the certificate` | `TS_PERMIT_CERT_UID=tailcoat` is missing from `/etc/default/tailscaled`, or tailscaled was not restarted afterwards. |
| `there is no tailscale0 interface` | Tailscale is in userspace networking mode, which is not supported. |
| The browser cannot connect | Open the page from another tailnet device, by its full `ts.net` name and port. Connections from the server itself, by IP address or by a short name are refused by design. |
| A section is missing from the page | It is not enabled in the config, or the helper is not running. |
| Actions return "the helper is not running" | `sudo systemctl status tailcoat-helper`. |
| An iPhone or iPad cannot turn notifications on | Add the page to the Home Screen (Share, then Add to Home Screen) and open it from there. Apple delivers notifications only to a page installed that way. |
| A test notification "could not be sent" | The server could not reach the browser's notification service. It needs outbound HTTPS to Apple, Google, Mozilla or Microsoft, depending on the browser. |
| A log shows "cannot be read right now" | The file is missing or the `tailcoat` user cannot read it. On Debian and Ubuntu the agent reads `/var/log` through the `adm` group. |

## Upgrading and uninstalling

Upgrade: read [CHANGELOG.md](CHANGELOG.md) for anything that changed in the
config, put the new programs in place as in
[step 1](#1-get-the-programs) (a new release, or `git pull && make build &&
sudo make install`), then:

```sh
sudo tailcoatd -check-config
sudo systemctl restart tailcoat-helper tailcoatd
```

If a release changes the unit files, the changelog says so; install them
again as in step 4. With the Debian package, installing the newer package
is the whole upgrade.

Moving from an install made by hand to the package: install the package,
then remove the three programs from `/usr/local/bin` and the two unit files
from `/etc/systemd/system`, and run `sudo systemctl daemon-reload && sudo
systemctl restart tailcoat-helper tailcoatd`. Until then the files installed
by hand are the ones in use, and the package says so when it is installed.

Uninstall:

```sh
sudo systemctl disable --now tailcoatd tailcoat-helper
sudo rm /etc/systemd/system/tailcoatd.service /etc/systemd/system/tailcoat-helper.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/tailcoatd /usr/local/bin/tailcoat /usr/local/bin/tailcoat-helper
sudo rm -r /etc/tailcoat /var/lib/tailcoat /var/log/tailcoat
sudo userdel tailcoat
```

If you installed the Debian package, `sudo apt purge tailcoat` does all of
that; `sudo apt remove tailcoat` keeps the config, the history and the audit
log.

Then remove the `TS_PERMIT_CERT_UID=tailcoat` line from
`/etc/default/tailscaled` and restart `tailscaled`.

## Development

```sh
make check      # gofmt, go vet, and the test suite with the race detector
make build
```

[docs/development.md](docs/development.md) describes the layout, versions,
releases and dependencies. Contributions are welcome: run `make check`, and
keep to the security model. No endpoint that accepts a path or a command,
nothing privileged outside the helper, and no text from the server rendered
as HTML.

## License

Copyright 2026 olivwebf.

Tailcoat is licensed under the [Apache License, Version 2.0](LICENSE). It
comes with no warranty.

The programs include [`github.com/BurntSushi/toml`](https://github.com/BurntSushi/toml)
(MIT) and Go's `golang.org/x/crypto`, `golang.org/x/term` and
`golang.org/x/sys` (BSD 3-Clause).
