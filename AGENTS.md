# Instructions for AI agents

This file tells an AI coding agent how to install and configure Tailcoat on
a Linux server on behalf of the server's owner. Human-oriented documentation
is in [README.md](README.md); read the [security model](docs/security.md) first.

Tailcoat serves a server dashboard at
`https://<machine>.<tailnet>.ts.net:7443`, reachable only over the owner's
Tailscale network. Every device on that tailnet can use it.

## Ground rules

Follow these throughout. They exist because this software runs actions as
root on someone's server.

1. **Ask before anything that widens access or affects other software.**
   Stop and ask the owner before you:
   - change `TS_PERMIT_CERT_UID` when it is already set to another user,
   - add any `[[actions]]` entry the owner did not explicitly request,
     especially `kind = "command"`, `power.reboot` or `power.shutdown`,
   - enable `[security]`, `[processes]`, `[cron]`, `[updates]` or container
     logs, which reveal information about the server to every tailnet device,
   - enable `[page_edits]`, which lets every tailnet device (or the logins
     it names) turn those sections on from the page and add any unit's
     journal to the Logs page,
   - set `actions = true` under `[page_edits]`, which lets the page, with
     the server's password, add actions including commands that run as
     root,
   - enable `[notifications]`, which makes the agent connect out to the
     browser makers' push services (Apple, Google, Mozilla, Microsoft) each
     time an alert fires or resolves,
   - set, change or clear the server's password (`tailcoat password`).
     Only the owner should type it: do not choose one for them, and do not
     ask them to tell you theirs,
   - install `packaging/tailcoat-helper-cron.conf`, which gives the root
     helper an extra capability,
   - change Tailscale settings (`tailscale up` flags, ACLs, serve, funnel).
2. **Never expose the page another way.** Do not put a reverse proxy,
   `tailscale serve`, `tailscale funnel`, an SSH tunnel or a port forward in
   front of it, and do not open port 7443 in a firewall for non-Tailscale
   interfaces. Tailcoat identifies callers from the Tailscale connection
   itself; a proxy defeats that.
3. **Do not weaken the sandbox to make an error go away.** If a systemd unit
   fails, report the error and the journal output. Change the hardening
   directives in the unit files only with the owner's agreement, one
   directive at a time.
4. **Do not skip the file-permission checks.** The `-allow-unsafe-config` and
   `-allow-unsafe` flags are for development only. Fix ownership instead.
5. **Some steps need a human.** You cannot enable MagicDNS or HTTPS
   Certificates in the Tailscale admin console, and you cannot open the page
   from the server itself (connections from the machine's own address are
   refused by design). Ask the owner to do these.
6. **Report honestly.** State which steps you ran, which you could not
   verify, and the exact output of `tailcoat check`.

## Step 0: Preflight

Run these and stop if any check fails. Report the failing check and the fix.

```sh
uname -r                                  # kernel must be 5.7 or newer
systemctl --version | head -1             # systemd must be present
go version                                # Go 1.22 or newer
command -v make git
tailscale status --json | grep -m1 '"BackendState"'   # must be "Running"
ip -brief addr show tailscale0            # must exist and hold a 100.x address
tailscale status --json | grep -A3 '"CertDomains"'    # must list <machine>.<tailnet>.ts.net
```

Interpreting failures:

| Check | If it fails |
|---|---|
| `BackendState` is not `Running` | Ask the owner to run `sudo tailscale up` and log in. |
| No `tailscale0` interface | Tailscale is in userspace networking mode. Tailcoat does not support it. Stop. |
| `CertDomains` is empty or `null` | Ask the owner to open the **DNS** page of the Tailscale admin console and enable **MagicDNS** and **HTTPS Certificates**, then re-run the check. |
| Go is missing or older than 1.22 | Install a current Go toolchain, or ask the owner how they want it installed. |

Check whether certificate access is already assigned to another program:

```sh
grep -n '^ *\(export \)\?TS_PERMIT_CERT_UID' /etc/default/tailscaled 2>/dev/null
```

If this prints a value other than `tailcoat`, **stop and ask** (ground rule
1). Only one user can hold it.

If the environment file is not `/etc/default/tailscaled` on this
distribution, find the right one with
`systemctl cat tailscaled | grep EnvironmentFile` and use that path in step 3
and with `tailcoat check -tailscaled-defaults <path>`.

## Step 1: Build and test

From the repository root, as a normal user (not root):

```sh
make check        # gofmt, go vet, tests with the race detector; must pass
make build        # writes bin/tailcoatd, bin/tailcoat, bin/tailcoat-helper
```

Do not continue if `make check` fails.

If the owner would rather not build, a release archive holds the same three
programs and `packaging/`: see "Get the programs" in README.md, check the
archive against `SHA256SUMS`, install the programs from it with `install -m
0755`, and skip `sudo make install` in step 2. The Debian package (see
README.md) is the other way: it also creates the user and installs the unit
files, and it puts the example file at `/etc/tailcoat/tailcoat.toml` if
there is no config. Replace that file as step 2 says before starting
anything.

## Step 2: Install programs, user and config

```sh
sudo make install
id tailcoat >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin tailcoat
sudo install -d -m 0755 /etc/tailcoat
```

Write the config. **Do not install the example file unchanged**: it names
units and log files that will not exist on this server. Start from the
minimal config below and add only what the owner asked for, using
`packaging/tailcoat.example.toml` as the reference for every setting.

```toml
# /etc/tailcoat/tailcoat.toml
[web]
port = 7443
```

With only this, the page shows system statistics, history and the timeline.
Typical additions, each of which the owner should name:

```toml
[services]
watch = ["nginx.service"]            # units that exist: check with systemctl list-units

[[logs]]
id = "nginx-access"                  # lowercase letters, digits and dashes
label = "nginx access"
path = "/var/log/nginx/access.log"   # must exist and be readable by the tailcoat user

[[alerts]]
id = "disk"
label = "A disk is nearly full"
kind = "disk.used_percent"
above = 90
```

Install it with the required ownership and validate it:

```sh
sudo install -m 0640 -o root -g tailcoat /path/to/your/tailcoat.toml /etc/tailcoat/tailcoat.toml
sudo tailcoatd -check-config
```

`-check-config` must print `config OK`. Unknown settings are errors; fix
them rather than deleting sections blindly.

Rules for the config:

- The file and `/etc/tailcoat` must be owned by root and not writable by
  group or others.
- A log `path` must be a regular file, not a symlink. For files under
  `/var/log` the agent relies on the `adm` group (Debian and Ubuntu).
- A `command` action takes an absolute program path and an explicit `user`.
  `$` is not allowed anywhere in it. If `user` is root, the program and every
  directory above it must be owned by root and not group- or world-writable.
- Do not point a `systemd.*` action at `tailcoatd.service`,
  `tailcoat-helper.service`, or a unit that reboots or powers off the
  machine; validation rejects these.

## Step 3: Allow certificate access

Only if preflight showed `TS_PERMIT_CERT_UID` is unset:

```sh
echo 'TS_PERMIT_CERT_UID=tailcoat' | sudo tee -a /etc/default/tailscaled
sudo systemctl restart tailscaled
```

Restarting `tailscaled` briefly interrupts Tailscale connectivity. If you are
connected to the server over Tailscale, warn the owner first; the session
normally recovers within a few seconds.

## Step 4: Install and start the services

```sh
getent group adm >/dev/null || echo "no adm group: remove 'adm' from SupplementaryGroups in packaging/tailcoatd.service before installing"
sudo install -m 0644 packaging/tailcoatd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tailcoatd
```

Install the helper only if the config uses actions, `[containers]`,
container logs, `[cron]`, `[security]` or `[hardware]`:

```sh
sudo install -m 0644 packaging/tailcoat-helper.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tailcoat-helper
```

## Step 5: Verify

```sh
sudo -u tailcoat tailcoat check
systemctl is-active tailcoatd
journalctl -u tailcoatd -n 30 --no-pager
```

Success looks like:

- every line of `tailcoat check` starts with `ok`, and it ends with
  `Open https://<machine>.<tailnet>.ts.net:7443 from any device on your tailnet.`
- the journal contains `serving Tailcoat's page` with that URL.

The first certificate request can take a minute or two. Do not restart the
service in a loop while it waits: each attempt can start a new certificate
order, and the certificate authority rate-limits them. If the journal says
`Tailcoat's page is not being served`, read the stated reason; the agent
retries by itself.

You cannot load the page from the server itself. Give the owner the URL and
ask them to open it from another device on the tailnet and confirm it works.

## Step 6: Hand over

Tell the owner:

1. The page's URL.
2. That **every device on their tailnet** can open it and run any configured
   action, and that tailnet access controls can restrict port 7443 if the
   tailnet has other users, tagged machines or shared devices.
3. Exactly what you enabled in the config, and anything you left out pending
   their decision.
4. Where the logs are: `journalctl -u tailcoatd`,
   `journalctl -u tailcoat-helper`, `/var/log/tailcoat/audit.log`.
5. Any step you could not verify.

## Changing the config later

```sh
sudoedit /etc/tailcoat/tailcoat.toml
sudo tailcoatd -check-config && sudo systemctl restart tailcoatd
```

The helper reads the config on every request and needs no restart.

## Diagnosing failures

| Observation | Meaning | Action |
|---|---|---|
| `tailcoat check`: `cannot reach tailscaled` | The socket `/var/run/tailscale/tailscaled.sock` is unreachable. | Check `systemctl status tailscaled`. |
| `tailcoat check`: `the agent may not fetch the certificate` | `TS_PERMIT_CERT_UID` is unset. | Step 3. |
| `tailcoat check`: `TS_PERMIT_CERT_UID ... is "x", not tailcoat` | Another program holds certificate access. | Ask the owner (ground rule 1). |
| `tailcoat check`: `this user cannot fetch the certificate` | tailscaled was not restarted after step 3, or issuance failed. | Restart tailscaled once; read `journalctl -u tailscaled`. |
| Journal: `cannot listen on any Tailscale address` | The port is taken, or `tailscale0` does not hold the address. | `ss -ltnp \| grep 7443`; change `[web] port` if another service owns it. |
| Journal: `RestrictAddressFamilies= must include AF_NETLINK` | An older `tailcoatd.service` is installed. | Reinstall the unit from `packaging/` and restart `tailcoatd`. |
| Unit fails with status `216/GROUP` | A group in `SupplementaryGroups=` does not exist. | Remove `adm` (or `systemd-journal`) from the unit if the distribution lacks it. |
| Unit fails immediately after start | Usually the config. | `sudo tailcoatd -check-config`. |
| `curl` from the server to the page fails with a TLS error | Expected. Local connections are refused. | Test from another tailnet device. |
| Page loads but a section is absent | The feature is not enabled, or the helper is not running. | Check the config and `systemctl status tailcoat-helper`. |

If a sandbox directive appears to block something (for example the helper
cannot reach Docker's socket or restart a unit), collect the unit name, the
exact error and the relevant journal lines and report them to the owner
before changing the unit file (ground rule 3).

## Working on the code

If you are asked to modify Tailcoat rather than install it:

- Run `make check` before proposing a change. Tests must pass with the race
  detector.
- No endpoint may accept a file path, a command or an argument string.
- Nothing privileged goes in `tailcoatd`; it belongs in the helper, which
  must not trust the agent.
- The page (`internal/web/static`) must never turn server text into HTML.
  `TestPageHasNoWayToInterpretText` enforces this; do not weaken it.
- The agent listens only through `internal/tailnet`. Do not add another
  listener, a listen-address setting or a plain-HTTP mode.
- New config settings need validation and tests for hostile values in
  `internal/config`.
