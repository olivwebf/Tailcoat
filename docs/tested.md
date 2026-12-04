# Tested on

The test suite runs in CI on every push. Beyond that, Tailcoat has been
installed from this repository, with the unit files in `packaging/` as
shipped, and used on one real server:

| | |
|---|---|
| OS | Ubuntu 26.04.1 LTS, kernel 7.0, systemd 259 |
| Tailscale | 1.106.3, kernel networking (`tailscale0`) |
| Docker | 29.10.1 |
| smartmontools | 7.5 |

Verified there:

- The page is served on the tailnet only, with the machine's Tailscale
  certificate, and opens from another device. After a reboot the agent
  waits for Tailscale and serves the page again on its own.
- Every section shows correct data, checked against the server's own tools.
- Actions: a systemd restart, a container start, stop and restart, command
  actions as an ordinary user and as root, the refusal of a root command
  whose program or directory another user owns, a reboot scheduled and
  cancelled, and a real reboot. Every run and refusal is in the audit log
  with the Tailscale login and device.
- Alerts firing and resolving, including across agent restarts, and the
  `job.failed` and `check.failing` kinds.
- Scheduled jobs reporting through `tailcoat job run`; http, tcp and tls
  health checks.
- The cron drop-in: a user's own crontab (mode 0600) is listed.
- Restarting the agent with a live log tail open.
- The Security page's firewall column, checked against `ufw status`.
- Settings from the page: a section turned off and on from a phone, the
  agent restarting in place, the helper's file of edits not writable by the
  agent, and `systemctl reload tailcoatd`. An alert rule and a unit's
  journal added from a phone and removed again.
- The password: set with `sudo tailcoat password set`, asked for by the page
  before a command runs, and a wrong one refused and recorded.
- Actions from the page: commands added as an ordinary user and as root, run
  and removed, each with the password, and an add with a wrong password
  refused. The password appears nowhere in the audit log.
- Memory: the agent peaked at 130 MiB and the helper at 17 MiB, against
  limits of 512 MiB.

Not yet verified on a real server:

- Distributions other than Ubuntu, and firewalld.
- The systemd start, stop and reload actions, and `power.shutdown`.
- Renaming the machine or the tailnet while the agent runs.
- A command action reaching its `timeout_seconds`.
- The resource limits in the unit files: they have not been reached.
