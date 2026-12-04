# Changelog

What changed in each release of Tailcoat, newest first. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, a minor version may
change the config file or the page's API.

## 0.1.0 - 2026-12-04

The first release.

- A web page for one Linux server, served only on its Tailscale addresses,
  over HTTPS with the machine's Tailscale certificate, to devices tailscaled
  identifies. Desktop and phone layouts, light and dark.
- Overview, history charts, watched systemd services, Docker containers,
  timers, cron entries, reported jobs, health checks, package updates, a
  security overview, hardware and disk health, and the heaviest processes.
  Everything beyond basic statistics is off until the config turns it on.
- Logs from files, journal units and containers, with paging, filtering, a
  live tail and a download.
- Actions defined in the config: systemd units, containers, commands, and a
  delayed reboot or shutdown. Each is carried out by a separate root helper
  with no network access, and recorded in an audit log with who asked.
- Alert rules, shown on the page and on a timeline. Nothing is sent anywhere.
- An optional password for command actions, and optional settings from the
  page (`[page_edits]`), including adding actions with the password.
- `tailcoat check` to verify an install, and `tailcoat job run` to report
  scheduled jobs.

Installed and used on Ubuntu 26.04 only; see
[docs/tested.md](docs/tested.md). The security review behind this release
is described in SECURITY.md.
