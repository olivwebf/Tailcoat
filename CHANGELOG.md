# Changelog

What changed in each release of Tailcoat, newest first. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, a minor version may
change the config file or the page's API.

## Unreleased

- The Security page no longer says a listening port is "reachable from
  every network". That column described the address a program listens on,
  not who can get through, and read as if SSH were open to the internet on
  a server whose firewall lets in only the tailnet. It is now "Listens on",
  with values such as "every address", and it is marked as a warning only
  when ufw's rules could not be read; otherwise "Firewall lets in" carries
  the warning. The line under the table says which column answers what,
  and that a router in front of the machine is not seen.
- The History page offers a Remove button on the chart of a disk that is no
  longer mounted, to clear it from every range at once. Without it such a
  disk stays until its readings age out, up to a month. Only where
  `[page_edits]` is on, and only for the accounts it allows.
- The line under "Notify this device" on the Settings page is shorter.

## 0.2.0 - 2026-12-04

- Notifications. With `[notifications]` on in the config, a phone or browser
  on the tailnet can ask, on the Settings page, to be notified when an alert
  fires or resolves. They arrive as ordinary browser notifications through
  the browser maker's push service, encrypted for that browser; there is no
  account and no other app. Off by default: it is the one thing that makes
  the agent connect to the internet for you.
- `[access]` in the config can name the Tailscale accounts that may open the
  page, and those that may run actions. Without it, every device on the
  tailnet can do both, as before.
- `[[servers]]` in the config lists other machines that run Tailcoat, and the
  page links to them under the server's name.
- The Hardware page lists software RAID arrays, ZFS pools and Btrfs
  filesystems that span several devices, with whether each has all its
  devices. A new alert kind, `storage.degraded`, fires when one has lost a
  device or failed. Read from `/sys` and `/proc` by the agent; nothing is
  run and nothing needs root.
- A Debian package for amd64 and arm64 is published with each release. It
  installs the programs and unit files, creates the `tailcoat` user and a
  config file if there is none, and starts nothing.
- The page has PNG icons, for a phone's Home Screen and for notifications.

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

The security review behind this release is described in SECURITY.md.
