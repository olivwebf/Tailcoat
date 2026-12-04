# Security model

What Tailcoat enforces, what it leaves to you, and what to know before
enabling actions. [SECURITY.md](../SECURITY.md) covers reporting a problem
and the review behind the first release.

Read this before enabling actions.

**The tailnet is the lock.** Any device that Tailscale identifies as a member
of your tailnet can open the page, read everything you have enabled and press
every button you have configured. There are no Tailcoat accounts, and no
password unless you set one for command actions (see below). That includes:

- every device of every user in your tailnet,
- tagged devices such as other servers,
- devices of anyone you have shared this machine with through Tailscale.

To narrow that inside Tailcoat, name Tailscale accounts under `[access]` in
the config file. `view` lists the only accounts whose devices may open the
page; everyone else, and every tagged device, is refused before anything is
served. `actions` lists the only accounts that may run an action or add one
from the page; the rest can look, and can still cancel a reboot or shutdown
that is waiting. Who a connection belongs to is what tailscaled says, so
this is as strong as your Tailscale accounts are, and it tells accounts
apart, not one person's devices. The helper holds actions to the same list
as the agent reports the account: that stops a device that is not on the
list, not someone who has taken over the agent itself, for whom the limit
is still the config's own list of actions.

If your tailnet contains anything other than your own personal devices,
restrict access to TCP port 7443 on this machine with your tailnet's
[access controls](https://tailscale.com/docs/features/access-control).

What Tailcoat enforces regardless of who is asking:

- **Tailnet only.** It listens only on the machine's Tailscale addresses,
  bound to the Tailscale interface, with TLS 1.3. There is no plain-HTTP mode
  and no setting to listen elsewhere. Connections from the server itself are
  refused, so a local user or a web app hosted on the machine cannot use the
  page.
- **No arbitrary commands, unless you allow the page to add actions.** As
  installed, the page can only name an action that already exists in the
  root-owned config file. No request carries a command, a path or an
  argument. A log is read, followed and downloaded by its ID alone. There is no terminal. The one exception is opt-in: see "Adding
  actions from the page" below.
- **Privilege separation.** The network-facing agent is unprivileged and
  sandboxed. Only the helper runs as root; it has no network access, reads the
  config itself and does not trust the agent.
- **Nothing is sent out unless you turn notifications on.** With
  `[notifications]` on, a device on the tailnet can subscribe its browser,
  and the agent then posts to that browser's push service when an alert
  fires or resolves. A subscription names the address to post to, so the
  agent accepts only addresses at the push services browsers use (Apple,
  Google, Mozilla, Microsoft), over HTTPS on port 443, connects only to
  public addresses whatever the name resolves to, and follows no redirect:
  a subscription cannot be used to make the agent call this machine, your
  network or your tailnet. Each message is encrypted for the one browser
  (RFC 8291), so the push service learns that this server sent something
  and when, not what. The page cannot turn this on; only the config file
  can.
- **Links to other servers are only links.** `[[servers]]` in the config
  names other machines that run Tailcoat, and the page shows a link to each.
  An address must be https, a ts.net name and a port, with nothing after it,
  and only the config file can list one. This server never contacts the
  others and trusts nothing from them.
- **Settings from the page are limited and off by default.** With
  `[page_edits]` on, the page can turn the optional sections (containers,
  timers, cron entries, updates, security, hardware, processes, Tailcoat's own
  logs) on and off, add alert rules, add a systemd unit's journal or a
  container's log to the Logs page, and remove what it added. It can also
  clear a disk that is no longer mounted out of the History page; the request
  names the disk by an id, never by a path, and removes only the agent's own
  record. It cannot add
  a log by file path, and cannot change or remove anything written in the
  config file. It cannot add or change an action unless you also set
  `actions = true` (see below). Keep in mind that a log added this way can
  be read by every device on the tailnet. A container's log can be added only
  while the config file itself turns on `[containers]`; turning that section
  on from the page does not count. The config file is
  never written: the helper stores the page's changes in
  `/var/lib/tailcoat-helper/page-edits.toml`, which the agent can read but
  not write, and records each change in the audit log. By default any device
  on the tailnet can make a change; `logins` restricts that to the Tailscale
  accounts you name.
- **An optional password for commands.** After `sudo tailcoat password set`,
  the helper refuses to run any command action unless the request includes
  the password, and the page asks for it each time. Other kinds of action do
  not ask for it. Only an Argon2id hash is stored, in
  `/etc/tailcoat/password`, readable by root alone; the agent cannot read
  it, and the password is never written to a log. It can be set and cleared
  only on the server, never from the page. After five wrong passwords in
  five minutes, everything that needs the password is refused for everyone
  until that window has passed. Two limits to know about: the password
  passes through the agent on its way to the helper, so a compromised agent
  could capture it; and any device on the tailnet can use up the five wrong
  guesses to lock commands out for a few minutes.
- **Adding actions from the page is a separate switch and requires the
  password.** With `actions = true` under `[page_edits]` and a password set
  on the server, the Settings page can add an action of any kind,
  **including a command that runs as root**, and remove the ones it added.
  Understand what that means before turning it on: anyone who can open the
  page and knows the password can then run anything on the server. The
  password is the only thing between a device on your tailnet and root, so
  choose a long one, and remember that it passes through the agent. The
  helper requires the password for every add and remove, adds nothing until
  a password is set, validates a new action by the same rules as one in the
  config file (a root command's program must still be writable by root
  alone), and records each change in the audit log. The page cannot change
  or remove an action written in the config file. A command added this way
  needs the password to run, like any other. Setting `actions = false`
  disables the actions added from the page immediately, and so does clearing
  the password: an action added from the page runs only while one is set.
- **Rate limits and delays.** At most twenty actions start per minute. A reboot
  or shutdown waits (60 seconds by default, never less than 15) and can be
  cancelled from any device with the page open.
- **Audit log.** Every action run or refused is recorded in
  `/var/log/tailcoat/audit.log`, which the agent cannot modify, with the
  Tailscale login and device the request came from, and for a refusal the
  reason. The page lists it with Tailcoat's other logs.
- **Browser protections.** Requests that change anything must come from the
  page's own origin (CSRF), the TLS name and `Host` header must be the
  machine's `ts.net` name (DNS rebinding), and a strict Content-Security-Policy
  allows no script but the page's own. Log lines and other text from the
  server are rendered as plain text, never as HTML. The page keeps nothing
  in the browser between visits except the choice of light or dark.

Things to be aware of:

- The machine's `ts.net` name appears in public Certificate Transparency logs
  once a certificate is issued. This is true of any Tailscale HTTPS
  certificate.
- Logs often contain secrets. Anything you list as a log source is readable
  by every device on the tailnet.
- Tailcoat's own logs are listed on the page unless you set
  `[tailcoat_logs] enabled = false`: the agent's and the helper's journals,
  and the audit log, which names the Tailscale login and device behind every
  action (as the timeline does) and says why any request was refused. The
  output of a command action is not among them.
- A command action does whatever your script does. A command that runs as
  root is refused unless its program and every directory above it are owned by
  root and not writable by anyone else. Only the program is checked, not its
  arguments: if `run` is an interpreter followed by a script, such as
  `["/bin/bash", "/opt/app/deploy.sh"]`, whoever can write that script decides
  what runs as root. Name the script itself as the program, so that it is
  checked.
- `power.shutdown` cannot be undone remotely.

To report a security issue, see [SECURITY.md](../SECURITY.md).
