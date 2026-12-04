# Security

Tailcoat puts buttons that act on a server onto a web page, so mistakes in it
matter. This file says how to report one, what Tailcoat is meant to withstand,
and what it is not.

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability**
on the GitHub repository, which opens a private advisory that only the
maintainer can read.

Say what you found, how to reproduce it, and which version or commit you
tested (`tailcoat version` prints it). You should get a first answer within a
week. Tailcoat is maintained by one person in their spare time, so there is no
bounty and no guaranteed time to a fix, but a confirmed report will be fixed
before its details are published, and you will be credited unless you would
rather not be.

Fixes are made on `main` and in the next release. Older releases are not
patched.

## What Tailcoat is meant to withstand

The [security model](docs/security.md) is the full description. In short, these are treated as vulnerabilities:

- **Reaching the page from outside the tailnet**, from the server itself, or
  from another website in a browser that is on the tailnet (cross-site
  requests, DNS rebinding).
- **Doing more than the config allows.** A device on the tailnet running
  something that is not a configured action, reading a file or a log that is
  not listed, passing a command, a path or an argument of its own, or
  changing a setting when `[page_edits]` does not let it. An account that
  `[access]` does not name opening the page or running an action.
- **Using notifications to reach somewhere else.** A device subscribing with
  an address that makes the agent connect to this machine, the local network,
  the tailnet, or any host that is not a browser's push service; or anyone
  but the subscribed browser being able to read a notification.
- **Getting past the password**: running a command action or adding an action
  without it once one is set, guessing at it faster than the limit allows, or
  guessing without the attempts being recorded.
- **A compromised agent becoming root.** The agent faces the network and is
  not trusted by the helper. If someone took over the agent's process, they
  should gain what the config already allows and no more, and should not be
  able to alter or hide the audit log's record of what they asked for.
- **A local user without root** using Tailcoat to gain anything: through the
  helper's socket, the job socket, the config or state files, or the page.
- **Text from the server running as code in the page**, or a log line, a unit
  name or a label being able to disguise what a button does.
- **A watched service hiding from its own log**: a program whose log is
  listed being able to keep entries off the page.

## What it does not defend against

These are by design, and are not vulnerabilities:

- **Unless you narrow it, any device on your tailnet can use everything you
  have enabled.** Tailcoat has no accounts of its own. Name the Tailscale
  accounts that may view or act under `[access]`, or use your tailnet's
  access controls to decide which devices reach port 7443.
- **A device on the tailnet can be a nuisance.** It can use up the five wrong
  password guesses and lock commands out for a few minutes, use up the
  action or settings rate limits for everyone, or run a configured action
  repeatedly. Limits bound the damage; they do not make an untrusted device
  safe to have on the tailnet.
- **A compromised agent sees what passes through it**, including the password
  when someone types it into the page, and can show the page anything.
- **Root, and anyone who can write the config file**, can do everything.
- **What your actions do.** A command action runs your program. A root
  command's program file is checked; its arguments and anything it reads are
  not.
- **Secrets in logs.** A listed log is shown as it is.
- **What a push service learns.** With `[notifications]` on, the browser
  makers' push services see that this server sent a message to a device, and
  when. They cannot read it.
- **tailscaled and the Tailscale coordination server** are trusted to say
  truthfully who a connection comes from.

## Known limits

Found in review and left as they are, because the fix would cost more than
the risk:

- A log read from a file is opened without following a link at its last
  component, but the directories above it are trusted. If a service can
  rename or replace a *directory* on the configured path, it can point the
  agent at another file of the same name that the agent's user can read.
  List log files whose parent directories only root can change.
- A device that may read a log can make the agent send it more of that log's
  history than the page itself would ask for. It could already read all of
  it a page at a time.
- `tailcoat job run` sends the last lines of a job's output to the agent over
  the local job socket even when `keep_output` is off. The agent discards
  them; they are never stored or shown.

## Review history

- **December 2026, before the first release.** A review of the whole code
  base, part by part: the root helper and password, the tailnet listener and
  API, the config, page edits, job reporting and health checks, and the page
  and log readers. It found no way in from outside the tailnet, no cross-site
  access, and no way for a compromised agent to become root beyond what the
  config allows. Sixteen lesser findings were fixed or are listed above. The
  review was done with automated assistance and has not been repeated by an
  independent party; the systemd sandboxing in the unit files was read but
  not attacked on a live system.
