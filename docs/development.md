# Development

```sh
make check      # gofmt, go vet, and the test suite with the race detector
make build
```

Releases: give the version a dated section in `CHANGELOG.md` and push a tag
`vX.Y.Z`. The release workflow runs the
checks, builds the archives and Debian packages with `make dist` and publishes them with their
checksums. Afterwards, move `Base` in `internal/version` on to the next
version, such as `0.3.0-dev`.

Versions: a build of a release tag `vX.Y.Z` reports `X.Y.Z`. Any other build
reports the next release's version with the commit it was built from, such
as `0.1.0-dev+895b840`, and `.dirty` if the tree had uncommitted changes, so
that `tailcoatd -version` always says which code is running.

Layout:

```
cmd/tailcoatd/         the agent
cmd/tailcoat-helper/   the root helper
cmd/tailcoat/          the admin tool
internal/tailnet/      tailscaled client, tailnet-only listener, access checks
internal/web/          the web page (plain HTML, CSS and JavaScript, no build step)
internal/api/          the JSON API the page uses
internal/helper/       action execution, audit log, privileged read-only queries
internal/config/       config loading and validation
internal/...           statistics, logs, alerts, history, events, jobs, checks, and so on
packaging/             systemd units, the example config and the Debian package
```

Third-party dependencies are few:
[`github.com/BurntSushi/toml`](https://github.com/BurntSushi/toml) for the
config file, `golang.org/x/crypto` for hashing the password and
`golang.org/x/term` for reading it without echo, and, for the tests only,
`github.com/evanw/esbuild` to parse the page's script. The page uses no
framework and loads nothing from other origins.

Contributions are welcome. Please run `make check` before opening a pull
request, and keep changes consistent with the security model above: no
endpoint that accepts a path or a command, nothing privileged outside the
helper, and no text from the server rendered as HTML.
