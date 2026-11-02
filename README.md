# credgate

A credentials gateway for AI agents. Agents call HTTP APIs (a git forge, a CI server, ...) and
run read-only database queries through credgate, which adds the credentials itself. The
credentials stay in KeePassXC (or any Secret Service), never on disk, and the agents never
see them.

- **HTTP proxy** on a unix socket: `/http/<name>/<path>` goes to `<base_url>/<path>` with the
  upstream's auth added. Allow, confirm or deny rules by method, path and query. A `read_only`
  upstream refuses everything but GET and HEAD, for tokens that can't be limited to reading.
- **MCP server** (streamable HTTP): one `http_<name>` tool per upstream, and
  `db_<name>_query` and `db_<name>_explain` per database. Read-only tools say so
  (`readOnlyHint`), so client permissions can allow those and ask for the rest.
- **Databases** (Postgres): any number of them. Each query gets its own connection with
  `default_transaction_read_only`, runs in `BEGIN READ ONLY` with a statement timeout, lock
  timeout, `work_mem` and no parallel workers, takes exactly one statement, and is rolled
  back. Rows and bytes are capped, and `max_connections` caps the queries running at once
  per database. The rest wait.
- **Secrets on demand**: read from the Secret Service on the first request, all at once (one
  KeePassXC dialog), and forgotten 30 minutes after the last use, when the KeePassXC database
  locks, or on `credgate lock`. After a denied dialog, requests fail for 30 seconds without
  asking again.
- **Confirmation**: rules with `action = "confirm"` wait for Allow on a desktop notification.
- **Audit log**: every request, decision and secret load as JSON lines, in
  `~/.local/state/credgate/audit.jsonl` and the journal (`journalctl --user -u credgate`).

## Install

```sh
mise install                # nfpm
cargo build --locked --release --target x86_64-unknown-linux-musl  # needs the musl package
scripts/package.sh target/x86_64-unknown-linux-musl/release/credgate out
sudo pacman -U out/credgate-x86_64.pkg.tar.zst
```

CI builds the same package (the `credgate-x86_64.pkg.tar.zst` artifact).

Then write `/etc/credgate/config.toml` (see [dist/config.example.toml](dist/config.example.toml),
installed as `/usr/share/doc/credgate/config.example.toml`) and start the user unit:

```sh
sudo $EDITOR /etc/credgate/config.toml
credgate check-config
systemctl --user enable --now credgate
```

### KeePassXC

Enable *Settings > Secret Service Integration*, expose the group with the entries in the
database's *Secret Service Integration* settings, and keep *Confirm when passwords are
retrieved by clients* on. Don't tick *Remember* in the dialog: the dialog is what tells you
something asked for the secrets. Expect it once after login and after each idle timeout,
for `/usr/bin/credgate`, and treat any other dialog as suspicious.

### MCP clients

```sh
http://127.0.0.1:7341/mcp
```

(with `server.tcp = "127.0.0.1:7341"` in the config). Then allow the read-only tools in
the client's settings and leave the others to ask, for example:

```json
{ "allow": ["db_stage_query", "http_forge"] }
```

Scripts use the proxy over the unix socket, without any token:

```sh
curl --unix-socket /run/user/$(id -u)/credgate/credgate.sock \
  http://localhost/http/ci/jobs/team/api/json
```

`Location` headers into an upstream come back as `/http/<name>/...`.

## How it is protected

credgate runs as you, because it needs your Secret Service. So the question is what other
processes running as you (an agent with a shell) can do:

| They try to | What stops them |
|---|---|
| read the secrets from KeePassXC | KeePassXC asks on every access |
| read credgate's memory (ptrace, `/proc/pid/mem`, core dumps) | credgate is non-dumpable, refuses to run traced, and its unit disables swap and core dumps |
| run a changed binary, or inject code with `LD_PRELOAD` | `/usr/bin/credgate` is root owned and static, so there is no dynamic loader to inject into |
| start it from a changed unit (`systemctl --user edit`, `set-property`, a unit in `~/.config`) | it refuses to run unless it is the packaged `/usr/lib/systemd/user/credgate.service` without drop-ins, checked with systemd |
| point it at their own host with a config of their own | the config (and CA files) must be root owned, not writable by anyone else |
| make it trust their certificate (`SSL_CERT_FILE`, proxies) | TLS uses the bundled web roots and the config's CA file only, without proxies; the session bus is always `/run/user/<uid>/bus` |
| watch secrets cross the session bus (`dbus-monitor`) | the Secret Service session is encrypted |
| call it as another user, or from a web page | the peer's uid is checked (`SO_PEERCRED`, or the kernel's TCP table for loopback TCP); requests with `Origin`, `Sec-Fetch-*` or a non-localhost `Host` are refused |

What it does not protect against:

- Anything allowed is allowed for every process of yours: the rules and `read_only` are
  the limit, and so are the permissions of the tokens. Give the database role read-only
  grants as well, on a replica if you can. credgate keeps queries from writing by mistake.
  A read-only role makes it impossible.
- Notification actions can be invoked by the user's own processes (for
  example), so `confirm` guards against mistakes, not a determined agent.
- The audit file is yours and can be edited, the journal copy can't.
- Query results go to the agent and on to its model provider. Mind personal data, and
  consider pointing database roles at views without it.

## Development

`cargo run --features insecure-dev -- serve --config dev.toml` skips the launch and config
ownership checks; secrets can then come from `dev_value` in the config instead of the Secret
Service. Packaged builds never have that feature.

The database tests run against Postgres when `CREDGATE_TEST_PG=host:port:user:password:dbname`
is set, and are skipped otherwise.

## License

MIT or Apache-2.0, at your option.
