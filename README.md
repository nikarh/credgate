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
- **Databases** (Postgres): any number of them. Connections have
  `default_transaction_read_only`, and each query runs in `BEGIN READ ONLY` with a statement
  timeout, lock timeout, `work_mem` and no parallel workers, takes exactly one statement, and
  is rolled back, then `DISCARD ALL` drops whatever it left in the session. Connections stay
  open for `keep_idle` (10 minutes), so a query on an open one is a single round trip. Rows
  and bytes are capped, and `max_connections` caps the queries running at once per
  database. The rest wait up to `queue_timeout`, then the agent is told the database is busy.
- **Secrets on demand**: read from the Secret Service on the first request, all at once (one
  KeePassXC dialog), and forgotten 30 minutes after the last use, when the KeePassXC database
  locks, or on `credgate lock`. While KeePassXC waits for you (a locked database, an
  unanswered dialog), a desktop notification says so, and requests fail after 45 seconds
  telling the agent to ask you to unlock, while credgate keeps waiting (up to 5 minutes).
  After a denied dialog, requests fail for 30 seconds without asking again.
- **Confirmation**: rules with `action = "confirm"` wait for Allow on a desktop notification.
- **Network hints**: `[[networks]]` names address ranges an upstream or database may be
  reached through, like a VPN. When connecting to an address in one fails,
  the error says so and what the user has to do (sign in again), so the agent can ask.
- **Audit log**: every request, decision and secret load as JSON lines, in
  `~/.local/state/credgate/audit.jsonl` and the journal (`journalctl --user -u credgate`).

## Install

With [mise](https://mise.jdx.dev) (it brings nfpm, zig and the rest; Rust comes from `rust-toolchain.toml`):

```sh
mise run package    # static release binary, then out/credgate-x86_64.pkg.tar.zst
mise run install    # the same, then sudo pacman -U
```

`mise run build` only builds the binary, with `cargo zigbuild`: zig (installed by mise) compiles
the C of aws-lc-sys (the TLS crypto) against its own musl, so no system C toolchain is needed. 

[Releases](https://github.com/nikarh/credgate/releases) have the package and an archive of the static binary with
the unit, the configs and the licenses. To verify a download:

```sh
base=https://github.com/nikarh/credgate/releases/latest/download
curl -fsSLO $base/credgate-x86_64.pkg.tar.zst -O $base/SHA256SUMS -O $base/SHA256SUMS.asc
curl -fsSL https://raw.githubusercontent.com/nikarh/credgate/main/docs/signing-key.asc | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The key's fingerprint is 1EAA484679076B8FA162724330DFFAE965997E1E ([docs/releasing.md](docs/releasing.md)).

## Configure

There are two example configs, installed in `/usr/share/doc/credgate/examples`:

- [readonly.toml](dist/examples/readonly.toml): agents can read CI, the git forge and the
  databases and change nothing. Both upstreams are `read_only`.
- [dev.toml](dist/examples/dev.toml): agents can open and update pull requests and run and
  stop CI builds. Merging waits for a click on the desktop notification. The deploy jobs
  (which deploy to production) are denied, and the databases are read-only as always.

```sh
sudo install -m 644 /usr/share/doc/credgate/examples/dev.toml /etc/credgate/config.toml
sudo $EDITOR /etc/credgate/config.toml
credgate check-config
systemctl --user daemon-reload && systemctl --user enable --now credgate
```

Changes need a restart: `systemctl --user restart credgate`.

## Secrets

credgate reads secrets from the Secret Service, the D-Bus API that KeePassXC implements.

1. **KeePassXC:** in *Tools > Settings > Secret Service Integration*, enable the integration
   and keep *Confirm when passwords are retrieved by clients* on. Only one program can be
   the Secret Service, so gnome-keyring's secrets component must not run.
2. **A group for credgate:** create one, say `credgate`. In *Database > Database Settings >
   Secret Service Integration*, expose only that group, so nothing else is visible over D-Bus.
3. **One entry per secret.** The easiest way is to write the config first (step 4) and let
   credgate ask for them, in your own terminal:

   ```sh
   credgate set-secrets              # every entry of /etc/credgate/config.toml
   credgate set-secrets db-prod      # or only some
   ```

   It creates entries with the configured attributes in the default collection (move them
   into the exposed group afterwards if KeePassXC puts them elsewhere), or replaces the
   secret of existing ones, keeping their history. It asks for a user name only where the
   config doesn't set one, and makes the running daemon read the new values. Or create the
   entries by hand, each with a unique title:

   | Title | User name | Password |
   |---|---|---|
   | `credgate ci` | your CI user id | a CI server API token |
   | `credgate forge` | | a git forge access token (sent as Bearer) |
   | `credgate db prod` | the database role | its password |

   The password is always the secret. The user name is used for basic auth and database
   logins, unless the config sets `username`.
4. **Point the config at them:** each `[secrets.entries.<name>]` selects one entry by its
   attributes (`Title`, `UserName`, `URL` or `Uuid`), and upstreams and databases refer to
   `<name>`:

   ```toml
   [secrets.entries.ci]
   attributes = { Title = "credgate ci" }

   [http.ci]
   auth = { type = "basic", secret = "ci" }
   ```

   No match, or more than one, is an error that names the entry.
5. **Database roles:** make them read-only on the server too. credgate keeps queries from
   writing by mistake, the role makes it impossible:

   ```sql
   CREATE ROLE agent_ro LOGIN PASSWORD '...';
   GRANT pg_read_all_data TO agent_ro;                     -- SELECT on everything, nothing else
   ALTER ROLE agent_ro SET default_transaction_read_only = on;
   ```

The first request after login (or after the idle timeout, or after the database locked)
opens one KeePassXC dialog for all the entries, asking on behalf of `/usr/bin/credgate`.
Don't tick *Remember*: the dialog is how you notice that something asked for the secrets,
and any dialog for another program is suspicious. Then delete the old token files
(`~/.ci_token`, `~/.forge-token`).

## MCP clients

Set `server.tcp = "127.0.0.1:7341"` in the config, and add `http://127.0.0.1:7341/mcp` to the client as a
streamable HTTP server. Then let the client run the read-only tools (such as `db_stage_query`) without asking, and
leave the others to ask.

Scripts use the proxy over the unix socket, without any token:

```sh
curl --unix-socket /run/user/$(id -u)/credgate/credgate.sock \
  http://localhost/http/ci/jobs/team/api/json
```

`Location` headers into an upstream come back as `/http/<name>/...`.

## Who can call it

Your own processes, and nothing else:

- **Same user only.** On the unix socket the kernel says who connected (`SO_PEERCRED`). On
  loopback TCP, credgate finds the owner of the client's socket in `/proc/net/tcp`. Other
  users, and callers it can't identify, get 403. The socket is also mode 0600 in a 0700
  directory.
- **No web pages.** A page can make the browser send requests to localhost, but those carry
  `Origin`, the browser's `Sec-Fetch-Site` and its other `Sec-Fetch-*` headers (`Sec-Fetch-Mode`
  alone is not a browser's: some HTTP clients send it), or a foreign `Host` after DNS
  rebinding. All of those are refused.

There is no per-program gate: an agent, a script or a compromised dependency running as you
can all call it, just as they could read the token files before. Only the policy limits
them: the rules, `read_only`, read-only databases, confirmations, and the audit log
recording the exe and pid of every caller. Gating by program would need agents to run as a
different user.

## How it is protected

credgate runs as you, because it needs your Secret Service. So the question is what other
processes running as you (an agent with a shell) can do:

| They try to | What stops them |
|---|---|
| read the secrets from KeePassXC | KeePassXC asks on every access |
| read credgate's memory (ptrace, `/proc/pid/mem`, core dumps) | credgate is non-dumpable, refuses to run traced, and its unit disables swap and core dumps. It is dumpable for one D-Bus round trip when it connects to KeePassXC, so KeePassXC can show `/usr/bin/credgate` as the program asking, and only when Yama restricts ptrace (`kernel.yama.ptrace_scope` 1 or more, the Arch default); being traced afterwards stops it |
| run a changed binary, or inject code with `LD_PRELOAD` | `/usr/bin/credgate` is root owned and static, so there is no dynamic loader to inject into |
| start it from a changed unit (`systemctl --user edit`, `set-property`, a unit in `~/.config`) | it refuses to run unless it is the packaged `/usr/lib/systemd/user/credgate.service` without drop-ins, checked with systemd |
| point it at their own host with a config of their own | the config (and CA files) must be root owned, not writable by anyone else |
| make it trust their certificate (`SSL_CERT_FILE`, proxies) | TLS trusts the system's CA bundle, read from `/etc/ssl/certs/ca-certificates.crt` (root owned, checked), and the config's CA file only, never `SSL_CERT_FILE`/`SSL_CERT_DIR` or proxies; the session bus is always `/run/user/<uid>/bus` |
| watch secrets cross the session bus (`dbus-monitor`) | the Secret Service session is encrypted |
| call it as another user, or from a web page | the peer's uid is checked (`SO_PEERCRED`, or the kernel's TCP table for loopback TCP); requests with `Origin`, a `Sec-Fetch-*` header other than `Sec-Fetch-Mode`, or a non-localhost `Host` are refused |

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
