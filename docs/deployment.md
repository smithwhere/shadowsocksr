# Deployment and validation

## Container builds

Build from the repository root:

```sh
docker build --pull -t shadowsocksr:3.4.0 .
docker run --rm shadowsocksr:3.4.0 --version
```

The Dockerfile copies the current build context into `/opt/shadowsocksr`; it
does not download another source branch. Its base is the official
`python:3.13.18-slim-trixie` image. This pins the Python patch and Debian release
by tag. Registry tags and Debian package repositories can still receive updates;
the Dockerfile is not a claim of bit-for-bit reproducible builds. Deployments
requiring immutable artifacts should record the resolved base and application
image digests alongside their build output.

The container runs the single-user server in the foreground. Configuration is
loaded from `/etc/shadowsocksr/config.json` when that file is mounted, or from
`SSR_CONFIG` when set. Otherwise, environment settings supply the server options.
The empty working directory `/var/lib/shadowsocksr` avoids accidentally loading
the repository's sample configuration. Local user configuration, traffic data,
logs, PID files and Git metadata are excluded from the build context.

Mount a configuration file containing your intended password, method, protocol,
obfuscation settings and listening port:

```sh
docker run --rm --name ssr \
  --mount type=bind,src="$(pwd)/user-config.json",dst=/etc/shadowsocksr/config.json,readonly \
  -p 8388:8388/tcp -p 8388:8388/udp \
  shadowsocksr:3.4.0
```

This example assumes `server_port` is `8388` in the mounted file. Adjust both
port mappings to match your configuration. `EXPOSE` documents the environment
mode default of `51348`; it does not publish ports or change a configured port.
Do not enable the application's daemon mode in a foreground container.

For environment-based configuration:

```sh
docker run --rm --name ssr \
  -e PASSWORD='replace-with-your-configured-password' \
  -e SERVER_PORT=51348 -e SERVER_ADDR=0.0.0.0 -e TIMEOUT=300 \
  -p 51348:51348/tcp -p 51348:51348/udp \
  shadowsocksr:3.4.0
```

### Settings and precedence

| Environment variable | Server option | Default without a configuration file |
| --- | --- | --- |
| `SERVER_ADDR` | `-s` | `0.0.0.0` |
| `SERVER_PORT` | `-p` | `51348` |
| `PASSWORD` | `-k` | Required; no built-in password |
| `METHOD` | `-m` | `aes-128-ctr` |
| `PROTOCOL` | `-O` | `auth_aes128_md5` |
| `PROTOCOLPARAM` | `-G` | `32` |
| `OBFS` | `-o` | `tls1.2_ticket_auth_compatible` |
| `OBFSPARAM` | `-g` | Empty |
| `TIMEOUT` | `-t` | `300` seconds |
| `SSR_CONFIG` | `-c` | Mounted default path when present |

Explicit options after the image name take precedence over environment values.
Explicit environment values take precedence over fields in a configuration
file. Defaults from the table are used only when no configuration file is
selected. For example, `shadowsocksr:3.4.0 -p 12345` overrides `SERVER_PORT`, and
`shadowsocksr:3.4.0 -c /another/config.json` overrides `SSR_CONFIG`. Values are
passed as individual arguments; spaces, quotes and backslashes in passwords or
parameters are preserved. `--help` and `--version` do not require a password.

The image uses the installed native libraries as configured by its operating
system. A method unavailable from those libraries fails normally; the image
does not enable legacy OpenSSL providers or substitute another method.

### DNS

With no `DNS_ADDR` or `DNS_ADDR_2`, the resolver uses the container's normal DNS
configuration, including Docker's embedded resolver where applicable. Docker's
`--dns` option is also available.

If either environment variable is provided, the entrypoint validates IPv4
nameserver addresses and writes them to `/var/lib/shadowsocksr/dns.conf`, the
existing resolver configuration format. For example:

```sh
docker run --rm \
  -e PASSWORD='replace-with-your-configured-password' \
  -e DNS_ADDR=1.1.1.1 -e DNS_ADDR_2=8.8.8.8 \
  -p 51348:51348/tcp -p 51348:51348/udp \
  shadowsocksr:3.4.0
```

This is a container-local setting and does not overwrite `/etc/resolv.conf`.
The current resolver requires IPv4 addresses for upstream nameservers; IPv6
upstream DNS addresses are rejected explicitly. For a read-only container,
either leave the DNS variables unset, mount an existing `dns.conf` read-only at
that path, or provide a writable mount at `/var/lib/shadowsocksr` for generated
DNS configuration. Choose one source for `dns.conf`; a read-only mounted file
cannot be replaced by environment-based configuration.

## Source and script configuration

JSON supports `//` comments outside quoted strings. Normal JSON string escapes
are preserved exactly. Passwords retain their UTF-8 byte values; process
controls such as `daemon`, `user`, PID/log paths and IPv6 bind addresses are
normalized to text. `[::1]` and `::1` are equivalent bind-address forms.

The root start/stop helpers manage the multi-user server; the helpers under
`shadowsocks/` manage the single-user server. Set `PYTHON` to one executable
path, or let the helpers discover a supported interpreter on PATH. The default
preference is `python3`, then `python`, then `python2`; versioned executable
names are also checked when aliases are unavailable. The helpers do not alter
the system interpreter.

Background helpers use a private `.ssr.pid` and a short-lived `.ssr.pid.lock`
directory beside the selected script. Stop old processes before replacing the
historical process-search helpers. A failed start/stop operation reports a
nonzero status. The one-second background startup check detects immediate
failure; it is not a readiness probe for a remote database or panel. Foreground
commands remain suitable for a service supervisor. After an interrupted helper,
remove a stale lock directory only after confirming no start/stop helper is
still running.

`SSR_NOFILE` changes only the soft descriptor limit and is capped by the existing
hard limit. Increase the hard limit through the host's service configuration
when needed. The helpers report failed limit changes rather than silently
continuing.

The `initmudbjson.sh` helper tries `ifconfig` first and falls back to `ip` when
it has not found exactly one suitable IPv4 address. It does not query an external
address-discovery service. It creates an initial user only if the manager lists
none, and the generated port is within `10000..65535`.

### Multi-user JSON storage

The multi-user JSON database now uses a stable `.lock` sidecar, a temporary
file and atomic replacement for each update. The account running the manager
and server needs write access to the database's parent directory as well as
the file. When running a custom multi-user container command, mount the whole
data directory containing the configured `MUDB_FILE`. A bind mount of only the
JSON file generally prevents atomic replacement; such a write fails explicitly
and leaves the original file intact. Ordinary POSIX file mode and ownership
are preserved. Network filesystem locking, Windows behavior, ACLs and crash
durability need separate validation on the intended storage system.

### Durable multi-user billing

The multi-user service enables durable billing by default. Its local journal
uses `MUDB_FILE + '.billing.sqlite3'` for JSON storage or
`MYSQL_CONFIG + '.billing.sqlite3'` for SQL storage. Set the application's
`BILLING_JOURNAL` setting to an absolute path when a separate location is needed.
Persist the whole journal directory, including its `.owner.lock` sidecar and
temporary SQLite rollback files, and give the service account write access.
The container build context excludes the default `*.billing.sqlite3*` files;
add custom journal filenames to `.dockerignore` when needed.

SQL deployments must apply `sql/billing-journal.sql` before starting durable
billing, with both the user table and the receipt table using InnoDB. The daemon
does not run that migration. See [billing durability](billing-durability.md) for
configuration, recovery behavior and validation boundaries. The image's default
single-user server does not use the multi-user billing database.

## Python and Debian packaging

`setup.py`, the package CLI and `shadowsocks/version.py` identify ShadowsocksR
`3.4.0`. Install from this repository with `python -m pip install .` inside the
intended virtual environment. Existing `sslocal` and `ssserver` command names
are unchanged. The Debian binary/source package keeps the name `shadowsocks`
for compatibility, while its metadata identifies the current ShadowsocksR
repository and version. The root Apache 2.0 license and per-file notices remain
in place. Debian copyright metadata records the existing Expat exceptions,
the LGPL test helper and the Debian packaging notices.

Debian packaging uses Python 3, `dh-sequence-python3`, pybuild and
`debhelper-compat (= 13)`. On a disposable Debian build host with the declared
build dependencies installed, run:

```sh
dpkg-buildpackage -us -uc -b
```

The package build uses the portable `libssl-dev` development dependency. The
runtime package accepts `libssl1.1` on older Debian and Ubuntu releases and
`libssl3t64` or `libssl3` on newer releases. This OpenSSL package fallback does
not make the Debian 10, Debian 11 or Ubuntu 20.04 build toolchain equivalent to
the Debian 12+ toolchain. In particular, `debhelper-compat (= 13)` and
`dh-sequence-python3` must also be available on the selected build host.

OpenSSL 3 may disable legacy ciphers unless its legacy provider is enabled.
Validate the selected cipher on the target release. AES-based methods are the
recommended first smoke test. Salsa20 and ChaCha20 methods additionally need
the optional `libsodium23` runtime package.

The Debian test target runs the isolated regression suites. It does not run the
historical host-modifying scripts. Database/panel integration requires its
separate dependencies and configuration.

## Validation boundaries

`tests/test_deployment_regressions.py` checks JSON values, daemon/user text
controls, startup rollback, IPv4 fallback, real loopback port conflicts,
container argv/DNS translation, interpreter selection, descriptor limits,
temporary helper processes and package metadata. These tests do not build an
image. A real Docker build and container smoke test require Docker and registry
access. Debian metadata checks likewise do not establish that a binary package
has been built and installed.

The GitHub Actions file declares Python 3.11–3.15 regression jobs. Local results
must be reported with the actual interpreter versions used; neither the
workflow's presence nor Python-compatible syntax proves a remote matrix has
passed. The historical `tests/jenkins.sh` and `tests/setup_tc.sh` modify host
networking/services and are excluded from the current CI.

## Primary references

- [Official Python image tag manifest](https://github.com/docker-library/official-images/blob/master/library/python)
- [Docker build best practices](https://docs.docker.com/build/building/best-practices/)
- [Docker exec-form entrypoint guidance](https://docs.docker.com/reference/build-checks/json-args-recommended/)
- [Docker container networking](https://docs.docker.com/engine/network/)
- [Python release support status](https://devguide.python.org/versions/)
- [Debian release status](https://www.debian.org/releases/)
- [Debian pybuild guidance](https://wiki.debian.org/Python/Pybuild)
- [GitHub setup-python](https://github.com/actions/setup-python)
